package addons

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/coreprocess"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	"github.com/google/uuid"
)

func nativeArtifactRenewalTestDeclaration() (nativeArtifactRenewalConfig, nativeWorkerArtifactSecret, nativeWorkerArtifactScope) {
	s := nativeWorkerArtifactScope{Schema: "native_worker_artifact_reader_v1", CoreSourceCommit: strings.Repeat("a", 40), PolicyID: uuid.New(), Profile: "ci", Bucket: "ci-pinned", Key: "exact/operator", VersionID: "exact-version", BucketOwner: "111122223333", Region: "us-east-1", Action: "s3:GetObjectVersion"}
	c := nativeArtifactRenewalConfig{Schema: nativeArtifactRenewalSchema, Account: s.BucketOwner, Region: s.Region, RoleARN: "arn:aws:iam::111122223333:role/ci/artifact-reader", ExternalID: "ci-pool-external", PoolUID: uuid.NewString(), IssuerARN: "arn:aws:iam::111122223333:user/ci/reader", IssuerRef: nativeArtifactIssuerReference{ID: uuid.New(), Namespace: "ci", Name: "issuer", Version: 1}}
	_, c.IssuerRef.ScopeSHA256, _ = nativeArtifactIssuerMetadata(c, s)
	r := nativeWorkerArtifactSecret{ID: uuid.New(), Namespace: "ci", Name: "consumer", ScopeSHA256: nativeArtifactScopeSHA(s), Renewal: &c}
	return c, r, s
}

func TestNativeArtifactRenewalPrivateOptInAndOmission(t *testing.T) {
	c, ref, scope := nativeArtifactRenewalTestDeclaration()
	if nativeArtifactRenewalValid(c, ref, scope, c.PoolUID) != nil {
		t.Fatal("protected non-DaKasa account declaration refused")
	}
	legacy := ref
	legacy.Renewal = nil
	raw, e := json.Marshal(legacy)
	if e != nil || bytes.Contains(raw, []byte("renewal")) {
		t.Fatal("legacy omission changed")
	}
	type wire nativeArtifactRenewalConfig
	decl, _ := json.Marshal(wire(c))
	issuerBytes, _ := json.Marshal(c.IssuerRef)
	input := func(declaration []byte) []byte {
		return []byte(fmt.Sprintf(`{"schema":%q,"core_source_commit":%q,"policy":{"id":%q,"namespace":"ci","name":"policy","version":1,"checksum":%q},"pool_reader_scope_sha256":%q,"profiles":[{"profile":"ci","artifact_credentials":{"id":%q,"namespace":"ci","name":"consumer","scope_sha256":%q,"renewal":%s}}]}`, nativeWorkerRuntimeSchema, scope.CoreSourceCommit, scope.PolicyID, strings.Repeat("1", 64), strings.Repeat("2", 64), ref.ID, ref.ScopeSHA256, declaration))
	}
	if _, e = nativeWorkerConfigDecode(input(decl), scope.CoreSourceCommit); e != nil {
		t.Fatal("closed opt-in refused")
	}
	vectors := map[string][]byte{"null": []byte("null"), "unknown": append(append([]byte{}, decl[:len(decl)-1]...), []byte(`,"url":"https://caller.invalid"}`)...), "null-issuer": bytes.Replace(decl, issuerBytes, []byte("null"), 1), "escaped-member": bytes.Replace(decl, []byte(`"role_arn"`), []byte(`"role_\u0061rn"`), 1), "missing-explicit-version": bytes.Replace(decl, []byte(`"version":1,`), nil, 1)}
	for name, v := range vectors {
		t.Run(name, func(t *testing.T) {
			if _, e := nativeWorkerConfigDecode(input(v), scope.CoreSourceCommit); e == nil {
				t.Fatal("new private framing relaxed")
			}
		})
	}
	for name, change := range map[string]func(*nativeArtifactRenewalConfig){"account": func(v *nativeArtifactRenewalConfig) { v.Account = "999900001111" }, "region": func(v *nativeArtifactRenewalConfig) { v.Region = "caller.invalid" }, "empty-external": func(v *nativeArtifactRenewalConfig) { v.ExternalID = "" }, "issuer-version": func(v *nativeArtifactRenewalConfig) { v.IssuerRef.Version = 0 }, "issuer-source": func(v *nativeArtifactRenewalConfig) { v.IssuerRef.ScopeSHA256 = strings.Repeat("0", 64) }} {
		t.Run(name, func(t *testing.T) {
			bad := c
			change(&bad)
			if nativeArtifactRenewalValid(bad, ref, scope, c.PoolUID) == nil {
				t.Fatal("invalid issuer declaration accepted")
			}
		})
	}
	// No new addon or auto-start exists: runtime absence/role gates still win.
	t.Setenv(nativeWorkerRuntimeFileEnv, "")
	if owner, e := loadNativeWorkerRuntime(t.Context(), nil, nil, coreprocess.APIWorker); e == nil || owner != nil {
		t.Fatal("configured runtime must not open in API worker role")
	}
	body := nativeArtifactSTSBody{Reader: bytes.NewReader([]byte("PRIVATE_STS_MATERIAL")), raw: []byte("PRIVATE_STS_MATERIAL")}
	material := repository.NativeArtifactCredentialMaterial{SecretAccessKey: "PRIVATE_STS_MATERIAL"}
	r, _ := newNativeArtifactRenewer(c, ref, scope, c.PoolUID)
	for _, v := range []any{c, &c, r, *r, &body, body, material, &material} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if strings.Contains(fmt.Sprintf(format, v), "PRIVATE_STS_MATERIAL") {
				t.Fatal("private value formatting disclosed material")
			}
		}
		if _, e := json.Marshal(v); e == nil {
			t.Fatal("ordinary JSON disclosed private material")
		}
	}
}

type nativeArtifactTestRewrite struct {
	next    http.RoundTripper
	target  *url.URL
	started chan struct{}
}

func (v nativeArtifactTestRewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	u := *req.URL
	u.Scheme, u.Host = v.target.Scheme, v.target.Host
	clone.URL = &u
	response, e := v.next.RoundTrip(clone)
	if response != nil && response.Body != nil && v.started != nil {
		response.Body = nativeArtifactTestReadBody{ReadCloser: response.Body, started: v.started}
	}
	return response, e
}

type nativeArtifactTestReadBody struct {
	io.ReadCloser
	started chan struct{}
}

func (v nativeArtifactTestReadBody) Read(b []byte) (int, error) {
	n, e := v.ReadCloser.Read(b)
	if n > 0 {
		select {
		case v.started <- struct{}{}:
		default:
		}
	}
	return n, e
}

func nativeArtifactTestSTS(t *testing.T, c nativeArtifactRenewalConfig, fault string, started chan struct{}) (*http.Client, *atomic.Int32) {
	t.Helper()
	count := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		raw, e := io.ReadAll(io.LimitReader(r.Body, 4097))
		ce := r.Body.Close()
		form, fe := url.ParseQuery(string(raw))
		if e != nil || ce != nil || fe != nil || r.Method != http.MethodPost || form.Get("Action") != "AssumeRole" || form.Get("RoleArn") != c.RoleARN || form.Get("ExternalId") != c.ExternalID || form.Get("DurationSeconds") != "900" || !strings.Contains(r.Header.Get("Authorization"), "/"+c.Region+"/sts/aws4_request") {
			t.Error("wrong fixed STS request")
			w.WriteHeader(400)
			return
		}
		if fault == "server-error" {
			w.WriteHeader(503)
			return
		}
		if fault == "redirect" {
			w.Header().Set("Location", "https://caller.invalid/")
			w.WriteHeader(307)
			return
		}
		arn := "arn:aws:sts::" + c.Account + ":assumed-role/artifact-reader/" + form.Get("RoleSessionName")
		if fault == "wrong-role" {
			arn = "arn:aws:sts::999900001111:assumed-role/other/other"
		}
		token := "CI_SESSION_PRIVATE"
		if fault == "missing-token" {
			token = ""
		}
		expiry := time.Now().UTC().Add(10 * time.Minute)
		if fault == "expired" {
			expiry = time.Now().UTC().Add(-time.Second)
		}
		body := fmt.Sprintf(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>CI_TEMP_ACCESS</AccessKeyId><SecretAccessKey>CI_TEMP_PRIVATE</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials><AssumedRoleUser><Arn>%s</Arn><AssumedRoleId>CI:session</AssumedRoleId></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>ci</RequestId></ResponseMetadata></AssumeRoleResponse>`, token, expiry.Format(time.RFC3339), arn)
		w.Header().Set("Content-Type", "text/xml")
		if fault == "cancelled-body" {
			_, _ = io.WriteString(w, body[:len(body)/2])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	u, _ := url.Parse(server.URL)
	base := server.Client().Transport
	client := &http.Client{Transport: nativeArtifactSTSTransport{base: nativeArtifactTestRewrite{next: base, target: u, started: started}, origin: "https://sts." + c.Region + ".amazonaws.com"}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	return client, count
}

func TestNativeArtifactRenewalActualTLSSTSRejectsUnsafeResponsesAndDoesNotRetry(t *testing.T) {
	for _, fault := range []string{"valid", "missing-token", "wrong-role", "expired", "redirect", "server-error", "cancelled-body"} {
		t.Run(fault, func(t *testing.T) {
			c, ref, scope := nativeArtifactRenewalTestDeclaration()
			r, e := newNativeArtifactRenewer(c, ref, scope, c.PoolUID)
			if e != nil {
				t.Fatal(e)
			}
			started := make(chan struct{}, 1)
			client, count := nativeArtifactTestSTS(t, c, fault, started)
			r.client = client
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			type reply struct {
				value repository.NativeArtifactCredentialMaterial
				err   error
			}
			done := make(chan reply, 1)
			go func() {
				v, e := r.issueSTS(ctx, repository.NativeArtifactCredentialMaterial{AccessKeyID: "CI_ISSUER_ACCESS", SecretAccessKey: "CI_ISSUER_PRIVATE"})
				done <- reply{v, e}
			}()
			if fault == "cancelled-body" {
				select {
				case <-started:
					cancel()
				case <-time.After(5 * time.Second):
					cancel()
					t.Fatal("actual TLS read did not begin")
				}
			}
			var out reply
			select {
			case out = <-done:
			case <-time.After(6 * time.Second):
				cancel()
				t.Fatal("STS child did not join")
			}
			if count.Load() != 1 {
				t.Fatal("STS retry or missing call")
			}
			if fault == "valid" {
				if out.err != nil || out.value.SessionToken != "CI_SESSION_PRIVATE" || out.value.ExpiresAt.Location() != time.UTC {
					t.Fatal("complete role credentials refused")
				}
			} else if out.err == nil {
				t.Fatal("unsafe STS reply accepted")
			}
			if out.err != nil && (strings.Contains(fmt.Sprint(out.err), "CI_ISSUER_PRIVATE") || strings.Contains(fmt.Sprint(out.err), "CI_TEMP_PRIVATE")) {
				t.Fatal("private STS error leaked")
			}
		})
	}
}
