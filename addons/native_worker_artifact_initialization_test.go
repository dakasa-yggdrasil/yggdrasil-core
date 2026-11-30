//go:build linux

package addons

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
)

func nativeArtifactInitializationTestPlan(t *testing.T, database string, namespace ...string) nativeArtifactInitializationPlan {
	t.Helper()
	c, ref, scope := nativeArtifactRenewalTestDeclaration()
	if len(namespace) == 1 {
		ref.Namespace, c.IssuerRef.Namespace = namespace[0], namespace[0]
	}
	// Match the unchanged, separately frozen artifact consumer account contract.
	scope.BucketOwner = "153828470928"
	c.Account = scope.BucketOwner
	c.RoleARN = strings.Replace(c.RoleARN, "111122223333", c.Account, 1)
	c.IssuerARN = strings.Replace(c.IssuerARN, "111122223333", c.Account, 1)
	_, c.IssuerRef.ScopeSHA256, _ = nativeArtifactIssuerMetadata(c, scope)
	ref.ScopeSHA256, ref.Renewal = nativeArtifactScopeSHA(scope), &c
	dir := t.TempDir()
	pin := func(name string, raw []byte) map[string]string {
		path := filepath.Join(dir, name)
		if os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("private fixture file unavailable")
		}
		hash := sha256.Sum256(raw)
		return map[string]string{"file": path, "sha256": hex.EncodeToString(hash[:])}
	}
	type renewalWire nativeArtifactRenewalConfig
	top := map[string]any{"schema": nativeArtifactInitializationSchema, "core_source_commit": scope.CoreSourceCommit, "database_url": pin("db.private", []byte(database)), "scope": scope, "consumer": map[string]any{"id": ref.ID, "namespace": ref.Namespace, "name": ref.Name, "scope_sha256": ref.ScopeSHA256, "renewal": renewalWire(c)}, "issuer_credentials": pin("issuer.private", []byte(`{"access_key_id":"CI_OWNER_ISSUER_ACCESS","secret_access_key":"CI_OWNER_ISSUER_PRIVATE"}`))}
	raw, e := json.Marshal(top)
	if e != nil {
		t.Fatal("private fixture serialization unavailable")
	}
	file := pin("initialization.private", raw)
	plan, e := nativeArtifactInitializationLoad(file["file"], file["sha256"], scope.CoreSourceCommit)
	if e != nil {
		t.Fatal("protected fixture input refused")
	}
	return plan
}

func TestNativeArtifactInitializationPrivateFramingAndReceiptExcludeCredentialPins(t *testing.T) {
	plan := nativeArtifactInitializationTestPlan(t, "postgres://ci:CI_PRIVATE_DB@127.0.0.1/ci?sslmode=disable")
	raw, e := os.ReadFile(plan.path)
	if e != nil {
		t.Fatal(e)
	}
	for name, change := range map[string]func([]byte) []byte{
		"null-consumer": func(v []byte) []byte {
			var m map[string]json.RawMessage
			_ = json.Unmarshal(v, &m)
			m["consumer"] = json.RawMessage("null")
			b, _ := json.Marshal(m)
			return b
		},
		"escaped-role": func(v []byte) []byte { return bytes.Replace(v, []byte(`"role_arn"`), []byte(`"role_\u0061rn"`), 1) },
		"unknown": func(v []byte) []byte {
			return append(append([]byte{}, v[:len(v)-1]...), []byte(`,"caller_url":"https://caller.invalid"}`)...)
		},
		"duplicate": func(v []byte) []byte {
			return append(append([]byte{}, v[:len(v)-1]...), []byte(`,"schema":"native_worker_artifact_initialization_v1"}`)...)
		},
		"null-expiry": func(v []byte) []byte {
			return append(append([]byte{}, v[:len(v)-1]...), []byte(`,"issuer_expires_at":null}`)...)
		},
		"noninitial-version": func(v []byte) []byte { return bytes.Replace(v, []byte(`"version":1`), []byte(`"version":2`), 1) },
		"wrong-public-scope": func(v []byte) []byte {
			return bytes.Replace(v, []byte(plan.config.Consumer.ScopeSHA256), []byte(strings.Repeat("f", 64)), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := nativeArtifactInitializationDecode(change(raw), plan.config.CoreSourceCommit); e == nil {
				t.Fatal("private owner input framing/identity relaxed")
			}
		})
	}
	for _, value := range []any{plan, &plan, plan.config, &plan.config, plan.config.IssuerCredentials, &plan.config.IssuerCredentials} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			text := fmt.Sprintf(format, value)
			for _, private := range []string{"CI_OWNER_ISSUER_PRIVATE", "CI_PRIVATE_DB", plan.configSHA, plan.config.IssuerCredentials.SHA256} {
				if strings.Contains(text, private) {
					t.Fatal("private file/config pin or credential formatted")
				}
			}
		}
		if _, e := json.Marshal(value); e == nil {
			t.Fatal("ordinary JSON exposed private initialization state")
		}
	}
	receipt := repository.NativeArtifactInitializationReceipt{Schema: "native_worker_artifact_initialization_receipt_v1", CoreSourceCommit: plan.config.CoreSourceCommit, ConsumerID: plan.config.Consumer.ID.String(), ConsumerVersion: 1, ConsumerScopeSHA: plan.config.Consumer.ScopeSHA256, IssuerID: plan.config.Consumer.Renewal.IssuerRef.ID.String(), IssuerVersion: 1, IssuerScopeSHA: plan.config.Consumer.Renewal.IssuerRef.ScopeSHA256, ExpiresAt: time.Now().UTC().Add(8 * time.Minute)}
	b, e := json.Marshal(receipt)
	if e != nil {
		t.Fatal("public receipt unavailable")
	}
	for _, private := range []string{plan.configSHA, plan.config.IssuerCredentials.SHA256, plan.config.DatabaseURL.SHA256, "CI_OWNER_ISSUER_PRIVATE", "CI_PRIVATE_DB"} {
		if bytes.Contains(b, []byte(private)) {
			t.Fatal("public receipt included private/value-derived proof")
		}
	}
	if os.WriteFile(plan.config.IssuerCredentials.File, []byte(`{"access_key_id":"changed","secret_access_key":"changed"}`), 0600) != nil {
		t.Fatal("fixture change")
	}
	if _, e := nativeArtifactInitializationLoad(plan.path, plan.configSHA, plan.config.CoreSourceCommit); e == nil {
		t.Fatal("issuer file changed under a pinned configuration")
	}
}

func nativeArtifactInitializationTLS(t *testing.T, c nativeArtifactRenewalConfig, fault string, duringAssume ...func()) (*http.Client, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	identity, assumes := new(atomic.Int32), new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, e := io.ReadAll(io.LimitReader(r.Body, 4097))
		ce := r.Body.Close()
		form, fe := url.ParseQuery(string(raw))
		if e != nil || ce != nil || fe != nil || r.Method != http.MethodPost || !strings.Contains(r.Header.Get("Authorization"), "/"+c.Region+"/sts/aws4_request") {
			t.Error("initialization escaped fixed signed STS request")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		switch form.Get("Action") {
		case "GetCallerIdentity":
			identity.Add(1)
			account, principal := c.Account, c.IssuerARN
			if fault == "wrong-issuer" {
				principal += "-substituted"
			}
			if fault == "wrong-account" {
				account = "999900001111"
			}
			if fault == "identity-redirect" {
				w.Header().Set("Location", "https://caller.invalid")
				w.WriteHeader(307)
				return
			}
			if fault == "identity-error" {
				w.WriteHeader(503)
				return
			}
			_, _ = fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>%s</Arn><Account>%s</Account><UserId>CI_OWNER_USER</UserId></GetCallerIdentityResult><ResponseMetadata><RequestId>ci-identity</RequestId></ResponseMetadata></GetCallerIdentityResponse>`, principal, account)
		case "AssumeRole":
			assumes.Add(1)
			if identity.Load() != 1 || assumes.Load() != 1 || form.Get("RoleArn") != c.RoleARN || form.Get("ExternalId") != c.ExternalID || form.Get("DurationSeconds") != "900" {
				t.Error("AssumeRole preceded identity, repeated or changed protected role")
				w.WriteHeader(400)
				return
			}
			for _, hook := range duringAssume {
				hook()
			}
			arn := "arn:aws:sts::" + c.Account + ":assumed-role/artifact-reader/" + form.Get("RoleSessionName")
			if fault == "wrong-role" {
				arn += "-substituted"
			}
			_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>CI_INIT_TEMP_ACCESS</AccessKeyId><SecretAccessKey>CI_INIT_TEMP_PRIVATE</SecretAccessKey><SessionToken>CI_INIT_TEMP_SESSION</SessionToken><Expiration>%s</Expiration></Credentials><AssumedRoleUser><Arn>%s</Arn><AssumedRoleId>CI:session</AssumedRoleId></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>ci-assume</RequestId></ResponseMetadata></AssumeRoleResponse>`, time.Now().UTC().Add(8*time.Minute).Format(time.RFC3339), arn)
		default:
			t.Error("unexpected STS action")
			w.WriteHeader(400)
		}
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	transport := client.Transport
	target, _ := url.Parse(server.URL)
	client.Transport = nativeArtifactSTSTransport{base: nativeArtifactTestRewrite{next: transport, target: target}, origin: "https://sts." + c.Region + ".amazonaws.com"}
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(client.CloseIdleConnections)
	return client, identity, assumes
}

func TestNativeArtifactInitializationActualTLSChecksIssuerBeforeOneAssumeRole(t *testing.T) {
	for _, fault := range []string{"valid", "wrong-issuer", "wrong-account", "identity-redirect", "identity-error", "wrong-role"} {
		t.Run(fault, func(t *testing.T) {
			c, ref, scope := nativeArtifactRenewalTestDeclaration()
			r, e := newNativeArtifactRenewer(c, ref, scope, c.PoolUID)
			if e != nil {
				t.Fatal("private declaration")
			}
			client, identities, assumes := nativeArtifactInitializationTLS(t, c, fault)
			r.client = client
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			issuer := repository.NativeArtifactCredentialMaterial{AccessKeyID: "CI_OWNER_ISSUER_ACCESS", SecretAccessKey: "CI_OWNER_ISSUER_PRIVATE"}
			e = r.initializationIdentity(ctx, issuer)
			if fault != "valid" && fault != "wrong-role" {
				if e == nil || assumes.Load() != 0 || identities.Load() != 1 {
					t.Fatal("wrong issuer reached AssumeRole or retried")
				}
				return
			}
			if e != nil {
				t.Fatal("actual issuer identity refused")
			}
			_, e = r.issueSTS(ctx, issuer)
			if (fault == "valid") != (e == nil) || identities.Load() != 1 || assumes.Load() != 1 {
				t.Fatal("initialization did not keep exact one identity and one AssumeRole")
			}
		})
	}
}
