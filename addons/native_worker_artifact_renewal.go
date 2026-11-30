package addons

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	"github.com/google/uuid"
)

const nativeArtifactRenewalSchema = "native_worker_artifact_sts_renewal_v1"
const nativeArtifactIssuerSchema = "native_worker_artifact_issuer_v1"

type nativeArtifactIssuerReference struct {
	ID          uuid.UUID `json:"id"`
	Namespace   string    `json:"namespace"`
	Name        string    `json:"name"`
	Version     int       `json:"version"`
	ScopeSHA256 string    `json:"scope_sha256"`
}
type nativeArtifactRenewalConfig struct {
	Schema     string                        `json:"schema"`
	Account    string                        `json:"account"`
	Region     string                        `json:"region"`
	RoleARN    string                        `json:"role_arn"`
	ExternalID string                        `json:"external_id"`
	PoolUID    string                        `json:"pool_uid"`
	IssuerARN  string                        `json:"issuer_arn"`
	IssuerRef  nativeArtifactIssuerReference `json:"issuer_ref"`
}
type nativeArtifactIssuerScope struct {
	Schema           string    `json:"schema"`
	CoreSourceCommit string    `json:"core_source_commit"`
	PolicyID         uuid.UUID `json:"policy_id"`
	PoolUID          string    `json:"pool_uid"`
	Account          string    `json:"account"`
	Region           string    `json:"region"`
	RoleARN          string    `json:"role_arn"`
	ExternalID       string    `json:"external_id"`
	IssuerARN        string    `json:"issuer_arn"`
}

func (nativeArtifactRenewalConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact renewal configuration]")
}

// Private configuration has an explicit wire decoder; ordinary diagnostics
// never serialize the issuer reference or other protected configuration.
func (nativeArtifactRenewalConfig) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

func nativeArtifactIssuerMetadata(c nativeArtifactRenewalConfig, s nativeWorkerArtifactScope) (json.RawMessage, string, error) {
	v := nativeArtifactIssuerScope{Schema: nativeArtifactIssuerSchema, CoreSourceCommit: s.CoreSourceCommit, PolicyID: s.PolicyID, PoolUID: c.PoolUID, Account: c.Account, Region: c.Region, RoleARN: c.RoleARN, ExternalID: c.ExternalID, IssuerARN: c.IssuerARN}
	b, e := json.Marshal(v)
	if e != nil {
		return nil, "", errNativeWorkerInstallation
	}
	h := sha256.Sum256(b)
	digest := hex.EncodeToString(h[:])
	raw, e := json.Marshal(struct {
		Scope nativeArtifactIssuerScope `json:"artifact_issuer"`
		SHA   string                    `json:"scope_sha256"`
	}{v, digest})
	return raw, digest, e
}
func nativeArtifactConsumerMetadata(scope nativeWorkerArtifactScope, digest string) json.RawMessage {
	b, _ := json.Marshal(struct {
		Scope nativeWorkerArtifactScope `json:"artifact_reader"`
		SHA   string                    `json:"scope_sha256"`
	}{scope, digest})
	return b
}

var nativeArtifactAccount = regexp.MustCompile(`^[0-9]{12}$`)
var nativeArtifactRegion = regexp.MustCompile(`^[a-z]{2}-[a-z]+(?:-[a-z]+)?-[1-9][0-9]*$`)

func nativeArtifactRenewalValid(c nativeArtifactRenewalConfig, ref nativeWorkerArtifactSecret, s nativeWorkerArtifactScope, pool string) error {
	role, re := arn.Parse(c.RoleARN)
	issuer, ie := arn.Parse(c.IssuerARN)
	poolID, pe := uuid.Parse(c.PoolUID)
	_, digest, e := nativeArtifactIssuerMetadata(c, s)
	if c.Schema != nativeArtifactRenewalSchema || !nativeArtifactAccount.MatchString(c.Account) || c.Account != s.BucketOwner || !nativeArtifactRegion.MatchString(c.Region) || c.Region != s.Region || strings.HasPrefix(c.Region, "cn-") || strings.HasPrefix(c.Region, "us-gov-") ||
		!nativeArtifactCredentialText(c.ExternalID, 256) || pe != nil || poolID == uuid.Nil || poolID.String() != c.PoolUID || c.PoolUID != pool || re != nil || ie != nil || role.Partition != "aws" || issuer.Partition != role.Partition || role.Service != "iam" || issuer.Service != "iam" || role.Region != "" || issuer.Region != "" || role.AccountID != c.Account || issuer.AccountID != c.Account || !strings.HasPrefix(role.Resource, "role/") || !strings.HasPrefix(issuer.Resource, "user/") ||
		strings.TrimPrefix(role.Resource, "role/") == "" || strings.TrimPrefix(issuer.Resource, "user/") == "" || strings.ContainsAny(c.RoleARN+c.IssuerARN, "\x00\r\n\t ?#") ||
		c.IssuerRef.ID == uuid.Nil || c.IssuerRef.ID == ref.ID || !nativeRuntimeName.MatchString(c.IssuerRef.Namespace) || !nativeRuntimeName.MatchString(c.IssuerRef.Name) || c.IssuerRef.Version < 1 || !nativeRuntimeSHA.MatchString(c.IssuerRef.ScopeSHA256) || e != nil || digest != c.IssuerRef.ScopeSHA256 {
		return errNativeWorkerInstallation
	}
	return nil
}

// New-only presence/nonnull framing; the existing decoder continues to own
// legacy fields. It does not turn an explicit null opt-in into omission.
func nativeArtifactRenewalFrames(raw []byte) error {
	var top struct {
		Profiles []struct {
			Artifact json.RawMessage `json:"artifact_credentials"`
		} `json:"profiles"`
	}
	if json.Unmarshal(raw, &top) != nil {
		return errNativeWorkerInstallation
	}
	for _, p := range top.Profiles {
		if len(p.Artifact) == 0 {
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(p.Artifact, &fields) != nil {
			return errNativeWorkerInstallation
		}
		if r, ok := fields["renewal"]; ok {
			d := json.NewDecoder(bytes.NewReader(p.Artifact))
			if _, e := d.Token(); e != nil {
				return errNativeWorkerInstallation
			}
			for d.More() {
				start := d.InputOffset()
				key, e := d.Token()
				var body json.RawMessage
				if e != nil || d.Decode(&body) != nil {
					return errNativeWorkerInstallation
				}
				if key == "renewal" {
					end := start
					for end < int64(len(p.Artifact)) && (p.Artifact[end] == ',' || p.Artifact[end] == ' ' || p.Artifact[end] == '\t' || p.Artifact[end] == '\r' || p.Artifact[end] == '\n') {
						end++
					}
					if !bytes.HasPrefix(p.Artifact[end:], []byte(`"renewal"`)) {
						return errNativeWorkerInstallation
					}
				}
			}
			members, e := nativeArtifactConfigFields(r, []string{"schema", "account", "region", "role_arn", "external_id", "pool_uid", "issuer_arn", "issuer_ref"})
			if e != nil {
				return e
			}
			if _, e = nativeArtifactConfigFields(members["issuer_ref"], []string{"id", "namespace", "name", "version", "scope_sha256"}); e != nil {
				return e
			}
			if !bytes.Equal(bytes.TrimSpace(members["schema"]), []byte(`"native_worker_artifact_sts_renewal_v1"`)) {
				return errNativeWorkerInstallation
			}
		}
	}
	return nil
}
func nativeArtifactConfigFields(raw []byte, names []string) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return nil, errNativeWorkerInstallation
	}
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		start := d.InputOffset()
		t, e := d.Token()
		k, ok := t.(string)
		q, _ := json.Marshal(k)
		lex := bytes.TrimSpace(bytes.TrimLeft(raw[start:d.InputOffset()], ", \t\r\n"))
		if e != nil || !ok || !allowed[k] || out[k] != nil || !bytes.Equal(q, lex) {
			return nil, errNativeWorkerInstallation
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, errNativeWorkerInstallation
		}
		out[k] = v
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(out) != len(names) {
		return nil, errNativeWorkerInstallation
	}
	return out, nil
}

type nativeArtifactRenewer struct {
	mu                       *sync.Mutex
	config                   nativeArtifactRenewalConfig
	consumerMeta, issuerMeta json.RawMessage
	client                   *http.Client
	issue                    func(context.Context, repository.NativeArtifactCredentialMaterial) (repository.NativeArtifactCredentialMaterial, error)
}

func (nativeArtifactRenewer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact renewer]")
}
func (nativeArtifactRenewer) MarshalJSON() ([]byte, error) { return nil, errNativeWorkerInstallation }

func newNativeArtifactRenewer(c nativeArtifactRenewalConfig, ref nativeWorkerArtifactSecret, scope nativeWorkerArtifactScope, pool string) (*nativeArtifactRenewer, error) {
	if nativeArtifactRenewalValid(c, ref, scope, pool) != nil {
		return nil, errNativeWorkerInstallation
	}
	metadata, _, e := nativeArtifactIssuerMetadata(c, scope)
	if e != nil {
		return nil, errNativeWorkerInstallation
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableCompression: true, ResponseHeaderTimeout: 5 * time.Second}
	origin := "https://sts." + c.Region + ".amazonaws.com"
	r := &nativeArtifactRenewer{mu: new(sync.Mutex), config: c, consumerMeta: nativeArtifactConsumerMetadata(scope, ref.ScopeSHA256), issuerMeta: metadata}
	r.client = &http.Client{Transport: nativeArtifactSTSTransport{base: transport, origin: origin}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r.issue = r.issueSTS
	return r, nil
}

// Joined bounded read+Close precedes the AWS XML decoder. SDK transport errors
// are discarded at our boundary; they can contain a request/response detail.
type nativeArtifactSTSTransport struct {
	base   http.RoundTripper
	origin string
}

func (v nativeArtifactSTSTransport) CloseIdleConnections() {
	if c, ok := v.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (v nativeArtifactSTSTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u, e := url.Parse(v.origin)
	if e != nil || req == nil || req.URL == nil || req.URL.Scheme != u.Scheme || req.URL.Host != u.Host ||
		req.URL.Path != "/" && req.URL.Path != "" || req.URL.RawQuery != "" || req.URL.Fragment != "" || req.Method != http.MethodPost {
		return nil, errNativeWorkerInstallation
	}
	// The AWS Query encoder populates RawPath with the literal root path.
	// A different raw representation remains outside the fixed STS origin.
	if req.URL.RawPath != "" && req.URL.RawPath != req.URL.Path {
		return nil, errNativeWorkerInstallation
	}
	response, e := v.base.RoundTrip(req)
	if e != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, errNativeWorkerInstallation
	}
	raw, re := io.ReadAll(io.LimitReader(response.Body, (128<<10)+1))
	ce := response.Body.Close()
	if re != nil || ce != nil || req.Context().Err() != nil || len(raw) > 128<<10 {
		clear(raw)
		return nil, errNativeWorkerInstallation
	}
	response.Body = &nativeArtifactSTSBody{Reader: bytes.NewReader(raw), raw: raw}
	return response, nil
}

type nativeArtifactSTSBody struct {
	*bytes.Reader
	raw []byte
}

func (nativeArtifactSTSBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private STS response]")
}
func (nativeArtifactSTSBody) MarshalJSON() ([]byte, error) { return nil, errNativeWorkerInstallation }

func (v *nativeArtifactSTSBody) Close() error { clear(v.raw); v.raw = nil; return nil }
func (v *nativeArtifactRenewer) issueSTS(ctx context.Context, issuer repository.NativeArtifactCredentialMaterial) (repository.NativeArtifactCredentialMaterial, error) {
	if ctx == nil || ctx.Err() != nil {
		return repository.NativeArtifactCredentialMaterial{}, errNativeWorkerInstallation
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := v.config
	client := sts.NewFromConfig(aws.Config{Region: c.Region, Credentials: credentials.NewStaticCredentialsProvider(issuer.AccessKeyID, issuer.SecretAccessKey, ""), HTTPClient: v.client, Retryer: func() aws.Retryer { return aws.NopRetryer{} }}, func(o *sts.Options) { o.BaseEndpoint = aws.String("https://sts." + c.Region + ".amazonaws.com") })
	name := "native-artifact-" + uuid.NewString()
	response, e := client.AssumeRole(call, &sts.AssumeRoleInput{RoleArn: aws.String(c.RoleARN), ExternalId: aws.String(c.ExternalID), RoleSessionName: aws.String(name), DurationSeconds: aws.Int32(900)})
	now := time.Now().UTC()
	role, _ := arn.Parse(c.RoleARN)
	roleName := role.Resource[strings.LastIndex(role.Resource, "/")+1:]
	expected := "arn:" + role.Partition + ":sts::" + c.Account + ":assumed-role/" + roleName + "/" + name
	if e != nil || call.Err() != nil || response == nil || response.Credentials == nil || response.AssumedRoleUser == nil || aws.ToString(response.AssumedRoleUser.Arn) != expected {
		return repository.NativeArtifactCredentialMaterial{}, errNativeWorkerInstallation
	}
	x := response.Credentials
	if x.Expiration == nil || !x.Expiration.After(now.Add(120*time.Second)) || x.Expiration.After(now.Add(900*time.Second)) || !nativeArtifactCredentialText(aws.ToString(x.AccessKeyId), 256) || !nativeArtifactCredentialText(aws.ToString(x.SecretAccessKey), 4096) || !nativeArtifactCredentialText(aws.ToString(x.SessionToken), 65536) {
		return repository.NativeArtifactCredentialMaterial{}, errNativeWorkerInstallation
	}
	return repository.NativeArtifactCredentialMaterial{AccessKeyID: aws.ToString(x.AccessKeyId), SecretAccessKey: aws.ToString(x.SecretAccessKey), SessionToken: aws.ToString(x.SessionToken), ExpiresAt: x.Expiration.UTC()}, nil
}
func (r *nativeArtifactRenewer) retrieve(ctx context.Context, p *nativeWorkerArtifactProviderState) (out aws.Credentials, retErr error) {
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ctx = bounded
	class := "source_or_secret_refused"
	defer func() {
		if retErr != nil {
			if ctx.Err() != nil {
				class = "cancelled_or_deadline"
			}
			// This bounded local audit owns no STS material and cannot turn a
			// refusal into success, even when the audit store is unavailable.
			audit, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			_ = repository.RecordAuditEvent(audit, p.db, model.AuditEvent{Actor: "service:native-artifact-renewal", Action: "native_worker.artifact_credentials.refused", ResourceKind: "managed_secret", ResourceID: p.ref.ID.String(), Outcome: "error", Metadata: map[string]any{"class": class, "issuer_id": r.config.IssuerRef.ID, "issuer_version": r.config.IssuerRef.Version}})
		}
	}()
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return aws.Credentials{}, errNativeWorkerInstallation
	}
	c := r.config
	pair, e := repository.ReadNativeArtifactSecretPair(ctx, p.db, repository.NativeArtifactSecretReference{ID: p.ref.ID, Namespace: p.ref.Namespace, Name: p.ref.Name}, repository.NativeArtifactSecretReference{ID: c.IssuerRef.ID, Namespace: c.IssuerRef.Namespace, Name: c.IssuerRef.Name}, c.IssuerRef.Version, r.consumerMeta, r.issuerMeta)
	if e != nil {
		return aws.Credentials{}, errNativeWorkerInstallation
	}
	current, issuer, e := pair.Materials()
	if e != nil {
		return aws.Credentials{}, errNativeWorkerInstallation
	}
	now := time.Now().UTC()
	if current.ExpiresAt.After(now.Add(900 * time.Second)) {
		return aws.Credentials{}, errNativeWorkerInstallation
	}
	if current.ExpiresAt.After(now.Add(120*time.Second)) && !current.ExpiresAt.After(now.Add(900*time.Second)) {
		return nativeArtifactAWS(current), nil
	}
	class = "sts_unavailable"
	next, e := r.issue(ctx, issuer)
	if e != nil || ctx.Err() != nil {
		return aws.Credentials{}, errNativeWorkerInstallation
	}
	class = "cas_refused"
	current, e = repository.ReplaceNativeArtifactCredentials(ctx, pair, next)
	if e != nil || ctx.Err() != nil {
		return aws.Credentials{}, errNativeWorkerInstallation
	}
	return nativeArtifactAWS(current), nil
}
func nativeArtifactAWS(v repository.NativeArtifactCredentialMaterial) aws.Credentials {
	return aws.Credentials{AccessKeyID: v.AccessKeyID, SecretAccessKey: v.SecretAccessKey, SessionToken: v.SessionToken, CanExpire: true, Expires: v.ExpiresAt, Source: "native-worker-managed-artifact-reader"}
}
