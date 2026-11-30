package repository

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// CI-only signed data vectors and real loopback TLS. No host command, K3s,
// provider, SQL, installation, verified-fence factory or Complete setter runs
// here. Host/process/SQL/binary qualification prerequisites are synthetic and
// explicitly pinned; TLS returns and their EOF/Close/certificates are actual.
type nativeMemberOwnerFiveLeaf struct {
	kind, backend string
	raw           []byte
}

type nativeMemberOwnerFiveFixture struct {
	t          *testing.T
	core       nativeMemberOwnerCoreVector
	context    model.CapacityNativeWorkerAllocatorFenceContext
	descriptor nativeMemberInstallerDescriptor
	contracts  nativeMemberInstallerContracts
	inventory  nativeMemberInstallerSingletonInventory
	materials  *nativeMemberInstallerBackendPKI
	host       nativeMemberInstallerHostOriginal
	coverage   nativeMemberInstallerCoverageOriginal
	ownerKey   ed25519.PrivateKey
	agentKey   ed25519.PrivateKey
	roots      *x509.CertPool
	api        *nativeMemberOwnerFiveTLS
	provider   *nativeMemberOwnerFiveTLS
	leaves     map[string]nativeMemberOwnerFiveLeaf
	history    map[string]nativeMemberOwnerFiveLeaf
	steps      map[string]map[string]nativeMemberOwnerFiveLeaf
	stepIDs    map[string]string
	current    []struct{ start, completed time.Time }
	until      time.Time
	observed   time.Time
}

// This private test serializer preserves declared field order while bypassing
// deliberate DTO redactors. It only builds synthetic original wire records;
// the production decoder/signature/semantic interpreters remain unchanged.
// It never logs the output or constructs a verified authority handle.
func nativeMemberOwnerFiveJSON(t *testing.T, value any) []byte {
	t.Helper()
	var encode func(reflect.Value) []byte
	encode = func(v reflect.Value) []byte {
		if !v.IsValid() {
			return []byte("null")
		}
		if v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return []byte("null")
			}
			return encode(v.Elem())
		}
		if v.Type() == reflect.TypeOf(json.RawMessage{}) {
			b := bytes.Clone(v.Bytes())
			if !json.Valid(b) {
				t.Fatal("invalid CI-only raw original")
			}
			return b
		}
		if v.Type() == reflect.TypeOf(time.Time{}) || v.Type() == reflect.TypeOf(uuid.UUID{}) || v.Type() == reflect.TypeOf(json.Number("")) || v.Type().PkgPath() == "runtime/debug" {
			b, e := json.Marshal(v.Interface())
			if e != nil {
				t.Fatal("CI original encoding failed")
			}
			return b
		}
		if v.Kind() == reflect.Struct {
			out := []byte{'{'}
			count := 0
			for n := 0; n < v.NumField(); n++ {
				field := v.Type().Field(n)
				if field.PkgPath != "" {
					continue
				}
				tag := strings.Split(field.Tag.Get("json"), ",")
				if tag[0] == "-" {
					continue
				}
				if len(tag) > 1 && tag[1] == "omitempty" && v.Field(n).IsZero() {
					continue
				}
				name := tag[0]
				if name == "" {
					name = field.Name
				}
				if count > 0 {
					out = append(out, ',')
				}
				key, _ := json.Marshal(name)
				out = append(out, key...)
				out = append(out, ':')
				out = append(out, encode(v.Field(n))...)
				count++
			}
			return append(out, '}')
		}
		if v.Kind() == reflect.Slice || v.Kind() == reflect.Array {
			if v.Kind() == reflect.Slice && v.IsNil() {
				return []byte("null")
			}
			out := []byte{'['}
			for n := 0; n < v.Len(); n++ {
				if n > 0 {
					out = append(out, ',')
				}
				out = append(out, encode(v.Index(n))...)
			}
			return append(out, ']')
		}
		if v.Kind() == reflect.Map {
			if v.IsNil() {
				return []byte("null")
			}
			keys := v.MapKeys()
			sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
			out := []byte{'{'}
			for n, key := range keys {
				if n > 0 {
					out = append(out, ',')
				}
				b, _ := json.Marshal(key.String())
				out = append(out, b...)
				out = append(out, ':')
				out = append(out, encode(v.MapIndex(key))...)
			}
			return append(out, '}')
		}
		b, e := json.Marshal(v.Interface())
		if e != nil {
			t.Fatal("CI scalar original encoding failed")
		}
		return b
	}
	return encode(reflect.ValueOf(value))
}

func nativeMemberOwnerFiveB64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

type nativeMemberOwnerFiveTLS struct {
	server    *httptest.Server
	ca        []byte
	leaf      []byte
	name      string
	roots     *x509.CertPool
	clients   map[string]tls.Certificate
	clientPEM map[string][]byte
	groups    map[string][]string
	mu        sync.Mutex
	response  map[string]struct {
		status int
		body   []byte
	}
}

type nativeMemberOwnerFiveReturn struct {
	start, completed time.Time
	status           int
	body             []byte
	chain            []string
}

func newNativeMemberOwnerFiveTLS(t *testing.T, name string, principals map[string][]string, provider bool) *nativeMemberOwnerFiveTLS {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic owner fixture CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	ca, e = x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	x := &nativeMemberOwnerFiveTLS{ca: rootPEM, roots: roots, name: name, clients: map[string]tls.Certificate{}, clientPEM: map[string][]byte{}, groups: principals, response: map[string]struct {
		status int
		body   []byte
	}{}}
	leaf := func(serial int64, principal string, groups []string, server bool) (tls.Certificate, []byte, []byte) {
		pub, private, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: principal, Organization: groups}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			if ip := net.ParseIP(name); ip != nil {
				cert.IPAddresses = []net.IP{ip}
			} else {
				cert.DNSNames = []string{name}
			}
		}
		der, e := x509.CreateCertificate(rand.Reader, cert, ca, pub, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: private}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der
	}
	serverCert, _, serverDER := leaf(2, "synthetic owner API", nil, true)
	x.leaf = serverDER
	serial := int64(3)
	for principal, groups := range principals {
		pair, public, _ := leaf(serial, principal, groups, false)
		serial++
		x.clients[principal], x.clientPEM[principal] = pair, public
	}
	x.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal := r.Header.Get("Authorization")
		if !provider {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
				t.Error("CI-only API request lacks verified mTLS")
				w.WriteHeader(403)
				return
			}
			principal = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		_, re := io.Copy(io.Discard, r.Body)
		ce := r.Body.Close()
		if re != nil || ce != nil {
			t.Error("CI-only request body did not close")
		}
		x.mu.Lock()
		result, ok := x.response[principal+" "+r.Method+" "+r.URL.RequestURI()]
		body := bytes.Clone(result.body)
		x.mu.Unlock()
		if !ok {
			t.Error("unconfigured CI-only HTTP route")
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(result.status)
		_, _ = w.Write(body)
	}))
	x.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}}
	if !provider {
		x.server.TLS.ClientAuth, x.server.TLS.ClientCAs = tls.RequireAndVerifyClientCert, roots
	}
	x.server.StartTLS()
	t.Cleanup(x.server.Close)
	return x
}

func (x *nativeMemberOwnerFiveTLS) round(t *testing.T, principal, method, path string, request, response []byte, status int, provider bool) nativeMemberOwnerFiveReturn {
	t.Helper()
	x.mu.Lock()
	x.response[principal+" "+method+" "+path] = struct {
		status int
		body   []byte
	}{status, bytes.Clone(response)}
	x.mu.Unlock()
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: x.roots, ServerName: x.name}, DisableKeepAlives: true}
	if provider {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", x.server.Listener.Addr().String())
		}
	} else {
		transport.TLSClientConfig.Certificates = []tls.Certificate{x.clients[principal]}
	}
	defer transport.CloseIdleConnections()
	origin := x.server.URL
	if provider {
		origin = "https://api.hetzner.cloud"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(request))
	if e != nil {
		t.Fatal(e)
	}
	req.GetBody = nil
	if provider {
		req.Header.Set("Authorization", principal)
	}
	start := time.Now().UTC()
	r, e := (&http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		t.Fatal("CI-only TLS request failed", e)
	}
	body, re := io.ReadAll(io.LimitReader(r.Body, (128<<10)+1))
	ce := r.Body.Close()
	end := time.Now().UTC()
	if re != nil || ce != nil || len(body) > 128<<10 || ctx.Err() != nil || r.StatusCode != status || !bytes.Equal(body, response) || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		t.Fatal("CI-only original HTTP framing failed")
	}
	chain := []string{}
	for _, cert := range r.TLS.VerifiedChains[0] {
		chain = append(chain, nativeMemberOwnerFiveB64(cert.Raw))
	}
	return nativeMemberOwnerFiveReturn{start, end, r.StatusCode, body, chain}
}

func (f *nativeMemberOwnerFiveFixture) put(set map[string]nativeMemberOwnerFiveLeaf, id, kind string, value any) []byte {
	raw := nativeMemberOwnerFiveJSON(f.t, value)
	set[id] = nativeMemberOwnerFiveLeaf{kind: kind, backend: "installer-local", raw: raw}
	return raw
}

func (f *nativeMemberOwnerFiveFixture) note(start, completed time.Time) {
	f.current = append(f.current, struct{ start, completed time.Time }{start, completed})
	if completed.After(f.observed) {
		f.observed = completed
	}
	end := start.Add(30 * time.Second)
	if f.until.IsZero() || end.Before(f.until) {
		f.until = end
	}
}

func (f *nativeMemberOwnerFiveFixture) apiOriginal(set map[string]nativeMemberOwnerFiveLeaf, id, principal, method, path string, request, response []byte, status int, owner, historical bool) nativeMemberOwnerFiveReturn {
	r := f.api.round(f.t, principal, method, path, request, response, status, false)
	if owner {
		o := nativeMemberOwnerQuiescenceHTTPOriginal{Schema: "native_placement_owner_quiescence_http_original_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, Origin: f.api.server.URL, Method: method, Path: path, Principal: principal, ClientCertificateB64URL: nativeMemberOwnerFiveB64(f.api.clientPEM[principal]), ServerCertificateB64URL: nativeMemberOwnerFiveB64(f.api.leaf), StartedAt: r.start, CompletedAt: r.completed, HTTPStatus: r.status, RequestB64URL: nativeMemberOwnerFiveB64(request), ResponseB64URL: nativeMemberOwnerFiveB64(r.body), BodyReadEOF: true, BodyCloseOK: true}
		f.put(set, id, o.Schema, o)
	} else {
		hostRaw := f.leaves["credential-host"].raw
		o := nativeMemberInstallerHTTPOriginal{Schema: nativeMemberInstallerHTTPKind, BackendID: f.contracts.backends.Items[0].ID, ContextSHA256: nativeMemberOwnerScopeSHA(f.core.verifier.scope), HostAssociationSHA256: nativeMemberRawSHA(hostRaw), Method: method, Path: path, Principal: principal, ClientCertificateB64URL: nativeMemberOwnerFiveB64(f.api.clientPEM[principal]), ServerName: f.api.name, ServerLeafSHA256: nativeMemberRawSHA(f.api.leaf), ServerCertificateB64URL: nativeMemberOwnerFiveB64(f.api.leaf), StartedAt: r.start, CompletedAt: r.completed, HTTPStatus: r.status, RequestB64URL: nativeMemberOwnerFiveB64(request), ResponseB64URL: nativeMemberOwnerFiveB64(r.body), BodyReadEOF: true, BodyCloseOK: true}
		f.put(set, id, o.Schema, o)
	}
	if !historical {
		f.note(r.start, r.completed)
	}
	return r
}

func (f *nativeMemberOwnerFiveFixture) authOriginal(set map[string]nativeMemberOwnerFiveLeaf, id, path, password string, status int, historical bool) nativeMemberOwnerFiveReturn {
	principal := "system:serviceaccount:ci-native:observer"
	r := f.api.round(f.t, principal, "GET", path, nil, []byte(`{"synthetic_ci_only":true}`), status, false)
	o := nativeMemberOwnerEnrollmentAuthOriginal{Schema: "native_placement_enrollment_auth_original_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, StartedAt: r.start, CompletedAt: r.completed, Origin: f.api.server.URL, ServerName: f.api.name, Path: path, User: "node", CredentialSHA256: password, HTTPStatus: r.status, BodySHA256: nativeMemberRawSHA(r.body), VerifiedCertificateChainB64URL: r.chain, BodyReadEOF: true, BodyCloseOK: true}
	f.put(set, id, o.Schema, o)
	if !historical {
		f.note(r.start, r.completed)
	}
	return r
}

func (f *nativeMemberOwnerFiveFixture) hostAt(pid int, ticks uint64, start, end time.Time) nativeMemberInstallerHostOriginal {
	h := f.host
	h.PID, h.StartTicks, h.StartedAt, h.CompletedAt = pid, ticks, start, end
	return h
}

func (f *nativeMemberOwnerFiveFixture) coverageAt(host nativeMemberInstallerHostOriginal, hostRaw []byte, configSHA, agentFile string, start, end time.Time) nativeMemberInstallerCoverageOriginal {
	c := f.coverage
	c.HostAssociationSHA256 = nativeMemberRawSHA(hostRaw)
	c.StartedAt, c.CompletedAt = start, end
	c.ServerPIDs = []int{host.PID}
	c.ConfigurationFiles = []nativeMemberInstallerLocalFilePin{{Path: f.inventory.K3sConfigurationFile, SHA256: configSHA}}
	c.LoadedInputFiles = append([]nativeMemberInstallerLoadedInputFile{}, f.coverage.LoadedInputFiles...)
	c.Effective.AgentTokenFile = agentFile
	return c
}

func (f *nativeMemberOwnerFiveFixture) signed(index any, originals map[string]nativeMemberOwnerFiveLeaf, domain string, key ed25519.PrivateKey) []byte {
	encoded := nativeMemberOwnerFiveJSON(f.t, index)
	items := []struct {
		ID          string `json:"id"`
		BytesB64URL string `json:"bytes_b64url"`
	}{}
	ids := make([]string, 0, len(originals))
	for id := range originals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		items = append(items, struct {
			ID          string `json:"id"`
			BytesB64URL string `json:"bytes_b64url"`
		}{id, nativeMemberOwnerFiveB64(originals[id].raw)})
	}
	return nativeMemberOwnerFiveJSON(f.t, struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
		Originals any             `json:"originals,omitempty"`
	}{encoded, nativeMemberOwnerFiveB64(ed25519.Sign(key, append([]byte(domain), encoded...))), items})
}

func nativeMemberOwnerFiveManifest(set map[string]nativeMemberOwnerFiveLeaf) []nativeMemberCustodyManifestItem {
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	manifest := []nativeMemberCustodyManifestItem{}
	for _, id := range ids {
		item := set[id]
		manifest = append(manifest, nativeMemberCustodyManifestItem{ID: id, Kind: item.kind, BackendID: item.backend, SHA256: nativeMemberRawSHA(item.raw), Bytes: int64(len(item.raw))})
	}
	return manifest
}

func newNativeMemberOwnerFiveFixture(t *testing.T) *nativeMemberOwnerFiveFixture {
	t.Helper()
	base := nativeMemberOwnerCoreFixture(t)
	ownerPub, ownerKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	agentPub, agentKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	custodyPub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	api := newNativeMemberOwnerFiveTLS(t, "127.0.0.1", map[string][]string{"system:serviceaccount:ci-native:observer": {"system:serviceaccounts", "system:serviceaccounts:ci-native"}, "system:serviceaccount:ci-native:owner": {"system:serviceaccounts", "system:serviceaccounts:ci-native"}, "system:serviceaccount:ci-native:secret-reader": {"system:serviceaccounts", "system:serviceaccounts:ci-native"}}, false)
	provider := newNativeMemberOwnerFiveTLS(t, "api.hetzner.cloud", nil, true)
	f := &nativeMemberOwnerFiveFixture{t: t, core: base, ownerKey: ownerKey, agentKey: agentKey, api: api, provider: provider, roots: provider.roots, leaves: map[string]nativeMemberOwnerFiveLeaf{}, history: map[string]nativeMemberOwnerFiveLeaf{}, steps: map[string]map[string]nativeMemberOwnerFiveLeaf{}, stepIDs: map[string]string{}}
	scope := base.verifier.scope
	f.context = model.CapacityNativeWorkerAllocatorFenceContext{PolicyID: scope.PolicyID, PolicyChecksum: scope.PolicyChecksum, CoreSourceCommit: scope.CoreSourceCommit, RealmUID: scope.RealmUID, PoolUID: scope.PoolUID, Owner: scope.Owner, Epoch: scope.Epoch}
	f.descriptor = nativeMemberInstallerDescriptor{CoreSourceCommit: scope.CoreSourceCommit, SystemSourceCommit: base.verifier.descriptor.SystemSourceCommit, RealmUID: scope.RealmUID, PoolUID: scope.PoolUID, Owner: scope.Owner, Epoch: scope.Epoch, MaxOriginalAgeSeconds: 30, CustodyPublicKey: nativeMemberOwnerFiveB64(custodyPub), sha256: scope.DescriptorSHA256}
	credential := func(id, principal string) nativeMemberInstallerAPICredential {
		return nativeMemberInstallerAPICredential{ID: id, Principal: principal, Groups: api.groups[principal], CertificateFile: "/ci/" + id + ".crt", CertificateSHA256: nativeMemberRawSHA(api.clientPEM[principal]), KeyFile: "/ci/" + id + ".key"}
	}
	observer := credential("observer", "system:serviceaccount:ci-native:observer")
	owner := credential("legacy-ca-owner", "system:serviceaccount:ci-native:owner")
	reader := credential("owner-secret-reader", "system:serviceaccount:ci-native:secret-reader")
	f.contracts.backends.Items = []nativeMemberInstallerBackendItem{{ID: "ci-local-k3s", Unit: "k3s.service", ExecutablePath: "/usr/local/bin/k3s", ExecutableSHA256: strings.Repeat("2", 64), ExecutableBytes: 128, Origin: api.server.URL, ServerName: api.name, CAFile: "/ci/api-ca.crt", CASHA256: nativeMemberRawSHA(api.ca), ServerCertificateSHA256: nativeMemberRawSHA(api.leaf), Credentials: []nativeMemberInstallerAPICredential{observer}}}
	f.contracts.legacy.OwnerJournalPublicKey = nativeMemberOwnerFiveB64(ownerPub)
	unit := nativeMemberInstallerLocalFilePin{Path: "/etc/systemd/system/k3s.service", SHA256: strings.Repeat("3", 64)}
	f.inventory = nativeMemberInstallerSingletonInventory{HostMachineIDSHA256: base.verifier.expected.CoreExecutor.HostMachineIDSHA256, ServerNodeName: "ci-existing-server", ServerNodeUID: uuid.NewString(), K3sConfigurationFile: "/etc/rancher/k3s/config.yaml", K3sConfigurationSHA256: strings.Repeat("4", 64), ConfigurationDropIns: []nativeMemberInstallerLocalFilePin{}, UnitFragment: unit, UnitDropIns: []nativeMemberInstallerLocalFilePin{}, EnvironmentFiles: []nativeMemberInstallerLocalFilePin{}, Enrollment: nativeMemberInstallerEnrollmentRefs{OwnerJournalRoot: "/ci/owner-journal", OwnerJournalPublicKey: f.contracts.legacy.OwnerJournalPublicKey, Mode: "separate_agent_enrollment_v1", ServerTokenFile: "/var/lib/rancher/k3s/server/token", AgentTokenFile: "/etc/rancher/k3s/native-agent-token", AgentCredentialConsumerIDs: []string{"ci-agent"}, Agents: []nativeMemberInstallerAgentEnrollmentRef{{ID: "ci-agent", HostMachineIDSHA256: strings.Repeat("5", 64), Unit: "k3s-agent.service", ExecutableSHA256: strings.Repeat("2", 64), ConfigurationFile: "/etc/rancher/k3s/config.yaml", ConfigurationSHA256: strings.Repeat("6", 64), TokenFile: "/etc/rancher/k3s/agent-token", OldTokenSHA256: strings.Repeat("7", 64), ExpectedTokenSHA256: strings.Repeat("8", 64), ProofRef: "agent-ci-step", ProofPublicKey: nativeMemberOwnerFiveB64(agentPub)}}, OwnerRefresh: nativeMemberInstallerLocalFilePin{Path: "/ci/owner-current.json"}}, OwnerSecretReader: &nativeMemberInstallerOwnerSecretReader{Origin: api.server.URL, ServerName: api.name, CAFile: "/ci/api-ca.crt", CASHA256: nativeMemberRawSHA(api.ca), ServerCertificateSHA256: nativeMemberRawSHA(api.leaf), Credential: reader}}
	f.inventory.Schema, f.inventory.MembershipMode = "native_placement_singleton_inventory_v2", "embedded_etcd"
	f.inventory.APIOrigins = []string{api.server.URL}
	f.inventory.Enrollment.Mode = "dedicated_agent_token_v1"
	f.contracts.legacy.OwnerJournalRoot = f.inventory.Enrollment.OwnerJournalRoot
	f.core.verifier.profile.Quiescence.OwnerCredential = owner
	f.materials = &nativeMemberInstallerBackendPKI{files: map[string][]byte{"api-ca": bytes.Clone(api.ca), "api-client/observer": bytes.Clone(api.clientPEM[observer.Principal])}}
	start := base.verifier.parent.now.Add(-4 * time.Second)
	f.host = nativeMemberInstallerHostOriginal{Schema: nativeMemberInstallerHostKind, BackendID: "ci-local-k3s", BootID: uuid.NewString(), Unit: "k3s.service", PID: 22, StartTicks: 200, ExecutablePath: "/var/lib/rancher/k3s/data/ci/bin/k3s", ExecutableSHA256: strings.Repeat("2", 64), ExecutableBytes: 128, NetworkNamespace: "net:[19]", ListenerInodes: []string{"31"}, StartedAt: start, CompletedAt: start.Add(time.Microsecond)}
	f.coverage = nativeMemberInstallerCoverageOriginal{Schema: nativeMemberInstallerCoverageKind, BackendID: f.host.BackendID, ContextSHA256: nativeMemberOwnerScopeSHA(scope), HostMachineIDSHA256: f.inventory.HostMachineIDSHA256, UnitFragment: unit, UnitDropIns: []nativeMemberInstallerLocalFilePin{}, ConfigurationFiles: []nativeMemberInstallerLocalFilePin{{Path: f.inventory.K3sConfigurationFile, SHA256: f.inventory.K3sConfigurationSHA256}}, EnvironmentFiles: []nativeMemberInstallerLocalFilePin{}, LoadedExecStartSHA256: strings.Repeat("9", 64), ProcessEnvironmentSHA: strings.Repeat("a", 64), Effective: nativeMemberInstallerK3sSettings{ClusterInit: true, DataDir: "/var/lib/rancher/k3s", TokenFile: f.inventory.Enrollment.ServerTokenFile, AgentTokenFile: f.inventory.Enrollment.AgentTokenFile, ConfigurationFile: f.inventory.K3sConfigurationFile}, ServerPIDs: []int{22}, EtcdMemberDirectory: "/var/lib/rancher/k3s/server/db/etcd/member", SQLitePath: "/var/lib/rancher/k3s/server/db/state.db", LoadedServiceStartedAt: start.Add(-time.Hour).Truncate(time.Second), LoadedInputFiles: []nativeMemberInstallerLoadedInputFile{{Path: "/etc/rancher/k3s/config.yaml", SHA256: f.inventory.K3sConfigurationSHA256, Device: 1, Inode: 2, Size: 80, ModifiedAt: start.Add(-2 * time.Hour), ChangedAt: start.Add(-2 * time.Hour)}, {Path: unit.Path, SHA256: unit.SHA256, Device: 1, Inode: 3, Size: 80, ModifiedAt: start.Add(-2 * time.Hour), ChangedAt: start.Add(-2 * time.Hour)}}, EtcdMemberName: "ci-etcd-member"}
	f.put(f.leaves, "credential-host", nativeMemberInstallerHostKind, f.host)
	f.note(f.host.StartedAt, f.host.CompletedAt)
	f.buildCredentials()
	f.buildEnrollment()
	f.buildQuiescence()
	f.buildCoreCurrent()
	return f
}

func (f *nativeMemberOwnerFiveFixture) buildCredentials() {
	t := f.t
	expected := f.core.verifier.expected
	expected.Schema, expected.CohortID = "native_placement_credential_consumers_v1", f.core.verifier.scope.CohortID
	expected.Consumers = []nativeMemberOwnerCredentialConsumerOriginal{}
	actual := []nativeMemberOwnerCredentialConsumerOriginal{}
	for n, id := range []string{"ci-legacy", "ci-native"} {
		namespace, name := "ci-"+id, id+"-adapter"
		role := "legacy_provider_mutator"
		if n == 1 {
			role = "native_provider_mutator"
		}
		image, source := "ci.example/adapter@sha256:"+strings.Repeat(fmt.Sprint(n+1), 64), strings.Repeat(fmt.Sprint(n+1), 40)
		uid, rsUID, podUID, secretUID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
		credentialSHA := nativeMemberRawSHA([]byte("synthetic-ci-token-" + id))
		secretName := id + "-provider-token"
		template := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": id}}, "spec": map[string]any{"serviceAccountName": id, "containers": []any{map[string]any{"name": "adapter", "image": image, "env": []any{map[string]any{"name": "HCLOUD_TOKEN", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": secretName, "key": "token"}}}}}}}}
		configSHA := nativeMemberRawSHA(nativeMemberOwnerFiveJSON(t, template))
		if n == 1 {
			configSHA = strings.Repeat("c", 64)
		}
		consumer := nativeMemberOwnerCredentialConsumerOriginal{ID: id, Role: role, Parent: model.CapacityNativeWorkerMemberController{APIVersion: "apps/v1", Kind: "Deployment", Namespace: namespace, Name: name, UID: uid, ResourceVersion: "11", Generation: 1, ObservedGeneration: 1}, Container: "adapter", Image: image, SourceCommit: source, ConfigSHA256: configSHA, CredentialRef: id + "-credential", CredentialSHA256: credentialSHA, ImmutableSecretNamespace: namespace, ImmutableSecretName: secretName, ImmutableSecretUID: secretUID, ImmutableSecretResourceVersion: "12", ImmutableSecretOriginalID: "owner-secret/" + id, NativeOriginalIDs: []string{}}
		if n == 1 {
			consumer.SDKBindingName, consumer.SDKScopeSHA256 = "ci-native-binding", configSHA
			consumer.PodUID, consumer.PodResourceVersion = podUID, "14"
			consumer.ContainerID = "containerd://" + strings.Repeat("d", 64)
			consumer.StartedAt = f.host.StartedAt.Add(-time.Minute)
		}
		expected.Consumers = append(expected.Consumers, consumer)
		replicas := n
		deployment := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"namespace": namespace, "name": name, "uid": uid, "resourceVersion": "11", "generation": 1}, "spec": map[string]any{"replicas": replicas, "selector": map[string]any{"matchLabels": map[string]any{"app": id}}, "template": template}, "status": map[string]any{"observedGeneration": 1}}
		rs := []any{}
		pods := []any{}
		var pod map[string]any
		if n == 1 {
			rs = append(rs, map[string]any{"metadata": map[string]any{"namespace": namespace, "name": name + "-rs", "uid": rsUID, "resourceVersion": "13", "ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": name, "uid": uid, "controller": true}}}})
			pod = map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": namespace, "name": name + "-pod", "uid": podUID, "resourceVersion": "14", "ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": name + "-rs", "uid": rsUID, "controller": true}}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "adapter", "image": image}}}, "status": map[string]any{"containerStatuses": []any{map[string]any{"name": "adapter", "containerID": consumer.ContainerID, "state": map[string]any{"running": map[string]any{"startedAt": consumer.StartedAt.Format(time.RFC3339Nano)}}}}}}
			pods = append(pods, pod)
		}
		observer := f.contracts.backends.Items[0].Credentials[0].Principal
		path, e := nativeMemberInstallerObjectPath("apps/v1", "Deployment", namespace, name)
		if e != nil {
			t.Fatal(e)
		}
		f.apiOriginal(f.leaves, "credential-controller/"+id, observer, "GET", path, nil, nativeMemberOwnerFiveJSON(t, deployment), 200, false, false)
		nsID := nativeMemberRawSHA([]byte(namespace))[:20]
		f.apiOriginal(f.leaves, "credential-rs/"+nsID, observer, "GET", "/apis/apps/v1/namespaces/"+namespace+"/replicasets", nil, nativeMemberOwnerFiveJSON(t, map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSetList", "metadata": map[string]any{"resourceVersion": "15"}, "items": rs}), 200, false, false)
		f.apiOriginal(f.leaves, "credential-pods/"+nsID, observer, "GET", "/api/v1/namespaces/"+namespace+"/pods", nil, nativeMemberOwnerFiveJSON(t, map[string]any{"apiVersion": "v1", "kind": "PodList", "metadata": map[string]any{"resourceVersion": "16"}, "items": pods}), 200, false, false)
		pin := nativeMemberInstallerSecretReadPin{ID: id, Namespace: namespace, Name: secretName, UID: secretUID, DataKey: "token", CredentialRef: consumer.CredentialRef, CredentialSHA256: credentialSHA}
		f.inventory.OwnerSecretReader.Secrets = append(f.inventory.OwnerSecretReader.Secrets, pin)
		secretPath := "/api/v1/namespaces/" + namespace + "/secrets/" + secretName
		secretResponse := nativeMemberOwnerFiveJSON(t, map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"namespace": namespace, "name": secretName, "uid": secretUID, "resourceVersion": "12"}, "immutable": true, "data": map[string]string{"token": base64.StdEncoding.EncodeToString([]byte("synthetic-ci-token-" + id))}})
		secretPrincipal := f.inventory.OwnerSecretReader.Credential.Principal
		r := f.api.round(t, secretPrincipal, "GET", secretPath, nil, secretResponse, 200, false)
		secret := nativeMemberOwnerSecretOriginal{Schema: "native_placement_owner_secret_read_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, Origin: f.api.server.URL, Path: secretPath, Principal: secretPrincipal, ClientCertificateB64URL: nativeMemberOwnerFiveB64(f.api.clientPEM[secretPrincipal]), ServerCertificateB64URL: nativeMemberOwnerFiveB64(f.api.leaf), StartedAt: r.start, CompletedAt: r.completed, HTTPStatus: r.status, ResponseSHA256: nativeMemberRawSHA(r.body), Namespace: namespace, Name: secretName, UID: secretUID, ResourceVersion: "12", Immutable: true, DataKey: "token", CredentialRef: consumer.CredentialRef, CredentialSHA256: credentialSHA, BodyReadEOF: true, BodyCloseOK: true}
		f.put(f.leaves, consumer.ImmutableSecretOriginalID, secret.Schema, secret)
		f.note(r.start, r.completed)
		consumer.NativeOriginalIDs = []string{"credential-controller/" + id, "credential-rs/" + nsID, "credential-pods/" + nsID, consumer.ImmutableSecretOriginalID}
		if n == 1 {
			f.apiOriginal(f.leaves, "credential-pod/"+id, observer, "GET", "/api/v1/namespaces/"+namespace+"/pods/"+name+"-pod", nil, nativeMemberOwnerFiveJSON(t, pod), 200, false, false)
			binarySHA := strings.Repeat("e", 64)
			qualification := map[string]any{"schema": "hcloud_native_platform_binary_qualification_v1", "platform": "linux/amd64", "source_commit": source, "binary_sha256": binarySHA, "binary_bytes": 128, "elf_machine": "EM_X86_64", "build_info": &debug.BuildInfo{GoVersion: "go1.25.0", Path: "github.com/dakasa-yggdrasil/integration-hetzner", Main: debug.Module{Path: "github.com/dakasa-yggdrasil/integration-hetzner"}, Settings: []debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"}, {Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"}}}, "native_source": map[string]any{"schema": 1, "source_commit": source, "adapter_version": "synthetic-ci-not-published", "operations": []string{"ensure_native_worker", "observe_native_worker", "observe_native_worker_cleanup", "destroy_native_worker"}, "native_rpc_mtls_required": true, "native_amqp_activation_supported": false, "default_off_source_contract_not_production_qualification": true}, "source_verification_basis": "actual_early_native_worker_source_return", "not_live_or_provider_qualification": true}
			q := f.put(f.leaves, "native-provider-binary-qualification", "hcloud_native_platform_binary_qualification_v1", qualification)
			expected.NativeProviderQualification = nativeMemberInstallerLocalFilePin{Path: "/ci/synthetic-binary-qualification.json", SHA256: nativeMemberRawSHA(q)}
			at := time.Now().UTC()
			process := nativeMemberOwnerConsumerReadOriginal{Schema: "native_placement_credential_consumer_read_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, StartedAt: at, CompletedAt: at.Add(time.Nanosecond), ConsumerID: id, PodOriginalID: "credential-pod/" + id, PodUID: podUID, PodResourceVersion: "14", ContainerID: consumer.ContainerID, PID: 31, StartTicks: 99, CgroupSHA256: strings.Repeat("1", 64), EnvironmentSHA256: strings.Repeat("2", 64), ExecutableSHA256: binarySHA, QualifiedSourceCommit: source, BinaryQualificationOriginalID: "native-provider-binary-qualification", ExecutableBytes: 128, CredentialEnvironment: "HCLOUD_TOKEN", ConfigurationFile: "/ci/native-provider.json", ConfigurationSHA256: configSHA, BindingName: consumer.SDKBindingName, BindingSourceCommit: source, ProjectID: "synthetic-ci-project", CredentialFile: "/ci/native-provider-token", CredentialFileSHA256: credentialSHA, CredentialSHA256: credentialSHA}
			f.put(f.leaves, "consumer/"+id, process.Schema, process)
			f.note(process.StartedAt, process.CompletedAt)
			consumer.NativeOriginalIDs = append(consumer.NativeOriginalIDs, "native-provider-binary-qualification", process.PodOriginalID, "consumer/"+id)
		}
		sort.Strings(consumer.NativeOriginalIDs)
		actual = append(actual, consumer)
	}
	f.core.verifier.expected = expected
	expectedRaw := nativeMemberOwnerFiveJSON(t, expected)
	f.contracts.legacy.CredentialInventorySHA256 = nativeMemberRawSHA(expectedRaw)
	f.contracts.legacy.CredentialInventoryFile = "/ci/expected-credentials.json"
	f.leaves["expected-credential-inventory"] = nativeMemberOwnerFiveLeaf{kind: expected.Schema, backend: "installer-local", raw: expectedRaw}
	at := time.Now().UTC()
	proof := nativeMemberOwnerCredentialInventoryOriginal{Schema: "native_placement_credential_inventory_original_v1", Scope: f.core.verifier.scope, StartedAt: f.host.CompletedAt, CompletedAt: at, ExpectedInventorySHA256: nativeMemberRawSHA(expectedRaw), Consumers: actual}
	f.put(f.leaves, "credential-inventory", proof.Schema, proof)
	f.note(proof.StartedAt, proof.CompletedAt)
	f.buildProvider(actual)
}

func (f *nativeMemberOwnerFiveFixture) buildProvider(consumers []nativeMemberOwnerCredentialConsumerOriginal) {
	native, legacy := consumers[1], consumers[0]
	markerBody := []byte(`{"ssh_key":{"id":31,"name":"synthetic-ci-marker-never-a-vm","fingerprint":"ci-fingerprint","public_key":"ssh-ed25519 synthetic-ci-public-only"}}`)
	put := func(id, ref, sha, method, path string, request, response []byte, status int, historical bool) nativeMemberOwnerFiveReturn {
		r := f.provider.round(f.t, "Bearer synthetic-ci-token-"+strings.TrimSuffix(ref, "-credential"), method, path, request, response, status, true)
		o := nativeMemberOwnerProviderHTTPOriginal{Schema: "native_placement_provider_http_original_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, CredentialRef: ref, CredentialSHA256: sha, Origin: "https://api.hetzner.cloud", Method: method, Path: path, StartedAt: r.start, CompletedAt: r.completed, ServerName: "api.hetzner.cloud", VerifiedCertificateChainB64URL: r.chain, RequestIDValues: []string{}, HTTPStatus: status, RequestB64URL: nativeMemberOwnerFiveB64(request), ResponseB64URL: nativeMemberOwnerFiveB64(r.body), BodyReadEOF: true, BodyCloseOK: true}
		f.put(f.leaves, id, o.Schema, o)
		if !historical {
			f.note(r.start, r.completed)
		}
		return r
	}
	created := put("provider-marker-create", native.CredentialRef, native.CredentialSHA256, "POST", "/v1/ssh_keys", []byte(`{"name":"synthetic-ci-marker-never-a-vm","public_key":"ssh-ed25519 synthetic-ci-public-only"}`), markerBody, 201, true)
	before := put("provider-native-before", native.CredentialRef, native.CredentialSHA256, "GET", "/v1/ssh_keys/31", nil, markerBody, 200, false)
	put("provider-legacy-auth", legacy.CredentialRef, legacy.CredentialSHA256, "GET", "/v1/servers?per_page=1", nil, []byte(`{"servers":[]}`), 200, false)
	put("provider-legacy-marker", legacy.CredentialRef, legacy.CredentialSHA256, "GET", "/v1/ssh_keys/31", nil, []byte(`{"error":{"code":"not_found"}}`), 404, false)
	after := put("provider-native-after", native.CredentialRef, native.CredentialSHA256, "GET", "/v1/ssh_keys/31", nil, markerBody, 200, false)
	proof := nativeMemberOwnerProviderIsolationOriginal{Schema: "native_placement_provider_isolation_original_v1", Scope: f.core.verifier.scope, StartedAt: created.completed, CompletedAt: after.completed, Provider: "hcloud", APIScopeContractSHA256: nativeMemberRawSHA([]byte(nativeMemberOwnerProjectContract)), MarkerID: 31, MarkerName: "synthetic-ci-marker-never-a-vm", MarkerFingerprint: "ci-fingerprint", MarkerPublicKey: "ssh-ed25519 synthetic-ci-public-only", MarkerCreateOriginalID: "provider-marker-create", NativeBeforeOriginalID: "provider-native-before", NativeAfterOriginalID: "provider-native-after", NativeConsumerID: native.ID, LegacyTokens: []nativeMemberOwnerLegacyTokenExclusion{{CredentialRef: legacy.CredentialRef, CredentialSHA256: legacy.CredentialSHA256, ConsumerIDs: []string{legacy.ID}, AuthenticationControlOriginalID: "provider-legacy-auth", MarkerReadOriginalID: "provider-legacy-marker"}}, GlobalLegacyHistory: "UNKNOWN"}
	if before.start.Before(created.completed) {
		f.t.Fatal("fixture provider ordering invalid")
	}
	f.put(f.leaves, "provider-isolation", proof.Schema, proof)
	f.note(proof.StartedAt, proof.CompletedAt)
}

func (f *nativeMemberOwnerFiveFixture) buildEnrollment() {
	scope, source := f.core.verifier.scope, f.descriptor.SystemSourceCommit
	nodeSHA, oldServerSHA, newServerSHA := strings.Repeat("b", 64), strings.Repeat("d", 64), strings.Repeat("f", 64)
	token := func(path, user, fileSHA, password string) nativeMemberOwnerTokenReadOriginal {
		at := time.Now().UTC()
		return nativeMemberOwnerTokenReadOriginal{Schema: "native_placement_token_file_read_v1", Scope: scope, SystemSourceCommit: source, StartedAt: at, CompletedAt: at, File: nativeMemberOwnerTokenFileOriginal{Path: path, SHA256: fileSHA, User: user, CredentialSHA256: password, Encoding: "k3s_secure_token_v1"}}
	}
	for _, step := range []string{"server_prepare", "agent_migrate", "server_rotate"} {
		consumer, host := "k3s-server", f.inventory.HostMachineIDSHA256
		unit, config, configSHA := "k3s.service", f.inventory.K3sConfigurationFile, f.inventory.K3sConfigurationSHA256
		if step == "agent_migrate" {
			a := f.inventory.Enrollment.Agents[0]
			consumer, host, unit, config, configSHA = a.ID, a.HostMachineIDSHA256, a.Unit, a.ConfigurationFile, a.ConfigurationSHA256
		}
		boot := f.host.BootID
		if step == "agent_migrate" {
			boot = uuid.NewString()
		}
		id := "enrollment-" + step + "-" + nativeMemberOwnerScopeSHA(scope)[:20] + "-" + nativeMemberRawSHA([]byte(consumer))[:20]
		f.stepIDs[step] = id
		set := map[string]nativeMemberOwnerFiveLeaf{}
		f.steps[step] = set
		start := time.Now().UTC()
		p := nativeMemberOwnerEnrollmentStepOriginal{Schema: "native_placement_enrollment_step_original_v1", Scope: scope, SystemSourceCommit: source, Step: step, ConsumerID: consumer, HostMachineIDSHA256: host, StartedAt: start, FileCASOriginalIDs: []string{}, AgentReceiptSHA256s: []string{}}
		beforeSHA := configSHA
		if step == "server_prepare" {
			beforeSHA = strings.Repeat("e", 64)
		}
		makeProcess := func(before bool) nativeMemberOwnerEnrollmentProcessOriginal {
			pid, ticks, sha := 22, uint64(200), configSHA
			if before && step != "server_rotate" {
				pid, ticks, sha = 11, 100, beforeSHA
			}
			at := time.Now().UTC()
			p := nativeMemberOwnerEnrollmentProcessOriginal{Schema: "native_placement_enrollment_process_original_v1", Scope: scope, SystemSourceCommit: source, StartedAt: at, CompletedAt: at, HostMachineIDSHA256: host, BootID: boot, Unit: unit, PID: pid, StartTicks: ticks, ExecutableSHA256: f.host.ExecutableSHA256, UnitFragment: f.inventory.UnitFragment, UnitDropIns: []nativeMemberInstallerLocalFilePin{}, EnvironmentFiles: []nativeMemberInstallerLocalFilePin{}, ConfigurationFile: config, ConfigurationSHA256: sha, EnvironmentSHA256: f.coverage.ProcessEnvironmentSHA, LoadedExecStartSHA256: f.coverage.LoadedExecStartSHA256, TokenFile: f.inventory.Enrollment.ServerTokenFile}
			if step == "agent_migrate" {
				p.UnitFragment.Path, p.Server, p.TokenFile = "/etc/systemd/system/k3s-agent.service", f.api.server.URL, f.inventory.Enrollment.Agents[0].TokenFile
			}
			return p
		}
		// Historical host/coverage brackets are Source-shaped vectors only.
		// Their signed raw bytes, not a success boolean, reach the interpreter.
		putCoverage := func(suffix string, pid int, ticks uint64, sha, agent string) {
			at := time.Now().UTC()
			h := f.hostAt(pid, ticks, at, at)
			raw := f.put(set, id+"-host-"+suffix, nativeMemberInstallerHostKind, h)
			at = time.Now().UTC()
			c := f.coverageAt(h, raw, sha, agent, at, at)
			for n := range c.LoadedInputFiles {
				if c.LoadedInputFiles[n].Path == config {
					c.LoadedInputFiles[n].SHA256 = sha
				}
			}
			f.put(set, id+"-coverage-"+suffix, nativeMemberInstallerCoverageKind, c)
		}
		if step != "agent_migrate" {
			pid, ticks, agent := 22, uint64(200), f.inventory.Enrollment.AgentTokenFile
			if step == "server_prepare" {
				pid, ticks, agent = 11, 100, ""
			}
			putCoverage("before", pid, ticks, beforeSHA, agent)
		}
		file := func(name, path, before, after string, exposed bool) string {
			at := time.Now().UTC()
			o := nativeMemberOwnerEnrollmentFileOriginal{Schema: "native_placement_enrollment_file_original_v1", Scope: scope, SystemSourceCommit: source, StartedAt: at, CompletedAt: at, Path: path, BeforeSHA256: before, AfterSHA256: after, UID: 0, Mode: 0600, WriteExposed: exposed, DirectorySynced: true}
			f.put(set, id+name, o.Schema, o)
			return id + name
		}
		p.ConfigurationBeforeOriginalID = file("-config-before", config, beforeSHA, beforeSHA, false)
		before := makeProcess(true)
		p.ProcessBeforeOriginalID = id + "-process-before"
		f.put(set, p.ProcessBeforeOriginalID, before.Schema, before)
		p.TokenBeforeOriginalID = id + "-token-before"
		previous := token(f.inventory.Enrollment.ServerTokenFile, "server", oldServerSHA, oldServerSHA)
		if step == "agent_migrate" {
			previous = token(f.inventory.Enrollment.Agents[0].TokenFile, "server", f.inventory.Enrollment.Agents[0].OldTokenSHA256, oldServerSHA)
		}
		f.put(set, p.TokenBeforeOriginalID, previous.Schema, previous)
		switch step {
		case "server_prepare":
			p.FileCASOriginalIDs = append(p.FileCASOriginalIDs, file("-agent-input-create", f.inventory.Enrollment.AgentTokenFile, "", strings.Repeat("8", 64), true), file("-config-cas", config, beforeSHA, configSHA, true))
		case "agent_migrate":
			p.FileCASOriginalIDs = append(p.FileCASOriginalIDs, file("-token-cas", f.inventory.Enrollment.Agents[0].TokenFile, f.inventory.Enrollment.Agents[0].OldTokenSHA256, f.inventory.Enrollment.Agents[0].ExpectedTokenSHA256, true))
		}
		op, exe, argv := "server_agent_restart", "/usr/bin/systemctl", []string{"/usr/bin/systemctl", "restart", "k3s.service"}
		switch step {
		case "agent_migrate":
			op, argv = "agent_restart", []string{"/usr/bin/systemctl", "restart", "k3s-agent.service"}
		case "server_rotate":
			op, exe, argv = "server_token_rotate", "/usr/local/bin/k3s", []string{"/usr/local/bin/k3s", "token", "rotate"}
		}
		at := time.Now().UTC()
		commandSHA := strings.Repeat("7", 64)
		if step == "server_rotate" {
			commandSHA = f.host.ExecutableSHA256
		}
		command := nativeMemberOwnerCommandOriginal{Schema: "native_placement_owner_command_original_v1", Scope: scope, SystemSourceCommit: source, CommandSourceCommit: source, CommandID: "owner-command-" + nativeMemberRawSHA([]byte(id)), Operation: op, ExecutablePath: exe, ExecutableSHA256: commandSHA, PublicArgv: argv, HostMachineIDSHA256: host, BootID: boot, UID: 0, PID: 44, StartTicks: 300, StartedAt: at, CompletedAt: at, ExitCode: 0, StdoutReadEOF: true, StderrReadEOF: true, PipesCloseOK: true, WaitReturned: true}
		p.CommandOriginalID = id + "-command"
		f.put(set, p.CommandOriginalID, command.Schema, command)
		p.ConfigurationAfterOriginalID = file("-config-after", config, configSHA, configSHA, false)
		after := makeProcess(false)
		p.ProcessAfterOriginalID = id + "-process-after"
		f.put(set, p.ProcessAfterOriginalID, after.Schema, after)
		if step != "agent_migrate" {
			putCoverage("after", 22, 200, configSHA, f.inventory.Enrollment.AgentTokenFile)
		}
		path := "/var/lib/rancher/k3s/server/agent-token"
		if step == "agent_migrate" {
			path = f.inventory.Enrollment.Agents[0].TokenFile
		}
		node := token(path, "node", strings.Repeat("8", 64), nodeSHA)
		p.TokenAfterOriginalID = id + "-token-after"
		f.put(set, p.TokenAfterOriginalID, node.Schema, node)
		if step != "agent_migrate" {
			sha := oldServerSHA
			if step == "server_rotate" {
				sha = newServerSHA
			}
			server := token(f.inventory.Enrollment.ServerTokenFile, "server", sha, sha)
			f.put(set, id+"-server-token-after", server.Schema, server)
		}
		p.NodeAuthenticationOriginalID, p.ServerDenialOriginalID = id+"-auth-node", id+"-auth-server"
		f.authOriginal(set, p.NodeAuthenticationOriginalID, "/v1-k3s/config", nodeSHA, 200, true)
		f.authOriginal(set, p.ServerDenialOriginalID, "/v1-k3s/server-bootstrap", nodeSHA, 403, true)
		p.CompletedAt = time.Now().UTC()
		f.put(set, id, p.Schema, p)
		f.signStep(step)
	}
	start := time.Now().UTC()
	before := f.hostAt(22, 200, start, start)
	beforeRaw := f.put(f.leaves, "enrollment-current-host-before", nativeMemberInstallerHostKind, before)
	at := time.Now().UTC()
	f.coverage = f.coverageAt(before, beforeRaw, f.inventory.K3sConfigurationSHA256, f.inventory.Enrollment.AgentTokenFile, at, at)
	f.put(f.leaves, "enrollment-current-coverage", nativeMemberInstallerCoverageKind, f.coverage)
	at = time.Now().UTC()
	after := f.hostAt(22, 200, at, at)
	f.put(f.leaves, "enrollment-current-host-after", nativeMemberInstallerHostKind, after)
	f.note(before.StartedAt, before.CompletedAt)
	f.note(f.coverage.StartedAt, f.coverage.CompletedAt)
	f.note(after.StartedAt, after.CompletedAt)
	for _, item := range []struct{ name, path, user, sha, password string }{{"input", f.inventory.Enrollment.AgentTokenFile, "node", strings.Repeat("8", 64), nodeSHA}, {"output", "/var/lib/rancher/k3s/server/agent-token", "node", strings.Repeat("8", 64), nodeSHA}, {"server", f.inventory.Enrollment.ServerTokenFile, "server", newServerSHA, newServerSHA}} {
		value := token(item.path, item.user, item.sha, item.password)
		f.put(f.leaves, "enrollment-current-token-"+item.name, value.Schema, value)
		f.note(value.StartedAt, value.CompletedAt)
	}
	f.authOriginal(f.leaves, "enrollment-current-auth-node", "/v1-k3s/config", nodeSHA, 200, false)
	f.authOriginal(f.leaves, "enrollment-current-auth-server", "/v1-k3s/server-bootstrap", nodeSHA, 403, false)
	requests := []nativeMemberOwnerEnrollmentRequestOriginal{{ID: "ci-a", Operation: "server_prepare", CredentialRef: "k3s-server", State: "completed", OriginalID: "enrollment-historical-a"}, {ID: "ci-b", Operation: "agent_migrate", CredentialRef: "ci-agent", State: "completed", OriginalID: f.inventory.Enrollment.Agents[0].ProofRef}, {ID: "ci-c", Operation: "server_rotate", CredentialRef: "k3s-server", State: "completed", OriginalID: "enrollment-historical-c"}}
	var agentProcess nativeMemberOwnerEnrollmentProcessOriginal
	if nativeMemberOwnerDecode(f.steps["agent_migrate"][f.stepIDs["agent_migrate"]+"-process-after"].raw, &agentProcess) != nil {
		f.t.Fatal("invalid historical agent process vector")
	}
	proof := nativeMemberOwnerEnrollmentBarrierOriginal{Schema: "native_placement_enrollment_barrier_original_v1", Scope: scope, StartedAt: start, CompletedAt: time.Now().UTC(), ActionOriginalID: "enrollment-historical-c", HostBeforeOriginalID: "enrollment-current-host-before", HostAfterOriginalID: "enrollment-current-host-after", CoverageOriginalID: "enrollment-current-coverage", AuthenticationFiles: []nativeMemberOwnerAuthenticationFileOriginal{{Path: "/var/lib/rancher/k3s/server/cred/passwd", SHA256: strings.Repeat("1", 64), UID: 0, Mode: 0600, Entries: []nativeMemberOwnerAuthenticationEntry{{User: "server", Groups: []string{"k3s:server"}, CredentialRef: "server", CredentialSHA256: newServerSHA}, {User: "node", Groups: []string{"k3s:agent"}, CredentialRef: "node", CredentialSHA256: nodeSHA}}}}, Consumers: []nativeMemberOwnerCredentialConsumerOriginal{{ID: "ci-agent", Role: "historical_k3s_agent_node_only", StartedAt: agentProcess.StartedAt, ConfigSHA256: f.inventory.Enrollment.Agents[0].ConfigurationSHA256, CredentialRef: "ci-agent#node", CredentialSHA256: nodeSHA, NativeOriginalIDs: []string{f.inventory.Enrollment.Agents[0].ProofRef, "enrollment-current-token-output", "enrollment-current-auth-node", "enrollment-current-auth-server"}}}, EnrollmentRequests: requests}
	f.put(f.leaves, "enrollment-barrier", proof.Schema, proof)
	f.note(proof.StartedAt, proof.CompletedAt)
}

func (f *nativeMemberOwnerFiveFixture) signStep(step string) {
	set, id := f.steps[step], f.stepIDs[step]
	var p nativeMemberOwnerEnrollmentStepOriginal
	if nativeMemberOwnerDecode(set[id].raw, &p) != nil {
		f.t.Fatal("invalid synthetic step data")
	}
	consumer, receiptID, key := "k3s-server", "enrollment-historical-a", f.ownerKey
	if step == "agent_migrate" {
		consumer, receiptID, key = "ci-agent", f.inventory.Enrollment.Agents[0].ProofRef, f.agentKey
	}
	if step == "server_rotate" {
		receiptID = "enrollment-historical-c"
	}
	if step != "server_prepare" {
		p.ServerPreparationReceiptSHA256 = nativeMemberRawSHA(f.leaves["enrollment-historical-a"].raw)
	}
	if step == "server_rotate" {
		p.AgentReceiptSHA256s = []string{nativeMemberRawSHA(f.leaves[f.inventory.Enrollment.Agents[0].ProofRef].raw)}
	}
	f.put(set, id, p.Schema, p)
	index := nativeMemberOwnerEnrollmentStepIndex{Schema: "native_placement_enrollment_step_receipt_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, Step: step, ConsumerID: consumer, HostMachineIDSHA256: p.HostMachineIDSHA256, Originals: nativeMemberOwnerFiveManifest(set)}
	f.leaves[receiptID] = nativeMemberOwnerFiveLeaf{kind: index.Schema, backend: "installer-local", raw: f.signed(index, set, "native-placement-enrollment-step-v1\x00", key)}
}

func (f *nativeMemberOwnerFiveFixture) coreRecord(set map[string]nativeMemberOwnerFiveLeaf, id, operation string, empty bool, start time.Time) nativeMemberInstallationBarrierOriginal {
	vector := f.core
	vector.policy = map[string]any{}
	for key, value := range f.core.policy {
		vector.policy[key] = value
	}
	if empty || operation == "core_policy_close" {
		vector.policy["active"] = false
	}
	if empty {
		vector.attempt = model.CapacityNativeWorkerAttempt{}
	}
	vector.barrier.Operation = operation
	vector.barrier.CommandID = "owner-command-" + nativeMemberRawSHA([]byte(id))
	vector.barrier.CommandTransportOriginalID = vector.barrier.CommandID
	vector.barrier.StartedAt, vector.barrier.SnapshotAt, vector.barrier.CompletedAt = start.Add(time.Microsecond), start.Add(2*time.Microsecond), start.Add(3*time.Microsecond)
	vector.command.Operation, vector.command.CommandID = operation, vector.barrier.CommandID
	vector.command.PublicArgv = append([]string{}, f.core.command.PublicArgv...)
	if operation == "core_policy_close" {
		vector.command.PublicArgv[3] = "close"
	}
	vector.command.StartedAt, vector.command.CompletedAt = start, start.Add(4*time.Microsecond)
	vector.refresh(f.t)
	set[id] = nativeMemberOwnerFiveLeaf{kind: vector.barrier.Schema, backend: "installer-local", raw: bytes.Clone(vector.verifier.raw["core-barrier"])}
	set[vector.command.CommandID] = nativeMemberOwnerFiveLeaf{kind: vector.command.Schema, backend: "installer-local", raw: bytes.Clone(vector.verifier.raw[vector.command.CommandID])}
	return vector.barrier
}

func (f *nativeMemberOwnerFiveFixture) buildQuiescence() {
	scope := f.core.verifier.scope
	ca := nativeMemberInstallerLegacyItem{ID: "ci-ca", Role: "ca_compute_mutator", Controller: nativeMemberInstallerObjectRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ci-native", Name: "ci-autoscaler"}, ControllerUID: uuid.NewString(), Image: "ci.example/ca@sha256:" + strings.Repeat("3", 64), SourceCommit: strings.Repeat("3", 40), Mode: "stopped_before_first_native_birth"}
	args := []string{"--cloud-provider=hetzner"}
	ca.PublicArgsSHA256 = nativeMemberRawSHA(nativeMemberOwnerFiveJSON(f.t, args))
	f.contracts.legacy.Items = []nativeMemberInstallerLegacyItem{ca}
	cfg := f.core.verifier.profile.Quiescence
	cfg.LegacyControllerID, cfg.DeploymentResourceVersion, cfg.ReplicaSetUIDs, cfg.PodSelector = ca.ID, "31", []string{uuid.NewString()}, map[string]string{"app": ca.Controller.Name}
	f.core.verifier.profile.Quiescence = cfg
	principal, prefix := cfg.OwnerCredential.Principal, "ca-quiescence-"+nativeMemberOwnerScopeSHA(scope)[:20]
	depPath := "/apis/apps/v1/namespaces/" + ca.Controller.Namespace + "/deployments/" + ca.Controller.Name
	template := map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": ca.Controller.Name}}, "spec": map[string]any{"serviceAccountName": "ci-autoscaler", "containers": []any{map[string]any{"name": "ca", "image": ca.Image, "args": args}}}}
	deployment := func(rv string, replicas int) []byte {
		return nativeMemberOwnerFiveJSON(f.t, map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"namespace": ca.Controller.Namespace, "name": ca.Controller.Name, "uid": ca.ControllerUID, "resourceVersion": rv, "generation": 1}, "spec": map[string]any{"replicas": replicas, "selector": map[string]any{"matchLabels": map[string]any{"app": ca.Controller.Name}}, "template": template}, "status": map[string]any{"readyReplicas": 0}})
	}
	closed := f.coreRecord(f.history, "core-installation-close", "core_policy_close", false, f.host.StartedAt.Add(10*time.Microsecond))
	f.coreRecord(f.history, "ca-read-before", "core_policy_read", true, f.host.StartedAt.Add(20*time.Microsecond))
	// Historical provider originals retain their original bytes and IDs.
	for id, leaf := range f.leaves {
		if strings.HasPrefix(id, "provider-") || id == "provider-isolation" {
			f.history[id] = leaf
		}
	}
	beforeID, afterID := prefix+"-deployment-before", prefix+"-deployment-current"
	historyRBAC := f.rbacPhase(f.history, prefix, "before", true)
	f.apiOriginal(f.history, beforeID, principal, "GET", depPath, nil, deployment("31", 1), 200, true, true)
	historyRBAC = append(historyRBAC, f.rbacControllers(f.history, prefix, true)...)
	rs := map[string]any{"metadata": map[string]any{"namespace": ca.Controller.Namespace, "name": ca.Controller.Name + "-rs", "uid": cfg.ReplicaSetUIDs[0], "resourceVersion": "33", "ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": ca.Controller.Name, "uid": ca.ControllerUID, "controller": true}}}}
	f.apiOriginal(f.history, prefix+"-rs-before", principal, "GET", "/apis/apps/v1/namespaces/"+ca.Controller.Namespace+"/replicasets?limit=500", nil, nativeMemberOwnerFiveJSON(f.t, map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSetList", "metadata": map[string]any{"resourceVersion": "34"}, "items": []any{rs}}), 200, true, true)
	podUID, container := uuid.NewString(), "containerd://"+strings.Repeat("4", 64)
	oldPod := map[string]any{"metadata": map[string]any{"namespace": ca.Controller.Namespace, "name": ca.Controller.Name + "-old", "uid": podUID, "resourceVersion": "35", "deletionTimestamp": f.host.StartedAt.Format(time.RFC3339Nano), "labels": map[string]any{"app": ca.Controller.Name}, "ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": ca.Controller.Name + "-rs", "uid": cfg.ReplicaSetUIDs[0], "controller": true}}}, "spec": map[string]any{"nodeName": f.inventory.ServerNodeName, "containers": []any{map[string]any{"name": "ca", "image": ca.Image}}}, "status": map[string]any{"phase": "Succeeded", "containerStatuses": []any{map[string]any{"name": "ca", "containerID": container}}}}
	pods := func(items []any) []byte {
		return nativeMemberOwnerFiveJSON(f.t, map[string]any{"apiVersion": "v1", "kind": "PodList", "metadata": map[string]any{"resourceVersion": "36"}, "items": items})
	}
	podsPath := "/api/v1/namespaces/" + ca.Controller.Namespace + "/pods?limit=500"
	f.apiOriginal(f.history, prefix+"-pods-before", principal, "GET", podsPath, nil, pods([]any{oldPod}), 200, true, true)
	process := func(set map[string]nativeMemberOwnerFiveLeaf, id string, live, current bool) {
		at := time.Now().UTC()
		p := nativeMemberOwnerQuiescenceProcessOriginal{Schema: "native_placement_owner_quiescence_process_original_v1", Scope: scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, StartedAt: at, CompletedAt: at, HostMachineIDSHA256: f.inventory.HostMachineIDSHA256, BootID: f.host.BootID, OriginalPodUIDs: []string{podUID}, OriginalContainerIDs: []string{container}, Processes: []nativeMemberOwnerQuiescenceProcess{}}
		if live {
			p.Processes = append(p.Processes, nativeMemberOwnerQuiescenceProcess{PID: 71, StartTicks: 19, CgroupSHA256: strings.Repeat("5", 64)})
		}
		f.put(set, id, p.Schema, p)
		if current {
			f.note(p.StartedAt, p.CompletedAt)
		}
	}
	process(f.history, prefix+"-process-before", true, false)
	policy, binding, e := nativeMemberOwnerExpectedQuiescence(scope, ca, cfg)
	if e != nil {
		f.t.Fatal(e)
	}
	guardIDs := []string{}
	guardBodies := [][]byte{}
	for n, want := range [][]byte{policy, binding} {
		collection := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
		if n == 1 {
			collection = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"
		}
		var object map[string]any
		if json.Unmarshal(want, &object) != nil {
			f.t.Fatal("invalid compiled guard")
		}
		meta := object["metadata"].(map[string]any)
		meta["uid"], meta["resourceVersion"] = uuid.NewString(), "37"
		body := nativeMemberOwnerFiveJSON(f.t, object)
		createID, readID := prefix+"-guard-create-"+fmt.Sprint(n), prefix+"-guard-read-"+fmt.Sprint(n)
		f.apiOriginal(f.history, createID, principal, "POST", collection, want, body, 201, true, true)
		f.apiOriginal(f.history, readID, principal, "GET", collection+"/"+nativeMemberOwnerQuiescenceName(scope), nil, body, 200, true, true)
		guardBodies = append(guardBodies, body)
		guardIDs = append(guardIDs, createID, readID)
	}
	patch := func(replicas int) []byte {
		return nativeMemberOwnerFiveJSON(f.t, []any{map[string]any{"op": "test", "path": "/metadata/uid", "value": ca.ControllerUID}, map[string]any{"op": "test", "path": "/metadata/resourceVersion", "value": "31"}, map[string]any{"op": "replace", "path": "/spec/replicas", "value": replicas}})
	}
	for _, probe := range []struct{ suffix, method, path string }{{"0", "PATCH", depPath + "?dryRun=All"}, {"1", "PATCH", depPath + "?dryRun=All"}, {"scale", "PATCH", depPath + "/scale?dryRun=All"}, {"rs", "POST", "/apis/apps/v1/namespaces/" + ca.Controller.Namespace + "/replicasets?dryRun=All"}, {"pod", "POST", "/api/v1/namespaces/" + ca.Controller.Namespace + "/pods?dryRun=All"}} {
		status, request := 403, patch(1)
		var response []byte
		if probe.suffix == "0" {
			status, request, response = 200, patch(0), deployment("31", 0)
		} else {
			response = nativeMemberOwnerFiveJSON(f.t, map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Forbidden", "code": 403, "message": nativeMemberOwnerQuiescenceMarker + " " + nativeMemberOwnerQuiescenceName(scope)})
		}
		if probe.method == "POST" {
			object := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"namespace": ca.Controller.Namespace, "name": ca.Controller.Name + "-stop-check", "labels": map[string]any{"app": ca.Controller.Name}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "ca", "image": ca.Image}}, "restartPolicy": "Never", "automountServiceAccountToken": false}}
			if probe.suffix == "rs" {
				object["apiVersion"], object["kind"] = "apps/v1", "ReplicaSet"
				object["metadata"].(map[string]any)["ownerReferences"] = []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": ca.Controller.Name, "uid": ca.ControllerUID, "controller": true, "blockOwnerDeletion": false}}
				delete(object["metadata"].(map[string]any), "labels")
				object["spec"] = map[string]any{"replicas": 0, "selector": map[string]any{"matchLabels": map[string]any{"app": ca.Controller.Name}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": ca.Controller.Name}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "ca", "image": ca.Image}}, "automountServiceAccountToken": false}}}
			}
			request = nativeMemberOwnerFiveJSON(f.t, object)
		}
		id := prefix + "-guard-probe-" + probe.suffix
		f.apiOriginal(f.history, id, principal, probe.method, probe.path, request, response, status, true, true)
		guardIDs = append(guardIDs, id)
	}
	f.coreRecord(f.history, "ca-read-after", "core_policy_read", true, time.Now().UTC())
	f.apiOriginal(f.history, prefix+"-scale-zero", principal, "PATCH", depPath, patch(0), deployment("38", 0), 200, true, true)
	f.apiOriginal(f.history, afterID, principal, "GET", depPath, nil, deployment("39", 0), 200, true, true)
	f.apiOriginal(f.history, prefix+"-pods-current", principal, "GET", podsPath, nil, pods([]any{}), 200, true, true)
	process(f.history, prefix+"-process-current", false, false)
	historyRBAC = append(historyRBAC, f.rbacPhase(f.history, prefix, "after", true)...)
	guardIDs = append(guardIDs, historyRBAC...)
	action := nativeMemberOwnerLegacyQuiescenceOriginal{Schema: "native_placement_legacy_quiescence_action_original_v1", Scope: scope, StartedAt: closed.StartedAt, CompletedAt: time.Now().UTC(), CADeploymentBeforeOriginalID: beforeID, CADeploymentAfterOriginalID: afterID, CAPodListBeforeOriginalID: prefix + "-pods-before", CAPodListAfterOriginalID: prefix + "-pods-current", HostProcessBeforeOriginalID: prefix + "-process-before", HostProcessAfterOriginalID: prefix + "-process-current", RestartGuardOriginalIDs: guardIDs, ProviderIsolationOriginalID: "provider-isolation", GlobalLegacyHistory: "UNKNOWN"}
	f.put(f.history, prefix+"-action", action.Schema, action)
	start := time.Now().UTC()
	currentRBAC := f.rbacPhase(f.leaves, "quiescence-current", "before", false)
	currentRBAC = append(currentRBAC, f.rbacControllers(f.leaves, "quiescence-current", false)...)
	for n, body := range guardBodies {
		collection, currentID := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", "quiescence-current-policy"
		if n == 1 {
			collection, currentID = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", "quiescence-current-binding"
		}
		f.apiOriginal(f.leaves, currentID, principal, "GET", collection+"/"+nativeMemberOwnerQuiescenceName(scope), nil, body, 200, true, false)
	}
	for _, suffix := range []string{"before", "after"} {
		f.apiOriginal(f.leaves, "quiescence-current-deployment-"+suffix, principal, "GET", depPath, nil, deployment("40", 0), 200, true, false)
		f.apiOriginal(f.leaves, "quiescence-current-pods-"+suffix, principal, "GET", podsPath, nil, pods([]any{}), 200, true, false)
		process(f.leaves, "quiescence-current-process-"+suffix, false, true)
	}
	currentRBAC = append(currentRBAC, f.rbacPhase(f.leaves, "quiescence-current", "after", false)...)
	proof := nativeMemberOwnerLegacyQuiescenceOriginal{Schema: "native_placement_legacy_quiescence_original_v1", Scope: scope, StartedAt: start, CompletedAt: time.Now().UTC(), CADeploymentBeforeOriginalID: "quiescence-current-deployment-before", CADeploymentAfterOriginalID: "quiescence-current-deployment-after", CAPodListBeforeOriginalID: "quiescence-current-pods-before", CAPodListAfterOriginalID: "quiescence-current-pods-after", HostProcessBeforeOriginalID: "quiescence-current-process-before", HostProcessAfterOriginalID: "quiescence-current-process-after", RestartGuardOriginalIDs: append([]string{"quiescence-current-policy", "quiescence-current-binding"}, currentRBAC...), ProviderIsolationOriginalID: "provider-isolation", GlobalLegacyHistory: "UNKNOWN"}
	f.put(f.leaves, "legacy-quiescence", proof.Schema, proof)
	f.note(proof.StartedAt, proof.CompletedAt)
}

func (f *nativeMemberOwnerFiveFixture) rbacPhase(set map[string]nativeMemberOwnerFiveLeaf, prefix, phase string, historical bool) []string {
	ids := []string{}
	principal := f.core.verifier.profile.Quiescence.OwnerCredential.Principal
	for _, resource := range []string{"clusterroles", "clusterrolebindings"} {
		count, kind := 2, "ClusterRoleList"
		if resource == "clusterrolebindings" {
			count, kind = 1, "ClusterRoleBindingList"
		}
		for n := 0; n < count; n++ {
			path := "/apis/rbac.authorization.k8s.io/v1/" + resource + "?limit=32"
			if n > 0 {
				path += "&continue=ci%2B%2F%3D"
			}
			continuation, remaining, items := "", 0, []any{}
			if resource == "clusterroles" {
				items = append(items, map[string]any{"metadata": map[string]any{"name": "ci-read-only-role-" + fmt.Sprint(n), "uid": uuid.NewString(), "resourceVersion": "51"}, "rules": []any{}})
				if n == 0 {
					continuation, remaining = "ci+/=", 1
				}
			}
			body := nativeMemberOwnerFiveJSON(f.t, map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": map[string]any{"resourceVersion": "52", "continue": continuation, "remainingItemCount": remaining}, "items": items})
			id := prefix + "-rbac-" + phase + "-" + resource + "-page-" + fmt.Sprint(n)
			f.apiOriginal(set, id, principal, "GET", path, nil, body, 200, true, historical)
			ids = append(ids, id)
		}
	}
	return ids
}

func (f *nativeMemberOwnerFiveFixture) responseBody(leaf nativeMemberOwnerFiveLeaf) []byte {
	var frame struct {
		ResponseB64URL string `json:"response_b64url"`
	}
	if json.Unmarshal(leaf.raw, &frame) != nil {
		f.t.Fatal("invalid CI-only HTTP original")
	}
	body, e := nativeMemberInstallerBase64(frame.ResponseB64URL, 128<<10)
	if e != nil {
		f.t.Fatal("invalid CI-only response body")
	}
	return body
}

func (f *nativeMemberOwnerFiveFixture) rbacControllers(set map[string]nativeMemberOwnerFiveLeaf, prefix string, historical bool) []string {
	ids := []string{}
	for _, consumer := range f.core.verifier.expected.Consumers {
		path, e := nativeMemberInstallerObjectPath(consumer.Parent.APIVersion, consumer.Parent.Kind, consumer.Parent.Namespace, consumer.Parent.Name)
		if e != nil {
			f.t.Fatal(e)
		}
		id := prefix + "-rbac-controller/" + consumer.ID
		body := f.responseBody(f.leaves["credential-controller/"+consumer.ID])
		f.apiOriginal(set, id, f.core.verifier.profile.Quiescence.OwnerCredential.Principal, "GET", path, nil, body, 200, true, historical)
		clear(body)
		ids = append(ids, id)
	}
	return ids
}

func (f *nativeMemberOwnerFiveFixture) buildCoreCurrent() {
	// Positive NEW managed history deliberately retains a creator command
	// whose original lease expired. The real parser, not this fixture, decides
	// whether it is managed NEW versus unsafe OLD; no expiry is renewed.
	barrier := f.coreRecord(f.leaves, "core-barrier", "core_policy_read", false, time.Now().UTC().Add(-time.Second))
	old := f.core.attempt
	old.ID, old.SourceCommit, old.State = uuid.New(), strings.Repeat("f", 40), "absent"
	oldCommand := f.core.context
	oldCommand.AttemptID, oldCommand.ExecutorID, oldCommand.WorkflowID = old.ID, "ci-old-settled-executor", uuid.New()
	barrier.AttemptRows = append(barrier.AttemptRows, nativeMemberOwnerFiveJSON(f.t, map[string]any{"id": old.ID.String(), "policy_id": old.PolicyID.String(), "namespace": old.Namespace, "environment": old.Environment, "domain": old.Domain, "dimension": old.Dimension, "generation": old.Generation, "fencing_token": old.FencingToken, "state": old.State, "revision": old.Revision, "attempt": old}))
	barrier.CommandRows = append(barrier.CommandRows, nativeMemberOwnerFiveJSON(f.t, map[string]any{"attempt_id": old.ID.String(), "record": oldCommand}))
	barrier.MemberHistory.Permits = nativeMemberInstallationHistoryCounts{TotalRows: 1, HistoricalRows: 1}
	for n := range barrier.Statements {
		if barrier.Statements[n].ID == "attempts" || barrier.Statements[n].ID == "commands" {
			barrier.Statements[n].RowsAffected = 2
		}
	}
	barrierRaw := f.put(f.leaves, "core-barrier", barrier.Schema, barrier)
	var transport nativeMemberOwnerCommandOriginal
	if nativeMemberOwnerDecode(f.leaves[barrier.CommandTransportOriginalID].raw, &transport) != nil {
		f.t.Fatal("invalid synthetic Core command original")
	}
	transport.StdoutB64URL = nativeMemberOwnerFiveB64(append(bytes.Clone(barrierRaw), '\n'))
	f.put(f.leaves, barrier.CommandTransportOriginalID, transport.Schema, transport)
	f.note(barrier.StartedAt, barrier.CompletedAt)
	f.note(transport.StartedAt, transport.CompletedAt)
	profile := f.core.verifier.profile
	profile.Schema, profile.SigningKeyFile = "native_placement_owner_current_reads_v1", "/ci/owner-journal-signing-key.pem"
	consumers := f.core.verifier.expected.Consumers
	profile.NativeProvider = nativeMemberOwnerProviderRef{CredentialRef: consumers[1].CredentialRef, CredentialSHA256: consumers[1].CredentialSHA256, TokenFile: "/ci/native-provider-token", ConsumerIDs: []string{consumers[1].ID}}
	profile.LegacyProviders = []nativeMemberOwnerProviderRef{{CredentialRef: consumers[0].CredentialRef, CredentialSHA256: consumers[0].CredentialSHA256, TokenFile: "/ci/legacy-provider-token", ConsumerIDs: []string{consumers[0].ID}}}
	f.core.verifier.profile = profile
	raw := nativeMemberOwnerFiveJSON(f.t, profile)
	f.inventory.Enrollment.OwnerRefresh.SHA256 = nativeMemberRawSHA(raw)
	f.leaves["owner-refresh-profile"] = nativeMemberOwnerFiveLeaf{kind: profile.Schema, backend: "installer-local", raw: raw}
}

func (f *nativeMemberOwnerFiveFixture) resign() {
	for _, step := range []string{"server_prepare", "agent_migrate", "server_rotate"} {
		f.signStep(step)
	}
	for id := range f.leaves {
		if strings.HasPrefix(id, "quiescence-history/") {
			delete(f.leaves, id)
		}
	}
	index := struct {
		Schema             string                            `json:"schema"`
		Scope              nativeMemberInstallerOwnerScope   `json:"scope"`
		SystemSourceCommit string                            `json:"system_source_commit"`
		Originals          []nativeMemberCustodyManifestItem `json:"originals"`
	}{"native_placement_quiescence_action_manifest_v1", f.core.verifier.scope, f.descriptor.SystemSourceCommit, nativeMemberOwnerFiveManifest(f.history)}
	encoded := nativeMemberOwnerFiveJSON(f.t, index)
	header := struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
	}{encoded, nativeMemberOwnerFiveB64(ed25519.Sign(f.ownerKey, append([]byte("native-placement-quiescence-action-v1\x00"), encoded...)))}
	f.put(f.leaves, "quiescence-history-index", index.Schema, header)
	for id, leaf := range f.history {
		f.leaves["quiescence-history/"+id] = nativeMemberOwnerFiveLeaf{kind: leaf.kind, backend: leaf.backend, raw: bytes.Clone(leaf.raw)}
	}
}

func (f *nativeMemberOwnerFiveFixture) originalSet() *nativeMemberInstallerOriginalSet {
	f.resign()
	owner := map[string]nativeMemberOwnerFiveLeaf{}
	for id, leaf := range f.leaves {
		if id != "expected-credential-inventory" && id != "owner-refresh-profile" {
			owner[id] = leaf
		}
	}
	index := nativeMemberInstallerOwnerClosureIndex{Schema: "native_placement_owner_closure_v1", Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, Sequence: 1, PreviousSnapshotSHA256: strings.Repeat("a", 64), ObservedAt: f.observed, ValidUntil: f.until, Originals: nativeMemberOwnerFiveManifest(owner)}
	encoded := nativeMemberOwnerFiveJSON(f.t, index)
	header := nativeMemberOwnerFiveJSON(f.t, struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
	}{encoded, nativeMemberOwnerFiveB64(ed25519.Sign(f.ownerKey, append([]byte(nativeMemberOwnerDomain), encoded...)))})
	set := &nativeMemberInstallerOriginalSet{values: map[string]*nativeMemberInstallerOriginalValue{}, now: time.Now().UTC(), until: time.Now().UTC().Add(time.Minute), closed: &atomic.Bool{}}
	set.values["owner-closure"] = &nativeMemberInstallerOriginalValue{kind: "native_placement_owner_closure_index_v1", backend: "installer-local", raw: header}
	for id, leaf := range f.leaves {
		key := "owner/" + id
		if id == "expected-credential-inventory" || id == "owner-refresh-profile" {
			key = id
		}
		set.values[key] = &nativeMemberInstallerOriginalValue{kind: leaf.kind, backend: leaf.backend, raw: bytes.Clone(leaf.raw)}
	}
	return set
}

func (f *nativeMemberOwnerFiveFixture) verify() (*nativeMemberInstallerOriginalSet, error) {
	set := f.originalSet()
	return set, nativeMemberInstallerVerifyOwnerWithRoots(set, f.contracts, f.inventory, f.context, f.descriptor, f.materials, f.host, nativeMemberRawSHA(f.leaves["credential-host"].raw), f.coverage, f.roots)
}

// This failure-only diagnostic calls the actual private interpreters on a new
// owned copy of the same signed data. Its fixed labels never contain a raw
// original, identity, token, certificate or hash. It cannot satisfy the test's
// acceptance condition: the complete verifier above must still return nil.
func (f *nativeMemberOwnerFiveFixture) failureStage() string {
	set := f.originalSet()
	defer set.close()
	var envelope struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
	}
	if nativeMemberOwnerDecode(set.values["owner-closure"].raw, &envelope) != nil {
		return "closure-envelope"
	}
	type indexWire nativeMemberInstallerOwnerClosureIndex
	var index indexWire
	if nativeMemberOwnerDecode(envelope.Index, &index) != nil {
		return "closure-index"
	}
	if len(index.Originals) < 5 || len(index.Originals) > 128 {
		return "closure-original-count"
	}
	v := &nativeMemberOwnerVerifier{parent: set, raw: map[string][]byte{}, manifest: map[string]nativeMemberCustodyManifestItem{}, scope: index.Scope, contracts: f.contracts, inventory: f.inventory, descriptor: f.descriptor, materials: f.materials, host: f.host, hostSHA: nativeMemberRawSHA(f.leaves["credential-host"].raw), coverage: f.coverage, webPKI: f.roots, age: time.Duration(f.descriptor.MaxOriginalAgeSeconds) * time.Second}
	for _, item := range index.Originals {
		leaf := set.values["owner/"+item.ID]
		if leaf == nil || leaf.kind != item.Kind || leaf.backend != item.BackendID || int64(len(leaf.raw)) != item.Bytes || nativeMemberRawSHA(leaf.raw) != item.SHA256 {
			return "closure-original-manifest"
		}
		v.raw[item.ID], v.manifest[item.ID] = leaf.raw, item
	}
	if nativeMemberOwnerDecode(set.values["expected-credential-inventory"].raw, &v.expected) != nil {
		return "expected-credential-inventory-framing"
	}
	if nativeMemberOwnerDecode(set.values["owner-refresh-profile"].raw, &v.profile) != nil {
		return "owner-refresh-profile-framing"
	}
	if v.core("core-barrier", false, false) != nil {
		return "core-current"
	}
	var credentials nativeMemberOwnerCredentialInventoryOriginal
	if nativeMemberOwnerDecode(v.raw["credential-inventory"], &credentials) != nil {
		return "credential-inventory/proof-framing"
	}
	if e := v.credentials(credentials); e != nil {
		var stage nativeMemberOwnerCredentialStageError
		if errors.As(e, &stage) {
			return "credential-inventory/" + stage.stage
		}
		return "credential-inventory/unclassified"
	}
	if v.provider("provider-isolation", credentials, false) != nil {
		return "provider-isolation"
	}
	for _, step := range []struct{ id, operation, consumer, host, key, label string }{
		{"enrollment-historical-a", "server_prepare", "k3s-server", f.inventory.HostMachineIDSHA256, f.contracts.legacy.OwnerJournalPublicKey, "enrollment-A"},
		{f.inventory.Enrollment.Agents[0].ProofRef, "agent_migrate", f.inventory.Enrollment.Agents[0].ID, f.inventory.Enrollment.Agents[0].HostMachineIDSHA256, f.inventory.Enrollment.Agents[0].ProofPublicKey, "enrollment-B"},
		{"enrollment-historical-c", "server_rotate", "k3s-server", f.inventory.HostMachineIDSHA256, f.contracts.legacy.OwnerJournalPublicKey, "enrollment-C"},
	} {
		s, e := v.step(step.id, step.operation, step.consumer, step.host, step.key)
		if e != nil {
			return step.label
		}
		s.close()
	}
	if v.enrollment("enrollment-barrier") != nil {
		return "enrollment-current"
	}
	if v.quiescence("legacy-quiescence") != nil {
		return "quiescence"
	}
	if !v.exhausted() {
		return "closure-exact-use"
	}
	if !v.observedAt.Equal(index.ObservedAt) || v.until.Before(index.ValidUntil) {
		return "closure-clocks"
	}
	return "full-verifier-preflight"
}

func (f *nativeMemberOwnerFiveFixture) clone(t *testing.T) *nativeMemberOwnerFiveFixture {
	x := *f
	x.t = t
	copyLeaves := func(input map[string]nativeMemberOwnerFiveLeaf) map[string]nativeMemberOwnerFiveLeaf {
		out := map[string]nativeMemberOwnerFiveLeaf{}
		for id, leaf := range input {
			out[id] = nativeMemberOwnerFiveLeaf{kind: leaf.kind, backend: leaf.backend, raw: bytes.Clone(leaf.raw)}
		}
		return out
	}
	x.leaves, x.history = copyLeaves(f.leaves), copyLeaves(f.history)
	x.steps = map[string]map[string]nativeMemberOwnerFiveLeaf{}
	for step, leaves := range f.steps {
		x.steps[step] = copyLeaves(leaves)
	}
	return &x
}

func (f *nativeMemberOwnerFiveFixture) mutate(set map[string]nativeMemberOwnerFiveLeaf, id string, out any, change func()) {
	leaf := set[id]
	if nativeMemberOwnerDecode(leaf.raw, out) != nil {
		f.t.Fatal("invalid baseline original for coherent mutation")
	}
	change()
	leaf.raw = nativeMemberOwnerFiveJSON(f.t, out)
	set[id] = leaf
}

func TestNativeMemberInstallerOwnerFiveSignedFactsAndActualTLS(t *testing.T) {
	f := newNativeMemberOwnerFiveFixture(t)
	set, e := f.verify()
	defer set.close()
	if e != nil {
		t.Fatal("complete synthetic five-fact signed closure refused", e, "diagnostic helper stage:", f.failureStage())
	}
	if !set.exhausted() || !set.observedAt.Equal(f.observed) || !set.until.Equal(f.until) {
		t.Fatal("not every actual original/certificate clock was consumed exactly")
	}
	if !f.core.context.ExpiresAt.Before(set.now) {
		t.Fatal("positive lost its expired original creator control")
	}
	// Reusing data with a fresh parent map never renews original facts.
	second, e := f.verify()
	defer second.close()
	if e != nil || !second.observedAt.Equal(set.observedAt) || !second.until.Equal(set.until) {
		t.Fatal("same signed originals gained clocks or replay was refused", e)
	}
}

func TestNativeMemberInstallerOwnerFiveRefusesResignedSemanticFaults(t *testing.T) {
	baseline := newNativeMemberOwnerFiveFixture(t)
	control, e := baseline.verify()
	if e != nil {
		t.Fatal("semantic adversaries have no accepted whole-five control", e, "diagnostic helper stage:", baseline.failureStage())
	}
	control.close()
	for _, fault := range []string{"a-foreign-token-before", "c-unchanged-server-password", "b-before-config-path", "b-before-config-sha", "historical-empty-process-targets", "rbac-successor-query", "orphan-owner-leaf", "min-all-renewal", "maximum-completion-drift", "unsafe-old-member", "current-ca-prefix-pod"} {
		t.Run(fault, func(t *testing.T) {
			f := baseline.clone(t)
			scope := f.core.verifier.scope
			prefix := "ca-quiescence-" + nativeMemberOwnerScopeSHA(scope)[:20]
			switch fault {
			case "a-foreign-token-before":
				var token nativeMemberOwnerTokenReadOriginal
				f.mutate(f.steps["server_prepare"], f.stepIDs["server_prepare"]+"-token-before", &token, func() { token.Scope.PolicyID = uuid.NewString() })
			case "c-unchanged-server-password":
				var token nativeMemberOwnerTokenReadOriginal
				f.mutate(f.steps["server_rotate"], f.stepIDs["server_rotate"]+"-server-token-after", &token, func() { token.File.CredentialSHA256 = strings.Repeat("d", 64) })
			case "b-before-config-path", "b-before-config-sha":
				set, id := f.steps["agent_migrate"], f.stepIDs["agent_migrate"]
				var process nativeMemberOwnerEnrollmentProcessOriginal
				f.mutate(set, id+"-process-before", &process, func() {
					if fault == "b-before-config-path" {
						process.ConfigurationFile = "/ci/other-before.yaml"
					} else {
						process.ConfigurationSHA256 = strings.Repeat("1", 64)
					}
				})
				var file nativeMemberOwnerEnrollmentFileOriginal
				f.mutate(set, id+"-config-before", &file, func() {
					file.Path, file.BeforeSHA256, file.AfterSHA256 = process.ConfigurationFile, process.ConfigurationSHA256, process.ConfigurationSHA256
				})
			case "historical-empty-process-targets":
				for _, id := range []string{prefix + "-process-before", prefix + "-process-current"} {
					var p nativeMemberOwnerQuiescenceProcessOriginal
					f.mutate(f.history, id, &p, func() { p.OriginalPodUIDs, p.OriginalContainerIDs = []string{}, []string{} })
				}
				for _, id := range []string{"quiescence-current-process-before", "quiescence-current-process-after"} {
					var p nativeMemberOwnerQuiescenceProcessOriginal
					f.mutate(f.leaves, id, &p, func() { p.OriginalPodUIDs, p.OriginalContainerIDs = []string{}, []string{} })
				}
			case "rbac-successor-query":
				var o nativeMemberOwnerQuiescenceHTTPOriginal
				f.mutate(f.leaves, "quiescence-current-rbac-before-clusterroles-page-1", &o, func() { o.Path = "/apis/rbac.authorization.k8s.io/v1/clusterroles?continue=ci%2B%2F%3D&limit=32" })
			case "orphan-owner-leaf":
				f.put(f.leaves, "extra-authenticated-owner-leaf", "synthetic_ci_unconsumed_original_v1", map[string]any{"synthetic_ci_only": true})
			case "min-all-renewal":
				f.until = f.until.Add(time.Nanosecond)
			case "maximum-completion-drift":
				f.observed = f.observed.Add(time.Nanosecond)
			case "unsafe-old-member":
				var o nativeMemberInstallationBarrierOriginal
				f.mutate(f.leaves, "core-barrier", &o, func() {
					o.MemberHistory.Permits = nativeMemberInstallationHistoryCounts{TotalRows: 1, HistoricalRows: 1, UnsafeHistoricalRows: 1}
				})
				var command nativeMemberOwnerCommandOriginal
				f.mutate(f.leaves, o.CommandTransportOriginalID, &command, func() {
					command.StdoutB64URL = nativeMemberOwnerFiveB64(append(bytes.Clone(f.leaves["core-barrier"].raw), '\n'))
				})
			case "current-ca-prefix-pod":
				var o nativeMemberOwnerQuiescenceHTTPOriginal
				f.mutate(f.leaves, "quiescence-current-pods-before", &o, func() {
					ca := f.contracts.legacy.Items[0]
					body := map[string]any{"apiVersion": "v1", "kind": "PodList", "metadata": map[string]any{"resourceVersion": "73"}, "items": []any{map[string]any{"metadata": map[string]any{"namespace": ca.Controller.Namespace, "name": ca.Controller.Name + "-orphan", "uid": uuid.NewString(), "resourceVersion": "74", "labels": map[string]any{"app": "foreign"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "foreign", "image": "ci.example/foreign@sha256:" + strings.Repeat("5", 64)}}}, "status": map[string]any{"phase": "Succeeded"}}}}
					o.ResponseB64URL = nativeMemberOwnerFiveB64(nativeMemberOwnerFiveJSON(t, body))
				})
			}
			// Re-sign the actual modified child manifests, action index and
			// outer owner index. Failures must come from semantics, not a stale
			// signature or omitted original. All original clocks are retained.
			set, e := f.verify()
			defer set.close()
			if e == nil {
				t.Fatal("coherently signed semantic fault became accepted owner evidence")
			}
		})
	}
}

func TestNativeMemberInstallerOwnerAPICertificatesRetainsDERUntilVerification(t *testing.T) {
	principal := "system:serviceaccount:ci-native:secret-reader"
	groups := []string{"system:serviceaccounts", "system:serviceaccounts:ci-native"}
	api := newNativeMemberOwnerFiveTLS(t, "127.0.0.1", map[string][]string{principal: groups}, false)
	credential := nativeMemberInstallerAPICredential{Principal: principal, Groups: groups, CertificateSHA256: nativeMemberRawSHA(api.clientPEM[principal])}
	contracts := nativeMemberInstallerContracts{}
	contracts.backends.Items = []nativeMemberInstallerBackendItem{{ServerName: api.name, CASHA256: nativeMemberRawSHA(api.ca), ServerCertificateSHA256: nativeMemberRawSHA(api.leaf)}}
	v := nativeMemberOwnerVerifier{age: 30 * time.Second, contracts: contracts, materials: &nativeMemberInstallerBackendPKI{files: map[string][]byte{"api-ca": bytes.Clone(api.ca)}}}
	at := time.Now().UTC()
	client := nativeMemberOwnerFiveB64(api.clientPEM[principal])
	end, e := v.apiCertificates(client, nativeMemberOwnerFiveB64(api.leaf), credential, false, at)
	if e != nil || !end.Equal(at.Add(v.age)) {
		t.Fatal("valid CI certificate chain failed the actual helper or changed its original clock")
	}

	// Keep the DER structure and all identity/CA/SAN/time fields valid, but
	// change a signature byte and repin its hash. Only real chain verification
	// can reject this control; the exact-byte hash check alone cannot.
	tampered := bytes.Clone(api.leaf)
	defer clear(tampered)
	tampered[len(tampered)-1] ^= 1
	if _, e := x509.ParseCertificate(tampered); e != nil {
		t.Fatal("CI signature-only mutation changed certificate framing")
	}
	v.contracts.backends.Items[0].ServerCertificateSHA256 = nativeMemberRawSHA(tampered)
	if _, e := v.apiCertificates(client, nativeMemberOwnerFiveB64(tampered), credential, false, at); e == nil {
		t.Fatal("hash-repinned invalid certificate signature passed the actual helper")
	}
}

func TestNativeMemberInstallerOwnerProviderCertificatesRetainDERUntilVerification(t *testing.T) {
	provider := newNativeMemberOwnerFiveTLS(t, "api.hetzner.cloud", nil, true)
	r := provider.round(t, "Bearer synthetic-ci-provider-only", "GET", "/v1/servers?per_page=1", nil, []byte(`{"servers":[]}`), 200, true)
	parent := &nativeMemberInstallerOriginalSet{values: map[string]*nativeMemberInstallerOriginalValue{}, now: r.completed, until: r.completed.Add(time.Minute), closed: &atomic.Bool{}}
	defer parent.close()
	v := nativeMemberOwnerVerifier{parent: parent, observedAt: r.completed, age: 30 * time.Second, webPKI: provider.roots}
	leaf, e := x509.ParseCertificate(provider.leaf)
	if e != nil || len(r.chain) != 2 {
		t.Fatal("CI provider TLS did not return the original leaf and root chain")
	}
	end, e := v.certificates(r.chain, "api.hetzner.cloud", false, r.completed)
	if e != nil || !end.Equal(leaf.NotAfter) || !parent.observedAt.Equal(r.completed) {
		t.Fatal("valid provider chain failed the actual helper or changed its original completion")
	}

	// The input remains complete canonical DER/base64. No hash-only check
	// substitutes for verifying this signature against the original root.
	tampered := bytes.Clone(provider.leaf)
	defer clear(tampered)
	tampered[len(tampered)-1] ^= 1
	if _, e := x509.ParseCertificate(tampered); e != nil {
		t.Fatal("CI provider signature mutation changed certificate framing")
	}
	chain := append([]string{}, r.chain...)
	chain[0] = nativeMemberOwnerFiveB64(tampered)
	if _, e := v.certificates(chain, "api.hetzner.cloud", false, r.completed); e == nil {
		t.Fatal("invalid provider signature passed the actual chain helper")
	}
}

func TestNativeMemberInstallerOwnerEnrollmentAuthenticationRetainsDERUntilVerification(t *testing.T) {
	principal := "system:serviceaccount:ci-native:observer"
	api := newNativeMemberOwnerFiveTLS(t, "127.0.0.1", map[string][]string{principal: {"system:serviceaccounts", "system:serviceaccounts:ci-native"}}, false)
	const path = "/v1-k3s/config"
	r := api.round(t, principal, "GET", path, nil, []byte(`{"synthetic_ci_only":true}`), 200, false)
	base := nativeMemberOwnerCoreFixture(t)
	parent := &nativeMemberInstallerOriginalSet{values: map[string]*nativeMemberInstallerOriginalValue{}, now: r.completed, until: r.completed.Add(time.Minute), closed: &atomic.Bool{}}
	defer parent.close()
	contracts := nativeMemberInstallerContracts{}
	contracts.backends.Items = []nativeMemberInstallerBackendItem{{Origin: api.server.URL, ServerName: api.name, CASHA256: nativeMemberRawSHA(api.ca), ServerCertificateSHA256: nativeMemberRawSHA(api.leaf)}}
	v := nativeMemberOwnerVerifier{parent: parent, scope: base.verifier.scope, descriptor: base.verifier.descriptor, age: 30 * time.Second, contracts: contracts, materials: &nativeMemberInstallerBackendPKI{files: map[string][]byte{"api-ca": bytes.Clone(api.ca)}}}
	original := nativeMemberOwnerEnrollmentAuthOriginal{Schema: "native_placement_enrollment_auth_original_v1", Scope: v.scope, SystemSourceCommit: v.descriptor.SystemSourceCommit, StartedAt: r.start, CompletedAt: r.completed, Origin: api.server.URL, ServerName: api.name, Path: path, User: "node", CredentialSHA256: strings.Repeat("b", 64), HTTPStatus: 200, BodySHA256: nativeMemberRawSHA(r.body), VerifiedCertificateChainB64URL: append([]string{}, r.chain...), BodyReadEOF: true, BodyCloseOK: true}
	if e := v.auth(nativeMemberOwnerFiveJSON(t, original), path, original.CredentialSHA256, 200, false); e != nil || !parent.observedAt.Equal(r.completed) || !parent.until.Equal(r.start.Add(v.age)) {
		t.Fatal("valid enrollment chain failed the actual auth helper or renewed its original clock")
	}

	// Preserve every original field and repin the mutated leaf's exact SHA.
	// The scripted CI return proves chain handling only, not K3s node access.
	tampered := bytes.Clone(api.leaf)
	defer clear(tampered)
	tampered[len(tampered)-1] ^= 1
	if _, e := x509.ParseCertificate(tampered); e != nil {
		t.Fatal("CI enrollment signature mutation changed certificate framing")
	}
	original.VerifiedCertificateChainB64URL[0] = nativeMemberOwnerFiveB64(tampered)
	v.contracts.backends.Items[0].ServerCertificateSHA256 = nativeMemberRawSHA(tampered)
	if e := v.auth(nativeMemberOwnerFiveJSON(t, original), path, original.CredentialSHA256, 200, false); e == nil {
		t.Fatal("hash-repinned invalid signature passed the actual enrollment auth helper")
	}
}

// Extend the signed CI data with distinct pre-existing inputs. Files, process
// and CAS facts remain synthetic. The fixture's loopback TLS is actual; this
// does not execute A/B/C, read a host token, or qualify a whole installation.
func (f *nativeMemberOwnerFiveFixture) useExistingEnrollmentInputs() {
	refs := &f.inventory.Enrollment
	refs.ExistingInputs = &nativeMemberInstallerEnrollmentExistingInputs{Schema: nativeMemberEnrollmentExistingInputsSchema, ConfigurationBeforeSHA256: strings.Repeat("e", 64), AgentInputBefore: nativeMemberInstallerLocalFilePin{Path: "/etc/rancher/k3s/minimum-agent-password", SHA256: strings.Repeat("9", 64)}, ServerInputBefore: nativeMemberInstallerLocalFilePin{Path: "/etc/rancher/k3s/token", SHA256: strings.Repeat("d", 64)}}
	policy := refs.ExistingInputs
	identity := func(path string, inode uint64, sha, password, encoding, user string) nativeMemberOwnerEnrollmentInputFile {
		return nativeMemberOwnerEnrollmentInputFile{Path: path, ResolvedPath: path, Device: 1, Inode: inode, Links: 1, UID: 0, Mode: 0600, Size: 80, ModifiedSeconds: f.coverage.StartedAt.Add(-time.Hour).Unix(), ChangedSeconds: f.coverage.StartedAt.Add(-time.Hour).Unix(), SHA256: sha, CredentialSHA256: password, Encoding: encoding, ObservedUser: user}
	}
	oldAgent := identity(policy.AgentInputBefore.Path, 10, policy.AgentInputBefore.SHA256, strings.Repeat("c", 64), "password_v1", "unspecified")
	oldInput := identity(policy.ServerInputBefore.Path, 11, policy.ServerInputBefore.SHA256, strings.Repeat("d", 64), "k3s_secure_token_v1", "server")
	oldOutput := identity(refs.ServerTokenFile, 12, strings.Repeat("d", 64), strings.Repeat("d", 64), "k3s_secure_token_v1", "server")
	// Actual K3s startup rewrites the existing output inode. Model all four
	// changed write timestamps while retaining its exact bytes and identity.
	rewrittenOutput := oldOutput
	rewrittenOutput.ModifiedSeconds++
	rewrittenOutput.ModifiedNanoseconds = 123
	rewrittenOutput.ChangedSeconds++
	rewrittenOutput.ChangedNanoseconds = 456
	newOutput := identity(refs.ServerTokenFile, 12, strings.Repeat("f", 64), strings.Repeat("f", 64), "k3s_secure_token_v1", "server")
	newInput := identity(policy.ServerInputBefore.Path, 14, newOutput.SHA256, newOutput.CredentialSHA256, newOutput.Encoding, newOutput.ObservedUser)
	for _, step := range []string{"server_prepare", "server_rotate"} {
		set, id := f.steps[step], f.stepIDs[step]
		var action nativeMemberOwnerEnrollmentStepOriginal
		if nativeMemberOwnerDecode(set[id].raw, &action) != nil {
			f.t.Fatal("invalid baseline enrollment action")
		}
		for _, suffix := range []string{"before", "after"} {
			var process nativeMemberOwnerEnrollmentProcessOriginal
			f.mutate(set, id+"-process-"+suffix, &process, func() { process.TokenFile = policy.ServerInputBefore.Path })
			var coverage nativeMemberInstallerCoverageOriginal
			f.mutate(set, id+"-coverage-"+suffix, &coverage, func() {
				coverage.Effective.TokenFile = policy.ServerInputBefore.Path
				if step == "server_prepare" && suffix == "before" {
					coverage.Effective.AgentTokenFile = policy.AgentInputBefore.Path
				}
			})
		}
		proof := nativeMemberOwnerEnrollmentExistingInputsOriginal{Schema: nativeMemberEnrollmentExistingInputsKind, Scope: f.core.verifier.scope, SystemSourceCommit: f.descriptor.SystemSourceCommit, Step: step, HostMachineIDSHA256: f.inventory.HostMachineIDSHA256, StartedAt: action.StartedAt, CompletedAt: action.CompletedAt, InputPolicySHA256: nativeMemberEnrollmentInputsPolicySHA(*policy), ServerInputBefore: oldInput, ServerInputAfter: oldInput, ServerOutputBefore: oldOutput, ServerOutputAfter: oldOutput}
		proof.ServerOutputAfter = rewrittenOutput
		if step == "server_prepare" {
			before, after := oldAgent, oldAgent
			proof.LegacyAgentBefore, proof.LegacyAgentAfter = &before, &after
		} else {
			var command nativeMemberOwnerCommandOriginal
			if nativeMemberOwnerDecode(set[action.CommandOriginalID].raw, &command) != nil {
				f.t.Fatal("invalid baseline rotation command")
			}
			proof.ServerInputAfter, proof.ServerOutputAfter = newInput, newOutput
			proof.ServerOutputBefore = rewrittenOutput
			proof.ServerInputCASOriginalID = id + "-server-input-cas"
			cas := nativeMemberOwnerEnrollmentFileOriginal{Schema: "native_placement_enrollment_file_original_v1", Scope: proof.Scope, SystemSourceCommit: proof.SystemSourceCommit, StartedAt: command.CompletedAt, CompletedAt: command.CompletedAt, Path: policy.ServerInputBefore.Path, BeforeSHA256: oldInput.SHA256, AfterSHA256: newOutput.SHA256, UID: 0, Mode: 0600, WriteExposed: true, DirectorySynced: true}
			f.put(set, proof.ServerInputCASOriginalID, cas.Schema, cas)
		}
		f.put(set, id+"-existing-inputs", nativeMemberEnrollmentExistingInputsKind, nativeMemberEnrollmentInputsPrivateWire(proof))
	}
	f.coverage.Effective.TokenFile = policy.ServerInputBefore.Path
	var coverage nativeMemberInstallerCoverageOriginal
	f.mutate(f.leaves, "enrollment-current-coverage", &coverage, func() { coverage.Effective.TokenFile = policy.ServerInputBefore.Path })
	var server nativeMemberOwnerTokenReadOriginal
	if nativeMemberOwnerDecode(f.leaves["enrollment-current-token-server"].raw, &server) != nil {
		f.t.Fatal("invalid current fixed server output")
	}
	server.File.Path = policy.ServerInputBefore.Path
	f.put(f.leaves, "enrollment-current-token-server-input", server.Schema, server)
	f.note(server.StartedAt, server.CompletedAt)
}

func TestNativeMemberInstallerOwnerFiveExistingInputsBindPostRotationCAS(t *testing.T) {
	f := newNativeMemberOwnerFiveFixture(t)
	f.useExistingEnrollmentInputs()
	set, e := f.verify()
	defer set.close()
	if e != nil {
		t.Fatal("complete signed existing-input vectors refused", e, "diagnostic stage:", f.failureStage())
	}
	if !set.exhausted() || !set.observedAt.Equal(f.observed) || !set.until.Equal(f.until) {
		t.Fatal("new originals were unused or refreshed the original clocks")
	}
	// The production selector continues to interpret generated output as output;
	// only the effective K3s input pin changes under the protected opt-in.
	if nativeMemberInstallerCoveragePins(f.inventory).ServerTokenFile != f.inventory.Enrollment.ExistingInputs.ServerInputBefore.Path || f.inventory.Enrollment.ServerTokenFile != "/var/lib/rancher/k3s/server/token" {
		t.Fatal("configured input relabeled generated output")
	}
	for _, fault := range []string{"missing-A-proof", "A-wrong-configuration-CAS", "A-output-inode-changed", "input-server-role", "C-output-inode-changed", "C-input-inode-preserved", "legacy-extra-proof", "borrowed-node-password", "input-output-alias", "missing-C-CAS", "C-CAS-before-command", "C-stale-input", "C-unjoined-output", "C-before-identity-drift", "CAS-in-pre-command-list", "missing-current-input", "stale-current-input", "missing-effective-input", "input-min-all-bound", "cross-scope-proof"} {
		t.Run(fault, func(t *testing.T) {
			x := f.clone(t)
			aid, cid := x.stepIDs["server_prepare"], x.stepIDs["server_rotate"]
			proofChange := func(step string, change func(*nativeMemberOwnerEnrollmentExistingInputsOriginal)) {
				id := x.stepIDs[step] + "-existing-inputs"
				p, e := nativeMemberDecodeEnrollmentInputs(x.steps[step][id].raw)
				if e != nil {
					t.Fatal("invalid signed existing-input baseline")
				}
				change(&p)
				x.put(x.steps[step], id, nativeMemberEnrollmentExistingInputsKind, nativeMemberEnrollmentInputsPrivateWire(p))
			}
			switch fault {
			case "missing-A-proof":
				delete(x.steps["server_prepare"], aid+"-existing-inputs")
			case "A-wrong-configuration-CAS":
				var cas nativeMemberOwnerEnrollmentFileOriginal
				x.mutate(x.steps["server_prepare"], aid+"-config-cas", &cas, func() { cas.BeforeSHA256 = strings.Repeat("0", 64) })
			case "A-output-inode-changed":
				proofChange("server_prepare", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) { p.ServerOutputAfter.Inode = 99 })
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) { p.ServerOutputBefore.Inode = 99 })
			case "input-server-role":
				proofChange("server_prepare", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.ServerInputBefore.ObservedUser = "node"
					p.ServerInputAfter = p.ServerInputBefore
				})
			case "C-output-inode-changed":
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) { p.ServerOutputAfter.Inode = 99 })
			case "C-input-inode-preserved":
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.ServerInputAfter.Device = p.ServerInputBefore.Device
					p.ServerInputAfter.Inode = p.ServerInputBefore.Inode
				})
			case "legacy-extra-proof":
				x.inventory.Enrollment.ExistingInputs = nil
			case "borrowed-node-password":
				proofChange("server_prepare", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.LegacyAgentBefore.CredentialSHA256 = strings.Repeat("b", 64)
					p.LegacyAgentAfter.CredentialSHA256 = p.LegacyAgentBefore.CredentialSHA256
				})
			case "input-output-alias":
				proofChange("server_prepare", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.ServerInputBefore.Inode = p.ServerOutputBefore.Inode
					p.ServerInputAfter = p.ServerInputBefore
				})
			case "missing-C-CAS":
				delete(x.steps["server_rotate"], cid+"-server-input-cas")
			case "C-CAS-before-command":
				var action nativeMemberOwnerEnrollmentStepOriginal
				var command nativeMemberOwnerCommandOriginal
				if nativeMemberOwnerDecode(x.steps["server_rotate"][cid].raw, &action) != nil || nativeMemberOwnerDecode(x.steps["server_rotate"][action.CommandOriginalID].raw, &command) != nil {
					t.Fatal("invalid rotation action/command baseline")
				}
				var cas nativeMemberOwnerEnrollmentFileOriginal
				x.mutate(x.steps["server_rotate"], cid+"-server-input-cas", &cas, func() { cas.StartedAt = command.StartedAt.Add(-time.Nanosecond); cas.CompletedAt = cas.StartedAt })
			case "C-stale-input":
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.ServerInputAfter.SHA256 = p.ServerInputBefore.SHA256
					p.ServerInputAfter.CredentialSHA256 = p.ServerInputBefore.CredentialSHA256
				})
			case "C-unjoined-output":
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.ServerOutputAfter.SHA256 = strings.Repeat("a", 64)
					p.ServerInputAfter.SHA256 = p.ServerOutputAfter.SHA256
				})
				var cas nativeMemberOwnerEnrollmentFileOriginal
				x.mutate(x.steps["server_rotate"], cid+"-server-input-cas", &cas, func() { cas.AfterSHA256 = strings.Repeat("a", 64) })
			case "C-before-identity-drift":
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) { p.ServerInputBefore.Inode++ })
			case "CAS-in-pre-command-list":
				var action nativeMemberOwnerEnrollmentStepOriginal
				x.mutate(x.steps["server_rotate"], cid, &action, func() { action.FileCASOriginalIDs = append(action.FileCASOriginalIDs, cid+"-server-input-cas") })
			case "missing-current-input":
				delete(x.leaves, "enrollment-current-token-server-input")
			case "stale-current-input":
				var input nativeMemberOwnerTokenReadOriginal
				x.mutate(x.leaves, "enrollment-current-token-server-input", &input, func() { input.File.SHA256 = strings.Repeat("d", 64); input.File.CredentialSHA256 = input.File.SHA256 })
			case "missing-effective-input":
				var coverage nativeMemberInstallerCoverageOriginal
				x.mutate(x.leaves, "enrollment-current-coverage", &coverage, func() { coverage.Effective.TokenFile = "" })
				x.coverage.Effective.TokenFile = ""
			case "input-min-all-bound":
				var input nativeMemberOwnerTokenReadOriginal
				x.mutate(x.leaves, "enrollment-current-token-server-input", &input, func() { input.StartedAt = x.until.Add(-30*time.Second - time.Nanosecond) })
			case "cross-scope-proof":
				proofChange("server_rotate", func(p *nativeMemberOwnerEnrollmentExistingInputsOriginal) {
					p.SystemSourceCommit = strings.Repeat("0", 40)
				})
			}
			// verify signs every changed nested receipt and the complete outer index;
			// stale signatures are never the reason for these expected refusals.
			out, err := x.verify()
			defer out.close()
			if err == nil {
				t.Fatal("coherently signed existing-input fault accepted")
			}
		})
	}
}
