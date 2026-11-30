package repository

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Independent Core interpretation of the private owner closure. This file
// never constructs a verified fence, opens a System path, or performs WAN I/O.
// Authenticated framing, signatures and counters alone confer no authority.
const nativeMemberOwnerDomain = "native-placement-owner-closure-v1\x00"
const nativeMemberOwnerProjectContract = "https://docs.hetzner.com/cloud/api/getting-started/using-api/\nCL-09EB0\nEach API token is bound to the project it was created in and cannot be used for other projects.\n"

type nativeMemberOwnerExpectedCredentials struct {
	Schema       string `json:"schema"`
	CohortID     string `json:"cohort_id"`
	CoreExecutor struct {
		ExecutablePath      string `json:"executable_path"`
		ExecutableSHA256    string `json:"executable_sha256"`
		HostMachineIDSHA256 string `json:"host_machine_id_sha256"`
	} `json:"core_executor"`
	NativeProviderQualification nativeMemberInstallerLocalFilePin             `json:"native_provider_qualification"`
	Consumers                   []nativeMemberOwnerCredentialConsumerOriginal `json:"consumers"`
}

type nativeMemberOwnerProviderRef struct {
	CredentialRef    string   `json:"credential_ref"`
	CredentialSHA256 string   `json:"credential_sha256"`
	TokenFile        string   `json:"token_file"`
	ConsumerIDs      []string `json:"consumer_ids"`
}
type nativeMemberOwnerQuiescenceConfig struct {
	LegacyControllerID        string                             `json:"legacy_controller_id"`
	DeploymentResourceVersion string                             `json:"deployment_resource_version"`
	ReplicaSetUIDs            []string                           `json:"replica_set_uids"`
	PodSelector               map[string]string                  `json:"pod_selector"`
	OwnerCredential           nativeMemberInstallerAPICredential `json:"owner_credential"`
}
type nativeMemberOwnerProfile struct {
	Schema            string                            `json:"schema"`
	SigningKeyFile    string                            `json:"signing_key_file"`
	CoreConfiguration nativeMemberInstallerLocalFilePin `json:"core_configuration"`
	NativeProvider    nativeMemberOwnerProviderRef      `json:"native_provider"`
	LegacyProviders   []nativeMemberOwnerProviderRef    `json:"legacy_providers"`
	Quiescence        nativeMemberOwnerQuiescenceConfig `json:"quiescence"`
}

func (nativeMemberOwnerProviderRef) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerProviderRef) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerQuiescenceConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerQuiescenceConfig) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerProfile) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

type nativeMemberOwnerVerifier struct {
	parent            *nativeMemberInstallerOriginalSet
	raw               map[string][]byte
	manifest          map[string]nativeMemberCustodyManifestItem
	used              map[string]bool
	scope             nativeMemberInstallerOwnerScope
	contracts         nativeMemberInstallerContracts
	inventory         nativeMemberInstallerSingletonInventory
	descriptor        nativeMemberInstallerDescriptor
	materials         *nativeMemberInstallerBackendPKI
	host              nativeMemberInstallerHostOriginal
	hostSHA           string
	coverage          nativeMemberInstallerCoverageOriginal
	expected          nativeMemberOwnerExpectedCredentials
	profile           nativeMemberOwnerProfile
	webPKI            *x509.CertPool
	age               time.Duration
	observedAt, until time.Time
}

func (nativeMemberOwnerVerifier) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerVerifier) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerExpectedCredentials) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerExpectedCredentials) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

// This decoder handles raw native SQL/API bodies explicitly, without
// re-marshaling a redacting nested DTO or treating RawMessage as []uint8.
// Exact field spelling, required/non-null leaves and UTC dates remain closed.
func nativeMemberOwnerDecode(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > nativeMemberCustodyMaxOriginalBytes || out == nil {
		return errNativeMember
	}
	if capacity.DecodeNativeProbeResourceJSON(raw, out) != nil {
		return errNativeMember
	}
	var shape func([]byte, reflect.Type) error
	shape = func(raw []byte, t reflect.Type) error {
		raw = bytes.TrimSpace(raw)
		if t == reflect.TypeOf(json.RawMessage{}) {
			if len(raw) == 0 || !json.Valid(raw) {
				return errNativeMember
			}
			return nil
		}
		if bytes.Equal(raw, []byte("null")) {
			return errNativeMember
		}
		if t == reflect.TypeOf(time.Time{}) {
			var text string
			if json.Unmarshal(raw, &text) != nil {
				return errNativeMember
			}
			v, e := time.Parse(time.RFC3339Nano, text)
			if e != nil || v.UTC().Format(time.RFC3339Nano) != text {
				return errNativeMember
			}
			return nil
		}
		if t.Kind() == reflect.Struct {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				return errNativeMember
			}
			expected := map[string]bool{}
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				tag := strings.Split(f.Tag.Get("json"), ",")
				if tag[0] == "-" {
					continue
				}
				name := tag[0]
				if name == "" {
					return errNativeMember
				}
				expected[name] = true
				v, ok := fields[name]
				optional := len(tag) > 1 && tag[1] == "omitempty"
				if !ok {
					if optional {
						continue
					}
					return errNativeMember
				}
				if shape(v, f.Type) != nil {
					return errNativeMember
				}
			}
			for key := range fields {
				if !expected[key] {
					return errNativeMember
				}
			}
		} else if t.Kind() == reflect.Slice {
			var values []json.RawMessage
			if json.Unmarshal(raw, &values) != nil || values == nil {
				return errNativeMember
			}
			for _, v := range values {
				if shape(v, t.Elem()) != nil {
					return errNativeMember
				}
			}
		}
		return nil
	}
	t := reflect.TypeOf(out)
	if t.Kind() != reflect.Pointer || reflect.ValueOf(out).IsNil() || shape(raw, t.Elem()) != nil {
		return errNativeMember
	}
	return nil
}

func (v *nativeMemberOwnerVerifier) get(id, kind string) ([]byte, error) {
	if v == nil || v.raw[id] == nil || v.manifest[id].Kind != kind {
		return nil, errNativeMember
	}
	if v.used == nil {
		v.used = map[string]bool{}
	}
	v.used[id] = true
	return v.raw[id], nil
}

func (v *nativeMemberOwnerVerifier) exhausted() bool {
	if v == nil || len(v.used) != len(v.raw) {
		return false
	}
	for id := range v.raw {
		if !v.used[id] {
			return false
		}
	}
	return true
}
func (v *nativeMemberOwnerVerifier) clock(start, completed time.Time, historical bool) (time.Time, error) {
	if !nativeMemberRevisionUTC(start) || !nativeMemberRevisionUTC(completed) || completed.Before(start) || completed.After(v.parent.now) {
		return time.Time{}, errNativeMember
	}
	if historical {
		return time.Time{}, nil
	}
	end := start.Add(v.age)
	if !end.After(v.parent.now) || v.parent.includeClock(completed, end) != nil {
		return time.Time{}, errNativeMember
	}
	if completed.After(v.observedAt) {
		v.observedAt = completed
	}
	if v.until.IsZero() || end.Before(v.until) {
		v.until = end
	}
	return end, nil
}

func nativeMemberInstallerVerifyOwner(set *nativeMemberInstallerOriginalSet, contracts nativeMemberInstallerContracts, inventory nativeMemberInstallerSingletonInventory, context model.CapacityNativeWorkerAllocatorFenceContext, descriptor nativeMemberInstallerDescriptor, materials *nativeMemberInstallerBackendPKI, host nativeMemberInstallerHostOriginal, hostSHA string, coverage nativeMemberInstallerCoverageOriginal) error {
	roots, e := x509.SystemCertPool()
	if e != nil {
		return errNativeMember
	}
	return nativeMemberInstallerVerifyOwnerWithRoots(set, contracts, inventory, context, descriptor, materials, host, hostSHA, coverage, roots)
}

// Go-only verification seam for explicit synthetic same-package fixtures.
// Production calls it solely with Core's actual WebPKI roots above. It cannot
// mint a fence, construct a factory, select an endpoint or send a request.
func nativeMemberInstallerVerifyOwnerWithRoots(set *nativeMemberInstallerOriginalSet, contracts nativeMemberInstallerContracts, inventory nativeMemberInstallerSingletonInventory, context model.CapacityNativeWorkerAllocatorFenceContext, descriptor nativeMemberInstallerDescriptor, materials *nativeMemberInstallerBackendPKI, host nativeMemberInstallerHostOriginal, hostSHA string, coverage nativeMemberInstallerCoverageOriginal, roots *x509.CertPool) error {
	if set == nil || roots == nil || materials == nil || materials.files == nil || len(contracts.backends.Items) != 1 || !nativeMemberCustodySHA(hostSHA) || !nativeMemberRevisionUTC(set.now) {
		return errNativeMember
	}
	header, e := set.take("owner-closure", "native_placement_owner_closure_index_v1", "installer-local")
	if e != nil {
		return e
	}
	var envelope struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
	}
	if nativeMemberOwnerDecode(header, &envelope) != nil {
		return errNativeMember
	}
	type indexWire nativeMemberInstallerOwnerClosureIndex
	var index indexWire
	if nativeMemberOwnerDecode(envelope.Index, &index) != nil || index.Schema != "native_placement_owner_closure_v1" || index.SystemSourceCommit != descriptor.SystemSourceCommit || index.Sequence < 1 || len(index.Originals) < 5 || len(index.Originals) > 128 || !nativeMemberCustodySHA(index.PreviousSnapshotSHA256) {
		return errNativeMember
	}
	pub, e := nativeMemberInstallerBase64(contracts.legacy.OwnerJournalPublicKey, ed25519.PublicKeySize)
	sig, se := nativeMemberInstallerBase64(envelope.Signature, ed25519.SignatureSize)
	if e != nil || se != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), append([]byte(nativeMemberOwnerDomain), envelope.Index...), sig) {
		return errNativeMember
	}
	v := &nativeMemberOwnerVerifier{parent: set, raw: map[string][]byte{}, manifest: map[string]nativeMemberCustodyManifestItem{}, scope: index.Scope, contracts: contracts, inventory: inventory, descriptor: descriptor, materials: materials, host: host, hostSHA: hostSHA, coverage: coverage, webPKI: roots, age: time.Duration(descriptor.MaxOriginalAgeSeconds) * time.Second}
	expectedRaw, e := set.take("expected-credential-inventory", "native_placement_credential_consumers_v1", "installer-local")
	if e != nil || nativeMemberRawSHA(expectedRaw) != contracts.legacy.CredentialInventorySHA256 || nativeMemberOwnerDecode(expectedRaw, &v.expected) != nil || v.expected.Schema != "native_placement_credential_consumers_v1" || len(v.expected.Consumers) < 2 || len(v.expected.Consumers) > 64 {
		return errNativeMember
	}
	profileRaw, e := set.take("owner-refresh-profile", "native_placement_owner_current_reads_v1", "installer-local")
	if e != nil || nativeMemberRawSHA(profileRaw) != inventory.Enrollment.OwnerRefresh.SHA256 || nativeMemberOwnerDecode(profileRaw, &v.profile) != nil || v.profile.Schema != "native_placement_owner_current_reads_v1" || !nativeMemberInstallerPath(v.profile.SigningKeyFile) || !nativeMemberInstallerPath(v.profile.CoreConfiguration.Path) || !nativeMemberCustodySHA(v.profile.CoreConfiguration.SHA256) || len(v.profile.NativeProvider.ConsumerIDs) != 1 || len(v.profile.LegacyProviders) < 1 || len(v.profile.LegacyProviders) > 16 || contracts.legacy.OwnerJournalPublicKey == descriptor.CustodyPublicKey {
		return errNativeMember
	}
	wantScope := nativeMemberInstallerOwnerScope{DescriptorSHA256: descriptor.sha256, RealmUID: context.RealmUID, PoolUID: context.PoolUID, Owner: context.Owner, Epoch: context.Epoch, CohortID: v.expected.CohortID, PolicyID: context.PolicyID, PolicyChecksum: context.PolicyChecksum, CoreSourceCommit: context.CoreSourceCommit}
	if v.scope != wantScope || context.CoreSourceCommit != descriptor.CoreSourceCommit || context.RealmUID != descriptor.RealmUID || context.PoolUID != descriptor.PoolUID || context.Owner != descriptor.Owner || context.Epoch != descriptor.Epoch || !nativeMemberInstallerID(v.scope.CohortID) || v.age <= 0 || v.age > nativeMemberCustodyMaxAge {
		return errNativeMember
	}
	previous := ""
	total := int64(0)
	for _, m := range index.Originals {
		if !nativeMemberCustodyASCII(m.ID) || m.ID <= previous || !nativeMemberCustodyASCII(m.Kind) || !nativeMemberCustodyASCII(m.BackendID) || !nativeMemberCustodySHA(m.SHA256) || m.Bytes < 1 || m.Bytes > nativeMemberCustodyMaxOriginalBytes {
			return errNativeMember
		}
		raw, e := set.take("owner/"+m.ID, m.Kind, m.BackendID)
		if e != nil || int64(len(raw)) != m.Bytes || nativeMemberRawSHA(raw) != m.SHA256 {
			return errNativeMember
		}
		v.raw[m.ID], v.manifest[m.ID] = raw, m
		total += m.Bytes
		if total > nativeMemberCustodyMaxTotalBytes {
			return errNativeMember
		}
		previous = m.ID
	}
	for id := range set.values {
		if strings.HasPrefix(id, "owner/") {
			if v.raw[strings.TrimPrefix(id, "owner/")] == nil {
				return errNativeMember
			}
		}
	}
	if !nativeMemberRevisionUTC(index.ObservedAt) || index.ObservedAt.After(set.now) || !index.ObservedAt.Add(v.age).After(set.now) || !nativeMemberRevisionUTC(index.ValidUntil) || !index.ValidUntil.After(set.now) || index.ValidUntil.After(index.ObservedAt.Add(v.age)) {
		return errNativeMember
	}
	if e = v.core("core-barrier", false, false); e != nil {
		return e
	}
	var credentials nativeMemberOwnerCredentialInventoryOriginal
	if raw, e := v.get("credential-inventory", "native_placement_credential_inventory_original_v1"); e != nil || nativeMemberOwnerDecode(raw, &credentials) != nil {
		return errNativeMember
	}
	if e = v.credentials(credentials); e != nil {
		return e
	}
	if e = v.provider("provider-isolation", credentials, false); e != nil {
		return e
	}
	if e = v.enrollment("enrollment-barrier"); e != nil {
		return e
	}
	if e = v.quiescence("legacy-quiescence"); e != nil {
		return e
	}
	if !v.exhausted() || !v.observedAt.Equal(index.ObservedAt) || v.until.Before(index.ValidUntil) {
		return errNativeMember
	}
	return set.includeClock(index.ObservedAt, index.ValidUntil)
}

func (v *nativeMemberOwnerVerifier) certificates(chain []string, name string, historical bool, at time.Time) (time.Time, error) {
	if len(chain) < 1 || len(chain) > 8 {
		return time.Time{}, errNativeMember
	}
	roots := v.webPKI
	if roots == nil {
		return time.Time{}, errNativeMember
	}
	intermediates := x509.NewCertPool()
	var leaf *x509.Certificate
	var end time.Time
	for i, encoded := range chain {
		der, e := nativeMemberInstallerBase64(encoded, 16<<10)
		if e != nil {
			return time.Time{}, errNativeMember
		}
		defer clear(der)
		cert, e := x509.ParseCertificate(der)
		if e != nil || at.Before(cert.NotBefore) || !cert.NotAfter.After(at) {
			return time.Time{}, errNativeMember
		}
		if i == 0 {
			if cert.IsCA {
				return time.Time{}, errNativeMember
			}
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		if end.IsZero() || cert.NotAfter.Before(end) {
			end = cert.NotAfter
		}
	}
	verified, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: name, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if e != nil || len(verified) == 0 {
		return time.Time{}, errNativeMember
	}
	for _, cert := range verified[0] {
		if cert.NotAfter.Before(end) {
			end = cert.NotAfter
		}
	}
	if !historical {
		if v.until.IsZero() || end.Before(v.until) {
			v.until = end
		}
		if v.parent.includeClock(v.observedAt, end) != nil {
			return time.Time{}, errNativeMember
		}
	}
	return end, nil
}

func (v *nativeMemberOwnerVerifier) providerHTTP(id, ref, digest, method, path string, status int, historical bool) (nativeMemberOwnerProviderHTTPOriginal, []byte, error) {
	var zero nativeMemberOwnerProviderHTTPOriginal
	raw, e := v.get(id, "native_placement_provider_http_original_v1")
	var o nativeMemberOwnerProviderHTTPOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &o) != nil || o.Schema != "native_placement_provider_http_original_v1" || o.Scope != v.scope || o.SystemSourceCommit != v.descriptor.SystemSourceCommit || o.CredentialRef != ref || o.CredentialSHA256 != digest || o.Origin != "https://api.hetzner.cloud" || o.ServerName != "api.hetzner.cloud" || o.Method != method || o.Path != path || o.HTTPStatus != status || !o.BodyReadEOF || !o.BodyCloseOK || o.ContextFailed || o.TransportErrorClass != "" || len(o.RequestIDValues) > 1 {
		return zero, nil, errNativeMember
	}
	if len(o.RequestIDValues) == 1 && !nativeMemberCustodyASCII(o.RequestIDValues[0]) {
		return zero, nil, errNativeMember
	}
	if _, e = v.clock(o.StartedAt, o.CompletedAt, historical); e != nil {
		return zero, nil, e
	}
	at := v.parent.now
	if historical {
		at = o.CompletedAt
	}
	if _, e = v.certificates(o.VerifiedCertificateChainB64URL, "api.hetzner.cloud", historical, at); e != nil {
		return zero, nil, e
	}
	request, e := nativeMemberInstallerBase64(o.RequestB64URL, 4096)
	if e != nil {
		return zero, nil, e
	}
	valid := method != "GET" || len(request) == 0
	clear(request)
	if !valid {
		return zero, nil, errNativeMember
	}
	body, e := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
	if e != nil {
		return zero, nil, e
	}
	return o, body, nil
}

func (v *nativeMemberOwnerVerifier) provider(id string, inventory nativeMemberOwnerCredentialInventoryOriginal, historical bool) error {
	raw, e := v.get(id, "native_placement_provider_isolation_original_v1")
	var p nativeMemberOwnerProviderIsolationOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &p) != nil || p.Schema != "native_placement_provider_isolation_original_v1" || p.Scope != v.scope || p.Provider != "hcloud" || p.GlobalLegacyHistory != "UNKNOWN" || p.APIScopeContractSHA256 != nativeMemberRawSHA([]byte(nativeMemberOwnerProjectContract)) || p.MarkerID < 1 || p.MarkerName == "" || p.MarkerFingerprint == "" || p.MarkerPublicKey == "" || len(p.LegacyTokens) < 1 || len(p.LegacyTokens) > 16 {
		return errNativeMember
	}
	if _, e = v.clock(p.StartedAt, p.CompletedAt, historical); e != nil {
		return e
	}
	consumers := map[string]nativeMemberOwnerCredentialConsumerOriginal{}
	for _, c := range inventory.Consumers {
		if consumers[c.ID].ID != "" {
			return errNativeMember
		}
		consumers[c.ID] = c
	}
	native := consumers[p.NativeConsumerID]
	if native.Role != "native_provider_mutator" {
		return errNativeMember
	}
	target := "/v1/ssh_keys/" + strconv.FormatInt(p.MarkerID, 10)
	marker := func(raw []byte) bool {
		var body struct {
			SSHKey struct {
				ID          int64  `json:"id"`
				Name        string `json:"name"`
				Fingerprint string `json:"fingerprint"`
				PublicKey   string `json:"public_key"`
			} `json:"ssh_key"`
		}
		return nativeMemberInstallerAPIJSON(raw, &body, false) == nil && body.SSHKey.ID == p.MarkerID && body.SSHKey.Name == p.MarkerName && body.SSHKey.Fingerprint == p.MarkerFingerprint && body.SSHKey.PublicKey == p.MarkerPublicKey
	}
	created, body, e := v.providerHTTP(p.MarkerCreateOriginalID, native.CredentialRef, native.CredentialSHA256, "POST", "/v1/ssh_keys", 201, true)
	valid := e == nil && marker(body)
	clear(body)
	request, e := nativeMemberInstallerBase64(created.RequestB64URL, 4096)
	var input struct {
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
	}
	valid = valid && e == nil && nativeMemberOwnerDecode(request, &input) == nil && input.Name == p.MarkerName && input.PublicKey == p.MarkerPublicKey && !created.CompletedAt.After(p.StartedAt)
	clear(request)
	if !valid {
		return errNativeMember
	}
	before, body, e := v.providerHTTP(p.NativeBeforeOriginalID, native.CredentialRef, native.CredentialSHA256, "GET", target, 200, historical)
	valid = e == nil && marker(body)
	clear(body)
	if !valid || before.StartedAt.Before(p.StartedAt) {
		return errNativeMember
	}
	last := before.CompletedAt
	covered := map[string]bool{native.ID: true}
	refs := map[string]bool{}
	for _, token := range p.LegacyTokens {
		if refs[token.CredentialRef] || token.CredentialRef == native.CredentialRef || token.CredentialSHA256 == native.CredentialSHA256 || !nativeMemberCustodySHA(token.CredentialSHA256) || !nativeMemberInstallerOrdered(token.ConsumerIDs, false) {
			return errNativeMember
		}
		refs[token.CredentialRef] = true
		for _, id := range token.ConsumerIDs {
			c := consumers[id]
			if covered[id] || c.Role != "legacy_provider_mutator" || c.CredentialRef != token.CredentialRef || c.CredentialSHA256 != token.CredentialSHA256 {
				return errNativeMember
			}
			covered[id] = true
		}
		control, body, e := v.providerHTTP(token.AuthenticationControlOriginalID, token.CredentialRef, token.CredentialSHA256, "GET", "/v1/servers?per_page=1", 200, historical)
		var servers struct {
			Servers []json.RawMessage `json:"servers"`
		}
		valid = e == nil && nativeMemberInstallerAPIJSON(body, &servers, false) == nil && servers.Servers != nil && len(servers.Servers) <= 1 && !control.StartedAt.Before(last)
		clear(body)
		if !valid {
			return errNativeMember
		}
		missing, body, e := v.providerHTTP(token.MarkerReadOriginalID, token.CredentialRef, token.CredentialSHA256, "GET", target, 404, historical)
		var absent struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		valid = e == nil && nativeMemberInstallerAPIJSON(body, &absent, false) == nil && absent.Error.Code == "not_found" && !missing.StartedAt.Before(control.CompletedAt)
		clear(body)
		if !valid {
			return errNativeMember
		}
		last = missing.CompletedAt
	}
	for _, c := range inventory.Consumers {
		if c.Role == "legacy_provider_mutator" && !covered[c.ID] {
			return errNativeMember
		}
	}
	after, body, e := v.providerHTTP(p.NativeAfterOriginalID, native.CredentialRef, native.CredentialSHA256, "GET", target, 200, historical)
	valid = e == nil && marker(body) && !after.StartedAt.Before(last) && !after.CompletedAt.After(p.CompletedAt)
	clear(body)
	if !valid {
		return errNativeMember
	}
	return nil
}

func (v *nativeMemberOwnerVerifier) core(id string, close, historical bool) error {
	raw, e := v.get(id, "native_placement_core_barrier_original_v1")
	var o nativeMemberInstallationBarrierOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &o) != nil || o.Schema != "native_placement_core_barrier_original_v1" || !nativeMemberInstallationCommandID(o.CommandID) || o.CommandTransportOriginalID != o.CommandID || o.Scope != v.scope || o.TransactionIsolation != "read committed" || o.DatabaseSystemIdentifier == "" || o.DatabaseName == "" || o.SnapshotAt.Before(o.StartedAt) || o.SnapshotAt.After(o.CompletedAt) {
		return errNativeMember
	}
	op, verb := "core_policy_read", "read"
	if close {
		op, verb = "core_policy_close", "close"
	}
	if o.Operation != op {
		return errNativeMember
	}
	if _, e = v.clock(o.StartedAt, o.CompletedAt, historical); e != nil {
		return e
	}
	commandRaw, e := v.get(o.CommandTransportOriginalID, "native_placement_owner_command_original_v1")
	var command nativeMemberOwnerCommandOriginal
	pin := v.expected.CoreExecutor
	if e != nil || nativeMemberOwnerDecode(commandRaw, &command) != nil || command.Schema != "native_placement_owner_command_original_v1" || command.Scope != v.scope || command.SystemSourceCommit != v.descriptor.SystemSourceCommit || command.CommandSourceCommit != v.scope.CoreSourceCommit || command.Operation != op || command.CommandID != o.CommandID || command.ExecutablePath != pin.ExecutablePath || command.ExecutableSHA256 != pin.ExecutableSHA256 || command.HostMachineIDSHA256 != pin.HostMachineIDSHA256 || command.UID != 0 || command.PID <= 1 || command.StartTicks == 0 || !nativeMemberRevisionUUID(command.BootID) || command.ExitCode != 0 || !command.StdoutReadEOF || !command.StderrReadEOF || !command.PipesCloseOK || !command.WaitReturned || command.ContextFailed || command.TransportErrorClass != "" || command.StartedAt.After(o.StartedAt) || command.CompletedAt.Before(o.CompletedAt) {
		return errNativeMember
	}
	if _, e = v.clock(command.StartedAt, command.CompletedAt, historical); e != nil {
		return e
	}
	if len(command.PublicArgv) != 6 || !reflect.DeepEqual(command.PublicArgv[:5], []string{pin.ExecutablePath, "native-placement", "installation", verb, "--config"}) || command.PublicArgv[5] != v.profile.CoreConfiguration.Path {
		return errNativeMember
	}
	stdout, e := nativeMemberInstallerBase64(command.StdoutB64URL, nativeMemberInstallationMaxOutput)
	same := e == nil && len(raw)+1 <= nativeMemberInstallationMaxOutput && len(stdout) == len(raw)+1 && stdout[len(raw)] == '\n' && bytes.Equal(stdout[:len(raw)], raw)
	clear(stdout)
	if !same {
		return errNativeMember
	}
	policy, p, e := nativeMemberInstallationPolicy(o.PolicyAfter)
	if e != nil || policy.ID.String() != v.scope.PolicyID || policy.Checksum != v.scope.PolicyChecksum || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.SourceCommit != v.scope.CoreSourceCommit || p.NativeWorkerPoolBinding == nil || p.NativeWorkerPoolBinding.RealmUID != v.scope.RealmUID || p.NativeWorkerPoolBinding.PoolUID != v.scope.PoolUID || p.NativeWorkerPoolBinding.ExpectedPoolEpoch != v.scope.Epoch || p.Owner != v.scope.Owner {
		return errNativeMember
	}
	if close {
		before, bp, e := nativeMemberInstallationPolicy(o.PolicyBefore)
		if e != nil || policy.Metadata.Active || before.ID != policy.ID || before.Checksum != policy.Checksum || !reflect.DeepEqual(bp, p) {
			return errNativeMember
		}
	}
	counts := map[string]int64{"policy-lock": 1, "attempts": int64(len(o.AttemptRows)), "commands": int64(len(o.CommandRows)), "dispatches": int64(len(o.DispatchRows)), "events": int64(len(o.EventRows)), "originals": int64(len(o.OriginalReturnRows)), "intents": int64(len(o.IntentRows)), "phase-permits": int64(len(o.PhasePermitRows)), "phase-permit-events": int64(len(o.PhasePermitEventRows)), "member-history": 1}
	if len(o.Statements) != len(nativeMemberInstallationSnapshotSQL)+1 {
		return errNativeMember
	}
	for i, stmt := range o.Statements {
		sql, id := "", ""
		if i < len(nativeMemberInstallationSnapshotSQL) {
			sql, id = nativeMemberInstallationSnapshotSQL[i].SQL, nativeMemberInstallationSnapshotSQL[i].ID
		} else {
			sql, id = nativeMemberInstallationMemberHistorySQL, "member-history"
		}
		if stmt.ID != id || stmt.SQLSHA256 != nativeMemberRawSHA([]byte(sql)) || !reflect.DeepEqual(stmt.Arguments, []string{v.scope.PolicyID}) || stmt.RowsAffected != counts[id] {
			return errNativeMember
		}
	}
	if !nativeMemberInstallationHistoryValid(o.MemberHistory) {
		return errNativeMember
	}
	if historical && close {
		return nil
	}
	if historical && command.CompletedAt.Sub(command.StartedAt) > v.age {
		return errNativeMember
	}
	for _, lane := range []nativeMemberInstallationHistoryCounts{o.MemberHistory.Plans, o.MemberHistory.Permits, o.MemberHistory.Reads, o.MemberHistory.Events} {
		if lane.UnsafeHistoricalRows != 0 || lane.MalformedRows != 0 || !policy.Metadata.Active && lane.UnsafeCurrentRows != 0 {
			return errNativeMember
		}
	}
	return nativeMemberOwnerClassifyNativeHistory(o, policy, p)
}

func nativeMemberOwnerClassifyNativeHistory(o nativeMemberInstallationBarrierOriginal, policy model.Manifest, p model.CapacityPolicySpec) error {
	var row struct {
		ID          string                            `json:"id"`
		PolicyID    string                            `json:"policy_id"`
		Namespace   string                            `json:"namespace"`
		Environment string                            `json:"environment"`
		Domain      string                            `json:"domain"`
		Dimension   string                            `json:"dimension"`
		Generation  int64                             `json:"generation"`
		Fence       int64                             `json:"fencing_token"`
		State       string                            `json:"state"`
		Revision    int64                             `json:"revision"`
		Attempt     model.CapacityNativeWorkerAttempt `json:"attempt"`
	}
	attempts := map[string]model.CapacityNativeWorkerAttempt{}
	current := map[string]bool{}
	for _, raw := range o.AttemptRows {
		// SQL rows include native storage fields beyond the selected identity.
		if nativeMemberInstallerAPIJSON(raw, &row, false) != nil {
			return errNativeMember
		}
		a := row.Attempt
		if !nativeMemberRevisionUUID(row.ID) || !nativeMemberCurrentSource(a.SourceCommit) || !nativeMemberCustodySHA(a.PolicyChecksum) || row.ID != a.ID.String() || row.PolicyID != a.PolicyID.String() || a.PolicyID != policy.ID || row.Namespace != a.Namespace || row.Environment != a.Environment || row.Domain != a.Domain || row.Dimension != a.Dimension || row.Generation != a.Generation || row.Fence != a.FencingToken || row.State != a.State || row.Revision != a.Revision || a.Generation < 1 || a.FencingToken < 1 || a.Revision < 1 || attempts[row.ID].ID.String() != "00000000-0000-0000-0000-000000000000" {
			return errNativeMember
		}
		switch a.State {
		case "reserved", "send_started", "acknowledged", "unknown", "registered", "admitted", "draining", "aborting", "absent":
		default:
			return errNativeMember
		}
		managed := policy.Metadata.Active && a.SourceCommit == o.Scope.CoreSourceCommit && a.PolicyChecksum == policy.Checksum && a.Namespace == policy.Metadata.Namespace && a.Environment == p.Environment && a.Domain == p.Domain && a.Dimension == p.Dimension && a.PoolUID == o.Scope.PoolUID && a.PoolEpoch == o.Scope.Epoch && a.Registry == p.NativeWorkerPoolBinding.RegistryRef
		if managed {
			matches := 0
			for _, profile := range p.NativeWorkerLifecycleBinding.Profiles {
				if a.Profile == profile.Profile && capacity.NativeWorkerSameExecution(a.Execution, profile) {
					matches++
				}
			}
			if matches != 1 {
				return errNativeMember
			}
		} else if a.State != "absent" {
			return errNativeMember
		}
		attempts[row.ID], current[row.ID] = a, managed
	}
	commands := map[string]bool{}
	for _, raw := range o.CommandRows {
		var row struct {
			AttemptID string                     `json:"attempt_id"`
			Record    nativeWorkerCommandContext `json:"record"`
		}
		if nativeMemberInstallerAPIJSON(raw, &row, false) != nil {
			return errNativeMember
		}
		a, ok := attempts[row.AttemptID]
		r := row.Record
		if !ok || commands[row.AttemptID] || r.AttemptID != a.ID || r.PolicyID != a.PolicyID || r.PolicyChecksum != a.PolicyChecksum || r.Namespace != a.Namespace || r.Generation != a.Generation || r.FencingToken != a.FencingToken || !capacity.NativeWorkerSameExecution(r.Execution, a.Execution) || r.ExecutorID == "" || r.WorkflowID.String() == "00000000-0000-0000-0000-000000000000" {
			return errNativeMember
		}
		commands[row.AttemptID] = true
	}
	if len(commands) != len(attempts) {
		return errNativeMember
	}
	permits := map[string]bool{}
	for _, raw := range o.PhasePermitRows {
		var row struct {
			ID        string                  `json:"id"`
			AttemptID string                  `json:"attempt_id"`
			PolicyID  string                  `json:"policy_id"`
			State     string                  `json:"state"`
			Action    string                  `json:"action"`
			Record    nativeWorkerPhaseRecord `json:"record"`
		}
		if nativeMemberInstallerAPIJSON(raw, &row, false) != nil {
			return errNativeMember
		}
		a, ok := attempts[row.AttemptID]
		r := row.Record
		c := r.Context
		if !ok || permits[row.ID] || row.ID != c.PermitID.String() || row.AttemptID != c.AttemptID.String() || row.PolicyID != a.PolicyID.String() || c.PolicyID != a.PolicyID || c.PhaseState != row.State || c.Action != row.Action || r.PolicyChecksum != a.PolicyChecksum || c.IntentGeneration != a.Generation || c.FencingToken != a.FencingToken || c.PoolUID != a.PoolUID || c.Epoch != a.PoolEpoch || c.Registry != a.Registry {
			return errNativeMember
		}
		switch row.State {
		case "issued", "redeemed", "received", "unknown", "observed", "no_effect":
		default:
			return errNativeMember
		}
		if current[row.AttemptID] {
			if p.NativeWorkerLifecycleBinding.RegistryWriter == nil || r.Writer != *p.NativeWorkerLifecycleBinding.RegistryWriter || c.BindingName != r.Writer.BindingName || c.WriterScopeSHA256 != r.Writer.ScopeSHA256 || c.RealmUID != o.Scope.RealmUID || c.Owner != o.Scope.Owner || c.MutationPermitted || c.Redeemable || c.SettlementToken != "" {
				return errNativeMember
			}
		} else if row.State != "observed" && row.State != "no_effect" {
			return errNativeMember
		}
		permits[row.ID] = true
	}
	for _, raw := range o.DispatchRows {
		var row struct {
			TargetID   string                            `json:"target_id"`
			Operation  string                            `json:"operation"`
			AttemptID  string                            `json:"attempt_id"`
			PolicyID   string                            `json:"policy_id"`
			Namespace  string                            `json:"namespace"`
			Generation int64                             `json:"generation"`
			Fence      int64                             `json:"fencing_token"`
			Source     string                            `json:"source_commit"`
			Snapshot   model.CapacityNativeWorkerAttempt `json:"snapshot"`
		}
		if nativeMemberInstallerAPIJSON(raw, &row, false) != nil {
			return errNativeMember
		}
		a, ok := attempts[row.AttemptID]
		b := row.Snapshot
		if !ok || row.PolicyID != a.PolicyID.String() || row.Namespace != a.Namespace || row.Generation != a.Generation || row.Fence != a.FencingToken || row.Source != a.SourceCommit || b.ID != a.ID || b.SourceCommit != a.SourceCommit || b.PolicyChecksum != a.PolicyChecksum || b.Generation != a.Generation || b.FencingToken != a.FencingToken || b.PoolUID != a.PoolUID || b.PoolEpoch != a.PoolEpoch || b.Registry != a.Registry || b.LaunchSHA256 != a.LaunchSHA256 || !capacity.NativeWorkerSameExecution(b.Execution, a.Execution) {
			return errNativeMember
		}
		switch row.Operation {
		case "provider_create":
			if row.TargetID != row.AttemptID || b.State != "reserved" {
				return errNativeMember
			}
		case "registry_phase":
			if !permits[row.TargetID] {
				return errNativeMember
			}
		case "network_install":
		default:
			return errNativeMember
		}
	}
	for _, rows := range [][]json.RawMessage{o.EventRows, o.OriginalReturnRows} {
		for _, raw := range rows {
			var row struct {
				AttemptID string `json:"attempt_id"`
			}
			if nativeMemberInstallerAPIJSON(raw, &row, false) != nil {
				return errNativeMember
			}
			if _, ok := attempts[row.AttemptID]; !ok {
				return errNativeMember
			}
		}
	}
	for _, raw := range o.PhasePermitEventRows {
		var row struct {
			PermitID string `json:"permit_id"`
		}
		if nativeMemberInstallerAPIJSON(raw, &row, false) != nil || !permits[row.PermitID] {
			return errNativeMember
		}
	}
	for _, raw := range o.IntentRows {
		var row struct {
			Intent model.CapacityIntent `json:"intent"`
		}
		if nativeMemberInstallerAPIJSON(raw, &row, false) != nil {
			return errNativeMember
		}
		i := row.Intent
		if i.PolicyID != policy.ID {
			continue
		}
		if policy.Metadata.Active && i.PolicyChecksum == policy.Checksum && i.Namespace == policy.Metadata.Namespace && i.Environment == p.Environment && i.Domain == p.Domain && i.Dimension == p.Dimension {
			continue
		}
		switch i.Phase {
		case "proposed", "promoted", "reconciled", "reconciled_partial", "reconciled_failed_floor", "aborted":
		default:
			return errNativeMember
		}
		if i.LeaseOwner != "" || i.LeaseExecutorID != "" || i.LeaseExpiresAt != nil || i.RecoveryOnly {
			return errNativeMember
		}
	}
	return nil
}

func (v *nativeMemberOwnerVerifier) cap(completed, end time.Time, historical bool) error {
	if historical {
		return nil
	}
	if v.until.IsZero() || end.Before(v.until) {
		v.until = end
	}
	return v.parent.includeClock(completed, end)
}

// Reuse verified public API trust material, never a path on the System host.
func (v *nativeMemberOwnerVerifier) apiCertificates(clientB64, serverB64 string, credential nativeMemberInstallerAPICredential, historical bool, at time.Time) (time.Time, error) {
	b := v.contracts.backends.Items[0]
	public := v.materials.files["api-ca"]
	if nativeMemberRawSHA(public) != b.CASHA256 {
		return time.Time{}, errNativeMember
	}
	ca, e := nativeMemberInstallerPublicCertificates(public)
	if e != nil {
		return time.Time{}, e
	}
	roots := x509.NewCertPool()
	end := at.Add(v.age)
	for _, c := range ca {
		if !c.IsCA || at.Before(c.NotBefore) || !c.NotAfter.After(at) {
			return time.Time{}, errNativeMember
		}
		roots.AddCert(c)
		end = nativeMemberMin(end, c.NotAfter)
	}
	clientRaw, e := nativeMemberInstallerBase64(clientB64, 64<<10)
	if e != nil {
		return time.Time{}, e
	}
	hash := nativeMemberRawSHA(clientRaw)
	client, e := nativeMemberInstallerPublicCertificates(clientRaw)
	clear(clientRaw)
	if e != nil || hash != credential.CertificateSHA256 || client[0].IsCA || client[0].Subject.CommonName != credential.Principal {
		return time.Time{}, errNativeMember
	}
	groups := append([]string{}, client[0].Subject.Organization...)
	sort.Strings(groups)
	if !reflect.DeepEqual(groups, credential.Groups) {
		return time.Time{}, errNativeMember
	}
	intermediates := x509.NewCertPool()
	for i, c := range client {
		if at.Before(c.NotBefore) || !c.NotAfter.After(at) {
			return time.Time{}, errNativeMember
		}
		end = nativeMemberMin(end, c.NotAfter)
		if i > 0 {
			intermediates.AddCert(c)
		}
	}
	if _, e = client[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return time.Time{}, errNativeMember
	}
	serverRaw, e := nativeMemberInstallerBase64(serverB64, 16<<10)
	if e != nil {
		return time.Time{}, e
	}
	defer clear(serverRaw)
	server, e := x509.ParseCertificate(serverRaw)
	hash = nativeMemberRawSHA(serverRaw)
	if e != nil || server.IsCA || hash != b.ServerCertificateSHA256 {
		return time.Time{}, errNativeMember
	}
	chains, e := server.Verify(x509.VerifyOptions{Roots: roots, DNSName: b.ServerName, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if e != nil || len(chains) == 0 {
		return time.Time{}, errNativeMember
	}
	for _, c := range chains[0] {
		end = nativeMemberMin(end, c.NotAfter)
	}
	return end, nil
}

func (v *nativeMemberOwnerVerifier) kube(id, path string) ([]byte, error) {
	raw, e := v.get(id, nativeMemberInstallerHTTPKind)
	var o nativeMemberInstallerHTTPOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &o) != nil {
		return nil, errNativeMember
	}
	b := v.contracts.backends.Items[0]
	var credential nativeMemberInstallerAPICredential
	for _, c := range b.Credentials {
		if c.Principal == o.Principal {
			if credential.ID != "" {
				return nil, errNativeMember
			}
			credential = c
		}
	}
	if credential.ID != "observer" || o.Method != "GET" || o.Path != path || o.ContextSHA256 != nativeMemberOwnerScopeSHA(v.scope) || o.HTTPStatus != 200 {
		return nil, errNativeMember
	}
	hostFound := false
	for id, m := range v.manifest {
		if m.Kind == nativeMemberInstallerHostKind && m.SHA256 == o.HostAssociationSHA256 {
			host, end, e := nativeMemberInstallerVerifyHost(v.raw[id], nativeMemberInstallerHostExpected{b.ID, b.ExecutablePath, b.ExecutableSHA256, b.ExecutableBytes}, v.parent.now, v.age)
			if e != nil || host.CompletedAt.After(o.StartedAt) || host.BootID != v.host.BootID || host.PID != v.host.PID || host.StartTicks != v.host.StartTicks || host.NetworkNamespace != v.host.NetworkNamespace || v.cap(host.CompletedAt, end, false) != nil {
				return nil, errNativeMember
			}
			v.used[id] = true
			hostFound = true
		}
	}
	if !hostFound {
		return nil, errNativeMember
	}
	want := nativeMemberInstallerHTTPExpected{BackendID: b.ID, ContextSHA256: nativeMemberOwnerScopeSHA(v.scope), HostSHA256: o.HostAssociationSHA256, Method: "GET", Path: path, Principal: credential.Principal, ServerName: b.ServerName, ServerLeafSHA256: b.ServerCertificateSHA256, CASHA256: b.CASHA256, ClientCertificateSHA256: credential.CertificateSHA256, Groups: credential.Groups, CAPEM: v.materials.files["api-ca"]}
	parsed, request, body, end, e := nativeMemberInstallerVerifyHTTP(raw, want, v.parent.now, v.age)
	clear(request)
	if e != nil || parsed.HTTPStatus != 200 || v.cap(parsed.CompletedAt, end, false) != nil {
		clear(body)
		return nil, errNativeMember
	}
	return body, nil
}

func nativeMemberOwnerScopeSHA(scope nativeMemberInstallerOwnerScope) string {
	raw, _ := json.Marshal(scope)
	return nativeMemberRawSHA(raw)
}

// Fixed Source-only stage diagnostics preserve the generic caller error text
// and status; formatting stays redacted. Same-package CI uses errors.As; no raw
// credential, consumer identity, certificate, body, hash or wrapped error enters.
type nativeMemberOwnerCredentialStageError struct{ stage string }

func (nativeMemberOwnerCredentialStageError) Error() string { return errNativeMember.Error() }
func (nativeMemberOwnerCredentialStageError) Unwrap() error { return errNativeMember }
func (nativeMemberOwnerCredentialStageError) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerCredentialStageError) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func nativeMemberOwnerCredentialFailure(stage string) error {
	return nativeMemberOwnerCredentialStageError{stage}
}

func (v *nativeMemberOwnerVerifier) credentials(proof nativeMemberOwnerCredentialInventoryOriginal) error {
	if proof.Schema != "native_placement_credential_inventory_original_v1" || proof.Scope != v.scope || proof.ExpectedInventorySHA256 != v.contracts.legacy.CredentialInventorySHA256 || len(proof.Consumers) != len(v.expected.Consumers) || v.inventory.OwnerSecretReader == nil {
		return nativeMemberOwnerCredentialFailure("proof-shape")
	}
	if _, e := v.clock(proof.StartedAt, proof.CompletedAt, false); e != nil {
		return nativeMemberOwnerCredentialFailure("proof-clock")
	}
	previous := ""
	nativeCount := 0
	for i, actual := range proof.Consumers {
		expected := v.expected.Consumers[i]
		if actual.ID <= previous || actual.ID != expected.ID || actual.Role != expected.Role || actual.Image != expected.Image || actual.SourceCommit != expected.SourceCommit || actual.ConfigSHA256 != expected.ConfigSHA256 || actual.CredentialRef != expected.CredentialRef || actual.CredentialSHA256 != expected.CredentialSHA256 || actual.Container != expected.Container || actual.ImmutableSecretUID != expected.ImmutableSecretUID || actual.ImmutableSecretNamespace != expected.ImmutableSecretNamespace || actual.ImmutableSecretName != expected.ImmutableSecretName || actual.SDKBindingName != expected.SDKBindingName || actual.SDKScopeSHA256 != expected.SDKScopeSHA256 || actual.Parent.UID != expected.Parent.UID || actual.Parent.APIVersion != expected.Parent.APIVersion || actual.Parent.Kind != "Deployment" || actual.Parent.Namespace != expected.Parent.Namespace || actual.Parent.Name != expected.Parent.Name || !nativeMemberCurrentSource(actual.SourceCommit) || !nativeMemberCustodySHA(actual.ConfigSHA256) || !nativeMemberCustodySHA(actual.CredentialSHA256) {
			return nativeMemberOwnerCredentialFailure("consumer-identity")
		}
		previous = actual.ID
		if actual.Role == "native_provider_mutator" {
			nativeCount++
			if actual.SDKScopeSHA256 != actual.ConfigSHA256 {
				return nativeMemberOwnerCredentialFailure("native-scope")
			}
		} else if actual.Role != "legacy_provider_mutator" {
			return nativeMemberOwnerCredentialFailure("consumer-role")
		}
		var pin nativeMemberInstallerSecretReadPin
		for _, p := range v.inventory.OwnerSecretReader.Secrets {
			if p.CredentialRef == actual.CredentialRef && p.UID == actual.ImmutableSecretUID && p.Namespace == actual.ImmutableSecretNamespace && p.Name == actual.ImmutableSecretName {
				if pin.ID != "" {
					return nativeMemberOwnerCredentialFailure("secret-pin-duplicate")
				}
				pin = p
			}
		}
		if pin.ID == "" {
			return nativeMemberOwnerCredentialFailure("secret-pin-missing")
		}
		raw, e := v.get(actual.ImmutableSecretOriginalID, "native_placement_owner_secret_read_v1")
		var secret nativeMemberOwnerSecretOriginal
		reader := v.inventory.OwnerSecretReader
		if e != nil || nativeMemberOwnerDecode(raw, &secret) != nil || secret.Schema != "native_placement_owner_secret_read_v1" || secret.Scope != v.scope || secret.SystemSourceCommit != v.descriptor.SystemSourceCommit || secret.Origin != reader.Origin || secret.Path != "/api/v1/namespaces/"+pin.Namespace+"/secrets/"+pin.Name || secret.Principal != reader.Credential.Principal || secret.HTTPStatus != 200 || secret.Namespace != pin.Namespace || secret.Name != pin.Name || secret.UID != pin.UID || secret.ResourceVersion == "" || secret.ResourceVersion != actual.ImmutableSecretResourceVersion || !secret.Immutable || secret.DataKey != pin.DataKey || secret.CredentialRef != pin.CredentialRef || secret.CredentialSHA256 != pin.CredentialSHA256 || secret.CredentialSHA256 != actual.CredentialSHA256 || !nativeMemberCustodySHA(secret.ResponseSHA256) || !secret.BodyReadEOF || !secret.BodyCloseOK || secret.ContextFailed || secret.TransportErrorClass != "" {
			return nativeMemberOwnerCredentialFailure("secret-frame")
		}
		if _, e = v.clock(secret.StartedAt, secret.CompletedAt, false); e != nil {
			return nativeMemberOwnerCredentialFailure("secret-clock")
		}
		end, e := v.apiCertificates(secret.ClientCertificateB64URL, secret.ServerCertificateB64URL, reader.Credential, false, v.parent.now)
		if e != nil || v.cap(secret.CompletedAt, end, false) != nil {
			return nativeMemberOwnerCredentialFailure("secret-certificates")
		}
		path, e := nativeMemberInstallerObjectPath(expected.Parent.APIVersion, expected.Parent.Kind, expected.Parent.Namespace, expected.Parent.Name)
		if e != nil {
			return nativeMemberOwnerCredentialFailure("controller-path")
		}
		body, e := v.kube("credential-controller/"+actual.ID, path)
		if e != nil {
			return nativeMemberOwnerCredentialFailure("controller-http")
		}
		controller, e := nativeMemberInstallerAPIObject(body)
		clear(body)
		if e != nil || string(controller.GetUID()) != actual.Parent.UID || controller.GetResourceVersion() != actual.Parent.ResourceVersion || controller.GetGeneration() != actual.Parent.Generation || controller.GetDeletionTimestamp() != nil {
			return nativeMemberOwnerCredentialFailure("controller-identity")
		}
		namespace := actual.Parent.Namespace
		rsRaw, e := v.kube("credential-rs/"+nativeMemberRawSHA([]byte(namespace))[:20], "/apis/apps/v1/namespaces/"+namespace+"/replicasets")
		if e != nil {
			return nativeMemberOwnerCredentialFailure("replicasets-http")
		}
		podRaw, e := v.kube("credential-pods/"+nativeMemberRawSHA([]byte(namespace))[:20], "/api/v1/namespaces/"+namespace+"/pods")
		if e != nil {
			clear(rsRaw)
			return nativeMemberOwnerCredentialFailure("pods-http")
		}
		sets, e := nativeMemberInstallerCompleteList(rsRaw, "apps/v1", "ReplicaSet", namespace)
		clear(rsRaw)
		if e != nil {
			clear(podRaw)
			return nativeMemberOwnerCredentialFailure("replicasets-list")
		}
		pods, e := nativeMemberInstallerCompleteList(podRaw, "v1", "Pod", namespace)
		clear(podRaw)
		if e != nil {
			return nativeMemberOwnerCredentialFailure("pods-list")
		}
		owned := map[string]string{}
		for _, rs := range sets {
			if nativeMemberInstallerOwner(rs, "Deployment", actual.Parent.Name, actual.Parent.UID) {
				owned[string(rs.GetUID())] = rs.GetName()
			}
		}
		selected := []*unstructured.Unstructured{}
		for _, pod := range pods {
			for uid, name := range owned {
				if nativeMemberInstallerOwner(pod, "ReplicaSet", name, uid) {
					selected = append(selected, pod)
				}
			}
		}
		data := controller.Object
		spec := nativeMemberInstallerMap(data["spec"])
		status := nativeMemberInstallerMap(data["status"])
		replicas, ok := spec["replicas"].(int64)
		if !ok {
			if n, ok2 := spec["replicas"].(json.Number); ok2 {
				replicas, _ = n.Int64()
				ok = true
			}
		}
		if !ok || replicas < 0 || replicas > 1 {
			return nativeMemberOwnerCredentialFailure("controller-replicas")
		}
		observed, _, _ := unstructured.NestedInt64(data, "status", "observedGeneration")
		if observed < controller.GetGeneration() || observed != actual.Parent.ObservedGeneration {
			return nativeMemberOwnerCredentialFailure("controller-observed-generation")
		}
		_ = status
		if pin.Namespace != actual.Parent.Namespace || !nativeMemberOwnerTemplateUsesSecret(nativeMemberInstallerMap(spec["template"]), actual.Container, pin.Name, pin.DataKey) {
			return nativeMemberOwnerCredentialFailure("template-secret-reference")
		}
		expectedIDs := []string{"credential-controller/" + actual.ID, "credential-rs/" + nativeMemberRawSHA([]byte(namespace))[:20], "credential-pods/" + nativeMemberRawSHA([]byte(namespace))[:20], actual.ImmutableSecretOriginalID}
		if actual.Role == "legacy_provider_mutator" && replicas == 0 {
			if len(selected) != 0 || actual.PodUID != "" || actual.PodResourceVersion != "" || actual.ContainerID != "" || !actual.StartedAt.IsZero() {
				return nativeMemberOwnerCredentialFailure("legacy-empty-roster")
			}
			template, e := json.Marshal(spec["template"])
			if e != nil || nativeMemberRawSHA(template) != actual.ConfigSHA256 {
				return nativeMemberOwnerCredentialFailure("legacy-template-hash")
			}
			sort.Strings(expectedIDs)
			if !reflect.DeepEqual(actual.NativeOriginalIDs, expectedIDs) {
				return nativeMemberOwnerCredentialFailure("legacy-exact-original-set")
			}
			continue
		}
		if replicas != 1 || len(selected) != 1 || string(selected[0].GetUID()) != actual.PodUID || selected[0].GetResourceVersion() != actual.PodResourceVersion || !nativeMemberRevisionUUID(actual.PodUID) || actual.PodResourceVersion == "" || actual.ContainerID == "" || !nativeMemberRevisionUTC(actual.StartedAt) {
			return nativeMemberOwnerCredentialFailure("native-pod-selection")
		}
		processRaw, e := v.get("consumer/"+actual.ID, "native_placement_credential_consumer_read_v1")
		var process nativeMemberOwnerConsumerReadOriginal
		if e != nil || nativeMemberOwnerDecode(processRaw, &process) != nil || process.Schema != "native_placement_credential_consumer_read_v1" || process.Scope != v.scope || process.SystemSourceCommit != v.descriptor.SystemSourceCommit || process.ConsumerID != actual.ID || process.PodUID != actual.PodUID || process.PodResourceVersion != actual.PodResourceVersion || process.ContainerID != actual.ContainerID || process.PID <= 1 || process.StartTicks == 0 || !nativeMemberCustodySHA(process.CgroupSHA256) || !nativeMemberCustodySHA(process.EnvironmentSHA256) || process.CredentialSHA256 != actual.CredentialSHA256 {
			return nativeMemberOwnerCredentialFailure("native-process-frame")
		}
		if _, e = v.clock(process.StartedAt, process.CompletedAt, false); e != nil {
			return nativeMemberOwnerCredentialFailure("native-process-clock")
		}
		if process.PodOriginalID != "credential-pod/"+actual.ID {
			return nativeMemberOwnerCredentialFailure("native-process-path")
		}
		podPath, e := nativeMemberInstallerObjectPath("v1", "Pod", actual.Parent.Namespace, selected[0].GetName())
		if e != nil {
			return nativeMemberOwnerCredentialFailure("native-pod-path")
		}
		body, e = v.kube(process.PodOriginalID, podPath)
		if e != nil {
			return nativeMemberOwnerCredentialFailure("native-pod-http")
		}
		pod, e := nativeMemberInstallerAPIObject(body)
		clear(body)
		if e != nil || pod.GetAPIVersion() != "v1" || pod.GetKind() != "Pod" || pod.GetNamespace() != actual.Parent.Namespace || string(pod.GetUID()) != actual.PodUID || pod.GetResourceVersion() != actual.PodResourceVersion || pod.GetDeletionTimestamp() != nil {
			return nativeMemberOwnerCredentialFailure("native-pod-identity")
		}
		containers, _, e := unstructured.NestedSlice(pod.Object, "spec", "containers")
		if e != nil || len(containers) != 1 || nativeMemberInstallerMap(containers[0])["name"] != actual.Container || nativeMemberInstallerMap(containers[0])["image"] != actual.Image {
			return nativeMemberOwnerCredentialFailure("native-pod-spec")
		}
		statuses, _, e := unstructured.NestedSlice(pod.Object, "status", "containerStatuses")
		if e != nil {
			return nativeMemberOwnerCredentialFailure("native-pod-statuses")
		}
		running := false
		for _, s := range statuses {
			status := nativeMemberInstallerMap(s)
			if status["name"] == actual.Container && status["containerID"] == actual.ContainerID {
				at, e := time.Parse(time.RFC3339Nano, nativeMemberInstallerString(nativeMemberInstallerMap(nativeMemberInstallerMap(status["state"])["running"])["startedAt"]))
				running = e == nil && at.Equal(actual.StartedAt)
			}
		}
		if !running {
			return nativeMemberOwnerCredentialFailure("native-pod-running")
		}
		if actual.Role == "native_provider_mutator" {
			if process.QualifiedSourceCommit != actual.SourceCommit || process.ConfigurationSHA256 != actual.SDKScopeSHA256 || process.BindingName != actual.SDKBindingName || process.BindingSourceCommit != actual.SourceCommit || process.CredentialFileSHA256 != actual.CredentialSHA256 || process.CredentialFile == "" || process.ProjectID == "" || process.BinaryQualificationOriginalID != "native-provider-binary-qualification" {
				return nativeMemberOwnerCredentialFailure("native-provider-binding")
			}
			qualification, e := v.get(process.BinaryQualificationOriginalID, "hcloud_native_platform_binary_qualification_v1")
			if e != nil || nativeMemberRawSHA(qualification) != v.expected.NativeProviderQualification.SHA256 {
				return nativeMemberOwnerCredentialFailure("native-binary-pin")
			}
			if !nativeMemberOwnerNativeQualification(qualification, actual.SourceCommit, process.ExecutableSHA256, process.ExecutableBytes) {
				return nativeMemberOwnerCredentialFailure("native-binary-qualification")
			}
			expectedIDs = append(expectedIDs, process.BinaryQualificationOriginalID)
		}
		expectedIDs = append(expectedIDs, process.PodOriginalID, "consumer/"+actual.ID)
		sort.Strings(expectedIDs)
		if !reflect.DeepEqual(actual.NativeOriginalIDs, expectedIDs) {
			return nativeMemberOwnerCredentialFailure("native-exact-original-set")
		}
	}
	if nativeCount != 1 {
		return nativeMemberOwnerCredentialFailure("native-consumer-count")
	}
	return nil
}

type nativeMemberOwnerStep struct {
	used  map[string]bool
	value nativeMemberOwnerEnrollmentStepOriginal
	raw   map[string][]byte
	kind  map[string]string
}

func (nativeMemberOwnerStep) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerStep) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (s *nativeMemberOwnerStep) decode(id, kind string, out any) bool {
	if s == nil || s.raw[id] == nil || s.kind[id] != kind || nativeMemberOwnerDecode(s.raw[id], out) != nil {
		return false
	}
	if s.used == nil {
		s.used = map[string]bool{}
	}
	s.used[id] = true
	return true
}

func (s *nativeMemberOwnerStep) close() {
	if s != nil {
		for _, raw := range s.raw {
			clear(raw)
		}
		s.raw = nil
	}
}

func (v *nativeMemberOwnerVerifier) auth(raw []byte, path, passwordSHA string, status int, historical bool) error {
	var a nativeMemberOwnerEnrollmentAuthOriginal
	b := v.contracts.backends.Items[0]
	if nativeMemberOwnerDecode(raw, &a) != nil || a.Schema != "native_placement_enrollment_auth_original_v1" || a.Scope != v.scope || a.SystemSourceCommit != v.descriptor.SystemSourceCommit || a.Origin != b.Origin || a.ServerName != b.ServerName || a.Path != path || a.User != "node" || a.CredentialSHA256 != passwordSHA || a.HTTPStatus != status || !nativeMemberCustodySHA(a.BodySHA256) || !a.BodyReadEOF || !a.BodyCloseOK || a.ContextFailed || a.TransportErrorClass != "" || len(a.VerifiedCertificateChainB64URL) < 1 || len(a.VerifiedCertificateChainB64URL) > 8 {
		return errNativeMember
	}
	if _, e := v.clock(a.StartedAt, a.CompletedAt, historical); e != nil {
		return e
	}
	at := v.parent.now
	if historical {
		at = a.CompletedAt
	}
	roots := x509.NewCertPool()
	ca, e := nativeMemberInstallerPublicCertificates(v.materials.files["api-ca"])
	if e != nil || nativeMemberRawSHA(v.materials.files["api-ca"]) != b.CASHA256 {
		return errNativeMember
	}
	end := at.Add(v.age)
	for _, c := range ca {
		if !c.IsCA || at.Before(c.NotBefore) || !c.NotAfter.After(at) {
			return errNativeMember
		}
		roots.AddCert(c)
		end = nativeMemberMin(end, c.NotAfter)
	}
	intermediates := x509.NewCertPool()
	var leaf *x509.Certificate
	for i, encoded := range a.VerifiedCertificateChainB64URL {
		der, e := nativeMemberInstallerBase64(encoded, 16<<10)
		if e != nil {
			return e
		}
		defer clear(der)
		cert, e := x509.ParseCertificate(der)
		hash := nativeMemberRawSHA(der)
		if e != nil || at.Before(cert.NotBefore) || !cert.NotAfter.After(at) {
			return errNativeMember
		}
		if i == 0 {
			if cert.IsCA || hash != b.ServerCertificateSHA256 {
				return errNativeMember
			}
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		end = nativeMemberMin(end, cert.NotAfter)
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: b.ServerName, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return errNativeMember
	}
	return v.cap(a.CompletedAt, end, historical)
}

func (v *nativeMemberOwnerVerifier) step(id, step, consumer, host, key string) (*nativeMemberOwnerStep, error) {
	raw, e := v.get(id, "native_placement_enrollment_step_receipt_v1")
	if e != nil {
		return nil, e
	}
	var envelope struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
		Originals []struct {
			ID          string `json:"id"`
			BytesB64URL string `json:"bytes_b64url"`
		} `json:"originals"`
	}
	var index nativeMemberOwnerEnrollmentStepIndex
	if nativeMemberOwnerDecode(raw, &envelope) != nil || nativeMemberOwnerDecode(envelope.Index, &index) != nil || index.Schema != "native_placement_enrollment_step_receipt_v1" || index.Scope != v.scope || index.SystemSourceCommit != v.descriptor.SystemSourceCommit || index.Step != step || index.ConsumerID != consumer || index.HostMachineIDSHA256 != host || len(index.Originals) < 1 || len(index.Originals) > 32 || len(index.Originals) != len(envelope.Originals) {
		return nil, errNativeMember
	}
	pub, e := nativeMemberInstallerBase64(key, ed25519.PublicKeySize)
	sig, se := nativeMemberInstallerBase64(envelope.Signature, ed25519.SignatureSize)
	if e != nil || se != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), append([]byte("native-placement-enrollment-step-v1\x00"), envelope.Index...), sig) {
		return nil, errNativeMember
	}
	s := &nativeMemberOwnerStep{raw: map[string][]byte{}, kind: map[string]string{}}
	good := false
	defer func() {
		if !good {
			s.close()
		}
	}()
	previous := ""
	total := int64(0)
	for i, m := range index.Originals {
		if m.ID <= previous || !nativeMemberCustodyASCII(m.ID) || !nativeMemberCustodyASCII(m.Kind) || !nativeMemberCustodyASCII(m.BackendID) || !nativeMemberCustodySHA(m.SHA256) || m.Bytes < 1 || m.Bytes > nativeMemberCustodyMaxOriginalBytes || envelope.Originals[i].ID != m.ID {
			return nil, errNativeMember
		}
		b, e := nativeMemberInstallerBase64(envelope.Originals[i].BytesB64URL, nativeMemberCustodyMaxOriginalBytes)
		if e != nil || int64(len(b)) != m.Bytes || nativeMemberRawSHA(b) != m.SHA256 {
			clear(b)
			return nil, errNativeMember
		}
		s.raw[m.ID], s.kind[m.ID] = b, m.Kind
		previous = m.ID
		total += m.Bytes
		if total > nativeMemberCustodyMaxOriginalBytes {
			return nil, errNativeMember
		}
	}
	stepID := "enrollment-" + step + "-" + nativeMemberOwnerScopeSHA(v.scope)[:20] + "-" + nativeMemberRawSHA([]byte(consumer))[:20]
	if !s.decode(stepID, "native_placement_enrollment_step_original_v1", &s.value) {
		return nil, errNativeMember
	}
	a := s.value
	if a.Schema != "native_placement_enrollment_step_original_v1" || a.Scope != v.scope || a.SystemSourceCommit != v.descriptor.SystemSourceCommit || a.Step != step || a.ConsumerID != consumer || a.HostMachineIDSHA256 != host {
		return nil, errNativeMember
	}
	if _, e = v.clock(a.StartedAt, a.CompletedAt, true); e != nil {
		return nil, e
	}
	var before, after nativeMemberOwnerEnrollmentProcessOriginal
	if !s.decode(a.ProcessBeforeOriginalID, "native_placement_enrollment_process_original_v1", &before) || !s.decode(a.ProcessAfterOriginalID, "native_placement_enrollment_process_original_v1", &after) {
		return nil, errNativeMember
	}
	unit, operation, exe := "k3s.service", "server_agent_restart", "/usr/bin/systemctl"
	argv := []string{exe, "restart", unit}
	if step == "agent_migrate" {
		unit, operation = "k3s-agent.service", "agent_restart"
		argv = []string{exe, "restart", unit}
	}
	if step == "server_rotate" {
		operation, exe = "server_token_rotate", "/usr/local/bin/k3s"
		argv = []string{exe, "token", "rotate"}
	}
	for _, p := range []nativeMemberOwnerEnrollmentProcessOriginal{before, after} {
		if p.Schema != "native_placement_enrollment_process_original_v1" || p.Scope != v.scope || p.SystemSourceCommit != v.descriptor.SystemSourceCommit || p.HostMachineIDSHA256 != host || p.Unit != unit || p.PID <= 1 || p.StartTicks == 0 || !nativeMemberRevisionUUID(p.BootID) || !nativeMemberCustodySHA(p.ExecutableSHA256) || p.StartedAt.Before(a.StartedAt) || p.CompletedAt.After(a.CompletedAt) {
			return nil, errNativeMember
		}
		if _, e = v.clock(p.StartedAt, p.CompletedAt, true); e != nil {
			return nil, e
		}
	}
	if step == "agent_migrate" {
		matches := 0
		for _, agent := range v.inventory.Enrollment.Agents {
			if agent.ID == consumer {
				matches++
				if !nativeMemberOwnerAgentConfigurationUnchanged(before, after, agent.ConfigurationFile, agent.ConfigurationSHA256) {
					return nil, errNativeMember
				}
			}
		}
		if matches != 1 {
			return nil, errNativeMember
		}
	}
	if step != "server_rotate" && before.PID == after.PID && before.StartTicks == after.StartTicks {
		return nil, errNativeMember
	}
	var command nativeMemberOwnerCommandOriginal
	if !s.decode(a.CommandOriginalID, "native_placement_owner_command_original_v1", &command) || command.Scope != v.scope || command.SystemSourceCommit != v.descriptor.SystemSourceCommit || command.CommandSourceCommit != v.descriptor.SystemSourceCommit || command.Operation != operation || command.ExecutablePath != exe || !reflect.DeepEqual(command.PublicArgv, argv) || !nativeMemberCustodySHA(command.ExecutableSHA256) || command.HostMachineIDSHA256 != host || command.UID != 0 || command.PID <= 1 || command.StartTicks == 0 || !nativeMemberRevisionUUID(command.BootID) || command.ExitCode != 0 || !command.StdoutReadEOF || !command.StderrReadEOF || !command.PipesCloseOK || !command.WaitReturned || command.ContextFailed || command.TransportErrorClass != "" || command.StartedAt.Before(before.CompletedAt) || command.CompletedAt.After(after.StartedAt) {
		return nil, errNativeMember
	}
	if _, e = v.clock(command.StartedAt, command.CompletedAt, true); e != nil {
		return nil, e
	}
	for i, id := range []string{a.ConfigurationBeforeOriginalID, a.ConfigurationAfterOriginalID} {
		var f nativeMemberOwnerEnrollmentFileOriginal
		if !s.decode(id, "native_placement_enrollment_file_original_v1", &f) || f.Schema != "native_placement_enrollment_file_original_v1" || f.Scope != v.scope || f.SystemSourceCommit != v.descriptor.SystemSourceCommit || f.UID != 0 || f.Mode != 0600 || f.WriteExposed || !f.DirectorySynced || f.BeforeSHA256 != f.AfterSHA256 || !nativeMemberCustodySHA(f.AfterSHA256) {
			return nil, errNativeMember
		}
		p := before
		if i == 1 {
			p = after
		}
		if _, e = v.clock(f.StartedAt, f.CompletedAt, true); e != nil {
			return nil, e
		}
		if f.StartedAt.Before(a.StartedAt) || f.CompletedAt.After(a.CompletedAt) || f.Path != p.ConfigurationFile || f.AfterSHA256 != p.ConfigurationSHA256 {
			return nil, errNativeMember
		}
	}
	for _, id := range a.FileCASOriginalIDs {
		var f nativeMemberOwnerEnrollmentFileOriginal
		if !s.decode(id, "native_placement_enrollment_file_original_v1", &f) || f.Schema != "native_placement_enrollment_file_original_v1" || f.Scope != v.scope || f.SystemSourceCommit != v.descriptor.SystemSourceCommit || f.UID != 0 || f.Mode != 0600 || !f.WriteExposed || !f.DirectorySynced || !nativeMemberCustodySHA(f.AfterSHA256) || f.StartedAt.Before(before.CompletedAt) || f.CompletedAt.After(command.StartedAt) {
			return nil, errNativeMember
		}
		if _, e = v.clock(f.StartedAt, f.CompletedAt, true); e != nil {
			return nil, e
		}
		creation := step == "server_prepare" && id == stepID+"-agent-input-create" && f.Path == v.inventory.Enrollment.AgentTokenFile && f.BeforeSHA256 == ""
		if !creation && !nativeMemberCustodySHA(f.BeforeSHA256) {
			return nil, errNativeMember
		}
	}
	var token nativeMemberOwnerTokenReadOriginal
	if !s.decode(a.TokenAfterOriginalID, "native_placement_token_file_read_v1", &token) || token.Scope != v.scope || token.SystemSourceCommit != v.descriptor.SystemSourceCommit || token.File.User != "node" || token.File.Encoding != "k3s_secure_token_v1" || !nativeMemberCustodySHA(token.File.SHA256) || !nativeMemberCustodySHA(token.File.CredentialSHA256) {
		return nil, errNativeMember
	}
	var tokenBefore nativeMemberOwnerTokenReadOriginal
	if !s.decode(a.TokenBeforeOriginalID, "native_placement_token_file_read_v1", &tokenBefore) {
		return nil, errNativeMember
	}
	for _, t := range []nativeMemberOwnerTokenReadOriginal{tokenBefore, token} {
		if t.Schema != "native_placement_token_file_read_v1" || t.Scope != v.scope || t.SystemSourceCommit != v.descriptor.SystemSourceCommit || !nativeMemberCustodySHA(t.File.SHA256) || !nativeMemberCustodySHA(t.File.CredentialSHA256) || t.StartedAt.Before(a.StartedAt) || t.CompletedAt.After(a.CompletedAt) {
			return nil, errNativeMember
		}
		if _, e = v.clock(t.StartedAt, t.CompletedAt, true); e != nil {
			return nil, e
		}
	}
	if step != "agent_migrate" {
		serverID := stepID + "-server-token-after"
		var server nativeMemberOwnerTokenReadOriginal
		if !s.decode(serverID, "native_placement_token_file_read_v1", &server) || server.Schema != "native_placement_token_file_read_v1" || server.Scope != v.scope || server.SystemSourceCommit != v.descriptor.SystemSourceCommit || server.File.Path != "/var/lib/rancher/k3s/server/token" || server.File.User != "server" || server.File.Encoding != "k3s_secure_token_v1" || tokenBefore.File.User != "server" || !nativeMemberCustodySHA(server.File.SHA256) || !nativeMemberCustodySHA(server.File.CredentialSHA256) || server.File.CredentialSHA256 == token.File.CredentialSHA256 || step == "server_rotate" && tokenBefore.File.CredentialSHA256 == server.File.CredentialSHA256 || step == "server_prepare" && tokenBefore.File.SHA256 != server.File.SHA256 || server.StartedAt.Before(a.StartedAt) || server.CompletedAt.After(a.CompletedAt) {
			return nil, errNativeMember
		}
		if _, e = v.clock(server.StartedAt, server.CompletedAt, true); e != nil {
			return nil, e
		}
	}
	if v.enrollmentInputsStep(s, stepID, before, after, command, tokenBefore, token) != nil {
		return nil, errNativeMember
	}
	if v.auth(s.raw[a.NodeAuthenticationOriginalID], "/v1-k3s/config", token.File.CredentialSHA256, 200, true) != nil || v.auth(s.raw[a.ServerDenialOriginalID], "/v1-k3s/server-bootstrap", token.File.CredentialSHA256, 403, true) != nil {
		return nil, errNativeMember
	}
	for _, id := range []string{a.NodeAuthenticationOriginalID, a.ServerDenialOriginalID} {
		var auth nativeMemberOwnerEnrollmentAuthOriginal
		if !s.decode(id, "native_placement_enrollment_auth_original_v1", &auth) || auth.StartedAt.Before(after.CompletedAt) || auth.CompletedAt.After(a.CompletedAt) {
			return nil, errNativeMember
		}
	}
	if step != "agent_migrate" && v.stepCoverage(s, stepID, step, before, after) != nil {
		return nil, errNativeMember
	}
	if len(s.used) != len(s.raw) {
		return nil, errNativeMember
	}
	good = true
	return s, nil
}

func (v *nativeMemberOwnerVerifier) stepCoverage(s *nativeMemberOwnerStep, id, step string, before, after nativeMemberOwnerEnrollmentProcessOriginal) error {
	backend := v.contracts.backends.Items[0]
	for i, suffix := range []string{"before", "after"} {
		var host nativeMemberInstallerHostOriginal
		var coverage nativeMemberInstallerCoverageOriginal
		if !s.decode(id+"-host-"+suffix, nativeMemberInstallerHostKind, &host) || !s.decode(id+"-coverage-"+suffix, nativeMemberInstallerCoverageKind, &coverage) {
			return errNativeMember
		}
		p := before
		if i == 1 {
			p = after
		}
		_, _, e := nativeMemberInstallerVerifyHost(s.raw[id+"-host-"+suffix], nativeMemberInstallerHostExpected{backend.ID, backend.ExecutablePath, backend.ExecutableSHA256, backend.ExecutableBytes}, host.CompletedAt, v.age)
		if e != nil || host.PID != p.PID || host.StartTicks != p.StartTicks || host.BootID != p.BootID || coverage.Schema != nativeMemberInstallerCoverageKind || coverage.BackendID != backend.ID || coverage.ContextSHA256 != nativeMemberOwnerScopeSHA(v.scope) || coverage.HostAssociationSHA256 != nativeMemberRawSHA(s.raw[id+"-host-"+suffix]) || coverage.HostMachineIDSHA256 != p.HostMachineIDSHA256 || host.CompletedAt.After(coverage.StartedAt) || !reflect.DeepEqual(coverage.ServerPIDs, []int{host.PID}) || coverage.UnitFragment != p.UnitFragment || !reflect.DeepEqual(coverage.UnitDropIns, p.UnitDropIns) || !reflect.DeepEqual(coverage.EnvironmentFiles, p.EnvironmentFiles) || coverage.ProcessEnvironmentSHA != p.EnvironmentSHA256 || coverage.LoadedExecStartSHA256 != p.LoadedExecStartSHA256 {
			return errNativeMember
		}
		if _, e = v.clock(coverage.StartedAt, coverage.CompletedAt, true); e != nil {
			return e
		}
		files := append([]nativeMemberInstallerLocalFilePin{{Path: p.ConfigurationFile, SHA256: p.ConfigurationSHA256}}, v.inventory.ConfigurationDropIns...)
		if !reflect.DeepEqual(coverage.ConfigurationFiles, files) || coverage.SQLitePresent || coverage.SQLitePath != "/var/lib/rancher/k3s/server/db/state.db" || coverage.EtcdMemberDirectory != "/var/lib/rancher/k3s/server/db/etcd/member" || !nativeMemberCustodyASCII(coverage.EtcdMemberName) {
			return errNativeMember
		}
		effective := coverage.Effective
		agent := v.inventory.Enrollment.AgentTokenFile
		if step == "server_prepare" && i == 0 {
			agent = ""
		}
		if step == "server_prepare" && i == 0 && v.inventory.Enrollment.ExistingInputs != nil {
			agent = v.inventory.Enrollment.ExistingInputs.AgentInputBefore.Path
		}
		if v.inventory.Enrollment.ExistingInputs != nil && effective.TokenFile != nativeMemberInstallerEnrollmentServerInputPath(v.inventory.Enrollment) {
			return errNativeMember
		}
		if !effective.ClusterInit || effective.Server != "" || effective.DatastoreEndpoint || effective.DisableEtcd || effective.DisableAPIServer || effective.ClusterReset || effective.DataDir != "/var/lib/rancher/k3s" || effective.ConfigurationFile != p.ConfigurationFile || effective.AgentTokenFile != agent || effective.TokenFile != "" && effective.TokenFile != nativeMemberInstallerEnrollmentServerInputPath(v.inventory.Enrollment) {
			return errNativeMember
		}
	}
	return nil
}

func (v *nativeMemberOwnerVerifier) enrollment(id string) error {
	raw, e := v.get(id, "native_placement_enrollment_barrier_original_v1")
	var p nativeMemberOwnerEnrollmentBarrierOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &p) != nil || p.Schema != "native_placement_enrollment_barrier_original_v1" || p.Scope != v.scope || len(p.EnrollmentRequests) != len(v.inventory.Enrollment.Agents)+2 || len(p.Consumers) != len(v.inventory.Enrollment.Agents) {
		return errNativeMember
	}
	if _, e = v.clock(p.StartedAt, p.CompletedAt, false); e != nil {
		return e
	}
	requests := map[string]nativeMemberOwnerEnrollmentRequestOriginal{}
	for _, r := range p.EnrollmentRequests {
		key := r.Operation + "/" + r.CredentialRef
		if r.State != "completed" || requests[key].OriginalID != "" || !nativeMemberCustodyASCII(r.OriginalID) {
			return errNativeMember
		}
		requests[key] = r
	}
	aID, cID := requests["server_prepare/k3s-server"].OriginalID, requests["server_rotate/k3s-server"].OriginalID
	if cID != p.ActionOriginalID {
		return errNativeMember
	}
	a, e := v.step(aID, "server_prepare", "k3s-server", v.inventory.HostMachineIDSHA256, v.contracts.legacy.OwnerJournalPublicKey)
	if e != nil {
		return e
	}
	defer a.close()
	c, e := v.step(cID, "server_rotate", "k3s-server", v.inventory.HostMachineIDSHA256, v.contracts.legacy.OwnerJournalPublicKey)
	if e != nil {
		return e
	}
	defer c.close()
	if c.value.ServerPreparationReceiptSHA256 != nativeMemberRawSHA(v.raw[aID]) || a.value.CompletedAt.After(c.value.StartedAt) || len(c.value.AgentReceiptSHA256s) != len(v.inventory.Enrollment.Agents) {
		return errNativeMember
	}
	if v.enrollmentInputsTransition(a, c) != nil {
		return errNativeMember
	}
	var aToken, cToken nativeMemberOwnerTokenReadOriginal
	if nativeMemberOwnerDecode(a.raw[a.value.TokenAfterOriginalID], &aToken) != nil || nativeMemberOwnerDecode(c.raw[c.value.TokenAfterOriginalID], &cToken) != nil || aToken.File.SHA256 != cToken.File.SHA256 {
		return errNativeMember
	}
	for i, agent := range v.inventory.Enrollment.Agents {
		bid := requests["agent_migrate/"+agent.ID].OriginalID
		if bid != agent.ProofRef || nativeMemberRawSHA(v.raw[bid]) != c.value.AgentReceiptSHA256s[i] || agent.ExpectedTokenSHA256 != cToken.File.SHA256 {
			return errNativeMember
		}
		b, e := v.step(bid, "agent_migrate", agent.ID, agent.HostMachineIDSHA256, agent.ProofPublicKey)
		if e != nil {
			return e
		}
		var token nativeMemberOwnerTokenReadOriginal
		var process nativeMemberOwnerEnrollmentProcessOriginal
		valid := b.value.ServerPreparationReceiptSHA256 == nativeMemberRawSHA(v.raw[aID]) && !b.value.StartedAt.Before(a.value.CompletedAt) && !b.value.CompletedAt.After(c.value.StartedAt) && nativeMemberOwnerDecode(b.raw[b.value.TokenAfterOriginalID], &token) == nil && token.File.Path == agent.TokenFile && token.File.SHA256 == agent.ExpectedTokenSHA256 && nativeMemberOwnerDecode(b.raw[b.value.ProcessAfterOriginalID], &process) == nil && process.ConfigurationFile == agent.ConfigurationFile && process.ConfigurationSHA256 == agent.ConfigurationSHA256 && process.ExecutableSHA256 == agent.ExecutableSHA256
		b.close()
		if !valid {
			return errNativeMember
		}
		consumer := p.Consumers[i]
		if consumer.ID != agent.ID || consumer.Role != "historical_k3s_agent_node_only" || consumer.ConfigSHA256 != agent.ConfigurationSHA256 || consumer.CredentialSHA256 != aToken.File.CredentialSHA256 {
			return errNativeMember
		}
	}
	var prepared, rotated nativeMemberOwnerEnrollmentProcessOriginal
	if nativeMemberOwnerDecode(a.raw[a.value.ProcessAfterOriginalID], &prepared) != nil || nativeMemberOwnerDecode(c.raw[c.value.ProcessAfterOriginalID], &rotated) != nil || prepared.PID != rotated.PID || prepared.StartTicks != rotated.StartTicks || prepared.BootID != rotated.BootID {
		return errNativeMember
	}
	backend := v.contracts.backends.Items[0]
	beforeRaw, e := v.get(p.HostBeforeOriginalID, nativeMemberInstallerHostKind)
	if e != nil {
		return e
	}
	afterRaw, e := v.get(p.HostAfterOriginalID, nativeMemberInstallerHostKind)
	if e != nil {
		return e
	}
	wantHost := nativeMemberInstallerHostExpected{backend.ID, backend.ExecutablePath, backend.ExecutableSHA256, backend.ExecutableBytes}
	before, bend, e := nativeMemberInstallerVerifyHost(beforeRaw, wantHost, v.parent.now, v.age)
	if e != nil {
		return e
	}
	after, aend, e := nativeMemberInstallerVerifyHost(afterRaw, wantHost, v.parent.now, v.age)
	if e != nil || !nativeMemberInstallerSameHost(before, after) || before.PID != v.host.PID || before.StartTicks != v.host.StartTicks || before.BootID != v.host.BootID || v.cap(before.CompletedAt, bend, false) != nil || v.cap(after.CompletedAt, aend, false) != nil {
		return errNativeMember
	}
	coverageRaw, e := v.get(p.CoverageOriginalID, nativeMemberInstallerCoverageKind)
	if e != nil {
		return e
	}
	want := nativeMemberInstallerCoveragePins(v.inventory)
	coverage, end, e := nativeMemberInstallerVerifyCoverage(coverageRaw, backend.ID, nativeMemberOwnerScopeSHA(v.scope), nativeMemberRawSHA(beforeRaw), before, want, v.parent.now, v.age)
	if e != nil || coverage.CompletedAt.Before(c.value.CompletedAt) || after.StartedAt.Before(coverage.CompletedAt) || v.cap(coverage.CompletedAt, end, false) != nil || v.inventory.Enrollment.ExistingInputs != nil && coverage.Effective.TokenFile != nativeMemberInstallerEnrollmentServerInputPath(v.inventory.Enrollment) {
		return errNativeMember
	}
	outer, inner := v.coverage, coverage
	outer.ContextSHA256, inner.ContextSHA256 = "", ""
	if !nativeMemberInstallerSameCoverage(outer, inner) {
		return errNativeMember
	}
	// Either the exact historical restart process still owns these inputs,
	// or all actual current input mtime+ctime facts predate systemd's current
	// service-start floor. A new PID is not itself an enrollment mutation.
	historical := len(v.inventory.ConfigurationDropIns) == 0 && before.PID == rotated.PID && before.StartTicks == rotated.StartTicks && before.BootID == rotated.BootID
	for _, process := range []nativeMemberOwnerEnrollmentProcessOriginal{prepared, rotated} {
		if process.HostMachineIDSHA256 != v.inventory.HostMachineIDSHA256 || process.ExecutableSHA256 != backend.ExecutableSHA256 || process.ConfigurationFile != v.inventory.K3sConfigurationFile || process.ConfigurationSHA256 != v.inventory.K3sConfigurationSHA256 {
			return errNativeMember
		}
		historical = historical && process.UnitFragment == coverage.UnitFragment && reflect.DeepEqual(process.UnitDropIns, coverage.UnitDropIns) && reflect.DeepEqual(process.EnvironmentFiles, coverage.EnvironmentFiles) && process.EnvironmentSHA256 == coverage.ProcessEnvironmentSHA && process.LoadedExecStartSHA256 == coverage.LoadedExecStartSHA256
	}
	if !historical {
		if !nativeMemberRevisionUTC(coverage.LoadedServiceStartedAt) || coverage.LoadedServiceStartedAt.Nanosecond() != 0 || coverage.LoadedServiceStartedAt.After(coverage.StartedAt) {
			return errNativeMember
		}
		for _, f := range coverage.LoadedInputFiles {
			if !f.ModifiedAt.Before(coverage.LoadedServiceStartedAt) || !f.ChangedAt.Before(coverage.LoadedServiceStartedAt) {
				return errNativeMember
			}
		}
	}
	server, node := "", ""
	if len(p.AuthenticationFiles) != 1 {
		return errNativeMember
	}
	for _, file := range p.AuthenticationFiles {
		if file.Path != "/var/lib/rancher/k3s/server/cred/passwd" || file.UID != 0 || file.Mode != 0600 || !nativeMemberCustodySHA(file.SHA256) {
			return errNativeMember
		}
		for _, entry := range file.Entries {
			if !nativeMemberCustodySHA(entry.CredentialSHA256) {
				return errNativeMember
			}
			switch entry.User {
			case "server":
				if server != "" || !reflect.DeepEqual(entry.Groups, []string{"k3s:server"}) {
					return errNativeMember
				}
				server = entry.CredentialSHA256
			case "node":
				if node != "" || !reflect.DeepEqual(entry.Groups, []string{"k3s:agent"}) {
					return errNativeMember
				}
				node = entry.CredentialSHA256
			default:
				for _, group := range entry.Groups {
					if group == "k3s:server" {
						return errNativeMember
					}
				}
			}
		}
	}
	if server == "" || node == "" || server == node || node != cToken.File.CredentialSHA256 {
		return errNativeMember
	}
	var currentServer nativeMemberOwnerTokenReadOriginal
	for _, target := range []struct {
		id, path, user, password string
		secure                   bool
	}{{"input", v.inventory.Enrollment.AgentTokenFile, "node", node, false}, {"output", "/var/lib/rancher/k3s/server/agent-token", "node", node, true}, {"server", v.inventory.Enrollment.ServerTokenFile, "server", server, false}} {
		raw, e := v.get("enrollment-current-token-"+target.id, "native_placement_token_file_read_v1")
		var token nativeMemberOwnerTokenReadOriginal
		if e != nil || nativeMemberOwnerDecode(raw, &token) != nil || token.Schema != "native_placement_token_file_read_v1" || token.Scope != v.scope || token.SystemSourceCommit != v.descriptor.SystemSourceCommit || token.File.Path != target.path || token.File.User != target.user || token.File.CredentialSHA256 != target.password || !nativeMemberCustodySHA(token.File.SHA256) || target.secure && token.File.Encoding != "k3s_secure_token_v1" {
			return errNativeMember
		}
		if _, e = v.clock(token.StartedAt, token.CompletedAt, false); e != nil {
			return e
		}
		if target.id == "server" {
			currentServer = token
		}
	}
	if v.enrollmentInputsCurrent(currentServer) != nil {
		return errNativeMember
	}
	nodeRaw, e := v.get("enrollment-current-auth-node", "native_placement_enrollment_auth_original_v1")
	if e != nil {
		return e
	}
	deniedRaw, e := v.get("enrollment-current-auth-server", "native_placement_enrollment_auth_original_v1")
	if e != nil {
		return e
	}
	if v.auth(nodeRaw, "/v1-k3s/config", node, 200, false) != nil || v.auth(deniedRaw, "/v1-k3s/server-bootstrap", node, 403, false) != nil {
		return errNativeMember
	}
	return nil
}

func nativeMemberOwnerTemplateUsesSecret(template map[string]any, container, name, key string) bool {
	spec := nativeMemberInstallerMap(template["spec"])
	containers, ok := spec["containers"].([]any)
	if !ok {
		return false
	}
	mounted := map[string]bool{}
	for _, raw := range containers {
		c := nativeMemberInstallerMap(raw)
		if c["name"] != container {
			continue
		}
		mounts, _ := c["volumeMounts"].([]any)
		for _, raw := range mounts {
			m := nativeMemberInstallerMap(raw)
			if m["readOnly"] == true && nativeMemberInstallerString(m["mountPath"]) != "" && nativeMemberInstallerString(m["subPathExpr"]) == "" {
				mounted[nativeMemberInstallerString(m["name"])] = true
			}
		}
		env, _ := c["env"].([]any)
		for _, raw := range env {
			e := nativeMemberInstallerMap(raw)
			r := nativeMemberInstallerMap(nativeMemberInstallerMap(e["valueFrom"])["secretKeyRef"])
			if r["name"] == name && r["key"] == key && nativeMemberInstallerString(e["value"]) == "" && r["optional"] != true {
				return true
			}
		}
	}
	volumes, _ := spec["volumes"].([]any)
	for _, raw := range volumes {
		volume := nativeMemberInstallerMap(raw)
		if !mounted[nativeMemberInstallerString(volume["name"])] {
			continue
		}
		secret := nativeMemberInstallerMap(volume["secret"])
		if secret["secretName"] != name || secret["optional"] == true {
			continue
		}
		items, present := secret["items"].([]any)
		if !present {
			return true
		}
		for _, raw := range items {
			if nativeMemberInstallerMap(raw)["key"] == key {
				return true
			}
		}
	}
	return false
}

func nativeMemberOwnerNativeQualification(raw []byte, source, binarySHA string, binaryBytes int64) bool {
	var r struct {
		Schema       string           `json:"schema"`
		Platform     string           `json:"platform"`
		SourceCommit string           `json:"source_commit"`
		BinarySHA256 string           `json:"binary_sha256"`
		BinaryBytes  int64            `json:"binary_bytes"`
		ELFMachine   string           `json:"elf_machine"`
		BuildInfo    *debug.BuildInfo `json:"build_info"`
		NativeSource struct {
			Schema             int      `json:"schema"`
			SourceCommit       string   `json:"source_commit"`
			AdapterVersion     string   `json:"adapter_version"`
			Operations         []string `json:"operations"`
			MTLSRequired       bool     `json:"native_rpc_mtls_required"`
			AMQPActivation     bool     `json:"native_amqp_activation_supported"`
			NotProductionProof bool     `json:"default_off_source_contract_not_production_qualification"`
		} `json:"native_source"`
		SourceBasis string `json:"source_verification_basis"`
		NotLive     bool   `json:"not_live_or_provider_qualification"`
	}
	if nativeMemberInstallerAPIJSON(raw, &r, false) != nil || r.Schema != "hcloud_native_platform_binary_qualification_v1" || r.SourceCommit != source || r.BinarySHA256 != binarySHA || !nativeMemberCustodySHA(binarySHA) || r.BinaryBytes != binaryBytes || binaryBytes < 1 || binaryBytes > 128<<20 || r.SourceBasis != "actual_early_native_worker_source_return" || !r.NotLive || r.BuildInfo == nil || r.BuildInfo.Path != "github.com/dakasa-yggdrasil/integration-hetzner" || r.BuildInfo.Main.Path != r.BuildInfo.Path {
		return false
	}
	arch := ""
	switch r.Platform {
	case "linux/amd64":
		if r.ELFMachine != "EM_X86_64" {
			return false
		}
		arch = "amd64"
	case "linux/arm64":
		if r.ELFMachine != "EM_AARCH64" {
			return false
		}
		arch = "arm64"
	default:
		return false
	}
	settings := map[string]string{}
	for _, s := range r.BuildInfo.Settings {
		if _, ok := settings[s.Key]; ok {
			return false
		}
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != "linux" || settings["GOARCH"] != arch || settings["CGO_ENABLED"] != "0" || settings["-trimpath"] != "true" {
		return false
	}
	if _, invented := settings["-ldflags"]; invented {
		return false
	}
	n := r.NativeSource
	if n.Schema != 1 || n.SourceCommit != source || n.AdapterVersion == "" || !n.MTLSRequired || n.AMQPActivation || !n.NotProductionProof || len(n.Operations) != 4 {
		return false
	}
	ops := map[string]bool{"ensure_native_worker": true, "observe_native_worker": true, "observe_native_worker_cleanup": true, "destroy_native_worker": true}
	for _, op := range n.Operations {
		if !ops[op] {
			return false
		}
		delete(ops, op)
	}
	return true
}

type nativeMemberOwnerCommandOriginal struct {
	Schema              string                          `json:"schema"`
	Scope               nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit  string                          `json:"system_source_commit"`
	CommandSourceCommit string                          `json:"command_source_commit"`
	CommandID           string                          `json:"command_id"`
	Operation           string                          `json:"operation"`
	ExecutablePath      string                          `json:"executable_path"`
	ExecutableSHA256    string                          `json:"executable_sha256"`
	PublicArgv          []string                        `json:"public_argv"`
	HostMachineIDSHA256 string                          `json:"host_machine_id_sha256"`
	BootID              string                          `json:"boot_id"`
	UID                 uint32                          `json:"uid"`
	PID                 int                             `json:"pid"`
	StartTicks          uint64                          `json:"start_ticks"`
	StartedAt           time.Time                       `json:"started_at"`
	CompletedAt         time.Time                       `json:"completed_at"`
	ExitCode            int                             `json:"exit_code"`
	StdoutB64URL        string                          `json:"stdout_b64url"`
	StdoutReadEOF       bool                            `json:"stdout_read_eof"`
	StderrReadEOF       bool                            `json:"stderr_read_eof"`
	PipesCloseOK        bool                            `json:"pipes_close_ok"`
	WaitReturned        bool                            `json:"wait_returned"`
	ContextFailed       bool                            `json:"context_failed"`
	TransportErrorClass string                          `json:"transport_error_class"`
}

type nativeMemberOwnerEnrollmentBarrierOriginal struct {
	Schema               string                                        `json:"schema"`
	Scope                nativeMemberInstallerOwnerScope               `json:"scope"`
	StartedAt            time.Time                                     `json:"started_at"`
	CompletedAt          time.Time                                     `json:"completed_at"`
	ActionOriginalID     string                                        `json:"action_original_id"`
	HostBeforeOriginalID string                                        `json:"host_before_original_id"`
	HostAfterOriginalID  string                                        `json:"host_after_original_id"`
	CoverageOriginalID   string                                        `json:"coverage_original_id"`
	AuthenticationFiles  []nativeMemberOwnerAuthenticationFileOriginal `json:"authentication_files"`
	Consumers            []nativeMemberOwnerCredentialConsumerOriginal `json:"consumers"`
	EnrollmentRequests   []nativeMemberOwnerEnrollmentRequestOriginal  `json:"enrollment_requests"`
}

type nativeMemberOwnerAuthenticationFileOriginal struct {
	Path    string                                 `json:"path"`
	SHA256  string                                 `json:"sha256"`
	UID     uint32                                 `json:"uid"`
	Mode    uint32                                 `json:"mode"`
	Entries []nativeMemberOwnerAuthenticationEntry `json:"entries"`
}

type nativeMemberOwnerAuthenticationEntry struct {
	User             string   `json:"user"`
	Groups           []string `json:"groups"`
	CredentialRef    string   `json:"credential_ref"`
	CredentialSHA256 string   `json:"credential_sha256"`
}

type nativeMemberOwnerEnrollmentRequestOriginal struct {
	ID            string `json:"id"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref"`
	State         string `json:"state"`
	OriginalID    string `json:"original_id"`
}

type nativeMemberOwnerCredentialInventoryOriginal struct {
	Schema                  string                                        `json:"schema"`
	Scope                   nativeMemberInstallerOwnerScope               `json:"scope"`
	StartedAt               time.Time                                     `json:"started_at"`
	CompletedAt             time.Time                                     `json:"completed_at"`
	ExpectedInventorySHA256 string                                        `json:"expected_inventory_sha256"`
	Consumers               []nativeMemberOwnerCredentialConsumerOriginal `json:"consumers"`
}

type nativeMemberOwnerCredentialConsumerOriginal struct {
	ID                             string                                     `json:"id"`
	Role                           string                                     `json:"role"`
	Parent                         model.CapacityNativeWorkerMemberController `json:"parent"`
	PodUID                         string                                     `json:"pod_uid"`
	PodResourceVersion             string                                     `json:"pod_resource_version"`
	Container                      string                                     `json:"container"`
	ContainerID                    string                                     `json:"container_id"`
	StartedAt                      time.Time                                  `json:"started_at"`
	Image                          string                                     `json:"image"`
	SourceCommit                   string                                     `json:"source_commit"`
	ConfigSHA256                   string                                     `json:"config_sha256"`
	CredentialRef                  string                                     `json:"credential_ref"`
	CredentialSHA256               string                                     `json:"credential_sha256"`
	ImmutableSecretNamespace       string                                     `json:"immutable_secret_namespace"`
	ImmutableSecretName            string                                     `json:"immutable_secret_name"`
	ImmutableSecretUID             string                                     `json:"immutable_secret_uid"`
	ImmutableSecretResourceVersion string                                     `json:"immutable_secret_resource_version"`
	ImmutableSecretOriginalID      string                                     `json:"immutable_secret_original_id"`
	SDKBindingName                 string                                     `json:"sdk_binding_name"`
	SDKScopeSHA256                 string                                     `json:"sdk_scope_sha256"`
	NativeOriginalIDs              []string                                   `json:"native_original_ids"`
}

type nativeMemberOwnerProviderIsolationOriginal struct {
	Schema                 string                                  `json:"schema"`
	Scope                  nativeMemberInstallerOwnerScope         `json:"scope"`
	StartedAt              time.Time                               `json:"started_at"`
	CompletedAt            time.Time                               `json:"completed_at"`
	Provider               string                                  `json:"provider"`
	APIScopeContractSHA256 string                                  `json:"api_scope_contract_sha256"`
	MarkerID               int64                                   `json:"marker_id"`
	MarkerName             string                                  `json:"marker_name"`
	MarkerFingerprint      string                                  `json:"marker_fingerprint"`
	MarkerPublicKey        string                                  `json:"marker_public_key"`
	MarkerCreateOriginalID string                                  `json:"marker_create_original_id"`
	NativeBeforeOriginalID string                                  `json:"native_before_original_id"`
	NativeAfterOriginalID  string                                  `json:"native_after_original_id"`
	NativeConsumerID       string                                  `json:"native_consumer_id"`
	LegacyTokens           []nativeMemberOwnerLegacyTokenExclusion `json:"legacy_tokens"`
	GlobalLegacyHistory    string                                  `json:"global_legacy_history"`
}

type nativeMemberOwnerLegacyTokenExclusion struct {
	CredentialRef                   string   `json:"credential_ref"`
	CredentialSHA256                string   `json:"credential_sha256"`
	ConsumerIDs                     []string `json:"consumer_ids"`
	AuthenticationControlOriginalID string   `json:"authentication_control_original_id"`
	MarkerReadOriginalID            string   `json:"marker_read_original_id"`
}

type nativeMemberOwnerLegacyQuiescenceOriginal struct {
	Schema                       string                          `json:"schema"`
	Scope                        nativeMemberInstallerOwnerScope `json:"scope"`
	StartedAt                    time.Time                       `json:"started_at"`
	CompletedAt                  time.Time                       `json:"completed_at"`
	CADeploymentBeforeOriginalID string                          `json:"ca_deployment_before_original_id"`
	CADeploymentAfterOriginalID  string                          `json:"ca_deployment_after_original_id"`
	CAPodListBeforeOriginalID    string                          `json:"ca_pod_list_before_original_id"`
	CAPodListAfterOriginalID     string                          `json:"ca_pod_list_after_original_id"`
	HostProcessBeforeOriginalID  string                          `json:"host_process_before_original_id"`
	HostProcessAfterOriginalID   string                          `json:"host_process_after_original_id"`
	RestartGuardOriginalIDs      []string                        `json:"restart_guard_original_ids"`
	ProviderIsolationOriginalID  string                          `json:"provider_isolation_original_id"`
	GlobalLegacyHistory          string                          `json:"global_legacy_history"`
}

type nativeMemberOwnerSecretOriginal struct {
	Schema                  string                          `json:"schema"`
	Scope                   nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit      string                          `json:"system_source_commit"`
	Origin                  string                          `json:"origin"`
	Path                    string                          `json:"path"`
	Principal               string                          `json:"principal"`
	ClientCertificateB64URL string                          `json:"client_certificate_b64url"`
	ServerCertificateB64URL string                          `json:"server_certificate_b64url"`
	StartedAt               time.Time                       `json:"started_at"`
	CompletedAt             time.Time                       `json:"completed_at"`
	HTTPStatus              int                             `json:"http_status"`
	ResponseSHA256          string                          `json:"response_sha256"`
	Namespace               string                          `json:"namespace"`
	Name                    string                          `json:"name"`
	UID                     string                          `json:"uid"`
	ResourceVersion         string                          `json:"resource_version"`
	Immutable               bool                            `json:"immutable"`
	DataKey                 string                          `json:"data_key"`
	CredentialRef           string                          `json:"credential_ref"`
	CredentialSHA256        string                          `json:"credential_sha256"`
	BodyReadEOF             bool                            `json:"body_read_eof"`
	BodyCloseOK             bool                            `json:"body_close_ok"`
	ContextFailed           bool                            `json:"context_failed"`
	TransportErrorClass     string                          `json:"transport_error_class"`
}

type nativeMemberOwnerTokenFileOriginal struct {
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	User             string `json:"user"`
	CredentialSHA256 string `json:"credential_sha256"`
	Encoding         string `json:"encoding"`
}

type nativeMemberOwnerTokenReadOriginal struct {
	Schema             string                             `json:"schema"`
	Scope              nativeMemberInstallerOwnerScope    `json:"scope"`
	SystemSourceCommit string                             `json:"system_source_commit"`
	StartedAt          time.Time                          `json:"started_at"`
	CompletedAt        time.Time                          `json:"completed_at"`
	File               nativeMemberOwnerTokenFileOriginal `json:"file"`
}

type nativeMemberOwnerConsumerReadOriginal struct {
	Schema                        string                          `json:"schema"`
	Scope                         nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit            string                          `json:"system_source_commit"`
	StartedAt                     time.Time                       `json:"started_at"`
	CompletedAt                   time.Time                       `json:"completed_at"`
	ConsumerID                    string                          `json:"consumer_id"`
	PodOriginalID                 string                          `json:"pod_original_id"`
	PodUID                        string                          `json:"pod_uid"`
	PodResourceVersion            string                          `json:"pod_resource_version"`
	ContainerID                   string                          `json:"container_id"`
	PID                           int                             `json:"pid"`
	StartTicks                    uint64                          `json:"start_ticks"`
	CgroupSHA256                  string                          `json:"cgroup_sha256"`
	EnvironmentSHA256             string                          `json:"environment_sha256"`
	ExecutableSHA256              string                          `json:"executable_sha256"`
	QualifiedSourceCommit         string                          `json:"qualified_source_commit"`
	BinaryQualificationOriginalID string                          `json:"binary_qualification_original_id"`
	ExecutableBytes               int64                           `json:"executable_bytes"`
	CredentialEnvironment         string                          `json:"credential_environment"`
	ConfigurationFile             string                          `json:"configuration_file"`
	ConfigurationSHA256           string                          `json:"configuration_sha256"`
	BindingName                   string                          `json:"binding_name"`
	BindingSourceCommit           string                          `json:"binding_source_commit"`
	ProjectID                     string                          `json:"project_id"`
	CredentialFile                string                          `json:"credential_file"`
	CredentialFileSHA256          string                          `json:"credential_file_sha256"`
	CredentialSHA256              string                          `json:"credential_sha256"`
}

type nativeMemberOwnerProviderHTTPOriginal struct {
	Schema                         string                          `json:"schema"`
	Scope                          nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit             string                          `json:"system_source_commit"`
	CredentialRef                  string                          `json:"credential_ref"`
	CredentialSHA256               string                          `json:"credential_sha256"`
	Origin                         string                          `json:"origin"`
	Method                         string                          `json:"method"`
	Path                           string                          `json:"path"`
	StartedAt                      time.Time                       `json:"started_at"`
	CompletedAt                    time.Time                       `json:"completed_at"`
	ServerName                     string                          `json:"server_name"`
	VerifiedCertificateChainB64URL []string                        `json:"verified_certificate_chain_b64url"`
	RequestIDValues                []string                        `json:"request_id_values"`
	HTTPStatus                     int                             `json:"http_status"`
	RequestB64URL                  string                          `json:"request_b64url"`
	ResponseB64URL                 string                          `json:"response_b64url"`
	BodyReadEOF                    bool                            `json:"body_read_eof"`
	BodyCloseOK                    bool                            `json:"body_close_ok"`
	ContextFailed                  bool                            `json:"context_failed"`
	TransportErrorClass            string                          `json:"transport_error_class"`
}

type nativeMemberOwnerEnrollmentStepOriginal struct {
	Schema                         string                          `json:"schema"`
	Scope                          nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit             string                          `json:"system_source_commit"`
	Step                           string                          `json:"step"`
	ConsumerID                     string                          `json:"consumer_id"`
	HostMachineIDSHA256            string                          `json:"host_machine_id_sha256"`
	StartedAt                      time.Time                       `json:"started_at"`
	CompletedAt                    time.Time                       `json:"completed_at"`
	ConfigurationBeforeOriginalID  string                          `json:"configuration_before_original_id"`
	ConfigurationAfterOriginalID   string                          `json:"configuration_after_original_id"`
	TokenBeforeOriginalID          string                          `json:"token_before_original_id"`
	TokenAfterOriginalID           string                          `json:"token_after_original_id"`
	ProcessBeforeOriginalID        string                          `json:"process_before_original_id"`
	ProcessAfterOriginalID         string                          `json:"process_after_original_id"`
	NodeAuthenticationOriginalID   string                          `json:"node_authentication_original_id"`
	ServerDenialOriginalID         string                          `json:"server_denial_original_id"`
	CommandOriginalID              string                          `json:"command_original_id"`
	FileCASOriginalIDs             []string                        `json:"file_cas_original_ids"`
	ServerPreparationReceiptSHA256 string                          `json:"server_preparation_receipt_sha256"`
	AgentReceiptSHA256s            []string                        `json:"agent_receipt_sha256s"`
}

type nativeMemberOwnerEnrollmentStepIndex struct {
	Schema              string                            `json:"schema"`
	Scope               nativeMemberInstallerOwnerScope   `json:"scope"`
	SystemSourceCommit  string                            `json:"system_source_commit"`
	Step                string                            `json:"step"`
	ConsumerID          string                            `json:"consumer_id"`
	HostMachineIDSHA256 string                            `json:"host_machine_id_sha256"`
	Originals           []nativeMemberCustodyManifestItem `json:"originals"`
}

type nativeMemberOwnerEnrollmentFileOriginal struct {
	Schema             string                          `json:"schema"`
	Scope              nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit string                          `json:"system_source_commit"`
	StartedAt          time.Time                       `json:"started_at"`
	CompletedAt        time.Time                       `json:"completed_at"`
	Path               string                          `json:"path"`
	BeforeSHA256       string                          `json:"before_sha256"`
	AfterSHA256        string                          `json:"after_sha256"`
	UID                uint32                          `json:"uid"`
	Mode               uint32                          `json:"mode"`
	WriteExposed       bool                            `json:"write_exposed"`
	DirectorySynced    bool                            `json:"directory_synced"`
}

type nativeMemberOwnerEnrollmentProcessOriginal struct {
	Schema                string                              `json:"schema"`
	Scope                 nativeMemberInstallerOwnerScope     `json:"scope"`
	SystemSourceCommit    string                              `json:"system_source_commit"`
	StartedAt             time.Time                           `json:"started_at"`
	CompletedAt           time.Time                           `json:"completed_at"`
	HostMachineIDSHA256   string                              `json:"host_machine_id_sha256"`
	BootID                string                              `json:"boot_id"`
	Unit                  string                              `json:"unit"`
	PID                   int                                 `json:"pid"`
	StartTicks            uint64                              `json:"start_ticks"`
	ExecutableSHA256      string                              `json:"executable_sha256"`
	UnitFragment          nativeMemberInstallerLocalFilePin   `json:"unit_fragment"`
	UnitDropIns           []nativeMemberInstallerLocalFilePin `json:"unit_dropins"`
	EnvironmentFiles      []nativeMemberInstallerLocalFilePin `json:"environment_files"`
	ConfigurationFile     string                              `json:"configuration_file"`
	ConfigurationSHA256   string                              `json:"configuration_sha256"`
	EnvironmentSHA256     string                              `json:"environment_sha256"`
	LoadedExecStartSHA256 string                              `json:"loaded_exec_start_sha256"`
	Server                string                              `json:"server"`
	TokenFile             string                              `json:"token_file"`
}

type nativeMemberOwnerEnrollmentAuthOriginal struct {
	Schema                         string                          `json:"schema"`
	Scope                          nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit             string                          `json:"system_source_commit"`
	StartedAt                      time.Time                       `json:"started_at"`
	CompletedAt                    time.Time                       `json:"completed_at"`
	Origin                         string                          `json:"origin"`
	ServerName                     string                          `json:"server_name"`
	Path                           string                          `json:"path"`
	User                           string                          `json:"user"`
	CredentialSHA256               string                          `json:"credential_sha256"`
	HTTPStatus                     int                             `json:"http_status"`
	BodySHA256                     string                          `json:"body_sha256"`
	VerifiedCertificateChainB64URL []string                        `json:"verified_certificate_chain_b64url"`
	BodyReadEOF                    bool                            `json:"body_read_eof"`
	BodyCloseOK                    bool                            `json:"body_close_ok"`
	ContextFailed                  bool                            `json:"context_failed"`
	TransportErrorClass            string                          `json:"transport_error_class"`
}

type nativeMemberOwnerQuiescenceHTTPOriginal struct {
	Schema                  string                          `json:"schema"`
	Scope                   nativeMemberInstallerOwnerScope `json:"scope"`
	SystemSourceCommit      string                          `json:"system_source_commit"`
	Origin                  string                          `json:"origin"`
	Method                  string                          `json:"method"`
	Path                    string                          `json:"path"`
	Principal               string                          `json:"principal"`
	ClientCertificateB64URL string                          `json:"client_certificate_b64url"`
	ServerCertificateB64URL string                          `json:"server_certificate_b64url"`
	StartedAt               time.Time                       `json:"started_at"`
	CompletedAt             time.Time                       `json:"completed_at"`
	HTTPStatus              int                             `json:"http_status"`
	RequestB64URL           string                          `json:"request_b64url"`
	ResponseB64URL          string                          `json:"response_b64url"`
	BodyReadEOF             bool                            `json:"body_read_eof"`
	BodyCloseOK             bool                            `json:"body_close_ok"`
	ContextFailed           bool                            `json:"context_failed"`
	TransportErrorClass     string                          `json:"transport_error_class"`
}

type nativeMemberOwnerQuiescenceProcess struct {
	PID          int    `json:"pid"`
	StartTicks   uint64 `json:"start_ticks"`
	CgroupSHA256 string `json:"cgroup_sha256"`
}

type nativeMemberOwnerQuiescenceProcessOriginal struct {
	Schema               string                               `json:"schema"`
	Scope                nativeMemberInstallerOwnerScope      `json:"scope"`
	SystemSourceCommit   string                               `json:"system_source_commit"`
	StartedAt            time.Time                            `json:"started_at"`
	CompletedAt          time.Time                            `json:"completed_at"`
	HostMachineIDSHA256  string                               `json:"host_machine_id_sha256"`
	BootID               string                               `json:"boot_id"`
	OriginalPodUIDs      []string                             `json:"original_pod_uids"`
	OriginalContainerIDs []string                             `json:"original_container_ids"`
	Processes            []nativeMemberOwnerQuiescenceProcess `json:"processes"`
}

func (nativeMemberOwnerCommandOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerCommandOriginal) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerEnrollmentBarrierOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentBarrierOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerAuthenticationFileOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerAuthenticationFileOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerAuthenticationEntry) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerAuthenticationEntry) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentRequestOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentRequestOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerCredentialInventoryOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerCredentialInventoryOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerCredentialConsumerOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerCredentialConsumerOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerProviderIsolationOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerProviderIsolationOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerLegacyTokenExclusion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerLegacyTokenExclusion) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerLegacyQuiescenceOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerLegacyQuiescenceOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerSecretOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerSecretOriginal) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerTokenFileOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerTokenFileOriginal) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerTokenReadOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerTokenReadOriginal) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerConsumerReadOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerConsumerReadOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerProviderHTTPOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerProviderHTTPOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentStepOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentStepOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentStepIndex) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentStepIndex) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentFileOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentFileOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentProcessOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentProcessOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentAuthOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentAuthOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerQuiescenceHTTPOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerQuiescenceHTTPOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerQuiescenceProcess) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerQuiescenceProcess) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberOwnerQuiescenceProcessOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerQuiescenceProcessOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

const nativeMemberOwnerQuiescenceMarker = "native-placement-legacy-ca-quiescence"

func (v *nativeMemberOwnerVerifier) qhttp(id, method, path string, status int, historical bool) (nativeMemberOwnerQuiescenceHTTPOriginal, []byte, error) {
	var zero nativeMemberOwnerQuiescenceHTTPOriginal
	raw, e := v.get(id, "native_placement_owner_quiescence_http_original_v1")
	var o nativeMemberOwnerQuiescenceHTTPOriginal
	b := v.contracts.backends.Items[0]
	credential := v.profile.Quiescence.OwnerCredential
	if e != nil || nativeMemberOwnerDecode(raw, &o) != nil || o.Schema != "native_placement_owner_quiescence_http_original_v1" || o.Scope != v.scope || o.SystemSourceCommit != v.descriptor.SystemSourceCommit || o.Origin != b.Origin || o.Method != method || o.Path != path || o.Principal != credential.Principal || o.HTTPStatus != status || !o.BodyReadEOF || !o.BodyCloseOK || o.ContextFailed || o.TransportErrorClass != "" {
		return zero, nil, errNativeMember
	}
	if _, e = v.clock(o.StartedAt, o.CompletedAt, historical); e != nil {
		return zero, nil, e
	}
	at := v.parent.now
	if historical {
		at = o.CompletedAt
	}
	end, e := v.apiCertificates(o.ClientCertificateB64URL, o.ServerCertificateB64URL, credential, historical, at)
	if e != nil || v.cap(o.CompletedAt, end, historical) != nil {
		return zero, nil, errNativeMember
	}
	request, e := nativeMemberInstallerBase64(o.RequestB64URL, 128<<10)
	if e != nil {
		return zero, nil, e
	}
	getOK := method != "GET" || len(request) == 0
	clear(request)
	if !getOK {
		return zero, nil, errNativeMember
	}
	body, e := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
	if e != nil {
		return zero, nil, e
	}
	return o, body, nil
}

func (v *nativeMemberOwnerVerifier) rbac(prefix, caID string, ca nativeMemberInstallerLegacyItem, historical bool) ([]string, error) {
	ids := []string{}
	pages := func(phase, resource string) ([][]byte, error) {
		out := [][]byte{}
		token := ""
		last := time.Time{}
		for i := 0; i < 16; i++ {
			path := "/apis/rbac.authorization.k8s.io/v1/" + resource + "?limit=32"
			if i > 0 {
				path = "/apis/rbac.authorization.k8s.io/v1/" + resource + "?limit=32&continue=" + url.QueryEscape(token)
			}
			id := prefix + "-rbac-" + phase + "-" + resource + "-page-" + strconv.Itoa(i)
			o, body, e := v.qhttp(id, "GET", path, 200, historical)
			if e != nil || !last.IsZero() && o.StartedAt.Before(last) {
				clear(body)
				for _, b := range out {
					clear(b)
				}
				return nil, errNativeMember
			}
			last = o.CompletedAt
			out = append(out, body)
			ids = append(ids, id)
			var p struct {
				Metadata struct {
					Continue string `json:"continue"`
				} `json:"metadata"`
			}
			if nativeMemberInstallerAPIJSON(body, &p, false) != nil {
				for _, b := range out {
					clear(b)
				}
				return nil, errNativeMember
			}
			token = p.Metadata.Continue
			if token == "" {
				return out, nil
			}
		}
		for _, b := range out {
			clear(b)
		}
		return nil, errNativeMember
	}
	rb, e := pages("before", "clusterroles")
	if e != nil {
		return nil, e
	}
	defer func() {
		for _, b := range rb {
			clear(b)
		}
	}()
	bb, e := pages("before", "clusterrolebindings")
	if e != nil {
		return nil, e
	}
	defer func() {
		for _, b := range bb {
			clear(b)
		}
	}()
	dpls := map[string]*unstructured.Unstructured{}
	for _, consumer := range v.expected.Consumers {
		path, e := nativeMemberInstallerObjectPath(consumer.Parent.APIVersion, consumer.Parent.Kind, consumer.Parent.Namespace, consumer.Parent.Name)
		if e != nil {
			return nil, e
		}
		id := prefix + "-rbac-controller/" + consumer.ID
		_, body, e := v.qhttp(id, "GET", path, 200, historical)
		if e != nil {
			return nil, e
		}
		d, e := nativeMemberInstallerAPIObject(body)
		clear(body)
		if e != nil || d.GetKind() != "Deployment" || d.GetAPIVersion() != "apps/v1" || string(d.GetUID()) != consumer.Parent.UID || d.GetNamespace() != consumer.Parent.Namespace || d.GetName() != consumer.Parent.Name || d.GetDeletionTimestamp() != nil || d.GetResourceVersion() == "" {
			return nil, errNativeMember
		}
		containers, _, e := unstructured.NestedSlice(d.Object, "spec", "template", "spec", "containers")
		if e != nil || len(containers) != 1 || nativeMemberInstallerMap(containers[0])["name"] != consumer.Container || nativeMemberInstallerMap(containers[0])["image"] != consumer.Image {
			return nil, errNativeMember
		}
		dpls[string(d.GetUID())] = d
		ids = append(ids, id)
	}
	caPath, e := nativeMemberInstallerObjectPath(ca.Controller.APIVersion, ca.Controller.Kind, ca.Controller.Namespace, ca.Controller.Name)
	if e != nil {
		return nil, e
	}
	_, body, e := v.qhttp(caID, "GET", caPath, 200, historical)
	if e != nil {
		return nil, e
	}
	cad, e := nativeMemberInstallerAPIObject(body)
	clear(body)
	if e != nil || string(cad.GetUID()) != ca.ControllerUID || cad.GetNamespace() != ca.Controller.Namespace || cad.GetName() != ca.Controller.Name {
		return nil, errNativeMember
	}
	if old := dpls[ca.ControllerUID]; old != nil && !nativeMemberOwnerRBACSameController(old, cad) {
		return nil, errNativeMember
	}
	dpls[ca.ControllerUID] = cad
	subjects := []nativeMemberOwnerRBACSubject{}
	for _, d := range dpls {
		sa, _, e := unstructured.NestedString(d.Object, "spec", "template", "spec", "serviceAccountName")
		if e != nil {
			return nil, e
		}
		if sa == "" {
			sa = "default"
		}
		if len(validation.IsDNS1123Subdomain(sa)) != 0 {
			return nil, errNativeMember
		}
		ns := d.GetNamespace()
		subjects = append(subjects, nativeMemberOwnerRBACSubject{"system:serviceaccount:" + ns + ":" + sa, []string{"system:authenticated", "system:serviceaccounts", "system:serviceaccounts:" + ns}})
	}
	for _, pin := range v.contracts.backends.Items[0].Credentials {
		public := v.materials.files["api-client/"+pin.ID]
		certs, e := nativeMemberInstallerPublicCertificates(public)
		if e != nil || nativeMemberRawSHA(public) != pin.CertificateSHA256 || certs[0].IsCA || certs[0].Subject.CommonName != pin.Principal {
			return nil, errNativeMember
		}
		groups := append([]string{}, certs[0].Subject.Organization...)
		sort.Strings(groups)
		if !reflect.DeepEqual(groups, pin.Groups) {
			return nil, errNativeMember
		}
		groups = append(groups, "system:authenticated")
		subjects = append(subjects, nativeMemberOwnerRBACSubject{pin.Principal, groups})
	}
	if nativeMemberOwnerQualifyRBAC(rb, bb, subjects, nativeMemberOwnerQuiescenceName(v.scope)) != nil {
		return nil, errNativeMember
	}
	ra, e := pages("after", "clusterroles")
	if e != nil {
		return nil, e
	}
	defer func() {
		for _, b := range ra {
			clear(b)
		}
	}()
	ba, e := pages("after", "clusterrolebindings")
	if e != nil {
		return nil, e
	}
	defer func() {
		for _, b := range ba {
			clear(b)
		}
	}()
	if nativeMemberOwnerQualifyRBAC(ra, ba, subjects, nativeMemberOwnerQuiescenceName(v.scope)) != nil {
		return nil, errNativeMember
	}
	seen := map[string]bool{}
	for _, id := range ids {
		seen[id] = true
	}
	for id := range v.raw {
		if (strings.HasPrefix(id, prefix+"-rbac-before-") || strings.HasPrefix(id, prefix+"-rbac-after-")) && !seen[id] {
			return nil, errNativeMember
		}
	}
	return ids, nil
}

// View over authenticated historical raw bytes. Only the compiled namespace
// is removed; payload references/hashes/timestamps are never rewritten.
func (v *nativeMemberOwnerVerifier) quiescenceHistory() (*nativeMemberOwnerVerifier, error) {
	raw, e := v.get("quiescence-history-index", "native_placement_quiescence_action_manifest_v1")
	if e != nil {
		return nil, e
	}
	var header struct {
		Index     json.RawMessage `json:"index"`
		Signature string          `json:"signature"`
	}
	var index struct {
		Schema             string                            `json:"schema"`
		Scope              nativeMemberInstallerOwnerScope   `json:"scope"`
		SystemSourceCommit string                            `json:"system_source_commit"`
		Originals          []nativeMemberCustodyManifestItem `json:"originals"`
	}
	if nativeMemberOwnerDecode(raw, &header) != nil || nativeMemberOwnerDecode(header.Index, &index) != nil || index.Schema != "native_placement_quiescence_action_manifest_v1" || index.Scope != v.scope || index.SystemSourceCommit != v.descriptor.SystemSourceCommit || len(index.Originals) < 1 || len(index.Originals) > 128 {
		return nil, errNativeMember
	}
	pub, e := nativeMemberInstallerBase64(v.contracts.legacy.OwnerJournalPublicKey, ed25519.PublicKeySize)
	sig, se := nativeMemberInstallerBase64(header.Signature, ed25519.SignatureSize)
	if e != nil || se != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), append([]byte("native-placement-quiescence-action-v1\x00"), header.Index...), sig) {
		return nil, errNativeMember
	}
	h := *v
	h.raw = map[string][]byte{}
	h.manifest = map[string]nativeMemberCustodyManifestItem{}
	h.used = map[string]bool{}
	previous := ""
	for _, m := range index.Originals {
		id := "quiescence-history/" + m.ID
		actual := v.manifest[id]
		b := v.raw[id]
		if m.ID <= previous || !nativeMemberCustodyASCII(m.ID) || m.Kind != actual.Kind || m.BackendID != actual.BackendID || m.SHA256 != actual.SHA256 || m.Bytes != actual.Bytes || int64(len(b)) != m.Bytes || nativeMemberRawSHA(b) != m.SHA256 {
			return nil, errNativeMember
		}
		h.raw[m.ID], h.manifest[m.ID] = b, m
		previous = m.ID
	}
	for id := range v.raw {
		if strings.HasPrefix(id, "quiescence-history/") && h.raw[strings.TrimPrefix(id, "quiescence-history/")] == nil {
			return nil, errNativeMember
		}
	}
	return &h, nil
}

func nativeMemberOwnerQuiescenceObject(body, want []byte) (string, error) {
	a, e := nativeMemberInstallerAPIObject(body)
	b, e2 := nativeMemberInstallerAPIObject(want)
	if e != nil || e2 != nil || a.GetAPIVersion() != b.GetAPIVersion() || a.GetKind() != b.GetKind() || a.GetName() != b.GetName() || !nativeMemberRevisionUUID(string(a.GetUID())) || a.GetResourceVersion() == "" || a.GetDeletionTimestamp() != nil || !reflect.DeepEqual(a.Object["spec"], b.Object["spec"]) {
		return "", errNativeMember
	}
	return string(a.GetUID()), nil
}

func (v *nativeMemberOwnerVerifier) quiescence(id string) error {
	raw, e := v.get(id, "native_placement_legacy_quiescence_original_v1")
	var p nativeMemberOwnerLegacyQuiescenceOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &p) != nil || p.Schema != "native_placement_legacy_quiescence_original_v1" || p.Scope != v.scope || p.GlobalLegacyHistory != "UNKNOWN" || p.ProviderIsolationOriginalID != "provider-isolation" {
		return errNativeMember
	}
	if _, e = v.clock(p.StartedAt, p.CompletedAt, false); e != nil {
		return e
	}
	cfg := v.profile.Quiescence
	var ca nativeMemberInstallerLegacyItem
	for _, item := range v.contracts.legacy.Items {
		if item.ID == cfg.LegacyControllerID && item.Role == "ca_compute_mutator" {
			ca = item
		}
	}
	if ca.ID == "" {
		return errNativeMember
	}
	h, e := v.quiescenceHistory()
	if e != nil {
		return e
	}
	var action nativeMemberOwnerLegacyQuiescenceOriginal
	found := false
	for id, m := range h.manifest {
		if m.Kind == "native_placement_legacy_quiescence_action_original_v1" {
			actionRaw, actionErr := h.get(id, m.Kind)
			if found || actionErr != nil || nativeMemberOwnerDecode(actionRaw, &action) != nil || action.Schema != "native_placement_legacy_quiescence_action_original_v1" || action.Scope != v.scope || action.GlobalLegacyHistory != "UNKNOWN" {
				return errNativeMember
			}
			found = true
		}
	}
	if !found {
		return errNativeMember
	}
	if _, e = h.clock(action.StartedAt, action.CompletedAt, true); e != nil {
		return e
	}
	if h.core("core-installation-close", true, true) != nil {
		return errNativeMember
	}
	for _, id := range []string{"ca-read-before", "ca-read-after"} {
		var barrier nativeMemberInstallationBarrierOriginal
		if nativeMemberOwnerDecode(h.raw[id], &barrier) != nil {
			return errNativeMember
		}
		policy, _, e := nativeMemberInstallationPolicy(barrier.PolicyAfter)
		if e != nil || policy.Metadata.Active || h.core(id, false, true) != nil {
			return errNativeMember
		}
	}
	if h.provider(action.ProviderIsolationOriginalID, nativeMemberOwnerCredentialInventoryOriginal{Consumers: v.expected.Consumers}, true) != nil {
		return errNativeMember
	}
	depPath, e := nativeMemberInstallerObjectPath(ca.Controller.APIVersion, ca.Controller.Kind, ca.Controller.Namespace, ca.Controller.Name)
	if e != nil {
		return e
	}
	policy, binding, e := nativeMemberOwnerExpectedQuiescence(v.scope, ca, cfg)
	if e != nil {
		return e
	}
	prefix := "ca-quiescence-" + nativeMemberOwnerScopeSHA(v.scope)[:20]
	_, beforeBody, e := h.qhttp(action.CADeploymentBeforeOriginalID, "GET", depPath, 200, true)
	if e != nil {
		return e
	}
	beforeDep, e := nativeMemberInstallerAPIObject(beforeBody)
	clear(beforeBody)
	if e != nil || string(beforeDep.GetUID()) != ca.ControllerUID || beforeDep.GetName() != ca.Controller.Name || beforeDep.GetNamespace() != ca.Controller.Namespace || beforeDep.GetResourceVersion() != cfg.DeploymentResourceVersion {
		return errNativeMember
	}
	patch := func(n int) []byte {
		b, _ := json.Marshal([]any{map[string]any{"op": "test", "path": "/metadata/uid", "value": ca.ControllerUID}, map[string]any{"op": "test", "path": "/metadata/resourceVersion", "value": beforeDep.GetResourceVersion()}, map[string]any{"op": "replace", "path": "/spec/replicas", "value": n}})
		return b
	}
	requestMatches := func(id string, want []byte) bool {
		var o nativeMemberOwnerQuiescenceHTTPOriginal
		if nativeMemberOwnerDecode(h.raw[id], &o) != nil {
			return false
		}
		b, e := nativeMemberInstallerBase64(o.RequestB64URL, 128<<10)
		defer clear(b)
		return e == nil && bytes.Equal(b, want)
	}
	guardIDs := []string{}
	for i, want := range [][]byte{policy, binding} {
		collection := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies"
		currentID := "quiescence-current-policy"
		if i == 1 {
			collection = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"
			currentID = "quiescence-current-binding"
		}
		createID := prefix + "-guard-create-" + strconv.Itoa(i)
		_, body, e := h.qhttp(createID, "POST", collection, 201, true)
		if e != nil {
			return e
		}
		uid, e := nativeMemberOwnerQuiescenceObject(body, want)
		clear(body)
		if e != nil {
			return e
		}
		readID := prefix + "-guard-read-" + strconv.Itoa(i)
		_, body, e = h.qhttp(readID, "GET", collection+"/"+nativeMemberOwnerQuiescenceName(v.scope), 200, true)
		if e != nil {
			return e
		}
		readUID, e := nativeMemberOwnerQuiescenceObject(body, want)
		clear(body)
		if e != nil || readUID != uid {
			return errNativeMember
		}
		var original nativeMemberOwnerQuiescenceHTTPOriginal
		if nativeMemberOwnerDecode(h.raw[createID], &original) != nil {
			return errNativeMember
		}
		request, e := nativeMemberInstallerBase64(original.RequestB64URL, 128<<10)
		matches := e == nil && bytes.Equal(request, want)
		clear(request)
		if !matches {
			return errNativeMember
		}
		_, body, e = v.qhttp(currentID, "GET", collection+"/"+nativeMemberOwnerQuiescenceName(v.scope), 200, false)
		if e != nil {
			return e
		}
		currentUID, e := nativeMemberOwnerQuiescenceObject(body, want)
		clear(body)
		if e != nil || currentUID != uid {
			return errNativeMember
		}
		guardIDs = append(guardIDs, createID, prefix+"-guard-read-"+strconv.Itoa(i))
	}
	// The retained dry-runs prove the real API guard ran before the one scale.
	for _, probe := range []struct {
		suffix, method, path string
		status               int
	}{{"0", "PATCH", depPath + "?dryRun=All", 200}, {"1", "PATCH", depPath + "?dryRun=All", 403}, {"scale", "PATCH", depPath + "/scale?dryRun=All", 403}, {"rs", "POST", "/apis/apps/v1/namespaces/" + ca.Controller.Namespace + "/replicasets?dryRun=All", 403}, {"pod", "POST", "/api/v1/namespaces/" + ca.Controller.Namespace + "/pods?dryRun=All", 403}} {
		id := prefix + "-guard-probe-" + probe.suffix
		_, body, e := h.qhttp(id, probe.method, probe.path, probe.status, true)
		if e != nil {
			return e
		}
		if probe.suffix == "0" && !requestMatches(id, patch(0)) || probe.suffix != "0" && probe.method == "PATCH" && !requestMatches(id, patch(1)) {
			clear(body)
			return errNativeMember
		}
		if probe.method == "POST" {
			var original nativeMemberOwnerQuiescenceHTTPOriginal
			if nativeMemberOwnerDecode(h.raw[id], &original) != nil {
				clear(body)
				return errNativeMember
			}
			request, e := nativeMemberInstallerBase64(original.RequestB64URL, 128<<10)
			obj, e2 := nativeMemberInstallerAPIObject(request)
			clear(request)
			if e != nil || e2 != nil || obj.GetNamespace() != ca.Controller.Namespace || obj.GetName() != ca.Controller.Name+"-stop-check" {
				clear(body)
				return errNativeMember
			}
			containersPath := []string{"spec", "containers"}
			if probe.suffix == "rs" {
				if obj.GetAPIVersion() != "apps/v1" || obj.GetKind() != "ReplicaSet" || !nativeMemberInstallerOwner(obj, "Deployment", ca.Controller.Name, ca.ControllerUID) {
					clear(body)
					return errNativeMember
				}
				containersPath = []string{"spec", "template", "spec", "containers"}
			} else if obj.GetAPIVersion() != "v1" || obj.GetKind() != "Pod" {
				clear(body)
				return errNativeMember
			}
			containers, _, e := unstructured.NestedSlice(obj.Object, containersPath...)
			if e != nil || len(containers) != 1 || nativeMemberInstallerMap(containers[0])["image"] != ca.Image {
				clear(body)
				return errNativeMember
			}
		}
		if probe.status == 403 {
			var failure struct {
				Status  string `json:"status"`
				Reason  string `json:"reason"`
				Message string `json:"message"`
				Code    int    `json:"code"`
			}
			if nativeMemberInstallerAPIJSON(body, &failure, false) != nil || failure.Status != "Failure" || failure.Reason != "Forbidden" || failure.Code != 403 || !strings.Contains(failure.Message, nativeMemberOwnerQuiescenceMarker) || !strings.Contains(failure.Message, nativeMemberOwnerQuiescenceName(v.scope)) {
				clear(body)
				return errNativeMember
			}
		}
		clear(body)
		guardIDs = append(guardIDs, id)
	}
	historyRBAC, e := h.rbac(prefix, action.CADeploymentBeforeOriginalID, ca, true)
	if e != nil || !reflect.DeepEqual(append(guardIDs, historyRBAC...), action.RestartGuardOriginalIDs) {
		return errNativeMember
	}
	scaleID := prefix + "-scale-zero"
	scale, body, e := h.qhttp(scaleID, "PATCH", depPath, 200, true)
	if e != nil || !requestMatches(scaleID, patch(0)) {
		clear(body)
		return errNativeMember
	}
	scaleDep, e := nativeMemberInstallerAPIObject(body)
	clear(body)
	if e != nil || string(scaleDep.GetUID()) != ca.ControllerUID {
		return errNativeMember
	}
	n, ok, _ := unstructured.NestedInt64(scaleDep.Object, "spec", "replicas")
	if !ok || n != 0 {
		return errNativeMember
	}
	var finalRead nativeMemberInstallationBarrierOriginal
	if nativeMemberOwnerDecode(h.raw["ca-read-after"], &finalRead) != nil || scale.StartedAt.Before(finalRead.CompletedAt) {
		return errNativeMember
	}
	_, body, e = h.qhttp(action.CADeploymentAfterOriginalID, "GET", depPath, 200, true)
	if e != nil {
		return e
	}
	settledDep, e := nativeMemberInstallerAPIObject(body)
	clear(body)
	if e != nil || string(settledDep.GetUID()) != ca.ControllerUID {
		return errNativeMember
	}
	n, ok, _ = unstructured.NestedInt64(settledDep.Object, "spec", "replicas")
	if !ok || n != 0 {
		return errNativeMember
	}
	currentRBAC, e := v.rbac("quiescence-current", p.CADeploymentBeforeOriginalID, ca, false)
	if e != nil || !reflect.DeepEqual(append([]string{"quiescence-current-policy", "quiescence-current-binding"}, currentRBAC...), p.RestartGuardOriginalIDs) {
		return errNativeMember
	}
	rs := map[string]bool{}
	for _, id := range cfg.ReplicaSetUIDs {
		rs[id] = true
	}
	for _, id := range []string{p.CADeploymentBeforeOriginalID, p.CADeploymentAfterOriginalID} {
		_, body, e := v.qhttp(id, "GET", depPath, 200, false)
		if e != nil {
			return e
		}
		d, e := nativeMemberInstallerAPIObject(body)
		clear(body)
		if e != nil || string(d.GetUID()) != ca.ControllerUID || d.GetName() != ca.Controller.Name || d.GetNamespace() != ca.Controller.Namespace || d.GetDeletionTimestamp() != nil {
			return errNativeMember
		}
		replicas, ok, _ := unstructured.NestedInt64(d.Object, "spec", "replicas")
		ready, _, _ := unstructured.NestedInt64(d.Object, "status", "readyReplicas")
		if !ok || replicas != 0 || ready != 0 {
			return errNativeMember
		}
	}
	for _, id := range []string{p.CAPodListBeforeOriginalID, p.CAPodListAfterOriginalID} {
		_, body, e := v.qhttp(id, "GET", "/api/v1/namespaces/"+ca.Controller.Namespace+"/pods?limit=500", 200, false)
		if e != nil {
			return e
		}
		pods, e := nativeMemberInstallerCompleteList(body, "v1", "Pod", ca.Controller.Namespace)
		clear(body)
		if e != nil {
			return e
		}
		for _, pod := range pods {
			if nativeMemberOwnerCurrentCAPod(pod, ca.Controller.Name, rs, cfg.PodSelector, ca.Image) {
				return errNativeMember
			}
		}
	}
	_, rsBody, e := h.qhttp(prefix+"-rs-before", "GET", "/apis/apps/v1/namespaces/"+ca.Controller.Namespace+"/replicasets?limit=500", 200, true)
	if e != nil {
		return e
	}
	sets, e := nativeMemberInstallerCompleteList(rsBody, "apps/v1", "ReplicaSet", ca.Controller.Namespace)
	clear(rsBody)
	if e != nil {
		return e
	}
	actualRS := []string{}
	for _, set := range sets {
		if nativeMemberInstallerOwner(set, "Deployment", ca.Controller.Name, ca.ControllerUID) {
			actualRS = append(actualRS, string(set.GetUID()))
		}
	}
	sort.Strings(actualRS)
	if !reflect.DeepEqual(actualRS, cfg.ReplicaSetUIDs) {
		return errNativeMember
	}
	var historicalPods, historicalContainers []string
	for n, id := range []string{action.CAPodListBeforeOriginalID, action.CAPodListAfterOriginalID} {
		_, body, e := h.qhttp(id, "GET", "/api/v1/namespaces/"+ca.Controller.Namespace+"/pods?limit=500", 200, true)
		if e != nil {
			return e
		}
		pods, e := nativeMemberInstallerCompleteList(body, "v1", "Pod", ca.Controller.Namespace)
		clear(body)
		if e != nil {
			return e
		}
		podIDs, containerIDs := []string{}, []string{}
		for _, pod := range pods {
			if !nativeMemberOwnerCAPod(pod, rs, cfg.PodSelector, ca.Image) {
				continue
			}
			if n == 1 {
				return errNativeMember
			}
			node, _, e := unstructured.NestedString(pod.Object, "spec", "nodeName")
			if e != nil || node != v.inventory.ServerNodeName {
				return errNativeMember
			}
			podIDs = append(podIDs, string(pod.GetUID()))
			statuses, _, e := unstructured.NestedSlice(pod.Object, "status", "containerStatuses")
			if e != nil {
				return errNativeMember
			}
			for _, s := range statuses {
				id := nativeMemberInstallerString(nativeMemberInstallerMap(s)["containerID"])
				if id != "" {
					parts := strings.Split(id, "://")
					if len(parts) != 2 || !nativeMemberCustodySHA(parts[1]) {
						return errNativeMember
					}
					containerIDs = append(containerIDs, id)
				}
			}
		}
		if n == 0 {
			sort.Strings(podIDs)
			sort.Strings(containerIDs)
			historicalPods, historicalContainers = podIDs, containerIDs
		}
	}
	var old nativeMemberOwnerQuiescenceProcessOriginal
	oldRaw, oldErr := h.get(action.HostProcessBeforeOriginalID, "native_placement_owner_quiescence_process_original_v1")
	if oldErr != nil || nativeMemberOwnerDecode(oldRaw, &old) != nil {
		return errNativeMember
	}
	var oldAfter nativeMemberOwnerQuiescenceProcessOriginal
	oldAfterRaw, oldAfterErr := h.get(action.HostProcessAfterOriginalID, "native_placement_owner_quiescence_process_original_v1")
	if !reflect.DeepEqual(old.OriginalPodUIDs, historicalPods) || !reflect.DeepEqual(old.OriginalContainerIDs, historicalContainers) || old.Schema != "native_placement_owner_quiescence_process_original_v1" || old.Scope != v.scope || old.SystemSourceCommit != v.descriptor.SystemSourceCommit || old.HostMachineIDSHA256 != v.inventory.HostMachineIDSHA256 || !nativeMemberRevisionUUID(old.BootID) || oldAfterErr != nil || nativeMemberOwnerDecode(oldAfterRaw, &oldAfter) != nil || oldAfter.Schema != old.Schema || oldAfter.Scope != old.Scope || oldAfter.SystemSourceCommit != old.SystemSourceCommit || oldAfter.HostMachineIDSHA256 != old.HostMachineIDSHA256 || oldAfter.BootID != old.BootID || len(oldAfter.Processes) != 0 || !reflect.DeepEqual(old.OriginalPodUIDs, oldAfter.OriginalPodUIDs) || !reflect.DeepEqual(old.OriginalContainerIDs, oldAfter.OriginalContainerIDs) {
		return errNativeMember
	}
	if _, e = h.clock(old.StartedAt, old.CompletedAt, true); e != nil {
		return e
	}
	if _, e = h.clock(oldAfter.StartedAt, oldAfter.CompletedAt, true); e != nil {
		return e
	}
	if !h.exhausted() {
		return errNativeMember
	}
	for id := range h.used {
		v.used["quiescence-history/"+id] = true
	}
	for _, id := range []string{p.HostProcessBeforeOriginalID, p.HostProcessAfterOriginalID} {
		raw, e := v.get(id, "native_placement_owner_quiescence_process_original_v1")
		var process nativeMemberOwnerQuiescenceProcessOriginal
		if e != nil || nativeMemberOwnerDecode(raw, &process) != nil || process.Schema != "native_placement_owner_quiescence_process_original_v1" || process.Scope != v.scope || process.SystemSourceCommit != v.descriptor.SystemSourceCommit || process.HostMachineIDSHA256 != v.inventory.HostMachineIDSHA256 || process.BootID != v.host.BootID || len(process.Processes) != 0 || !reflect.DeepEqual(process.OriginalPodUIDs, old.OriginalPodUIDs) || !reflect.DeepEqual(process.OriginalContainerIDs, old.OriginalContainerIDs) {
			return errNativeMember
		}
		if _, e = v.clock(process.StartedAt, process.CompletedAt, false); e != nil {
			return e
		}
	}
	return nil
}

// Current quiescence preserves the System reserved-name fence as well as
// ownership/selector/image matches. Terminal/deleting Pods remain Pods.
func nativeMemberOwnerCurrentCAPod(pod *unstructured.Unstructured, deployment string, rs map[string]bool, selector map[string]string, image string) bool {
	return pod != nil && (strings.HasPrefix(pod.GetName(), deployment+"-") || nativeMemberOwnerCAPod(pod, rs, selector, image))
}

// Step B changes only the token file and restarts the existing agent. Both
// process observations must retain the independently pinned configuration.
func nativeMemberOwnerAgentConfigurationUnchanged(before, after nativeMemberOwnerEnrollmentProcessOriginal, configuration, configurationSHA string) bool {
	return nativeMemberInstallerPath(configuration) && nativeMemberCustodySHA(configurationSHA) && before.ConfigurationFile == configuration && after.ConfigurationFile == configuration && before.ConfigurationSHA256 == configurationSHA && after.ConfigurationSHA256 == configurationSHA
}

func nativeMemberOwnerCAPod(pod *unstructured.Unstructured, rs map[string]bool, selector map[string]string, image string) bool {
	if pod == nil {
		return false
	}
	for _, owner := range pod.GetOwnerReferences() {
		if rs[string(owner.UID)] {
			return true
		}
	}
	selected := len(selector) > 0
	for k, v := range selector {
		selected = selected && pod.GetLabels()[k] == v
	}
	if selected {
		return true
	}
	containers, _, _ := unstructured.NestedSlice(pod.Object, "spec", "containers")
	for _, raw := range containers {
		if nativeMemberInstallerMap(raw)["image"] == image {
			return true
		}
	}
	return false
}

func nativeMemberOwnerQuiescenceName(scope nativeMemberInstallerOwnerScope) string {
	return "native-placement-ca-stop-" + nativeMemberOwnerScopeSHA(scope)[:20]
}
func nativeMemberOwnerExpectedQuiescence(scope nativeMemberInstallerOwnerScope, ca nativeMemberInstallerLegacyItem, cfg nativeMemberOwnerQuiescenceConfig) ([]byte, []byte, error) {
	if ca.Role != "ca_compute_mutator" || len(cfg.PodSelector) < 1 || cfg.ReplicaSetUIDs == nil {
		return nil, nil, errNativeMember
	}
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	name := nativeMemberOwnerQuiescenceName(scope)
	ids, _ := json.Marshal(cfg.ReplicaSetUIDs)
	selector := []string{}
	keys := []string{}
	for k := range cfg.PodSelector {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		selector = append(selector, quote(k)+" in object.metadata.labels && object.metadata.labels["+quote(k)+"] == "+quote(cfg.PodSelector[k]))
	}
	owner := "has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(o, o.uid == " + quote(ca.ControllerUID) + ")"
	rs := "object.metadata.uid in " + string(ids)
	// CREATE objects have no UID. Guard optional fields before every access.
	rs = "(has(object.metadata.uid) && " + rs + ") || (" + owner + ")"
	pod := "(has(object.metadata.labels) && " + strings.Join(selector, " && ") + ") || (has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(o, o.uid in " + string(ids) + ")) || dyn(object).spec.containers.exists(c, c.image == " + quote(ca.Image) + ")"
	// autoscaling/v1 ScaleSpec.Replicas has default=0 and omitempty. Only
	// the /scale wire therefore represents requested zero by field absence;
	// a full Deployment/ReplicaSet without replicas still fails closed.
	nonzero := "(!has(dyn(object).spec.replicas) ? request.subResource != \"scale\" : dyn(object).spec.replicas != 0)"
	var deployment strings.Builder
	deployment.WriteString("request.resource.group == \"apps\" && request.resource.resource == \"deployments\" && request.name == ")
	deployment.WriteString(quote(ca.Controller.Name))
	deployment.WriteString(" && (request.operation == \"CREATE\" || (request.operation == \"UPDATE\" && ")
	deployment.WriteString(nonzero)
	deployment.WriteString("))")
	dep := deployment.String()
	var replicaSet strings.Builder
	replicaSet.WriteString("request.resource.group == \"apps\" && request.resource.resource == \"replicasets\" && request.operation in [\"CREATE\",\"UPDATE\"] && (")
	replicaSet.WriteString(rs)
	replicaSet.WriteString(") && (request.operation == \"CREATE\" || ")
	replicaSet.WriteString(nonzero)
	replicaSet.WriteString(")")
	rulesRS := replicaSet.String()
	rulesPod := "request.resource.group == \"\" && request.resource.resource == \"pods\" && request.operation == \"CREATE\" && (" + pod + ")"
	expression := "!(request.namespace == " + quote(ca.Controller.Namespace) + " && ((" + dep + ") || (" + rulesRS + ") || (" + rulesPod + ")))"
	// Compile the API's defaults explicitly so original POST201/GET specs are
	// compared as returned, without rewriting the captured response bytes.
	policy := map[string]any{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy", "metadata": map[string]any{"name": name},
		"spec": map[string]any{
			"failurePolicy": "Fail",
			"matchConstraints": map[string]any{
				"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{}, "objectSelector": map[string]any{},
				"resourceRules": []any{
					map[string]any{"apiGroups": []string{"apps"}, "apiVersions": []string{"v1"}, "operations": []string{"CREATE", "UPDATE", "DELETE"}, "resources": []string{"deployments", "deployments/scale", "replicasets"}, "scope": "*"},
					map[string]any{"apiGroups": []string{""}, "apiVersions": []string{"v1"}, "operations": []string{"CREATE"}, "resources": []string{"pods"}, "scope": "*"},
				},
			},
			"validations": []any{map[string]any{"expression": expression, "message": nativeMemberOwnerQuiescenceMarker, "reason": "Forbidden"}},
		},
	}
	binding := map[string]any{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding", "metadata": map[string]any{"name": name}, "spec": map[string]any{"policyName": name, "validationActions": []string{"Deny"}}}
	p, e := json.Marshal(policy)
	if e != nil {
		return nil, nil, e
	}
	b, e := json.Marshal(binding)
	return p, b, e
}

func nativeMemberOwnerRBACSameController(a, b *unstructured.Unstructured) bool {
	if a == nil || b == nil || a.GetUID() != b.GetUID() || a.GetName() != b.GetName() || a.GetNamespace() != b.GetNamespace() {
		return false
	}
	at, _, e := unstructured.NestedFieldNoCopy(a.Object, "spec", "template")
	bt, _, e2 := unstructured.NestedFieldNoCopy(b.Object, "spec", "template")
	return e == nil && e2 == nil && at != nil && bt != nil && reflect.DeepEqual(at, bt)
}

type nativeMemberOwnerRBACSubject struct {
	User   string
	Groups []string
}

func (nativeMemberOwnerRBACSubject) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerRBACSubject) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func nativeMemberOwnerQualifyRBAC(rolesPages, bindingsPages [][]byte, subjects []nativeMemberOwnerRBACSubject, guardName string) error {
	if len(subjects) < 1 || len(subjects) > 128 || len(validation.IsDNS1123Subdomain(guardName)) != 0 {
		return errNativeMember
	}
	roles, err := nativeMemberOwnerRBACPages(rolesPages, "ClusterRole")
	if err != nil {
		return errNativeMember
	}
	bindings, err := nativeMemberOwnerRBACPages(bindingsPages, "ClusterRoleBinding")
	if err != nil {
		return errNativeMember
	}
	byName := map[string]map[string]any{}
	for _, raw := range roles {
		var role map[string]any
		if nativeMemberInstallerAPIJSON(raw, &role, false) != nil {
			return errNativeMember
		}
		name := nativeMemberInstallerString(nativeMemberInstallerMap(role["metadata"])["name"])
		if name == "" || byName[name] != nil {
			return errNativeMember
		}
		byName[name] = role
	}
	contains := func(v any, want string) bool {
		a, ok := v.([]any)
		if !ok {
			return false
		}
		for _, s := range a {
			if s == want || s == "*" {
				return true
			}
		}
		return false
	}
	for _, subject := range subjects {
		if subject.User == "" || subject.Groups == nil {
			return errNativeMember
		}
		groups := map[string]bool{"system:authenticated": true}
		for _, group := range subject.Groups {
			if group == "system:masters" {
				return errNativeMember
			}
			groups[group] = true
		}
		for _, raw := range bindings {
			var binding map[string]any
			if nativeMemberInstallerAPIJSON(raw, &binding, false) != nil {
				return errNativeMember
			}
			listed, ok := binding["subjects"].([]any)
			if !ok && binding["subjects"] != nil {
				return errNativeMember
			}
			applies := false
			for _, raw := range listed {
				s := nativeMemberInstallerMap(raw)
				switch s["kind"] {
				case "User":
					applies = applies || s["name"] == subject.User
				case "Group":
					applies = applies || groups[nativeMemberInstallerString(s["name"])]
				case "ServiceAccount":
					applies = applies || subject.User == "system:serviceaccount:"+nativeMemberInstallerString(s["namespace"])+":"+nativeMemberInstallerString(s["name"])
				default:
					return errNativeMember
				}
			}
			if !applies {
				continue
			}
			ref := nativeMemberInstallerMap(binding["roleRef"])
			role := byName[nativeMemberInstallerString(ref["name"])]
			if ref["apiGroup"] != "rbac.authorization.k8s.io" || ref["kind"] != "ClusterRole" || role == nil {
				return errNativeMember
			}
			rules, ok := role["rules"].([]any)
			if !ok && role["rules"] != nil {
				return errNativeMember
			}
			for _, raw := range rules {
				rule := nativeMemberInstallerMap(raw)
				names := []any{}
				if n, present := rule["resourceNames"]; present {
					var ok bool
					names, ok = n.([]any)
					if !ok {
						return errNativeMember
					}
				}
				nameMatches := len(names) == 0
				for _, name := range names {
					if name == guardName {
						nameMatches = true
					}
				}
				if contains(rule["apiGroups"], "admissionregistration.k8s.io") && (contains(rule["resources"], "validatingadmissionpolicies") || contains(rule["resources"], "validatingadmissionpolicybindings")) {
					for _, verb := range []string{"update", "patch", "delete", "deletecollection"} {
						if contains(rule["verbs"], verb) && ((verb == "deletecollection" && len(names) == 0) || (verb != "deletecollection" && nameMatches)) {
							return errNativeMember
						}
					}
				}
				if contains(rule["verbs"], "impersonate") {
					return errNativeMember
				}
				if contains(rule["apiGroups"], "rbac.authorization.k8s.io") && (contains(rule["resources"], "clusterroles") || contains(rule["resources"], "clusterrolebindings")) {
					for _, verb := range []string{"create", "update", "patch", "delete", "deletecollection", "bind", "escalate"} {
						if contains(rule["verbs"], verb) {
							return errNativeMember
						}
					}
				}
			}
		}
	}
	return nil
}

// A finite native List snapshot, not a partial page promoted to complete.
// The original HTTP consumer separately verifies each compiled request path
// used exactly the predecessor's opaque continue token and fixed limit=32.
func nativeMemberOwnerRBACPages(pages [][]byte, kind string) ([]json.RawMessage, error) {
	if len(pages) < 1 || len(pages) > 16 || kind != "ClusterRole" && kind != "ClusterRoleBinding" {
		return nil, errNativeMember
	}
	items := []json.RawMessage{}
	seenIDs, seenNames := map[string]bool{}, map[string]bool{}
	rv := ""
	remaining := map[int]int64{}
	for i, raw := range pages {
		var page struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				ResourceVersion string `json:"resourceVersion"`
				Continue        string `json:"continue"`
				Remaining       *int64 `json:"remainingItemCount"`
			} `json:"metadata"`
			Items []json.RawMessage `json:"items"`
		}
		if len(raw) > 128<<10 || nativeMemberInstallerAPIJSON(raw, &page, false) != nil || page.APIVersion != "rbac.authorization.k8s.io/v1" || page.Kind != kind+"List" || page.Metadata.ResourceVersion == "" || page.Items == nil || len(page.Items) > 32 || i < len(pages)-1 && page.Metadata.Continue == "" || i == len(pages)-1 && page.Metadata.Continue != "" {
			return nil, errNativeMember
		}
		if i == 0 {
			rv = page.Metadata.ResourceVersion
		} else if rv != page.Metadata.ResourceVersion {
			return nil, errNativeMember
		}
		for _, raw := range page.Items {
			var item map[string]any
			if nativeMemberInstallerAPIJSON(raw, &item, false) != nil || item == nil {
				return nil, errNativeMember
			}
			for field, want := range map[string]string{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind} {
				if value, present := item[field]; present && value != want {
					return nil, errNativeMember
				}
				item[field] = want
			}
			meta := nativeMemberInstallerMap(item["metadata"])
			id, name := nativeMemberInstallerString(meta["uid"]), nativeMemberInstallerString(meta["name"])
			if !nativeMemberRevisionUUID(id) || name == "" || nativeMemberInstallerString(meta["namespace"]) != "" || nativeMemberInstallerString(meta["resourceVersion"]) == "" || seenIDs[id] || seenNames[name] {
				return nil, errNativeMember
			}
			seenIDs[id], seenNames[name] = true, true
			normalized, err := json.Marshal(item)
			if err != nil {
				return nil, errNativeMember
			}
			items = append(items, normalized)
			if len(items) > 512 {
				return nil, errNativeMember
			}
		}
		if page.Metadata.Remaining != nil {
			if *page.Metadata.Remaining < 0 || *page.Metadata.Remaining > 512 {
				return nil, errNativeMember
			}
			remaining[len(items)] = *page.Metadata.Remaining
		}
	}
	for count, n := range remaining {
		if int64(len(items)-count) != n {
			return nil, errNativeMember
		}
	}
	return items, nil
}
