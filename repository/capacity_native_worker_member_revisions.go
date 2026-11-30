package repository

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Same closed DNS-label rule as the capacity protocol, owned by this package.
var nativeMemberRevisionDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// A verified signature is not a mutation grant. The owner still has to accept
// the monotonic head durably and join actual workload originals at its cut.
type NativeWorkerMemberVerifiedRevisionCatalog struct {
	signed     model.CapacityNativeWorkerSignedRevisionCatalog
	sha        string
	bindingSHA string
}

func (NativeWorkerMemberVerifiedRevisionCatalog) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private approved revision catalog]")
}
func (NativeWorkerMemberVerifiedRevisionCatalog) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberRevisionSHA(v any) string {
	raw, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	return nativeMemberRawSHA(raw)
}
func nativeMemberRevisionUUID(s string) bool {
	id, e := uuid.Parse(s)
	return e == nil && id != uuid.Nil && id.String() == s
}
func nativeMemberRevisionUTC(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC
}

func nativeMemberRevisionHash(s string) bool {
	return nativeReadinessSHA(s) && s != strings.Repeat("0", 64)
}
func nativeMemberRevisionText(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

// The existing exact PodContract is kept, except Image is supplied by an
// immutable approved identity. Every other field must equal the stable pin.
func nativeMemberRevisionContractValid(c model.CapacityNativeWorkerMemberPodContract, image bool) bool {
	if c.ZeroIdle && c.MinReplicas != 0 || !c.ZeroIdle && c.MinReplicas < 1 || c.MaxReplicas < 1 {
		return false
	}
	if !nativeMemberRevisionText(c.ID) || !nativeMemberRevisionDNSLabel.MatchString(c.Namespace) || !strings.HasPrefix(c.DeploymentName, "nw-") || !nativeMemberRevisionDNSLabel.MatchString(c.DeploymentName) || !nativeMemberRevisionUUID(c.DeploymentUID) || len(c.Selector) < 1 || len(c.Selector) > 32 || c.Environment == nil || len(c.Environment) > 64 || c.MaxReplicas < c.MinReplicas || c.MaxReplicas > 4 || !nativeMemberRevisionDNSLabel.MatchString(c.ServiceAccount) || !nativeMemberRevisionDNSLabel.MatchString(c.Container) || !nativeMemberRevisionText(c.Command) || !strings.HasPrefix(c.Command, "/") || !nativeMemberRevisionText(c.ProjectionDir) || !strings.HasPrefix(c.ProjectionDir, "/") || !nativeMemberRevisionDNSLabel.MatchString(c.ProjectionVolume) || !nativeMemberRevisionDNSLabel.MatchString(c.AdmissionSecret) || !nativeMemberRevisionText(c.AdmissionKey) {
		return false
	}
	if image {
		parts := strings.Split(c.Image, "@sha256:")
		if len(parts) != 2 || parts[0] == "" || !nativeMemberRevisionHash(parts[1]) {
			return false
		}
	} else if c.Image != "" {
		return false
	}
	for k, v := range c.Selector {
		if !nativeMemberRevisionText(k) || !nativeMemberRevisionText(v) {
			return false
		}
	}
	seen := map[string]bool{}
	for _, e := range c.Environment {
		if !nativeMemberRevisionText(e.Name) || seen[e.Name] || strings.ContainsAny(e.Value, "\x00\r\n") || e.ValueFrom != nil && e.Value != "" {
			return false
		}
		seen[e.Name] = true
		if e.Name == "NATIVE_TERMINATION_IMAGE_DIGEST" {
			want := model.CapacityNativeWorkerRevisionImageDigestPlaceholder
			if image {
				want = strings.Split(c.Image, "@")[1]
			}
			if e.ValueFrom != nil || e.Value != want {
				return false
			}
		}
		// Public literals and credential references are curated in the protected
		// stable template. Exact equality below forbids an approval from
		// substituting a value; an environment-name substring is not a secret
		// classifier (for example PUBLIC_KEY_PATH is a public file reference).
	}
	return true
}

func NativeWorkerMemberRevisionBindingValid(b model.CapacityNativeWorkerRevisionBinding) bool {
	pub, e := base64.RawURLEncoding.DecodeString(b.ApprovalPublicKey)
	if e != nil || len(pub) != ed25519.PublicKeySize || bytes.Equal(pub, make([]byte, ed25519.PublicKeySize)) || base64.RawURLEncoding.EncodeToString(pub) != b.ApprovalPublicKey || b.Schema != model.CapacityNativeWorkerRevisionBindingSchema || b.Mode != model.CapacityNativeWorkerRevisionMode || !nativeMemberRevisionText(b.CatalogID) || len(b.StableContracts) < 1 || len(b.StableContracts) > 64 || len(b.InitialHeads) != len(b.StableContracts) || !nativeMemberRevisionHash(b.StableContractsSHA256) || nativeMemberRevisionSHA(b.StableContracts) != b.StableContractsSHA256 {
		return false
	}
	last := ""
	for i, c := range b.StableContracts {
		h := b.InitialHeads[i]
		if c.ID <= last || !nativeMemberRevisionContractValid(c, false) || h.ContractID != c.ID || h.Sequence < 1 || !nativeMemberRevisionHash(h.SnapshotSHA256) {
			return false
		}
		last = c.ID
	}
	return true
}

func NativeWorkerMemberRevisionIdentitySHA(v model.CapacityNativeWorkerRevisionIdentity) (string, error) {
	if v.SourceCommit == strings.Repeat("0", 40) {
		return "", errNativeMember
	}
	if !nativeMemberRevisionContractValid(v.PodContract, true) || v.ContractID != v.PodContract.ID || v.DeploymentUID != v.PodContract.DeploymentUID || !nativeMemberRevisionUUID(v.ReplicaSetUID) || !nativeMemberRevisionDNSLabel.MatchString(v.ReplicaSetName) || v.ReplicaSetGeneration < 1 || v.DeploymentRevision < 1 || v.Image != v.PodContract.Image || !nativeRuntimeCommit(v.SourceCommit) || !nativeMemberRevisionHash(v.PublisherReceiptSHA256) {
		return "", errNativeMember
	}
	return nativeMemberRevisionSHA(v), nil
}

// Raw bytes are bounded before decode. Canonical typed re-encoding requires all
// fields and prevents aliases, alternate timestamp encodings and null lists.
func NativeWorkerMemberVerifyRevisionCatalog(raw []byte, b model.CapacityNativeWorkerRevisionBinding, realm, pool string, now time.Time) (*NativeWorkerMemberVerifiedRevisionCatalog, error) {
	signed, sha, err := nativeMemberRevisionCatalog(raw, b, realm, pool, &now)
	if err != nil {
		return nil, err
	}
	return &NativeWorkerMemberVerifiedRevisionCatalog{signed, sha, nativeMemberRevisionSHA(b)}, nil
}

// The retained original is a typed read-only proof, never a verified authority
// handle. Its exact seal/signature survives expiry; current grants still use
// VerifyRevisionCatalog/Approval and the final database clock.
func nativeMemberRevisionOriginal(raw []byte, b model.CapacityNativeWorkerRevisionBinding, c model.CapacityNativeWorkerMemberContext) (model.CapacityNativeWorkerSignedRevisionCatalog, error) {
	zero := model.CapacityNativeWorkerSignedRevisionCatalog{}
	s := c.WorkloadRevision
	if s == nil || s.Schema != model.CapacityNativeWorkerRevisionSealSchema || s.CatalogID != b.CatalogID || !nativeMemberRevisionHash(s.SnapshotSHA256) || !nativeMemberRevisionHash(s.RevisionSHA256) || s.Sequence < 1 {
		return zero, errNativeMember
	}
	original, sha, err := nativeMemberRevisionCatalog(raw, b, c.RealmUID, c.PoolUID, nil)
	if err != nil || sha != s.SnapshotSHA256 || original.Catalog.Sequence != s.Sequence {
		return zero, errNativeMember
	}
	for _, r := range original.Catalog.Revisions {
		if r.RevisionSHA256 == s.RevisionSHA256 && c.Pod != nil && c.Pod.Namespace == r.Identity.PodContract.Namespace && (c.Action != "bind_pod" || r.State == "active") {
			return original, nil
		}
	}
	return zero, errNativeMember
}

func nativeMemberRevisionCatalog(raw []byte, b model.CapacityNativeWorkerRevisionBinding, realm, pool string, now *time.Time) (model.CapacityNativeWorkerSignedRevisionCatalog, string, error) {
	var signed model.CapacityNativeWorkerSignedRevisionCatalog
	if len(raw) == 0 || len(raw) > model.CapacityNativeWorkerRevisionMaxBytes || !NativeWorkerMemberRevisionBindingValid(b) || !nativeMemberRevisionUUID(realm) || !nativeMemberRevisionUUID(pool) || (now != nil && !nativeMemberRevisionUTC(*now)) || capacity.DecodeNativeProbeResourceJSON(raw, &signed) != nil {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	compact := new(bytes.Buffer)
	canonical, e := signed.MarshalPrivateJSON()
	if e != nil || json.Compact(compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	c := signed.Catalog
	if c.Sequence == 1 && c.PreviousSnapshotSHA256 != b.StableContractsSHA256 {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	if c.Schema != model.CapacityNativeWorkerRevisionCatalogSchema || c.CatalogID != b.CatalogID || c.RealmUID != realm || c.PoolUID != pool || c.StableContractsSHA256 != b.StableContractsSHA256 || c.Sequence < 1 || !nativeMemberRevisionHash(c.PreviousSnapshotSHA256) || !nativeMemberRevisionUTC(c.NotBefore) || !nativeMemberRevisionUTC(c.NotAfter) || (now != nil && (c.NotBefore.After(*now) || !c.NotAfter.After(*now))) || !c.NotAfter.After(c.NotBefore) || len(c.Revisions) < 1 || len(c.Revisions) > model.CapacityNativeWorkerRevisionMaxEntries {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	stableIndex := sort.Search(len(b.StableContracts), func(i int) bool { return b.StableContracts[i].ID >= c.ContractID })
	if stableIndex == len(b.StableContracts) || b.StableContracts[stableIndex].ID != c.ContractID {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	stable := b.StableContracts[stableIndex]
	active, last := 0, ""
	rs := map[string]bool{}
	for _, r := range c.Revisions {
		digest, e := NativeWorkerMemberRevisionIdentitySHA(r.Identity)
		expected := r.Identity.PodContract
		expected.Image = ""
		expected.Environment = append(expected.Environment[:0:0], expected.Environment...)
		for i := range expected.Environment {
			if expected.Environment[i].Name == "NATIVE_TERMINATION_IMAGE_DIGEST" {
				expected.Environment[i].Value = model.CapacityNativeWorkerRevisionImageDigestPlaceholder
			}
		}
		if e != nil || digest != r.RevisionSHA256 || r.RevisionSHA256 <= last || r.Identity.ContractID != c.ContractID || !reflect.DeepEqual(expected, stable) || rs[r.Identity.ReplicaSetUID] || r.State != "active" && r.State != "drain_only" || !nativeMemberRevisionUTC(r.NotBefore) || !nativeMemberRevisionUTC(r.NotAfter) || !r.NotAfter.After(r.NotBefore) {
			return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
		}
		if r.State == "active" {
			active++
			if now != nil && (r.NotBefore.After(*now) || !r.NotAfter.After(*now)) {
				return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
			}
		}
		rs[r.Identity.ReplicaSetUID] = true
		last = r.RevisionSHA256
	}
	if active != 1 {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	pub, _ := base64.RawURLEncoding.DecodeString(b.ApprovalPublicKey)
	sig, e := base64.RawURLEncoding.DecodeString(signed.Signature)
	catalogBytes, e2 := json.Marshal(c)
	message := append([]byte(model.CapacityNativeWorkerRevisionSignatureDomain+"\x00"), catalogBytes...)
	if e != nil || e2 != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != signed.Signature || !ed25519.Verify(pub, message, sig) {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	sha := nativeMemberRawSHA(catalogBytes)
	h := b.InitialHeads[stableIndex]
	if c.Sequence < h.Sequence || c.Sequence == h.Sequence && sha != h.SnapshotSHA256 {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	// Decode again from owned canonical bytes; no caller slice/map can alter
	// a verified handle after it has been passed to the factory.
	var own model.CapacityNativeWorkerSignedRevisionCatalog
	if capacity.DecodeNativeProbeResourceJSON(canonical, &own) != nil {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, "", errNativeMember
	}
	return own, sha, nil
}

func (v *NativeWorkerMemberVerifiedRevisionCatalog) SnapshotSHA256() string {
	if v == nil {
		return ""
	}
	return v.sha
}
func (v *NativeWorkerMemberVerifiedRevisionCatalog) Signed() (model.CapacityNativeWorkerSignedRevisionCatalog, error) {
	if v == nil {
		return model.CapacityNativeWorkerSignedRevisionCatalog{}, errNativeMember
	}
	raw, e := v.signed.MarshalPrivateJSON()
	var out model.CapacityNativeWorkerSignedRevisionCatalog
	if e != nil || capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil {
		return out, errNativeMember
	}
	return out, nil
}
func (v *NativeWorkerMemberVerifiedRevisionCatalog) Approval(revision string, active bool, now time.Time) (model.CapacityNativeWorkerRevisionApproval, error) {
	if v == nil || !nativeMemberRevisionUTC(now) || now.Before(v.signed.Catalog.NotBefore) || !now.Before(v.signed.Catalog.NotAfter) {
		return model.CapacityNativeWorkerRevisionApproval{}, errNativeMember
	}
	for _, r := range v.signed.Catalog.Revisions {
		if r.RevisionSHA256 == revision && !now.Before(r.NotBefore) && now.Before(r.NotAfter) && (!active || r.State == "active") {
			own, e := v.Signed()
			if e != nil {
				return model.CapacityNativeWorkerRevisionApproval{}, e
			}
			for _, x := range own.Catalog.Revisions {
				if x.RevisionSHA256 == revision {
					return x, nil
				}
			}
		}
	}
	return model.CapacityNativeWorkerRevisionApproval{}, errNativeMember
}
