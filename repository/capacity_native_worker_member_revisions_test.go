package repository

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
)

// Synthetic operator approvals only: these vectors are NOT published-image,
// Kubernetes, installer, host or workload-eligibility evidence.
type nativeRevisionTestFixture struct {
	now     time.Time
	binding model.CapacityNativeWorkerRevisionBinding
	signed  model.CapacityNativeWorkerSignedRevisionCatalog
	key     ed25519.PrivateKey
	raw     []byte
}

func nativeRevisionSign(t *testing.T, f *nativeRevisionTestFixture) {
	t.Helper()
	raw, e := json.Marshal(f.signed.Catalog)
	if e != nil {
		t.Fatal(e)
	}
	message := append([]byte(model.CapacityNativeWorkerRevisionSignatureDomain+"\x00"), raw...)
	f.signed.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, message))
	f.raw, e = f.signed.MarshalPrivateJSON()
	if e != nil {
		t.Fatal(e)
	}
}
func nativeRevisionFixture(t *testing.T) nativeRevisionTestFixture {
	t.Helper()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, 32))
	pc := model.CapacityNativeWorkerMemberPodContract{ID: "service-fixture", Namespace: "infra", DeploymentName: "nw-service-fixture", DeploymentUID: uuid.NewString(), Selector: map[string]string{"app": "source-fixture"}, ServiceAccount: "native-fixture", Container: "worker", Command: "/app/worker", Environment: []corev1.EnvVar{}, MinReplicas: 1, MaxReplicas: 4, ProjectionDir: "/run/native-admission", ProjectionVolume: "native-admission", AdmissionSecret: "admission-ref", AdmissionKey: "admission.key"}
	stable := []model.CapacityNativeWorkerMemberPodContract{pc}
	binding := model.CapacityNativeWorkerRevisionBinding{Schema: model.CapacityNativeWorkerRevisionBindingSchema, Mode: model.CapacityNativeWorkerRevisionMode, CatalogID: "fixture-catalog", ApprovalPublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), StableContracts: stable, StableContractsSHA256: nativeMemberRevisionSHA(stable)}
	pc.Image = "registry.invalid/fixture@sha256:" + strings.Repeat("a", 64)
	identity := model.CapacityNativeWorkerRevisionIdentity{ContractID: pc.ID, DeploymentUID: pc.DeploymentUID, ReplicaSetName: "nw-service-fixture-first", ReplicaSetUID: uuid.NewString(), ReplicaSetGeneration: 1, DeploymentRevision: 1, Image: pc.Image, SourceCommit: strings.Repeat("a", 40), PublisherReceiptSHA256: strings.Repeat("b", 64), PodContract: pc}
	hash, e := NativeWorkerMemberRevisionIdentitySHA(identity)
	if e != nil {
		t.Fatal("synthetic identity prerequisite", e)
	}
	approval := model.CapacityNativeWorkerRevisionApproval{RevisionSHA256: hash, Identity: identity, State: "active", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	f := nativeRevisionTestFixture{now: now, key: key, binding: binding, signed: model.CapacityNativeWorkerSignedRevisionCatalog{Catalog: model.CapacityNativeWorkerRevisionCatalog{Schema: model.CapacityNativeWorkerRevisionCatalogSchema, CatalogID: binding.CatalogID, ContractID: pc.ID, Sequence: 1, PreviousSnapshotSHA256: binding.StableContractsSHA256, RealmUID: uuid.NewString(), PoolUID: uuid.NewString(), StableContractsSHA256: binding.StableContractsSHA256, NotBefore: approval.NotBefore, NotAfter: approval.NotAfter, Revisions: []model.CapacityNativeWorkerRevisionApproval{approval}}}}
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads = []model.CapacityNativeWorkerRevisionHead{{ContractID: pc.ID, Sequence: 1, SnapshotSHA256: nativeMemberRevisionSHA(f.signed.Catalog)}}
	return f
}
func nativeRevisionVerify(t *testing.T, f nativeRevisionTestFixture) *NativeWorkerMemberVerifiedRevisionCatalog {
	t.Helper()
	v, e := NativeWorkerMemberVerifyRevisionCatalog(f.raw, f.binding, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.now)
	if e != nil {
		t.Fatal("signed synthetic approval prerequisite", e)
	}
	return v
}

func TestNativeMemberApprovedRevisionIdentitySurvivesApprovalState(t *testing.T) {
	f := nativeRevisionFixture(t)
	first := nativeRevisionVerify(t, f)
	old := f.signed.Catalog.Revisions[0]
	originalHash := old.RevisionSHA256
	old.State = "drain_only"
	old.NotBefore = old.NotBefore.Add(time.Minute)
	digest, e := NativeWorkerMemberRevisionIdentitySHA(old.Identity)
	if e != nil || digest != originalHash {
		t.Fatal("approval changed immutable identity", e)
	}
	next := old
	next.State = "active"
	next.Identity.ReplicaSetName = "nw-service-fixture-second"
	next.Identity.ReplicaSetUID = uuid.NewString()
	next.Identity.DeploymentRevision++
	next.Identity.Image = "registry.invalid/fixture@sha256:" + strings.Repeat("c", 64)
	next.Identity.PodContract.Image = next.Identity.Image
	next.RevisionSHA256, e = NativeWorkerMemberRevisionIdentitySHA(next.Identity)
	if e != nil || next.RevisionSHA256 == originalHash {
		t.Fatal("new actual image/RS identity was not distinct", e)
	}
	f.signed.Catalog.Sequence++
	f.signed.Catalog.PreviousSnapshotSHA256 = first.SnapshotSHA256()
	f.signed.Catalog.Revisions = []model.CapacityNativeWorkerRevisionApproval{old, next}
	sort.Slice(f.signed.Catalog.Revisions, func(i, j int) bool {
		return f.signed.Catalog.Revisions[i].RevisionSHA256 < f.signed.Catalog.Revisions[j].RevisionSHA256
	})
	nativeRevisionSign(t, &f)
	current := nativeRevisionVerify(t, f)
	if _, e := current.Approval(originalHash, true, f.now); e == nil {
		t.Fatal("drain-only original authorized Bind")
	}
	if _, e := current.Approval(originalHash, false, f.now); e != nil {
		t.Fatal("exact old revision unavailable to drain", e)
	}
	if current.SnapshotSHA256() == first.SnapshotSHA256() {
		t.Fatal("approval state was not covered by signed snapshot")
	}
	owned, e := current.Signed()
	if e != nil {
		t.Fatal(e)
	}
	owned.Catalog.Revisions[0].Identity.PodContract.Selector["app"] = "caller-tamper"
	again, _ := current.Signed()
	if again.Catalog.Revisions[0].Identity.PodContract.Selector["app"] != "source-fixture" {
		t.Fatal("verified ownership aliases caller maps")
	}
	for i := range f.signed.Catalog.Revisions {
		if f.signed.Catalog.Revisions[i].RevisionSHA256 == originalHash {
			f.signed.Catalog.Revisions[i].NotBefore = f.now.Add(-3 * time.Hour)
			f.signed.Catalog.Revisions[i].NotAfter = f.now.Add(-time.Nanosecond)
		}
	}
	f.signed.Catalog.Sequence++
	f.signed.Catalog.PreviousSnapshotSHA256 = current.SnapshotSHA256()
	nativeRevisionSign(t, &f)
	retained := nativeRevisionVerify(t, f)
	if _, e := retained.Approval(originalHash, false, f.now); e == nil {
		t.Fatal("expired retained history became usable approval")
	}
}

func TestNativeMemberApprovedRevisionRefusesSignedSubstitutionAndBadFraming(t *testing.T) {
	cases := []struct {
		name   string
		change func(*nativeRevisionTestFixture)
	}{
		{"other-catalog", func(f *nativeRevisionTestFixture) { f.signed.Catalog.CatalogID = "other" }},
		{"other-contract", func(f *nativeRevisionTestFixture) { f.signed.Catalog.ContractID = "other" }},
		{"foreign-deployment", func(f *nativeRevisionTestFixture) {
			f.signed.Catalog.Revisions[0].Identity.DeploymentUID = uuid.NewString()
		}},
		{"unsigned-image-drift", func(f *nativeRevisionTestFixture) {
			f.signed.Catalog.Revisions[0].Identity.PodContract.Image = "registry.invalid/foreign@sha256:" + strings.Repeat("d", 64)
		}},
		{"unknown-state", func(f *nativeRevisionTestFixture) { f.signed.Catalog.Revisions[0].State = "ready" }},
		{"zero-source", func(f *nativeRevisionTestFixture) {
			f.signed.Catalog.Revisions[0].Identity.SourceCommit = strings.Repeat("0", 40)
		}},
		{"foreign-genesis", func(f *nativeRevisionTestFixture) { f.signed.Catalog.PreviousSnapshotSHA256 = strings.Repeat("f", 64) }},
		{"expired-catalog", func(f *nativeRevisionTestFixture) { f.now = f.signed.Catalog.NotAfter }},
		{"future", func(f *nativeRevisionTestFixture) { f.now = f.signed.Catalog.NotBefore.Add(-time.Nanosecond) }},
		{"zero-provenance", func(f *nativeRevisionTestFixture) {
			f.signed.Catalog.Revisions[0].Identity.PublisherReceiptSHA256 = strings.Repeat("0", 64)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := nativeRevisionFixture(t)
			nativeRevisionVerify(t, f)
			tc.change(&f)
			nativeRevisionSign(t, &f)
			// Repin the initial snapshot to avoid an anchor mismatch masking the
			// semantic guard under test. The operator signature is also genuine.
			f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
			if _, e := NativeWorkerMemberVerifyRevisionCatalog(f.raw, f.binding, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.now); e == nil {
				t.Fatal("coherent signed substitution accepted")
			}
		})
	}
	f := nativeRevisionFixture(t)
	for _, raw := range [][]byte{append(append([]byte{}, f.raw...), []byte("{}")...), bytes.Replace(f.raw, []byte("\"schema\":"), []byte("\"Schema\":"), 1), bytes.Replace(f.raw, []byte("\"catalog\":"), []byte("\"catalog\":{},\"catalog\":"), 1)} {
		if _, e := NativeWorkerMemberVerifyRevisionCatalog(raw, f.binding, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.now); e == nil {
			t.Fatal("malformed original accepted")
		}
	}
}

func TestNativeMemberApprovedRevisionCanonicalDigestAndExplicitPins(t *testing.T) {
	read := model.CapacityNativeWorkerMemberRead{Schema: model.CapacityNativeWorkerMemberReadSchema, State: "unknown"}
	legacy := struct {
		ReadID            string                                  `json:"read_id"`
		Schema            string                                  `json:"schema"`
		BindingName       string                                  `json:"binding_name"`
		Context           model.CapacityNativeWorkerMemberContext `json:"context"`
		State             string                                  `json:"state"`
		Redeemable        bool                                    `json:"redeemable"`
		MutationPermitted bool                                    `json:"mutation_permitted"`
	}{read.ReadID, read.Schema, read.BindingName, read.Context, read.State, read.Redeemable, read.MutationPermitted}
	before, _ := json.Marshal(legacy)
	after, _ := json.Marshal(read)
	if !bytes.Equal(before, after) {
		t.Fatal("absent optional revision proofs changed v1 Read bytes")
	}
	f := nativeRevisionFixture(t)
	v := nativeRevisionVerify(t, f)
	raw, _ := json.Marshal(f.signed.Catalog)
	sum := sha256.Sum256(raw)
	if v.SnapshotSHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("snapshot hashed envelope/signature instead of typed catalog")
	}
	wrong := f.binding
	wrong.ApprovalPublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{19}, 32))
	if _, e := NativeWorkerMemberVerifyRevisionCatalog(f.raw, wrong, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.now); e == nil {
		t.Fatal("foreign key accepted")
	}
	wrong = f.binding
	wrong.StableContractsSHA256 = strings.Repeat("0", 64)
	if NativeWorkerMemberRevisionBindingValid(wrong) {
		t.Fatal("zero stable pin accepted")
	}
	if _, e := NativeWorkerMemberVerifyRevisionCatalog(f.raw, f.binding, uuid.NewString(), f.signed.Catalog.PoolUID, f.now); e == nil {
		t.Fatal("foreign cohort accepted")
	}
}

// Public path/reference/boolean literals are exact stable-template values.
// The name of an environment variable is not a secret classifier.
func TestNativeMemberApprovedRevisionPreservesPinnedPublicEnvironment(t *testing.T) {
	f := nativeRevisionFixture(t)
	public := []corev1.EnvVar{{Name: "HTTP_TLS_KEY_FILE", Value: "/private/key"}, {Name: "WORKER_TOKEN_REF", Value: "managed://worker-token"}, {Name: "WORKER_SECRET_ENABLED", Value: "true"}}
	f.binding.StableContracts[0].Environment = append([]corev1.EnvVar{}, public...)
	f.binding.StableContractsSHA256 = nativeMemberRevisionSHA(f.binding.StableContracts)
	f.signed.Catalog.StableContractsSHA256 = f.binding.StableContractsSHA256
	f.signed.Catalog.PreviousSnapshotSHA256 = f.binding.StableContractsSHA256
	id := &f.signed.Catalog.Revisions[0].Identity
	id.PodContract.Environment = append([]corev1.EnvVar{}, public...)
	var err error
	f.signed.Catalog.Revisions[0].RevisionSHA256, err = NativeWorkerMemberRevisionIdentitySHA(*id)
	if err != nil {
		t.Fatal("public path/reference identity rejected", err)
	}
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
	nativeRevisionVerify(t, f)
	// Even a genuine signature cannot substitute an unforeseen inline value
	// for the public reference fixed in the protected stable binding.
	id.PodContract.Environment[1].Value = "CI-UNAPPROVED-INLINE-CREDENTIAL"
	f.signed.Catalog.Revisions[0].RevisionSHA256, err = NativeWorkerMemberRevisionIdentitySHA(*id)
	if err != nil {
		t.Fatal(err)
	}
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
	if _, err = NativeWorkerMemberVerifyRevisionCatalog(f.raw, f.binding, f.signed.Catalog.RealmUID, f.signed.Catalog.PoolUID, f.now); err == nil {
		t.Fatal("signed approval changed a pinned public reference")
	}
}
