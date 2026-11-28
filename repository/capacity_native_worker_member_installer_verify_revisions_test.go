package repository

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Synthetic signed approvals and Go-only state; this exercises ownership and
// retained framing, not an installed System collector or a production factory.
func nativeMemberInstallerRevisionCutFixture(t *testing.T) (nativeRevisionTestFixture, *nativeMemberRevisionCut, *nativeMemberCurrentAuthorityState, model.CapacityNativeWorkerAllocatorFenceContext) {
	t.Helper()
	f := nativeRevisionFixture(t)
	v := nativeRevisionVerify(t, f)
	id := f.signed.Catalog.Revisions[0].Identity
	lineage := []model.CapacityNativeWorkerMemberController{{APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: id.PodContract.Namespace, Name: id.ReplicaSetName, UID: id.ReplicaSetUID, ResourceVersion: "ci-rs-rv", Generation: id.ReplicaSetGeneration, ObservedGeneration: id.ReplicaSetGeneration}, {APIVersion: "apps/v1", Kind: "Deployment", Namespace: id.PodContract.Namespace, Name: id.PodContract.DeploymentName, UID: id.DeploymentUID, ResourceVersion: "ci-deployment-rv", Generation: 1, ObservedGeneration: 1}}
	cut := &nativeMemberRevisionCut{Binding: f.binding, Catalogs: []*NativeWorkerMemberVerifiedRevisionCatalog{v}, Lineage: map[string][]model.CapacityNativeWorkerMemberController{f.signed.Catalog.Revisions[0].RevisionSHA256: lineage}}
	owner := &nativeMemberCurrentAuthorityState{revisionBinding: &f.binding}
	c := model.CapacityNativeWorkerAllocatorFenceContext{RealmUID: f.signed.Catalog.RealmUID, PoolUID: f.signed.Catalog.PoolUID}
	return f, cut, owner, c
}

func TestNativeMemberInstallerRevisionSameCutAEADAndOwnedReload(t *testing.T) {
	f, cut, owner, context := nativeMemberInstallerRevisionCutFixture(t)
	original, e := nativeMemberCurrentRevisionBytes(cut)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(original)
	payload := nativeMemberAuthoritySealPayload{Schema: nativeMemberAuthoritySealSchema, Lane: "redeem", FenceContext: context, WorkloadSnapshotSHA256: nativeMemberCurrentRevisionSnapshotSHA(cut), Revisions: original}
	type privatePayload nativeMemberAuthoritySealPayload
	plain, e := nativeMemberRecordBytes(privatePayload(payload))
	if e != nil {
		t.Fatal(e)
	}
	defer clear(plain)
	st := &nativeMemberStoreState{key: bytes.Repeat([]byte{0x39}, 32)}
	member := model.CapacityNativeWorkerMemberContext{CoreSourceCommit: strings.Repeat("1", 40), PermitID: "10000000-0000-4000-8000-000000000001"}
	sealed, _, e := st.crypt(member, "current-authority/redeem", nil, plain)
	if e != nil || sealed == nil {
		t.Fatal("private cut was not sealed", e)
	}
	_, restored, e := st.crypt(member, "current-authority/redeem", sealed, nil)
	if e != nil || !bytes.Equal(restored, plain) {
		t.Fatal("AEAD changed the original cut", e)
	}
	defer clear(restored)
	var decoded nativeMemberAuthoritySealPayload
	if nativeMemberDecode(restored, &decoded) != nil {
		t.Fatal("retained revision cut refused")
	}
	loaded, e := nativeMemberCurrentRevisionLoad(decoded.Revisions, owner, decoded.FenceContext, f.now)
	if e != nil {
		t.Fatal(e)
	}
	reencoded, e := nativeMemberCurrentRevisionBytes(loaded)
	if e != nil || !bytes.Equal(reencoded, original) || nativeMemberCurrentRevisionSnapshotSHA(loaded) != payload.WorkloadSnapshotSHA256 {
		t.Fatal("reloaded cut reminted catalog, binding, lineage or snapshot", e)
	}
	clear(reencoded)
	loaded.Binding.StableContracts[0].Selector["app"] = "changed"
	loaded.Lineage[f.signed.Catalog.Revisions[0].RevisionSHA256][0].UID = "changed"
	signed, e := loaded.Catalogs[0].Signed()
	if e != nil {
		t.Fatal(e)
	}
	signed.Catalog.Revisions[0].Identity.PodContract.Selector["app"] = "changed"
	unchanged, _ := nativeMemberCurrentRevisionBytes(cut)
	if !bytes.Equal(unchanged, original) {
		t.Fatal("restored cut aliases original state")
	}
	clear(unchanged)
	foreign := member
	foreign.CoreSourceCommit = strings.Repeat("2", 40)
	if _, _, e := st.crypt(foreign, "current-authority/redeem", sealed, nil); e == nil {
		t.Fatal("foreign context opened retained revision authority")
	}
	changed := *sealed
	changed.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	changed.Ciphertext[0] ^= 1
	if _, _, e := st.crypt(member, "current-authority/redeem", &changed, nil); e == nil {
		t.Fatal("changed encrypted cut opened")
	}
	if _, e := nativeMemberCurrentRevisionLoad(original, owner, context, f.signed.Catalog.NotAfter); e == nil {
		t.Fatal("expired original catalog was renewed on reload")
	}
}

func TestNativeMemberInstallerRevisionUsedApprovalCapsFactsWithoutRenewal(t *testing.T) {
	f, _, owner, context := nativeMemberInstallerRevisionCutFixture(t)
	f.signed.Catalog.Revisions[0].NotAfter = f.now.Add(time.Second)
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
	owner.revisionBinding = &f.binding
	v := nativeRevisionVerify(t, f)
	identity := f.signed.Catalog.Revisions[0].Identity
	hash := f.signed.Catalog.Revisions[0].RevisionSHA256
	lineage := []model.CapacityNativeWorkerMemberController{{UID: identity.ReplicaSetUID, Generation: identity.ReplicaSetGeneration}, {UID: identity.DeploymentUID}}
	revisions := &nativeMemberRevisionCut{Binding: f.binding, Catalogs: []*NativeWorkerMemberVerifiedRevisionCatalog{v}, Lineage: map[string][]model.CapacityNativeWorkerMemberController{hash: lineage}}
	verified := &nativeMemberVerifiedFenceState{owner: owner, Context: context, revisions: revisions, Projection: nativeMemberFenceProjection{ObservedAt: f.now}, ValidUntil: f.now.Add(20 * time.Second)}
	facts := nativeMemberCurrentFacts{cut: nativeMemberCurrentCut{verified: NativeWorkerMemberVerifiedFence{state: verified}}}
	facts.facts.Observation.Pods = []model.CapacityNativeWorkerMemberPodFact{}
	facts.facts.Observation.SubjectPod = &model.CapacityNativeWorkerMemberPodFact{WorkloadRevisionSHA256: hash}
	end := nativeMemberCurrentRevisionFactsEnd(facts)
	if !end.Equal(f.now.Add(time.Second)) {
		t.Fatal("pending subject approval did not cap facts", end)
	}
	facts.facts.Observation.ObservedAt = f.now.Add(2 * time.Second)
	if renewed := nativeMemberCurrentRevisionFactsEnd(facts); !renewed.Equal(end) || renewed.After(f.now.Add(2*time.Second)) {
		t.Fatal("outer facts timestamp renewed original approval")
	}
	facts.facts.Observation.SubjectPod = nil
	facts.facts.Observation.Pods = []model.CapacityNativeWorkerMemberPodFact{{WorkloadRevisionSHA256: hash}}
	if !nativeMemberCurrentRevisionFactsEnd(facts).Equal(end) {
		t.Fatal("bound roster approval was omitted")
	}
	facts.facts.Observation.Pods[0].WorkloadRevisionSHA256 = strings.Repeat("e", 64)
	if !nativeMemberCurrentRevisionFactsEnd(facts).IsZero() {
		t.Fatal("unknown revision received a lifetime")
	}
	facts.cut.verified.state.revisions = nil
	if !nativeMemberCurrentRevisionFactsEnd(facts).Equal(verified.ValidUntil) {
		t.Fatal("v1 facts were capped by an absent revision cut")
	}
}

func TestNativeMemberInstallerRevisionLegacySealBytesRemainExact(t *testing.T) {
	// Independently name every original field and order. An absent optional
	// revision field must not change historical plaintext/AEAD inputs.
	v := nativeMemberAuthoritySealPayload{Schema: nativeMemberAuthoritySealSchema, Lane: "redeem", Projection: json.RawMessage(`{}`), ValidUntil: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	type privatePayload nativeMemberAuthoritySealPayload
	actual, e := json.Marshal(privatePayload(v))
	if e != nil {
		t.Fatal(e)
	}
	old := struct {
		Schema                 string                                              `json:"schema"`
		Lane                   string                                              `json:"lane"`
		MemberContextSHA256    string                                              `json:"member_context_sha256"`
		FenceContext           model.CapacityNativeWorkerAllocatorFenceContext     `json:"fence_context"`
		FenceContextSHA256     string                                              `json:"fence_context_sha256"`
		Fence                  model.CapacityNativeWorkerAllocatorFenceObservation `json:"fence"`
		Projection             json.RawMessage                                     `json:"projection"`
		ProjectionSHA256       string                                              `json:"projection_sha256"`
		OwnerScopeSHA256       string                                              `json:"owner_scope_sha256"`
		SystemSourceCommit     string                                              `json:"system_source_commit"`
		CustodyReference       string                                              `json:"custody_reference"`
		WorkloadSnapshotSHA256 string                                              `json:"workload_snapshot_sha256"`
		ValidUntil             time.Time                                           `json:"valid_until"`
	}{v.Schema, v.Lane, v.MemberContextSHA256, v.FenceContext, v.FenceContextSHA256, v.Fence, v.Projection, v.ProjectionSHA256, v.OwnerScopeSHA256, v.SystemSourceCommit, v.CustodyReference, v.WorkloadSnapshotSHA256, v.ValidUntil}
	expected, e := json.Marshal(old)
	if e != nil || !bytes.Equal(actual, expected) || bytes.Contains(actual, []byte("revisions")) {
		t.Fatal("v1 seal plaintext changed", e)
	}
	var restored nativeMemberAuthoritySealPayload
	if nativeMemberDecode(expected, &restored) != nil || !reflect.DeepEqual(v, restored) {
		t.Fatal("v1 retained seal stopped decoding")
	}
	if cut, e := nativeMemberCurrentRevisionLoad(nil, &nativeMemberCurrentAuthorityState{}, model.CapacityNativeWorkerAllocatorFenceContext{}, v.ValidUntil); e != nil || cut != nil {
		t.Fatal("legacy nil revision was invented")
	}
}
