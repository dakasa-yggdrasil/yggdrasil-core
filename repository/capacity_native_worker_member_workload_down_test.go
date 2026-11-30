package repository

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

func nativeWorkloadCurrentFixture(t *testing.T) (nativeRevisionTestFixture, nativeMemberInstallerContracts, appsv1.Deployment, appsv1.ReplicaSet, corev1.Pod) {
	t.Helper()
	f, c, dp, rs, pod := nativeMemberInstallerWorkloadFixture(t)
	nativeRevisionEnableZeroIdle(t, &f)
	c.workload.ApprovalBinding = f.binding
	zero := int32(0)
	dp.Spec.Replicas = &zero
	return f, c, dp, rs, pod
}

func nativeWorkloadCurrentObjects(t *testing.T, api, kind string, items ...any) []*unstructured.Unstructured {
	t.Helper()
	values, e := nativeMemberInstallerCompleteList(nativeMemberInstallerListFixture(t, api, kind, items...), api, kind, "infra")
	if e != nil {
		t.Fatal(e)
	}
	return values
}

func TestNativeMemberWorkloadDownProofUsesActualZeroDesiredAndWholeWorkloadCut(t *testing.T) {
	f, c, dp, rs, pod := nativeWorkloadCurrentFixture(t)
	verified := nativeRevisionVerify(t, f)
	pending := pod.DeepCopy()
	pending.Name += "-pending"
	pending.UID = types.UID(uuid.NewString())
	pending.Spec.NodeName = ""
	pending.Status.Phase = corev1.PodPending
	terminal := pod.DeepCopy()
	terminal.Name += "-terminal"
	terminal.UID = types.UID(uuid.NewString())
	terminal.Spec.NodeName = "nw-another"
	terminal.Status.Phase = corev1.PodSucceeded
	deleting := pod.DeepCopy()
	deleting.Name += "-deleting"
	deleting.UID = types.UID(uuid.NewString())
	when := metav1.NewTime(f.now.Add(-time.Second))
	deleting.DeletionTimestamp = &when
	unrelated := pod.DeepCopy()
	unrelated.Name = "unrelated-api-fixture"
	unrelated.UID = types.UID(uuid.NewString())
	unrelated.OwnerReferences = nil
	unrelated.Labels = map[string]string{"app": "unrelated"}
	deployments := nativeWorkloadCurrentObjects(t, "apps/v1", "Deployment", dp)
	sets := nativeWorkloadCurrentObjects(t, "apps/v1", "ReplicaSet", rs)
	pods := nativeWorkloadCurrentObjects(t, "v1", "Pod", pod, *pending, *terminal, *deleting, *unrelated)
	before, _ := json.Marshal(pods)
	values, e := nativeMemberInstallerWorkloadCurrentObjects(dp.Namespace, deployments, sets, pods, map[string]*NativeWorkerMemberVerifiedRevisionCatalog{dpContractID(f): verified}, c, f.now)
	current := values[dpContractID(f)]
	if e != nil || len(values) != 1 || current.DesiredReplicas != 0 || len(current.Roster.Pods) != 4 {
		t.Fatal("whole workload desired/roster lost", e)
	}
	proof, e := nativeMemberWorkloadDownProof(current, f.binding.StableContracts[0])
	if e != nil || proof.ResourceVersion != dp.ResourceVersion || proof.Generation != dp.Generation || !proof.ObservedAt.Equal(f.now) || !capacity.NativeWorkerWorkloadDownProofValid(proof, current.Roster, f.now, f.now.Add(20*time.Second)) {
		t.Fatal("actual same-cut proof differs", e)
	}
	after, _ := json.Marshal(pods)
	if !bytes.Equal(before, after) {
		t.Fatal("current proof rewrote original objects")
	}
	seen := map[string]model.CapacityNativeWorkerWorkloadRosterPod{}
	for _, p := range current.Roster.Pods {
		seen[p.UID] = p
	}
	if seen[string(pending.UID)].NodeName != "" || seen[string(terminal.UID)].Phase != "Succeeded" || !seen[string(deleting.UID)].Deleting {
		t.Fatal("pending/other-node/terminal/deleting facts filtered")
	}
	// Own the same data across the private cut clone and AEAD payload codec.
	lineage, end, e := nativeMemberInstallerWorkloadNamespaceObjects(dp.Namespace, deployments, sets, pods, map[string]*NativeWorkerMemberVerifiedRevisionCatalog{dpContractID(f): verified}, c, f.now)
	if e != nil || !end.After(f.now) {
		t.Fatal(e)
	}
	cut := &nativeMemberRevisionCut{Binding: f.binding, Catalogs: []*NativeWorkerMemberVerifiedRevisionCatalog{verified}, Lineage: lineage, Workloads: values}
	clone, e := nativeMemberRevisionCutClone(cut)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := nativeMemberCurrentRevisionBytes(cut)
	if e != nil {
		t.Fatal(e)
	}
	owner := &nativeMemberCurrentAuthorityState{revisionBinding: &f.binding}
	restored, e := nativeMemberCurrentRevisionLoad(raw, owner, model.CapacityNativeWorkerAllocatorFenceContext{RealmUID: f.signed.Catalog.RealmUID, PoolUID: f.signed.Catalog.PoolUID}, f.now)
	if e != nil || !reflect.DeepEqual(clone.Workloads, restored.Workloads) {
		t.Fatal("authenticated private cut reload lost desired/roster", e)
	}
	current.Roster.Pods[0].ResourceVersion = "mutated-caller"
	if reflect.DeepEqual(current.Roster.Pods, clone.Workloads[dpContractID(f)].Roster.Pods) {
		t.Fatal("clone retained caller roster slice")
	}
	// Bound=0 is not actual desired=0: a fresh scale-up yields a current state
	// but no DownProof; no mutation or retirement right is inferred from Min.
	one := int64(1)
	deployments[0].Object["spec"].(map[string]any)["replicas"] = one
	values, e = nativeMemberInstallerWorkloadCurrentObjects(dp.Namespace, deployments, sets, pods, map[string]*NativeWorkerMemberVerifiedRevisionCatalog{dpContractID(f): verified}, c, f.now)
	if e != nil || values[dpContractID(f)].DesiredReplicas != 1 {
		t.Fatal("actual desired rebound discarded", e)
	}
	if _, e = nativeMemberWorkloadDownProof(values[dpContractID(f)], f.binding.StableContracts[0]); e == nil {
		t.Fatal("zero-idle bound fabricated actual zero desired")
	}
}

func dpContractID(f nativeRevisionTestFixture) string { return f.binding.StableContracts[0].ID }

func TestNativeMemberAdmittedRetirementDistinguishesZeroIdlePendingFromDemand(t *testing.T) {
	f, contracts, dp, rs, pod := nativeWorkloadCurrentFixture(t)
	pod.Spec.NodeName, pod.Status.Phase = "", corev1.PodPending
	verified := nativeRevisionVerify(t, f)
	values, e := nativeMemberInstallerWorkloadCurrentObjects(dp.Namespace, nativeWorkloadCurrentObjects(t, "apps/v1", "Deployment", dp), nativeWorkloadCurrentObjects(t, "apps/v1", "ReplicaSet", rs), nativeWorkloadCurrentObjects(t, "v1", "Pod", pod), map[string]*NativeWorkerMemberVerifiedRevisionCatalog{dpContractID(f): verified}, contracts, f.now)
	if e != nil || len(values[dpContractID(f)].Roster.Pods) != 1 {
		t.Fatal("actual Pending workload vanished", e)
	}
	revisions := &nativeMemberRevisionCut{Binding: f.binding, Workloads: values}
	cut := nativeMemberCurrentCut{verified: NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{revisions: revisions}}}
	if !nativeMemberAdmittedWorkloadsSafe(cut) {
		t.Fatal("signed real DP0 Pending was treated as up-demand")
	}
	current := values[dpContractID(f)]
	for _, node := range []string{"", "nw-other-node"} {
		current.DesiredReplicas = 1
		current.Roster.Pods[0].NodeName = node
		values[dpContractID(f)] = current
		if nativeMemberAdmittedWorkloadsSafe(cut) {
			t.Fatal("actual desired>0 Pending did not block retirement")
		}
	}
	current.DesiredReplicas = 0
	current.Roster.Pods[0].Phase = "" // preserve missing real status; never fabricate Pending
	values[dpContractID(f)] = current
	if !nativeMemberAdmittedWorkloadsSafe(cut) || len(values[dpContractID(f)].Roster.Pods) != 1 {
		t.Fatal("missing phase renewed eligibility or filtered custody")
	}
	current.Roster.Pods[0].NodeName = "nw-target-node"
	current.Roster.Pods[0].Phase = "Succeeded"
	values[dpContractID(f)] = current
	if nativeMemberAdmittedTargetWorkloadsEmpty(cut, "nw-target-node") {
		t.Fatal("independent terminal target Pod contradicted zero-Node claim")
	}
	current.Roster.Pods[0].NodeName = ""
	values[dpContractID(f)] = current
	if !nativeMemberAdmittedTargetWorkloadsEmpty(cut, "nw-target-node") {
		t.Fatal("retained unbound DP0 Pod was assigned an invented target Node")
	}
	delete(values, dpContractID(f))
	if nativeMemberAdmittedWorkloadsSafe(cut) {
		t.Fatal("unknown/missing Deployment desired became zero")
	}
}

func TestNativeMemberZeroIdleBindUsesActualDesiredAtIssueAndFinalRedeemCheck(t *testing.T) {
	f, contracts, dp, rs, pod := nativeWorkloadCurrentFixture(t)
	pod.Spec.NodeName, pod.Status.Phase = "", corev1.PodPending
	verified := nativeRevisionVerify(t, f)
	values, e := nativeMemberInstallerWorkloadCurrentObjects(dp.Namespace, nativeWorkloadCurrentObjects(t, "apps/v1", "Deployment", dp), nativeWorkloadCurrentObjects(t, "apps/v1", "ReplicaSet", rs), nativeWorkloadCurrentObjects(t, "v1", "Pod", pod), map[string]*NativeWorkerMemberVerifiedRevisionCatalog{dpContractID(f): verified}, contracts, f.now)
	if e != nil {
		t.Fatal(e)
	}
	approval := f.signed.Catalog.Revisions[0]
	cut := &nativeMemberRevisionCut{Binding: f.binding, Catalogs: []*NativeWorkerMemberVerifiedRevisionCatalog{verified}, Lineage: map[string][]model.CapacityNativeWorkerMemberController{approval.RevisionSHA256: {{UID: string(rs.UID), Generation: rs.Generation}, {UID: string(dp.UID), Generation: dp.Generation}}}, Workloads: values}
	c := model.CapacityNativeWorkerMemberContext{Action: "bind_pod", Pod: &model.CapacityNativeWorkerMemberPod{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID), ResourceVersion: pod.ResourceVersion}, NotAfter: f.now.Add(20 * time.Second)}
	q := nativeMemberCurrentFacts{facts: capacity.NativeWorkerMemberFacts{Observation: model.CapacityNativeWorkerMemberObservation{SubjectPod: &model.CapacityNativeWorkerMemberPodFact{Identity: *c.Pod, WorkloadRevisionSHA256: approval.RevisionSHA256}}}, cut: nativeMemberCurrentCut{verified: NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{revisions: cut}}}}
	if e = nativeMemberIssueRevision(&c, q, f.now); e == nil {
		t.Fatal("DP0 observation became a Bind issue")
	}
	current := values[dpContractID(f)]
	current.DesiredReplicas = 1
	values[dpContractID(f)] = current
	c.WorkloadRevision = nil
	if e = nativeMemberIssueRevision(&c, q, f.now); e != nil {
		t.Fatal("signed DP1 Pending issue held", e)
	}
	originalEnd, originalSeal := c.NotAfter, *c.WorkloadRevision
	current.DesiredReplicas = 0
	values[dpContractID(f)] = current
	if e = nativeMemberRevisionContextAt(c, cut, f.now.Add(time.Second)); e == nil {
		t.Fatal("DP1-to-zero rebound became final Bind authority")
	}
	if !c.NotAfter.Equal(originalEnd) || *c.WorkloadRevision != originalSeal {
		t.Fatal("rebound check renewed or rewrote original permit")
	}
}

func TestNativeMemberWorkloadRosterUnionHoldsUnknownClaimantsAndChangedLabels(t *testing.T) {
	for _, fault := range []string{"selector-orphan", "owner-label-change", "unknown-rs-with-no-pods", "foreign-dp", "observed-generation"} {
		t.Run(fault, func(t *testing.T) {
			f, c, dp, rs, pod := nativeWorkloadCurrentFixture(t)
			verified := nativeRevisionVerify(t, f)
			sets := []any{rs}
			switch fault {
			case "selector-orphan":
				pod.Name = "unprefixed-claim"
				pod.OwnerReferences = nil
			case "owner-label-change":
				pod.Labels = map[string]string{"app": "changed"}
			case "unknown-rs-with-no-pods":
				extra := rs.DeepCopy()
				extra.Name += "-unknown"
				extra.UID = types.UID(uuid.NewString())
				sets = append(sets, *extra)
			case "foreign-dp":
				dp.UID = types.UID(uuid.NewString())
			case "observed-generation":
				dp.Status.ObservedGeneration = 0
			}
			_, e := nativeMemberInstallerWorkloadCurrentObjects(dp.Namespace, nativeWorkloadCurrentObjects(t, "apps/v1", "Deployment", dp), nativeWorkloadCurrentObjects(t, "apps/v1", "ReplicaSet", sets...), nativeWorkloadCurrentObjects(t, "v1", "Pod", pod), map[string]*NativeWorkerMemberVerifiedRevisionCatalog{dpContractID(f): verified}, c, f.now)
			if e == nil {
				t.Fatal("unknown/stale/selector-or-owner claim omitted")
			}
		})
	}
}
