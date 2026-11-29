package repository

import (
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// Private SAME-cut actual state for every approved workload, including desired
// nonzero and complete Pending Pods. It is retained by AEAD, never projected as
// caller authority. A zero-idle bound alone does not assert actual desired=0.
type nativeMemberWorkloadCurrent struct {
	Deployment           model.CapacityNativeWorkerMemberController `json:"deployment"`
	DesiredReplicas      int32                                      `json:"desired_replicas"`
	ActiveRevisionSHA256 string                                     `json:"active_revision_sha256"`
	ObservedAt           time.Time                                  `json:"observed_at"`
	Roster               model.CapacityNativeWorkerWorkloadRoster   `json:"roster"`
}

func (nativeMemberWorkloadCurrent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberWorkloadCurrent) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

type nativeMemberWorkloadCurrentWire nativeMemberWorkloadCurrent

func nativeMemberWorkloadCurrentValid(current nativeMemberWorkloadCurrent, binding model.CapacityNativeWorkerRevisionBinding) bool {
	if _, e := capacity.NativeWorkerWorkloadRosterSHA(current.Roster); e != nil {
		return false
	}
	dp := current.Deployment
	if dp.APIVersion != "apps/v1" || dp.Kind != "Deployment" || dp.Generation < 1 || dp.ObservedGeneration < dp.Generation || !nativeMemberRevisionText(dp.ResourceVersion) || !nativeMemberRevisionUTC(current.ObservedAt) || current.ActiveRevisionSHA256 != current.Roster.ActiveRevisionSHA256 {
		return false
	}
	for _, stable := range binding.StableContracts {
		if stable.ID == current.Roster.ContractID {
			return dp.UID == stable.DeploymentUID && dp.Name == stable.DeploymentName && dp.Namespace == stable.Namespace && current.Roster.DeploymentUID == dp.UID && current.Roster.Namespace == dp.Namespace && current.DesiredReplicas >= stable.MinReplicas && current.DesiredReplicas <= stable.MaxReplicas
		}
	}
	return false
}

func nativeMemberWorkloadWires(values map[string]nativeMemberWorkloadCurrent) map[string]nativeMemberWorkloadCurrentWire {
	if values == nil {
		return nil
	}
	out := make(map[string]nativeMemberWorkloadCurrentWire, len(values))
	for id, current := range values {
		out[id] = nativeMemberWorkloadCurrentWire(current)
	}
	return out
}

// Consume the SAME independently verified full namespace cut; never a Node-
// scoped Pod list or a second HTTP read. The result is data for the private
// current-authority cut, not an evict/provider grant. No PDB/attachment defaults
// are synthesized from workload originals that do not contain those facts.
func nativeMemberInstallerWorkloadCurrentObjects(namespace string, deployments, replicaSets, pods []*unstructured.Unstructured, catalogs map[string]*NativeWorkerMemberVerifiedRevisionCatalog, contracts nativeMemberInstallerContracts, observedAt time.Time) (map[string]nativeMemberWorkloadCurrent, error) {
	if !nativeMemberRevisionUTC(observedAt) {
		return nil, errNativeMember
	}
	if _, _, e := nativeMemberInstallerWorkloadNamespaceObjects(namespace, deployments, replicaSets, pods, catalogs, contracts, observedAt); e != nil {
		return nil, e
	}
	byDP := map[string]*unstructured.Unstructured{}
	for _, dp := range deployments {
		byDP[string(dp.GetUID())] = dp
	}
	current := map[string]nativeMemberWorkloadCurrent{}
	for _, stable := range contracts.workload.ApprovalBinding.StableContracts {
		if stable.Namespace != namespace {
			continue
		}
		dp := byDP[stable.DeploymentUID]
		if dp == nil {
			return nil, errNativeMember
		}
		desired, present, e := unstructured.NestedInt64(dp.Object, "spec", "replicas")
		if e != nil || !present || desired < 0 || desired > int64(stable.MaxReplicas) {
			return nil, errNativeMember
		}
		verified := catalogs[stable.ID]
		if verified == nil {
			return nil, errNativeMember
		}
		activeSHA := ""
		byRS := map[string]model.CapacityNativeWorkerRevisionApproval{}
		for _, approval := range verified.signed.Catalog.Revisions {
			byRS[approval.Identity.ReplicaSetUID] = approval
			if approval.State == "active" {
				activeSHA = approval.RevisionSHA256
			}
		}
		targetRS := map[string]bool{}
		for _, rs := range replicaSets {
			for _, owner := range rs.GetOwnerReferences() {
				if string(owner.UID) != stable.DeploymentUID {
					continue
				}
				if !nativeMemberInstallerOwner(rs, "Deployment", stable.DeploymentName, stable.DeploymentUID) || byRS[string(rs.GetUID())].RevisionSHA256 == "" {
					return nil, errNativeMember
				}
				targetRS[string(rs.GetUID())] = true
			}
		}
		roster := model.CapacityNativeWorkerWorkloadRoster{Schema: model.CapacityNativeWorkerWorkloadRosterSchema, Namespace: namespace, ContractID: stable.ID, DeploymentUID: stable.DeploymentUID, ActiveRevisionSHA256: activeSHA, Pods: []model.CapacityNativeWorkerWorkloadRosterPod{}}
		for _, u := range pods {
			refs := u.GetOwnerReferences()
			var approval model.CapacityNativeWorkerRevisionApproval
			if len(refs) == 1 {
				approval = byRS[string(refs[0].UID)]
			}
			selected := true
			for k, v := range stable.Selector {
				if u.GetLabels()[k] != v {
					selected = false
				}
			}
			claimsRS := false
			for _, owner := range refs {
				claimsRS = claimsRS || targetRS[string(owner.UID)]
			}
			if approval.RevisionSHA256 == "" && !selected && !claimsRS {
				continue
			}
			if approval.RevisionSHA256 == "" || !nativeMemberInstallerOwner(u, "ReplicaSet", approval.Identity.ReplicaSetName, approval.Identity.ReplicaSetUID) {
				return nil, errNativeMember
			}
			var pod corev1.Pod
			if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &pod) != nil {
				return nil, errNativeMember
			}
			roster.Pods = append(roster.Pods, model.CapacityNativeWorkerWorkloadRosterPod{Namespace: namespace, Name: pod.Name, UID: string(pod.UID), ResourceVersion: pod.ResourceVersion, NodeName: pod.Spec.NodeName, Phase: string(pod.Status.Phase), Deleting: pod.DeletionTimestamp != nil, ReplicaSetUID: approval.Identity.ReplicaSetUID, ContractID: stable.ID, RevisionSHA256: approval.RevisionSHA256})
		}
		_, e = capacity.NativeWorkerWorkloadRosterSHA(roster)
		fact, e2 := nativeMemberInstallerController(dp)
		if e != nil || e2 != nil {
			return nil, errNativeMember
		}
		sort.Slice(roster.Pods, func(i, j int) bool {
			a, b := roster.Pods[i], roster.Pods[j]
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.UID < b.UID
		})
		current[stable.ID] = nativeMemberWorkloadCurrent{Deployment: fact, DesiredReplicas: int32(desired), ActiveRevisionSHA256: activeSHA, ObservedAt: observedAt, Roster: roster}
	}
	return current, nil
}

func nativeMemberWorkloadDownProof(current nativeMemberWorkloadCurrent, stable model.CapacityNativeWorkerMemberPodContract) (model.CapacityNativeWorkerWorkloadDownProof, error) {
	var out model.CapacityNativeWorkerWorkloadDownProof
	sha, e := capacity.NativeWorkerWorkloadRosterSHA(current.Roster)
	dp := current.Deployment
	if e != nil || !stable.ZeroIdle || stable.MinReplicas != 0 || current.DesiredReplicas != 0 || current.Roster.ContractID != stable.ID || current.Roster.Namespace != stable.Namespace || current.Roster.DeploymentUID != stable.DeploymentUID || dp.UID != stable.DeploymentUID || dp.Name != stable.DeploymentName || dp.Namespace != stable.Namespace || current.ActiveRevisionSHA256 != current.Roster.ActiveRevisionSHA256 || !nativeMemberRevisionUTC(current.ObservedAt) {
		return out, errNativeMember
	}
	return model.CapacityNativeWorkerWorkloadDownProof{Schema: model.CapacityNativeWorkerWorkloadDownProofSchema, Namespace: stable.Namespace, ContractID: stable.ID, DeploymentName: dp.Name, DeploymentUID: dp.UID, ResourceVersion: dp.ResourceVersion, Generation: dp.Generation, ObservedGeneration: dp.ObservedGeneration, DesiredReplicas: 0, ActiveRevisionSHA256: current.ActiveRevisionSHA256, RosterSHA256: sha, ObservedAt: current.ObservedAt}, nil
}
