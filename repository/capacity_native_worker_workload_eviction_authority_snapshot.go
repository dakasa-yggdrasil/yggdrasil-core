package repository

import (
	"encoding/json"
	"reflect"
	"strconv"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Revalidate data decrypted by the Store at its ORIGINAL observation clock.
// Current effect eligibility and the final DB clock are separate Store checks.
// This function never resolves a head, performs I/O or constructs a handle.
func nativeWorkloadSnapshotValid(s *nativeWorkloadAuthorityLife, v nativeWorkloadVerifiedSnapshot, c model.CapacityNativeWorkerWorkloadObserveContext) bool {
	if s == nil || capacity.NativeWorkerWorkloadObserveContextValid(c, time.Time{}, false) != nil || c.PolicyID != s.policy.ID.String() || c.PolicyChecksum != s.policy.Checksum || c.CoreSourceCommit != s.descriptor.CoreSourceCommit || c.Observer != s.reader || c.RealmNamespace != s.realmNamespace || c.RealmUID != s.descriptor.RealmUID || c.PoolUID != s.descriptor.PoolUID || c.Owner != s.descriptor.Owner || c.Epoch != s.descriptor.Epoch || c.ApprovalBindingSHA256 != nativeMemberRevisionSHA(s.approval) || v.Schema != nativeWorkloadSnapshotSchema || v.ContextSHA256 != capacity.NativeWorkerWorkloadObserveContextSHA(c) || v.DescriptorSHA256 != s.descriptor.sha256 || v.SourceCommit != s.descriptor.CoreSourceCommit || v.SystemSourceCommit != s.descriptor.SystemSourceCommit || v.ScopeSHA256 != s.scope || v.ReaderScopeSHA256 != s.reader.ScopeSHA256 || v.BindingSHA256 != nativeMemberRevisionSHA(s.approval) || !nativeMemberRevisionUTC(v.ObservedAt) || !nativeMemberRevisionUTC(v.ValidUntil) || !v.ValidUntil.After(v.ObservedAt) || v.ValidUntil.After(c.NotAfter) || v.ValidUntil.After(v.ObservedAt.Add(time.Duration(s.descriptor.MaxOriginalAgeSeconds)*time.Second)) || v.Candidates == nil || v.CandidateRevisions == nil || v.AllPodUIDs == nil || len(v.Candidates) > nativeWorkloadAuthorityMaxPods || len(v.AllPodUIDs) > nativeWorkloadAuthorityMaxPods || len(v.CandidateRevisions) != len(v.Candidates) || len(v.WorkloadApprovals) != 1 {
		return false
	}
	var stable model.CapacityNativeWorkerMemberPodContract
	for _, contract := range s.approval.StableContracts {
		if contract.ID == c.ContractID {
			stable = contract
		}
	}
	p := v.DownProof
	if !stable.ZeroIdle || stable.MinReplicas != 0 || stable.Namespace != c.Namespace || stable.DeploymentName != c.DeploymentName || stable.DeploymentUID != c.DeploymentUID || p.Schema != model.CapacityNativeWorkerWorkloadDownProofSchema || p.ContractID != c.ContractID || p.Namespace != c.Namespace || p.DeploymentName != c.DeploymentName || p.DeploymentUID != c.DeploymentUID || !nativeMemberRevisionText(p.ResourceVersion) || p.Generation < 1 || p.ObservedGeneration < p.Generation || p.DesiredReplicas < 0 || p.DesiredReplicas > stable.MaxReplicas || !p.ObservedAt.Equal(v.ObservedAt) || p.DesiredReplicas > 0 && len(v.Candidates) != 0 {
		return false
	}
	r := v.Roster
	rosterSHA, err := capacity.NativeWorkerWorkloadRosterSHA(r)
	if err != nil || rosterSHA != p.RosterSHA256 || r.Namespace != c.Namespace || r.ContractID != c.ContractID || r.DeploymentUID != c.DeploymentUID || r.ActiveRevisionSHA256 != p.ActiveRevisionSHA256 {
		return false
	}
	raw, err := v.OriginalApproval.MarshalPrivateJSON()
	if err != nil || !reflect.DeepEqual(v.OriginalApproval, v.WorkloadApprovals[0]) {
		return false
	}
	verified, err := NativeWorkerMemberVerifyRevisionCatalog(raw, s.approval, c.RealmUID, c.PoolUID, v.ObservedAt)
	if err != nil || verified.signed.Catalog.ContractID != c.ContractID || v.ValidUntil.After(verified.signed.Catalog.NotAfter) {
		return false
	}
	approvals := map[string]model.CapacityNativeWorkerRevisionApproval{}
	active := ""
	for _, a := range verified.signed.Catalog.Revisions {
		approvals[a.RevisionSHA256] = a
		if a.State == "active" {
			active = a.RevisionSHA256
			if v.ValidUntil.After(a.NotAfter) {
				return false
			}
		}
	}
	sealValid := func(seal model.CapacityNativeWorkerRevisionSeal, revision string) bool {
		return seal.Schema == model.CapacityNativeWorkerRevisionSealSchema && seal.CatalogID == s.approval.CatalogID && seal.SnapshotSHA256 == verified.sha && seal.Sequence == verified.signed.Catalog.Sequence && seal.RevisionSHA256 == revision && approvals[revision].RevisionSHA256 != ""
	}
	if active != p.ActiveRevisionSHA256 || !sealValid(v.Revision, v.Revision.RevisionSHA256) {
		return false
	}
	all := map[string]bool{}
	last := ""
	for _, uid := range v.AllPodUIDs {
		if !nativeMemberRevisionUUID(uid) || uid <= last {
			return false
		}
		all[uid], last = true, uid
	}
	byUID := map[string]model.CapacityNativeWorkerWorkloadRosterPod{}
	for _, pod := range r.Pods {
		a, exists := approvals[pod.RevisionSHA256]
		if !all[pod.UID] || !exists || a.Identity.ReplicaSetUID != pod.ReplicaSetUID || v.ObservedAt.Before(a.NotBefore) || v.ValidUntil.After(a.NotAfter) {
			return false
		}
		byUID[pod.UID] = pod
	}
	seen := map[string]bool{}
	for _, candidate := range v.Candidates {
		pod, exists := byUID[candidate.UID]
		if !exists || seen[candidate.UID] || pod.Namespace != candidate.Namespace || pod.Name != candidate.Name || pod.ResourceVersion != candidate.ResourceVersion || pod.NodeName != "" || pod.Deleting || !sealValid(v.CandidateRevisions[candidate.UID], pod.RevisionSHA256) {
			return false
		}
		seen[candidate.UID] = true
	}
	proofRaw, err := json.Marshal(p)
	if err != nil {
		return false
	}
	projection := nativeMemberFenceProjection{Objects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: c.Namespace, Name: c.DeploymentName, UID: c.DeploymentUID, ResourceVersion: p.ResourceVersion, Generation: p.Generation, PublicContentSHA256: nativeMemberRawSHA(proofRaw)}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, ObservedAt: v.ObservedAt}
	return nativeMemberProjectionSHA(projection) == v.ProjectionSHA256 && v.CustodyReference == "native-placement/"+v.ContextSHA256+"/"+strconv.FormatInt(c.Epoch, 10)+"/"+v.ProjectionSHA256
}
