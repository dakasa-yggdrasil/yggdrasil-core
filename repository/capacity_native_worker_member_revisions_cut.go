package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Only the custody factory constructs this from independently interpreted
// originals. Lineage is keyed by immutable revision digest, not Pod labels.
type nativeMemberRevisionCut struct {
	Binding   model.CapacityNativeWorkerRevisionBinding
	Catalogs  []*NativeWorkerMemberVerifiedRevisionCatalog
	Lineage   map[string][]model.CapacityNativeWorkerMemberController
	Workloads map[string]nativeMemberWorkloadCurrent
}

func (nativeMemberRevisionCut) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private approved revision cut]")
}
func (nativeMemberRevisionCut) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func nativeMemberRevisionCutClone(c *nativeMemberRevisionCut) (*nativeMemberRevisionCut, error) {
	if c == nil {
		return nil, nil
	}
	if !NativeWorkerMemberRevisionBindingValid(c.Binding) || len(c.Catalogs) != len(c.Binding.StableContracts) || c.Lineage == nil {
		return nil, errNativeMember
	}
	raw, e := json.Marshal(c.Binding)
	var binding model.CapacityNativeWorkerRevisionBinding
	if e != nil || json.Unmarshal(raw, &binding) != nil {
		return nil, errNativeMember
	}
	out := &nativeMemberRevisionCut{Binding: binding, Catalogs: make([]*NativeWorkerMemberVerifiedRevisionCatalog, 0, len(c.Catalogs)), Lineage: map[string][]model.CapacityNativeWorkerMemberController{}}
	for i, v := range c.Catalogs {
		if v == nil || v.bindingSHA != nativeMemberRevisionSHA(c.Binding) || v.signed.Catalog.ContractID != binding.StableContracts[i].ID {
			return nil, errNativeMember
		}
		signed, e := v.Signed()
		if e != nil {
			return nil, e
		}
		out.Catalogs = append(out.Catalogs, &NativeWorkerMemberVerifiedRevisionCatalog{signed: signed, sha: v.sha, bindingSHA: v.bindingSHA})
	}
	for key, lineage := range c.Lineage {
		if !nativeMemberRevisionHash(key) || len(lineage) != 2 {
			return nil, errNativeMember
		}
		out.Lineage[key] = append([]model.CapacityNativeWorkerMemberController(nil), lineage...)
	}
	if c.Workloads != nil {
		out.Workloads = make(map[string]nativeMemberWorkloadCurrent, len(c.Workloads))
		for id, current := range c.Workloads {
			if id != current.Roster.ContractID || nativeMemberWorkloadCurrentValid(current, c.Binding) == false {
				return nil, errNativeMember
			}
			current.Roster.Pods = append([]model.CapacityNativeWorkerWorkloadRosterPod{}, current.Roster.Pods...)
			out.Workloads[id] = current
		}
		if len(out.Workloads) != len(c.Binding.StableContracts) {
			return nil, errNativeMember
		}
	}
	return out, nil
}

// Locks ONLY retained rows of the SAME verified cut. It must be called before
// the caller's final clock_timestamp(), and its FOR SHARE locks must survive
// through grant commit so accepting a new catalog cannot race an old Bind.
func nativeMemberRevisionCutLocksTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, ownerScope string, cut *nativeMemberRevisionCut) error {
	if cut == nil {
		return nil
	}
	if ctx == nil || tx == nil || !nativeMemberRevisionHash(ownerScope) || len(cut.Catalogs) != len(cut.Binding.StableContracts) {
		return errNativeMember
	}
	for i, v := range cut.Catalogs {
		if v == nil || v.signed.Catalog.ContractID != cut.Binding.StableContracts[i].ID {
			return errNativeMember
		}
		c := v.signed.Catalog
		var seq int64
		var sha, binding, scope, checksum string
		if e := tx.QueryRowContext(ctx, `SELECT h.sequence,h.snapshot_sha256,s.binding_sha256,s.owner_scope_sha256,s.policy_checksum FROM public.capacity_native_worker_revision_heads h JOIN public.capacity_native_worker_revision_snapshots s USING(policy_id,catalog_id,contract_id,sequence) WHERE h.policy_id=$1 AND h.catalog_id=$2 AND h.contract_id=$3 FOR SHARE OF h,s`, policy.ID, c.CatalogID, c.ContractID).Scan(&seq, &sha, &binding, &scope, &checksum); e != nil || seq != c.Sequence || sha != v.sha || binding != v.bindingSHA || scope != ownerScope || checksum != policy.Checksum {
			return errNativeMember
		}
	}
	return nil
}

func nativeMemberRevisionCutValidAt(cut *nativeMemberRevisionCut, now time.Time) bool {
	if cut == nil {
		return true
	}
	if !NativeWorkerMemberRevisionBindingValid(cut.Binding) || len(cut.Catalogs) != len(cut.Binding.StableContracts) || cut.Lineage == nil {
		return false
	}
	for i, v := range cut.Catalogs {
		if v == nil || v.signed.Catalog.ContractID != cut.Binding.StableContracts[i].ID || v.bindingSHA != nativeMemberRevisionSHA(cut.Binding) || now.Before(v.signed.Catalog.NotBefore) || !now.Before(v.signed.Catalog.NotAfter) {
			return false
		}
	}
	return true
}

func nativeMemberRevisionApproval(cut *nativeMemberRevisionCut, hash string, active bool, now time.Time) (*NativeWorkerMemberVerifiedRevisionCatalog, model.CapacityNativeWorkerRevisionApproval, error) {
	if cut == nil || !nativeMemberRevisionHash(hash) || !nativeMemberRevisionCutValidAt(cut, now) {
		return nil, model.CapacityNativeWorkerRevisionApproval{}, errNativeMember
	}
	for _, v := range cut.Catalogs {
		a, e := v.Approval(hash, active, now)
		if e == nil {
			expected, ok := cut.Lineage[hash]
			if !ok || len(expected) != 2 || expected[0].UID != a.Identity.ReplicaSetUID || expected[0].Generation != a.Identity.ReplicaSetGeneration || expected[1].UID != a.Identity.DeploymentUID {
				return nil, a, errNativeMember
			}
			return v, a, nil
		}
	}
	return nil, model.CapacityNativeWorkerRevisionApproval{}, errNativeMember
}

func nativeMemberRevisionSeal(cut *nativeMemberRevisionCut, hash string, active bool, now time.Time) (*model.CapacityNativeWorkerRevisionSeal, error) {
	v, _, e := nativeMemberRevisionApproval(cut, hash, active, now)
	if e != nil {
		return nil, e
	}
	return &model.CapacityNativeWorkerRevisionSeal{Schema: model.CapacityNativeWorkerRevisionSealSchema, CatalogID: v.signed.Catalog.CatalogID, SnapshotSHA256: v.sha, Sequence: v.signed.Catalog.Sequence, RevisionSHA256: hash}, nil
}

// A current signed approval can supersede original active status. It must not
// replace the original context seal or reinterpret the identity being retired.
func nativeMemberRevisionContextAt(c model.CapacityNativeWorkerMemberContext, cut *nativeMemberRevisionCut, now time.Time) error {
	if cut == nil {
		if c.WorkloadRevision != nil {
			return errNativeMember
		}
		return nil
	}
	if c.Pod == nil {
		if c.WorkloadRevision != nil {
			return errNativeMember
		}
		return nil
	}
	if c.WorkloadRevision == nil {
		if c.PlacementFenceSHA256 == "" {
			return nil
		}
		return errNativeMember
	}
	s := c.WorkloadRevision
	v, approval, e := nativeMemberRevisionApproval(cut, s.RevisionSHA256, c.Action == "bind_pod", now)
	if e != nil || s.Schema != model.CapacityNativeWorkerRevisionSealSchema || s.CatalogID != cut.Binding.CatalogID || !nativeMemberRevisionHash(s.SnapshotSHA256) || s.Sequence < 1 || s.Sequence > v.signed.Catalog.Sequence {
		return errNativeMember
	}
	if c.Action == "bind_pod" && approval.Identity.PodContract.ZeroIdle {
		current, ok := cut.Workloads[approval.Identity.ContractID]
		if !ok || !nativeMemberWorkloadCurrentValid(current, cut.Binding) || current.DesiredReplicas < 1 || current.ActiveRevisionSHA256 != s.RevisionSHA256 {
			return errNativeMember
		}
	}
	if c.Action == "evict_pod" {
		current, present := cut.Workloads[approval.Identity.ContractID]
		if approval.Identity.PodContract.ZeroIdle && (!present || !nativeMemberWorkloadCurrentValid(current, cut.Binding)) {
			return errNativeMember
		}
		if proof := c.WorkloadDownProof; proof != nil {
			if !present || !capacity.NativeWorkerWorkloadDownProofValid(*proof, current.Roster, now, c.NotAfter) {
				return errNativeMember
			}
			actual, e := nativeMemberWorkloadDownProof(current, approval.Identity.PodContract)
			if e != nil {
				return e
			}
			actual.ObservedAt = proof.ObservedAt // compare immutable facts, never remint the original time
			if actual != *proof {
				return errNativeMember
			}
		} else if present && approval.Identity.PodContract.ZeroIdle && current.DesiredReplicas == 0 {
			return errNativeMember
		}
	}
	return nil
}

func nativeMemberRevisionLineageMatches(cut *nativeMemberRevisionCut, lineages map[string][]model.CapacityNativeWorkerMemberController) bool {
	return cut != nil && reflect.DeepEqual(cut.Lineage, lineages)
}

// Every approval actually used by the complete Pod roster caps the cut. A fresh
// SDK envelope or catalog wrapper cannot renew an older entry's own lifetime.
func nativeMemberRevisionFactsUntil(cut *nativeMemberRevisionCut, o model.CapacityNativeWorkerMemberObservation, now time.Time) time.Time {
	if cut == nil || !nativeMemberRevisionCutValidAt(cut, now) {
		return time.Time{}
	}
	var end time.Time
	for _, v := range cut.Catalogs {
		if end.IsZero() || v.signed.Catalog.NotAfter.Before(end) {
			end = v.signed.Catalog.NotAfter
		}
	}
	pods := append([]model.CapacityNativeWorkerMemberPodFact(nil), o.Pods...)
	if o.SubjectPod != nil {
		pods = append(pods, *o.SubjectPod)
	}
	for _, p := range pods {
		_, approval, e := nativeMemberRevisionApproval(cut, p.WorkloadRevisionSHA256, false, now)
		if e != nil {
			return time.Time{}
		}
		if approval.NotAfter.Before(end) {
			end = approval.NotAfter
		}
	}
	return end
}
