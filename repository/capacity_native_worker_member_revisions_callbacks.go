package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Uses only already accepted immutable snapshots. It does not fetch an operator
// file or reach System while the callback holds member/SQL locks.
func (st *nativeMemberStoreState) readRevisionApprovalsTx(ctx context.Context, tx *sql.Tx, c model.CapacityNativeWorkerMemberContext, now time.Time, current, optionalCurrent bool) ([]model.CapacityNativeWorkerSignedRevisionCatalog, string, *model.CapacityNativeWorkerSignedRevisionCatalog, error) {
	owner := nativeMemberRuntimeAuthorityOwner(st.runtime)
	if owner == nil || owner.revisionBinding == nil {
		if c.WorkloadRevision != nil {
			return nil, "", nil, errNativeMember
		}
		return nil, "", nil, nil
	}
	b := *owner.revisionBinding
	if !NativeWorkerMemberRevisionBindingValid(b) {
		return nil, "", nil, errNativeMember
	}
	bindingSHA := nativeMemberRevisionSHA(b)
	var original *model.CapacityNativeWorkerSignedRevisionCatalog
	if c.WorkloadRevision != nil {
		var raw []byte
		var sha, binding string
		s := c.WorkloadRevision
		if e := tx.QueryRowContext(ctx, `SELECT record,snapshot_sha256,binding_sha256 FROM public.capacity_native_worker_revision_snapshots WHERE policy_id=$1 AND catalog_id=$2 AND snapshot_sha256=$3 AND sequence=$4`, st.policy.ID, s.CatalogID, s.SnapshotSHA256, s.Sequence).Scan(&raw, &sha, &binding); e != nil || sha != s.SnapshotSHA256 || binding != bindingSHA {
			return nil, "", nil, errNativeMember
		}
		signed, e := nativeMemberRevisionOriginal(raw, b, c)
		if e != nil {
			return nil, "", nil, e
		}
		original = &signed
	} else if c.Pod != nil && c.PlacementFenceSHA256 != "" {
		return nil, "", nil, errNativeMember
	}
	// Historical receiving never requires a current approval to reauthorize
	// the original. Writer reads do not inspect heads; reader enrichment below
	// can append a complete current roster without changing the original.
	if !current && !optionalCurrent {
		return nil, bindingSHA, original, nil
	}
	out := make([]model.CapacityNativeWorkerSignedRevisionCatalog, 0, len(b.StableContracts))
	for _, contract := range b.StableContracts {
		var raw []byte
		var sha, binding, scope, checksum string
		query := `SELECT s.record,h.snapshot_sha256,s.binding_sha256,s.owner_scope_sha256,s.policy_checksum FROM public.capacity_native_worker_revision_heads h JOIN public.capacity_native_worker_revision_snapshots s USING(policy_id,catalog_id,contract_id,sequence) WHERE h.policy_id=$1 AND h.catalog_id=$2 AND h.contract_id=$3`
		if current {
			query += " FOR SHARE OF h,s"
		}
		// Historical reader enrichment is MVCC-only and optional. A row writer
		// cannot block custody on the head lock; real DB/context failures remain
		// errors, rather than being mislabeled as absent/invalid approval.
		e := tx.QueryRowContext(ctx, query, st.policy.ID, b.CatalogID, contract.ID).Scan(&raw, &sha, &binding, &scope, &checksum)
		if e != nil {
			if !current && errors.Is(e, sql.ErrNoRows) {
				return nil, bindingSHA, original, nil
			}
			return nil, "", nil, e
		}
		if binding != bindingSHA || scope != owner.ownerScopeSHA256 || checksum != st.policy.Checksum {
			if !current {
				return nil, bindingSHA, original, nil
			}
			return nil, "", nil, errNativeMember
		}
		v, e := NativeWorkerMemberVerifyRevisionCatalog(raw, b, c.RealmUID, c.PoolUID, now.UTC())
		if e != nil || v.sha != sha || v.signed.Catalog.ContractID != contract.ID {
			if !current {
				return nil, bindingSHA, original, nil
			}
			return nil, "", nil, errNativeMember
		}
		signed, e := v.Signed()
		if e != nil {
			return nil, "", nil, e
		}
		out = append(out, signed)
	}
	return out, bindingSHA, original, nil
}

func nativeMemberIssueRevision(c *model.CapacityNativeWorkerMemberContext, q nativeMemberCurrentFacts, now time.Time) error {
	cut := q.cut.verified.state
	if cut == nil {
		return errNativeMember
	}
	if cut.revisions == nil {
		if c.WorkloadRevision != nil {
			return errNativeMember
		}
		return nil
	}
	if c.Pod == nil {
		c.WorkloadRevision = nil
		return nil
	}
	hash := ""
	if c.Action == "bind_pod" {
		if q.facts.Observation.SubjectPod == nil || q.facts.Observation.SubjectPod.Identity.UID != c.Pod.UID {
			return errNativeMember
		}
		hash = q.facts.Observation.SubjectPod.WorkloadRevisionSHA256
	} else {
		for _, p := range q.facts.Observation.Pods {
			if p.Identity.UID == c.Pod.UID {
				if hash != "" {
					return errNativeMember
				}
				hash = p.WorkloadRevisionSHA256
			}
		}
	}
	seal, e := nativeMemberRevisionSeal(cut.revisions, hash, c.Action == "bind_pod", now)
	if e != nil {
		return e
	}
	c.WorkloadRevision = seal
	if c.Action == "evict_pod" {
		_, approval, e := nativeMemberRevisionApproval(cut.revisions, hash, false, now)
		if e != nil {
			return e
		}
		if current, present := cut.revisions.Workloads[approval.Identity.ContractID]; present && approval.Identity.PodContract.ZeroIdle && current.DesiredReplicas == 0 {
			proof, e := nativeMemberWorkloadDownProof(current, approval.Identity.PodContract)
			if e != nil {
				return e
			}
			c.WorkloadDownProof = &proof
		}
	}
	return nativeMemberRevisionContextAt(*c, cut.revisions, now)
}

// The original seal references retained immutable approval bytes, not whatever
// is current now. A new approval may change state but cannot rewrite that seal.
func nativeMemberOriginalRevisionTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, c model.CapacityNativeWorkerMemberContext, cut *nativeMemberRevisionCut) error {
	if c.WorkloadRevision == nil {
		if c.Pod != nil && cut != nil && c.PlacementFenceSHA256 != "" {
			return errNativeMember
		}
		return nil
	}
	if cut == nil {
		return errNativeMember
	}
	s := c.WorkloadRevision
	var raw []byte
	var sha, binding string
	if e := tx.QueryRowContext(ctx, `SELECT record,snapshot_sha256,binding_sha256 FROM public.capacity_native_worker_revision_snapshots WHERE policy_id=$1 AND catalog_id=$2 AND snapshot_sha256=$3 AND sequence=$4`, policy.ID, s.CatalogID, s.SnapshotSHA256, s.Sequence).Scan(&raw, &sha, &binding); e != nil || sha != s.SnapshotSHA256 || binding != nativeMemberRevisionSHA(cut.Binding) {
		return errNativeMember
	}
	if _, e := nativeMemberRevisionOriginal(raw, cut.Binding, c); e != nil {
		return e
	}
	return nil
}

// A changed approval head is checked separately under final locks. No JSON can
// use this clone helper to construct a verified authority handle.
func nativeMemberRevisionReadSize(v model.CapacityNativeWorkerMemberRead) bool {
	raw, e := json.Marshal(v)
	return e == nil && len(raw) <= model.CapacityNativeWorkerMemberRevisionReadMaxBytes
}
