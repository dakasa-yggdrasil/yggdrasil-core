package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// A new remove child derives from the current126 owner; the immutable plan
// header is historical. An existing child additionally restores its EXACT
// native SQL issued capture, so no callback can adopt it under another claim.
func (st *nativeMemberStoreState) profileNetworkCurrentTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, r nativeWorkerNetworkRecord, now time.Time) (time.Time, error) {
	claim, end, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
	if err != nil || r.ExecutorID != claim.LeaseExecutorID || r.WorkflowID.String() != claim.WorkflowID || r.Context.Action != "remove" {
		return time.Time{}, ErrCapacityLease
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits
 WHERE id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4)`, r.Context.PermitID, a.ID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&exists); err != nil {
		return time.Time{}, err
	}
	if !exists {
		// Pre-insert Source-only bound check. This neither emits a context
		// nor returns a grant; networkIssueCurrentTx still seals the cut and
		// SQL126 captures the actual child at the INSERT in the same Tx.
		return end, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT CASE WHEN octet_length(payload::text)<=8388608 THEN payload END
 FROM public.capacity_native_worker_profile_events WHERE transition_id=$1 AND policy_id=$2 AND namespace=$3
 AND action='right_captured' AND payload->>'entity_kind'='capacity_native_worker_network_permits'
 AND payload->>'entity_id'=$4 AND payload->>'attempt_id'=$5 AND payload->>'state'='issued' ORDER BY id LIMIT 2`,
		plan.Identity.ProfileParent.TransitionID, st.policy.ID, st.policy.Metadata.Namespace, r.Context.PermitID, a.ID.String())
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		var raw []byte
		var capture nativeProfileRightCapture
		var original model.CapacityNativeWorkerNetworkGrant
		if count != 1 || rows.Scan(&raw) != nil || capacity.DecodeNativeWorkerMemberJournalJSON(raw, &capture) != nil ||
			capture.Schema != "native_worker_profile_right_capture_v1" || capture.TransitionID != plan.Identity.ProfileParent.TransitionID.String() ||
			capture.EntityKind != "capacity_native_worker_network_permits" || capture.EntityID != r.Context.PermitID ||
			capture.AttemptID != a.ID.String() || capture.State != "issued" || capture.CoreSourceCommit != a.SourceCommit ||
			!nativeProfileCapturedClaimMatches(capture.ControllerClaim, claim) ||
			capacity.DecodeNativeCapacity(capture.Right, &original) != nil {
			return time.Time{}, ErrCapacityLease
		}
		want := r.Context
		want.State = "issued"
		if original != want || original.MutationPermitted || original.Redeemable || original.ExpiresAt.After(capture.ControllerClaim.LeaseExpiresAt) {
			return time.Time{}, ErrCapacityMutationAuthorization
		}
		end = nativeMemberMin(end, capture.ControllerClaim.LeaseExpiresAt)
	}
	if err = rows.Err(); err != nil {
		return time.Time{}, err
	}
	if err = rows.Close(); err != nil || count != 1 {
		return time.Time{}, ErrCapacityMutationAuthorization
	}
	return end, nil
}

func (s *CapacityNativeWorkerMemberStore) networkParentTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, r *nativeWorkerNetworkRecord, now time.Time) (time.Time, error) {
	if plan.Identity.ProfileParent == nil {
		_, end, err := nativeMemberAdmittedParentTx(ctx, tx, policy, p, *plan.Identity.AdmittedParent, now)
		return end, err
	}
	st, err := s.acquire()
	if err != nil {
		return time.Time{}, err
	}
	defer st.mu.RUnlock()
	claim, end, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
	if err != nil {
		return time.Time{}, err
	}
	// Only this pre-insert constructor supplies the new current identities.
	workflow, err := nativeMemberUUID(claim.WorkflowID)
	if err != nil {
		return time.Time{}, err
	}
	r.ExecutorID, r.WorkflowID = claim.LeaseExecutorID, workflow
	return end, nil
}
