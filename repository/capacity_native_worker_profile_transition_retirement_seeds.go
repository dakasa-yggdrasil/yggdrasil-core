package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Include a cancelled read seed so the next step can create a NEW read UUID.
// A cancelled provider grant is excluded: the prior observed member effect
// drives a newly qualified provider child through issueAdmittedProvider.
func (st *nativeMemberStoreState) latestProfilePlanEffect(ctx context.Context, plan uuid.UUID) (nativeMemberRecord, error) {
	var out nativeMemberRecord
	var raw []byte
	err := st.workers.Capacity.DB.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END
 FROM public.capacity_native_worker_member_permits WHERE plan_id=$1
 AND (state<>'no_effect' OR NOT record ? 'provider_context') ORDER BY created_at DESC,id DESC LIMIT 1`, plan).Scan(&raw)
	if err != nil || nativeMemberDecode(raw, &out) != nil {
		return out, errNativeMember
	}
	return out, nil
}

// A read seed carries its old context/deadline but no mutation permission.
// Exact never-issued/never-dispatched/token-free SQL state, not a TTL, permits
// its explicit closure. The old UUID/capture/context are never rewritten.
func (s *CapacityNativeWorkerMemberStore) closeProfileReadSeed(ctx context.Context, seed nativeMemberRecord) error {
	st, err := s.acquire()
	if err != nil {
		return err
	}
	defer st.mu.RUnlock()
	id, err := nativeMemberUUID(seed.Context.PermitID)
	if err != nil || seed.ProviderContext != nil || seed.ProfileClaim == nil {
		return errNativeMember
	}
	return st.effect(ctx, id, func(tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, current *nativeMemberRecord, now time.Time) error {
		if current.State != "preparing" || current.Revision != seed.Revision || current.SeedID != uuid.Nil ||
			current.DispatchStartedAt != nil || current.RedeemedAt != nil || current.SettlementTokenSHA256 != "" || current.Original != nil ||
			current.ProviderContext != nil || current.ProfileClaim == nil {
			return ErrCapacityNativeReturnPending
		}
		planID, err := nativeMemberUUID(current.Context.PlanID)
		if err != nil {
			return err
		}
		plan, err := nativeMemberPlanLoadTx(ctx, tx, st.policy, planID)
		if err != nil || plan.Identity.ProfileParent == nil || !nativeMemberAdmittedPlanParentValid(plan) {
			return errNativeMember
		}
		claim, _, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
		if err != nil {
			return err
		}
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || current.Context.NotAfter.After(now) && nativeProfileCapturedClaimMatches(*current.ProfileClaim, claim) {
			return errNativeMember
		}
		current.State, current.Revision = "no_effect", current.Revision+1
		return nativeMemberWriteTx(ctx, tx, st.policy, *current, false, now)
	})
}
