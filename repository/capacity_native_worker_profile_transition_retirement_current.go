package repository

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func nativeMemberAdmittedPlanParentValid(plan nativeMemberPlanRecord) bool {
	i := plan.Identity
	if i.Kind != "retirement" || i.Mode != "admitted" || i.AdmittedParent == nil {
		return false
	}
	switch i.ParentKind {
	case model.CapacityNativeWorkerAdmittedRetirementOrigin:
		return i.ProfileParent == nil
	case model.CapacityNativeWorkerProfileTransitionOrigin:
		p := i.ProfileParent
		return p != nil && p.Schema == nativeProfileRetirementParentSchema && p.TransitionID.String() != "00000000-0000-0000-0000-000000000000" &&
			p.admittedParent() == *i.AdmittedParent && i.Generation == p.ControllerClaim.ControllerGeneration &&
			i.Fence == p.ControllerClaim.ControllerFencingToken && i.ExecutorID == p.ControllerClaim.LeaseExecutorID && i.WorkflowID.String() == p.ControllerClaim.WorkflowID
	default:
		return false
	}
}

func (st *nativeMemberStoreState) admittedParentCurrentTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, now time.Time) (time.Time, error) {
	if !nativeMemberAdmittedPlanParentValid(plan) {
		return time.Time{}, errNativeMember
	}
	if plan.Identity.ProfileParent == nil {
		_, end, err := nativeMemberAdmittedParentTx(ctx, tx, st.policy, p, *plan.Identity.AdmittedParent, now)
		return end, err
	}
	_, end, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
	return end, err
}

// Caller holds the existing global market/dimension lock, so owner/parent and
// Member rows cannot invert with the transition driver. No WAN occurs here.
func (st *nativeMemberStoreState) profileRetirementParentCurrentTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, now time.Time) (model.CapacityNativeWorkerProfileTransitionClaim, time.Time, error) {
	var empty model.CapacityNativeWorkerProfileTransitionClaim
	if st.profileTransitions == nil || !nativeMemberAdmittedPlanParentValid(plan) || plan.Identity.ProfileParent == nil ||
		a.Physical == nil || a.State != "draining" || a.PolicyID != st.policy.ID || a.PolicyChecksum != st.policy.Checksum || a.Namespace != st.policy.Metadata.Namespace ||
		plan.Identity.AttemptID != a.ID || plan.Identity.SubjectUID != a.NodeUID || plan.Identity.BirthSHA256 != a.BirthSHA256 || plan.Identity.SourceCommit != a.SourceCommit {
		return empty, time.Time{}, errNativeMember
	}
	profile, release, err := st.profileTransitions.borrow(true)
	if err != nil {
		return empty, time.Time{}, err
	}
	defer release()
	o, err := profile.ownerTx(ctx, tx)
	if err != nil {
		return empty, time.Time{}, err
	}
	p := plan.Identity.ProfileParent
	r, err := nativeProfileTransitionLoadTx(ctx, tx, st.policy, p.TransitionID)
	if err != nil || r.State != "retiring" || !reflect.DeepEqual(r.Identity.OriginalPrepare, p.OriginalPrepare) ||
		!nativeProfileClaimCanFollow(p.ControllerClaim, r.ControllerClaim) || r.Identity.FromProfile != a.Profile || r.Identity.SourceCommit != a.SourceCommit ||
		r.Identity.PoolUID != a.PoolUID || r.Identity.Epoch != a.PoolEpoch || r.Identity.Registry != a.Registry {
		return empty, time.Time{}, ErrCapacityLease
	}
	if err = profile.claimChainTx(ctx, tx, r, p.ControllerClaim); err != nil {
		return empty, time.Time{}, err
	}
	job, err := profile.currentClaimTx(ctx, tx, r, o)
	if err != nil || !nativeProfileClaimAt(r, o, job, now) {
		return empty, time.Time{}, ErrCapacityLease
	}
	matched := false
	for _, original := range r.Identity.OriginalCohort {
		if original.AttemptID == a.ID.String() && original.NodeUID == a.NodeUID && original.ProviderID == a.Physical.ProviderID &&
			original.Profile == a.Profile && original.BirthSHA256 == a.BirthSHA256 && original.PhysicalSpecSHA256 == a.PhysicalSpecSHA256 {
			matched = true
		}
	}
	var child bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children
 WHERE transition_id=$1 AND attempt_id=$2 AND member_plan_id=$3 AND policy_id=$4 AND namespace=$5 AND kind='retirement')`,
		p.TransitionID, a.ID, plan.Identity.PlanID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&child); err != nil || !child || !matched {
		return empty, time.Time{}, errNativeMember
	}
	end := nativeMemberMin(r.ControllerClaim.LeaseExpiresAt, o.ExpiresAt, job.LeaseExpiresAt.UTC())
	return r.ControllerClaim, end, nil
}

// An issued child uses its exact private capture; it cannot borrow an arbitrary
// expiry merely because the same holder currently has a later lease.
func (st *nativeMemberStoreState) profileRetirementChildCurrentTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, child nativeMemberRecord, now time.Time) error {
	if plan.Identity.ProfileParent == nil {
		if child.ProfileClaim != nil {
			return errNativeMember
		}
		return nil
	}
	current, end, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
	if err != nil || child.ProfileClaim == nil || !nativeProfileCapturedClaimMatches(*child.ProfileClaim, current) ||
		!nativeProfileClaimCanFollow(plan.Identity.ProfileParent.ControllerClaim, *child.ProfileClaim) ||
		child.Context.NotAfter.After(child.ProfileClaim.LeaseExpiresAt) || !child.Context.NotAfter.After(now) || !end.After(now) {
		return ErrCapacityLease
	}
	return nil
}
