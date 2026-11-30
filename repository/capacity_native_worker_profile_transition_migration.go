package repository

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// This final-CAS predicate counts actual admitted replacement capacity. A
// price quote, accepted VM request or an admitted row without its independent
// current Node cannot substitute for useful Ready replacement capacity.
func (st *nativeProfileStoreState) migrationReadyTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord, view capacity.NativeWorkerProfileTransitionPool) error {
	if len(r.Identity.OriginalCohort) == 0 || len(view.Nodes) != r.Identity.ReplacementUnits ||
		r.State != "retiring" && r.State != "promoting" {
		return ErrCapacityConflict
	}
	if err := st.noOtherRightsTx(ctx, tx, r.Identity.ID); err != nil {
		return err
	}
	old := map[string]model.CapacityNativeWorkerProfileTransitionMember{}
	for _, n := range r.Identity.OriginalCohort {
		old[n.AttemptID] = n
	}
	nodes := map[string]model.CapacityNativeWorkerNode{}
	for _, n := range view.Nodes {
		if n.Profile != r.Identity.ToProfile || !n.Ready || !n.SchedulingAdmitted || n.Deleting || n.Unschedulable ||
			n.CapacityPolicyID != st.life.policy.ID.String() {
			return ErrCapacityConflict
		}
		nodes[n.NodeUID] = n
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.kind,a.attempt,m.record
 FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id
 LEFT JOIN public.capacity_native_worker_member_plans m ON m.id=c.member_plan_id
 WHERE c.transition_id=$1 AND c.policy_id=$2 AND c.namespace=$3 ORDER BY a.id,c.kind`, r.Identity.ID, st.life.policy.ID, st.life.policy.Metadata.Namespace)
	if err != nil {
		return err
	}
	defer rows.Close()
	replacements, retirements := map[string]bool{}, map[string]bool{}
	type retired struct {
		attempt model.CapacityNativeWorkerAttempt
		plan    nativeMemberPlanRecord
	}
	settled := []retired{}
	count := 0
	for rows.Next() {
		count++
		var kind string
		var raw, planRaw []byte
		var a model.CapacityNativeWorkerAttempt
		if count > 200000 || rows.Scan(&kind, &raw, &planRaw) != nil || json.Unmarshal(raw, &a) != nil || a.Physical == nil ||
			a.PolicyID != st.life.policy.ID || a.PolicyChecksum != st.life.policy.Checksum || a.Namespace != st.life.policy.Metadata.Namespace ||
			a.SourceCommit != st.life.source || a.PoolUID != r.Identity.PoolUID || a.PoolEpoch != r.Identity.Epoch {
			return ErrCapacityConflict
		}
		switch kind {
		case "replacement":
			n, ok := nodes[a.NodeUID]
			if !ok || replacements[a.NodeUID] || a.State != "admitted" || a.Profile != r.Identity.ToProfile ||
				a.Generation != r.Identity.OriginalPrepare.IntentGeneration || a.FencingToken != r.Identity.OriginalPrepare.IntentFencingToken ||
				a.Physical.ProviderID != n.ProviderID || a.BirthSHA256 != n.RegistrationReceiptSHA256 {
				return ErrCapacityConflict
			}
			replacements[a.NodeUID] = true
		case "retirement":
			original, ok := old[a.ID.String()]
			var plan nativeMemberPlanRecord
			if !ok || retirements[a.ID.String()] || a.State != "absent" || a.Profile != r.Identity.FromProfile ||
				a.NodeUID != original.NodeUID || a.Physical.ProviderID != original.ProviderID || a.BirthSHA256 != original.BirthSHA256 ||
				json.Unmarshal(planRaw, &plan) != nil || plan.State != "settled" || plan.Identity.ParentKind != model.CapacityNativeWorkerProfileTransitionOrigin ||
				plan.Identity.AttemptID != a.ID || plan.Identity.SubjectUID != a.NodeUID || plan.Identity.BirthSHA256 != a.BirthSHA256 ||
				!nativeMemberAdmittedPlanParentValid(plan) || plan.Identity.ProfileParent.TransitionID != r.Identity.ID ||
				plan.Identity.ProfileParent.OriginalPrepare != r.Identity.OriginalPrepare ||
				plan.PhysicalAbsence == nil || !nativeMemberPhysicalAbsent(*plan.PhysicalAbsence) || plan.NodeAbsence == nil ||
				!plan.NodeAbsence.Inventory.Phase.CandidateAbsenceProven || len(plan.NodeAbsence.Inventory.Phase.Candidates) != 0 || len(plan.NodeAbsence.Pods) != 0 {
				return ErrCapacityConflict
			}
			retirements[a.ID.String()] = true
			settled = append(settled, retired{a, plan})
		default:
			return ErrCapacityConflict
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if len(replacements) != r.Identity.ReplacementUnits || len(retirements) != len(old) {
		return ErrCapacityConflict
	}
	// PhysicalAbsence is the immutable provider/billing read taken BEFORE
	// Node/registry/network cleanup. Its old flags must not be rewritten into
	// a fabricated final read. Join each settled cleanup and its real original.
	if st.life.workers.Members == nil {
		return ErrCapacityDisabled
	}
	member, err := st.life.workers.Members.acquire()
	if err != nil {
		return err
	}
	defer member.mu.RUnlock()
	now, err := nativeProfileClockTx(ctx, tx)
	if err != nil {
		return err
	}
	for _, s := range settled {
		if err = member.joinedMemberEffectsTx(ctx, tx, s.plan.Identity.PlanID, s.attempt, now); err != nil {
			return err
		}
		provider, e := nativeMemberLoadTx(ctx, tx, st.life.policy, s.plan.ProviderPermitID)
		if e != nil || provider.State != "observed" || !nativeMemberAdmittedProviderBound(st.life.spec, s.attempt, s.plan, provider) || !member.admittedOriginalComplete(s.attempt, provider) {
			return ErrCapacityConflict
		}
		if s.plan.NetworkDispatchStartedAt == nil || s.plan.NetworkPermitID == uuid.Nil {
			return ErrCapacityConflict
		}
		var raw []byte
		var n nativeWorkerNetworkRecord
		if e = tx.QueryRowContext(ctx, `SELECT record FROM public.capacity_native_worker_network_permits
 WHERE id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4 FOR UPDATE`, s.plan.NetworkPermitID, s.attempt.ID, s.attempt.PolicyID, s.attempt.Namespace).Scan(&raw); e != nil || nativeMemberDecode(raw, &n) != nil ||
			n.AdmittedPlanID != s.plan.Identity.PlanID.String() || n.Context.State != "observed" || n.Context.Action != "remove" ||
			n.Original == nil || !n.OriginalCallerClosed || !n.Original.CaptureComplete || n.Original.ErrorClass != "" ||
			!nativeNetworkOriginalCallerClosed(n.Context, *n.Original, now) || n.Observation == nil || !capacity.NativeWorkerNetworkDesired(n.Binding, n.Context, *n.Observation) {
			return ErrCapacityConflict
		}
	}
	if err = st.custodyJoinedTx(ctx, tx); err != nil {
		return err
	}
	// No unrelated/UNKNOWN creation can hide behind a valid set of mapped
	// replacements. The complete live Attempt set must be exactly that cohort.
	var live int64
	err = tx.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_attempts
 WHERE (attempt->>'pool_uid'=$1 OR attempt#>>'{registry,uid}'=$2) AND state<>'absent'`, r.Identity.PoolUID, r.Identity.Registry.UID).Scan(&live)
	if err != nil {
		return err
	}
	if live != int64(len(replacements)) {
		return ErrCapacityConflict
	}
	return nil
}
