package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Pending is demand only when the SAME independently interpreted Deployment
// actually desires capacity. A known zero-idle DP0 Pod stays in the complete
// roster; Pending125 owns its cleanup. No unknown owner or desired count is
// turned into zero demand, and target-Node Pods remain in the separate ALL
// Node roster regardless of phase, deletion or desired count.
func nativeMemberAdmittedWorkloadsSafe(cut nativeMemberCurrentCut) bool {
	s := cut.verified.state
	if s == nil || s.revisions == nil || len(s.revisions.Workloads) != len(s.revisions.Binding.StableContracts) {
		return false
	}
	for _, contract := range s.revisions.Binding.StableContracts {
		w, ok := s.revisions.Workloads[contract.ID]
		if !ok || !nativeMemberWorkloadCurrentValid(w, s.revisions.Binding) {
			return false
		}
		for _, pod := range w.Roster.Pods {
			if (pod.Phase == "" || pod.Phase == "Pending") && (!contract.ZeroIdle || w.DesiredReplicas != 0) {
				return false
			}
		}
	}
	return true
}

// An SDK zero-ALL-Node roster must not contradict a known workload Pod in
// the independently verified cut. This is an additional join, not a substitute
// for the SDK's ALL target Pods (including non-workload/terminal/DaemonSet).
func nativeMemberAdmittedTargetWorkloadsEmpty(cut nativeMemberCurrentCut, node string) bool {
	if node == "" || !nativeMemberAdmittedWorkloadsSafe(cut) {
		return false
	}
	for _, current := range cut.verified.state.revisions.Workloads {
		for _, pod := range current.Roster.Pods {
			if pod.NodeName == node {
				return false
			}
		}
	}
	return true
}

func (st *nativeMemberStoreState) admittedEvidenceFor(ctx context.Context, planID uuid.UUID, q nativeMemberCurrentFacts) (*nativeMemberAdmittedRetirementEvidence, time.Time, error) {
	plan, e := st.plan(ctx, planID)
	if e != nil {
		return nil, time.Time{}, e
	}
	if plan.Identity.Mode != "admitted" || plan.Identity.Kind != "retirement" {
		return nil, time.Time{}, nil
	}
	if !nativeMemberAdmittedWorkloadsSafe(q.cut) {
		return nil, time.Time{}, errNativeMember
	}
	evidence, end, e := st.admittedDemand(ctx, planID)
	if e != nil {
		return nil, time.Time{}, e
	}
	evidence.WorkloadSnapshotSHA256 = q.cut.verified.state.WorkloadSnapshotSHA256
	if !nativeMemberRevisionHash(evidence.WorkloadSnapshotSHA256) {
		return nil, time.Time{}, errNativeMember
	}
	return &evidence, end, nil
}

// Pure data is rechecked against the locked real shrink parent, after every
// external read and before the final cut/DB-clock check. It is not a new lease,
// an HTTP-supplied assessment, or permission to reopen a quarantined Attempt.
func (st *nativeMemberStoreState) admittedEvidenceTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, evidence *nativeMemberAdmittedRetirementEvidence, q nativeMemberCurrentFacts, now time.Time) (time.Time, error) {
	if plan.Identity.Mode != "admitted" || plan.Identity.Kind != "retirement" {
		if evidence != nil {
			return time.Time{}, errNativeMember
		}
		return time.Time{}, nil
	}
	if plan.Identity.ProfileParent != nil {
		return st.profileRetirementEvidenceTx(ctx, tx, a, plan, evidence, q, now)
	}
	if evidence == nil || plan.Identity.AdmittedParent == nil || plan.Identity.ParentKind != model.CapacityNativeWorkerAdmittedRetirementOrigin || a.State != "draining" || !nativeMemberAdmittedWorkloadsSafe(q.cut) || evidence.WorkloadSnapshotSHA256 != q.cut.verified.state.WorkloadSnapshotSHA256 || evidence.OriginalDecisionSHA256 != plan.Identity.AdmittedParent.DecisionSHA256 {
		return time.Time{}, errNativeMember
	}
	intent, parentEnd, e := nativeMemberAdmittedParentTx(ctx, tx, st.policy, p, *plan.Identity.AdmittedParent, now)
	if e != nil {
		return time.Time{}, e
	}
	run, e := nativeMemberUUID(plan.Identity.AdmittedParent.DispatchRunID)
	if e != nil {
		return time.Time{}, e
	}
	continuity, e := st.admittedPoolContinuity(ctx, tx, p, intent, run, evidence.Assessment.NativeWorkerPool)
	if e != nil || !continuity.valid(p, intent, evidence.Assessment, now) {
		return time.Time{}, errNativeMember
	}
	end := nativeMemberMin(parentEnd, nativeMemberAdmittedAssessmentEnd(p, evidence.Assessment))
	if !end.After(now) {
		return time.Time{}, errNativeMember
	}
	return end, nil
}
