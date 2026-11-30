package repository

import (
	"context"
	"database/sql"
	"math"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Independent protected reads are performed before entering any SQL scope.
// These mixed pool facts are never relabelled as an ordinary shrink snapshot.
func (st *nativeMemberStoreState) profileRetirementDemand(ctx context.Context, plan nativeMemberPlanRecord) (nativeMemberAdmittedRetirementEvidence, time.Time, error) {
	var empty nativeMemberAdmittedRetirementEvidence
	if st.profileTransitions == nil || !nativeMemberAdmittedPlanParentValid(plan) || plan.Identity.ProfileParent == nil {
		return empty, time.Time{}, errNativeMember
	}
	profile, release, err := st.profileTransitions.borrow(true)
	if err != nil {
		return empty, time.Time{}, err
	}
	defer release()
	a, err := profile.assess(ctx)
	if err != nil {
		return empty, time.Time{}, err
	}
	pool, err := profile.observe(ctx)
	if err != nil {
		return empty, time.Time{}, err
	}
	view, err := capacity.NativeWorkerProfileTransitionPoolView(profile.life.spec, &pool, time.Now().UTC())
	if err != nil {
		return empty, time.Time{}, err
	}
	a.NativeWorkerPool = &pool
	end := view.ValidUntil
	for _, e := range a.Evidence {
		end = nativeMemberMin(end, e.SourceSampledAt.Add(time.Duration(profile.life.spec.MaxEvidenceAgeSeconds)*time.Second), e.WindowEnd.Add(time.Duration(profile.life.spec.MaxEvidenceAgeSeconds)*time.Second))
	}
	return nativeMemberAdmittedRetirementEvidence{Assessment: a, OriginalDecisionSHA256: plan.Identity.ProfileParent.OriginalPrepare.DecisionSHA256}, end, nil
}

// This branch has no fake drain intent or down-clock. It keeps the immutable
// prepare target while proving current replacement usefulness and fresh demand.
// The independently verified workload cut separately refuses relevant Pending
// and proves the complete target Pod roster/PDB/storage at each Member effect.
func (st *nativeMemberStoreState) profileRetirementEvidenceTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, evidence *nativeMemberAdmittedRetirementEvidence, q nativeMemberCurrentFacts, now time.Time) (time.Time, error) {
	if evidence == nil || st.profileTransitions == nil || plan.Identity.ProfileParent == nil ||
		!nativeMemberAdmittedWorkloadsSafe(q.cut) || evidence.WorkloadSnapshotSHA256 != q.cut.verified.state.WorkloadSnapshotSHA256 ||
		evidence.OriginalDecisionSHA256 != plan.Identity.ProfileParent.OriginalPrepare.DecisionSHA256 || evidence.Assessment.NativeWorkerPool == nil {
		return time.Time{}, errNativeMember
	}
	_, parentEnd, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
	if err != nil {
		return time.Time{}, err
	}
	profile, release, err := st.profileTransitions.borrow(true)
	if err != nil {
		return time.Time{}, err
	}
	defer release()
	r, err := nativeProfileTransitionLoadTx(ctx, tx, st.policy, plan.Identity.ProfileParent.TransitionID)
	if err != nil {
		return time.Time{}, err
	}
	pool := *evidence.Assessment.NativeWorkerPool
	inputs, err := profile.currentInputsTx(ctx, tx, r, evidence.Assessment, pool, "retirement", now)
	if err != nil || !nativeProfileReplacementUsefulFloor(r.Identity, pool.Nodes) {
		return time.Time{}, errNativeMember
	}
	// Even brief rebound/unknown ranges retain the old cohort. No lease or
	// same-plan cordon can manufacture a new target under rising pressure.
	byName := map[string]model.CapacityEvidence{}
	for _, e := range evidence.Assessment.Evidence {
		byName[e.Name] = e
	}
	for _, rule := range profile.life.spec.Signals {
		e := byName[rule.Name]
		if e.RangeMax == nil || *e.RangeMax >= rule.UpAbove {
			return time.Time{}, errNativeMember
		}
	}
	return nativeMemberMin(parentEnd, inputs.ValidUntil), nil
}

// Useful replacement capacity means actual Ready/admitted Nodes. Neither
// prices, sent requests, registration rows nor quarantined Nodes count here.
func nativeProfileReplacementUsefulFloor(i nativeProfileTransitionIdentity, nodes []model.CapacityNativeWorkerNode) bool {
	var oldCPU, oldMemory, cpu, memory int64
	count := 0
	for _, m := range i.OriginalCohort {
		if m.AllocatableMilliCPU < 1 || m.AllocatableMemoryBytes < 1 || m.AllocatableMilliCPU > math.MaxInt64-oldCPU || m.AllocatableMemoryBytes > math.MaxInt64-oldMemory {
			return false
		}
		oldCPU += m.AllocatableMilliCPU
		oldMemory += m.AllocatableMemoryBytes
	}
	for _, n := range nodes {
		if n.Profile != i.ToProfile {
			continue
		}
		if !n.Ready || !n.SchedulingAdmitted || n.Deleting || n.Unschedulable || !n.CurrentRegistration ||
			n.AllocatableMilliCPU < 1 || n.AllocatableMemoryBytes < 1 || n.AllocatableMilliCPU > math.MaxInt64-cpu || n.AllocatableMemoryBytes > math.MaxInt64-memory {
			return false
		}
		count++
		cpu += n.AllocatableMilliCPU
		memory += n.AllocatableMemoryBytes
	}
	return len(i.OriginalCohort) > 0 && count == i.ReplacementUnits && count >= i.TargetUnits && cpu >= oldCPU && memory >= oldMemory
}
