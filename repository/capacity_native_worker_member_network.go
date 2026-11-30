package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type nativeMemberNetworkPreflight struct {
	PlanID       uuid.UUID
	Context      model.CapacityNativeWorkerMemberContext
	Facts        capacity.NativeWorkerMemberFacts
	FenceContext model.CapacityNativeWorkerAllocatorFenceContext
	cut          nativeMemberCurrentCut
}

func (s *CapacityNativeWorkerMemberStore) networkPreflight(ctx context.Context, a model.CapacityNativeWorkerAttempt) (*nativeMemberNetworkPreflight, error) {
	st, e := s.acquire()
	if e != nil {
		return nil, e
	}
	var raw []byte
	var r nativeMemberRecord
	e = st.workers.Capacity.DB.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(p.record::text)<=8388608 THEN p.record END FROM public.capacity_native_worker_member_permits p JOIN public.capacity_native_worker_member_plans plan ON plan.id=p.plan_id WHERE p.attempt_id=$1 AND plan.kind='retirement' AND plan.mode IN('never_admitted','admitted') AND plan.state='active' AND p.action='retire_registry' AND p.state='observed' ORDER BY p.created_at DESC,p.id DESC LIMIT 1`, a.ID).Scan(&raw)
	if e != nil || nativeMemberDecode(raw, &r) != nil {
		st.mu.RUnlock()
		return nil, errNativeMember
	}
	st.mu.RUnlock()
	plan, e := nativeMemberUUID(r.Context.PlanID)
	if e != nil {
		return nil, e
	}
	qualified, e := st.currentFacts(ctx, a, r.Context)
	if e != nil {
		return nil, e
	}
	facts := qualified.facts
	st, e = s.acquire()
	if e != nil {
		return nil, e
	}
	defer st.mu.RUnlock()
	p, e := parseCapacityPolicy(st.policy)
	if e != nil {
		return nil, e
	}
	fc := qualified.cut.context
	if st.sealed.Load() || facts.Absence == nil || st.currentFactsValidAt(p, a, r.Context, qualified, false, true, time.Now().UTC()) != nil || !nativeMemberEffectObserved(r.Context, facts.Observation) {
		return nil, errNativeMember
	}
	return &nativeMemberNetworkPreflight{PlanID: plan, Context: r.Context, Facts: facts, FenceContext: fc, cut: qualified.cut}, nil
}

func (s *CapacityNativeWorkerMemberStore) networkCurrentTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, permit uuid.UUID, f *nativeMemberNetworkPreflight, now time.Time) error {
	st, e := s.acquire()
	if e != nil {
		return e
	}
	defer st.mu.RUnlock()
	if st.sealed.Load() || f == nil || f.Facts.Absence == nil || f.Context.AttemptID != a.ID.String() {
		return errNativeMember
	}
	plan, e := nativeMemberPlanLoadTx(ctx, tx, st.policy, f.PlanID)
	if e != nil || plan.State != "active" || (plan.Identity.Mode != "never_admitted" && plan.Identity.Mode != "admitted") || plan.Identity.Kind != "retirement" || plan.Identity.AttemptID != a.ID || plan.ProviderDispatchStartedAt == nil || plan.NetworkDispatchStartedAt == nil || plan.NetworkPermitID != permit || plan.PhysicalAbsence == nil || plan.NodeAbsence == nil {
		return errNativeMember
	}
	if plan.Identity.Mode == "admitted" {
		if e = st.parentCurrentTx(ctx, tx, p, a, "retirement", now); e != nil {
			return e
		}
		provider, e := nativeMemberLoadTx(ctx, tx, st.policy, plan.ProviderPermitID)
		if e != nil || !st.admittedOriginalComplete(a, provider) {
			return errNativeMember
		}
	}
	qualified := nativeMemberCurrentFacts{facts: f.Facts, cut: f.cut}
	var originalEnd time.Time
	if e = tx.QueryRowContext(ctx, `SELECT expires_at FROM public.capacity_native_worker_network_permits WHERE id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4`, permit, a.ID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&originalEnd); e != nil {
		return e
	}
	if nativeMemberCurrentFactsEnd(p, a, qualified).Before(originalEnd) {
		return errNativeMember
	}
	now, clockErr := st.currentCutTx(ctx, tx, p, a, f.cut, originalEnd, nativeMemberCurrentFactsEnd(p, a, qualified))
	if clockErr != nil {
		return clockErr
	}
	if st.currentFactsValidAt(p, a, f.Context, qualified, false, true, now) != nil || !nativeMemberEffectObserved(f.Context, f.Facts.Observation) {
		return errNativeMember
	}
	if e = st.sealCurrentCutTx(ctx, tx, a, f.Context, f.cut, "network_redeem", now); e != nil {
		return e
	}
	return nil
}
