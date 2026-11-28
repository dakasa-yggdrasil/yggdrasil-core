package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type nativeMemberAbortPreflight struct {
	PlanID  uuid.UUID
	Context model.CapacityNativeWorkerMemberContext
	Facts   capacity.NativeWorkerMemberFacts
	cut     nativeMemberCurrentCut
}

// The old abort inventory counts active Pods. Members additionally requires
// the complete roster, including terminal/deleting/DaemonSet Pods, and the
// source-owned producer/placement fence before the SAME provider Redeem.
func (s *CapacityNativeWorkerMemberStore) abortPreflight(ctx context.Context, policy model.Manifest, a model.CapacityNativeWorkerAttempt) (*nativeMemberAbortPreflight, error) {
	st, e := s.acquire()
	if e != nil {
		return nil, e
	}
	if st.sealed.Load() || policy.ID != st.policy.ID || policy.Checksum != st.policy.Checksum {
		st.mu.RUnlock()
		return nil, errNativeMember
	}
	var raw []byte
	var r nativeMemberRecord
	e = st.workers.Capacity.DB.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(p.record::text)<=8388608 THEN p.record END FROM public.capacity_native_worker_member_permits p JOIN public.capacity_native_worker_member_plans plan ON plan.id=p.plan_id WHERE p.attempt_id=$1 AND plan.kind='retirement' AND plan.mode='never_admitted' AND plan.state='active' AND p.action='cordon' AND p.state='observed' ORDER BY p.created_at DESC,p.id DESC LIMIT 1`, a.ID).Scan(&raw)
	st.mu.RUnlock()
	if e != nil || nativeMemberDecode(raw, &r) != nil {
		return nil, errNativeMember
	}
	plan, e := nativeMemberUUID(r.Context.PlanID)
	if e != nil {
		return nil, e
	}
	qualified, e := st.currentFacts(ctx, a, r.Context)
	if e != nil {
		return nil, errNativeMember
	}
	facts := qualified.facts
	st, e = s.acquire()
	if e != nil {
		return nil, e
	}
	defer st.mu.RUnlock()
	p, e := parseCapacityPolicy(st.policy)
	if e != nil || st.validateCurrentLiveFacts(ctx, p, a, r.Context, facts, qualified.cut, time.Now().UTC()) != nil || len(facts.Observation.Pods) != 0 || len(facts.Observation.Inventory.Phase.Candidates) != 1 || !facts.Observation.Inventory.Phase.Candidates[0].Unschedulable {
		return nil, errNativeMember
	}
	return &nativeMemberAbortPreflight{PlanID: plan, Context: r.Context, Facts: facts, cut: qualified.cut}, nil
}

func (st *nativeMemberStoreState) validateCurrentLiveFacts(ctx context.Context, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext, f capacity.NativeWorkerMemberFacts, cut nativeMemberCurrentCut, now time.Time) error {
	if st.currentFactsValidAt(p, a, c, nativeMemberCurrentFacts{facts: f, cut: cut}, false, true, now) != nil {
		return errNativeMember
	}
	if e := st.verifyConfigz(ctx, c, f.Observation, now); e != nil {
		return e
	}
	return nil
}

func (s *CapacityNativeWorkerMemberStore) abortCurrentTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, permitID uuid.UUID, f *nativeMemberAbortPreflight, now time.Time) error {
	st, e := s.acquire()
	if e != nil {
		return e
	}
	defer st.mu.RUnlock()
	if st.sealed.Load() || f == nil || len(f.Facts.Observation.Pods) != 0 || f.Context.AttemptID != a.ID.String() || f.Context.Mode != "never_admitted" {
		return errNativeMember
	}
	plan, e := nativeMemberPlanLoadTx(ctx, tx, st.policy, f.PlanID)
	if e != nil || plan.State != "active" || plan.Identity.Kind != "retirement" || plan.Identity.Mode != "never_admitted" || plan.Identity.AttemptID != a.ID || plan.Identity.BirthSHA256 != a.BirthSHA256 || plan.ProviderDispatchStartedAt == nil || plan.ProviderPermitID != permitID {
		return errNativeMember
	}
	if e = nativeMemberRetirementFenceTx(ctx, tx, st.policy, a, now); e != nil {
		return e
	}
	qualified := nativeMemberCurrentFacts{facts: f.Facts, cut: f.cut}
	var originalEnd time.Time
	if e = tx.QueryRowContext(ctx, `SELECT expires_at FROM public.capacity_native_worker_abort_permits WHERE id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4`, permitID, a.ID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&originalEnd); e != nil {
		return e
	}
	if nativeMemberCurrentFactsEnd(p, a, qualified).Before(originalEnd) {
		return errNativeMember
	}
	if now, e = st.currentCutTx(ctx, tx, p, a, f.cut, originalEnd, nativeMemberCurrentFactsEnd(p, a, qualified)); e != nil {
		return e
	}
	if st.currentFactsValidAt(p, a, f.Context, qualified, false, true, now) != nil {
		return errNativeMember
	}
	if e = st.sealCurrentCutTx(ctx, tx, a, f.Context, f.cut, "provider_redeem", now); e != nil {
		return e
	}
	return nil
}
