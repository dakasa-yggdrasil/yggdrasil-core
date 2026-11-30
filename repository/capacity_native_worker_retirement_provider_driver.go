package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func (s *CapacityNativeWorkerMemberStore) cancelAdmittedProviderUnexposed(ctx context.Context, r nativeMemberRecord) error {
	st, e := s.acquire()
	if e != nil {
		return e
	}
	defer st.mu.RUnlock()
	id, e := nativeMemberUUID(r.Context.PermitID)
	if e != nil {
		return e
	}
	return st.admittedProviderEffect(ctx, id, func(tx *sql.Tx, _ model.CapacityPolicySpec, _ model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, current *nativeMemberRecord, now time.Time) error {
		if current.State != "issued" || current.DispatchStartedAt != nil || current.SettlementTokenSHA256 != "" || current.Original != nil || plan.ProviderDispatchStartedAt != nil {
			return ErrCapacityNativeReturnPending
		}
		if e := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil || current.Context.NotAfter.After(now) {
			return errNativeMember
		}
		current.State = "no_effect"
		current.Revision++
		return nativeMemberWriteTx(ctx, tx, st.policy, *current, false, now)
	})
}

func (s *CapacityNativeWorkerMemberStore) dispatchAdmittedProvider(ctx context.Context, r nativeMemberRecord, a model.CapacityNativeWorkerAttempt, q nativeMemberCurrentFacts) error {
	if r.ProviderContext == nil {
		return errNativeMember
	}
	st, e := s.acquire()
	if e != nil {
		return e
	}
	prepare := st.prepareAdmittedProvider
	st.mu.RUnlock()
	if prepare == nil {
		return ErrCapacityDisabled
	}
	// Resolve private credentials/catalog BEFORE claiming the durable single
	// dispatch. Cancellation remains joined to this actual workflow invocation.
	bounded, cancel := context.WithDeadline(ctx, r.Context.NotAfter)
	defer cancel()
	send, e := prepare(bounded, a, *r.ProviderContext)
	if e != nil {
		return e
	}
	planID, e := nativeMemberUUID(r.Context.PlanID)
	if e != nil {
		return e
	}
	permitID, e := nativeMemberUUID(r.Context.PermitID)
	if e != nil {
		return e
	}
	evidence, evidenceEnd, e := st.admittedEvidenceFor(ctx, planID, q)
	if e != nil || evidence == nil {
		return errNativeMember
	}
	st, e = s.acquire()
	if e != nil {
		return e
	}
	claimed := false
	e = st.admittedProviderEffect(ctx, permitID, func(tx *sql.Tx, p model.CapacityPolicySpec, actual model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, current *nativeMemberRecord, now time.Time) error {
		if plan.ProviderDispatchStartedAt != nil || current.DispatchStartedAt != nil {
			return nil
		}
		if st.sealed.Load() || current.State != "issued" || current.Revision != r.Revision || plan.State != "active" || plan.ProviderPermitID.String() != current.Context.PermitID {
			return errNativeMember
		}
		end, e := st.admittedEvidenceTx(ctx, tx, p, actual, plan, evidence, q, now)
		if e != nil {
			return e
		}
		if now, e = st.currentCutTx(ctx, tx, p, actual, q.cut, current.Context.NotAfter, end, evidenceEnd); e != nil || st.validateCurrentLiveFacts(ctx, p, actual, q.context, q.facts, q.cut, now) != nil || q.facts.Observation.Pods == nil || len(q.facts.Observation.Pods) != 0 || q.context.Node == nil || !nativeMemberAdmittedTargetWorkloadsEmpty(q.cut, q.context.Node.Name) {
			return errNativeMember
		}
		// SQL124 independently joins this exact still-issued child to the plan.
		plan.ProviderDispatchStartedAt = &now
		plan.Revision++
		if e = nativeMemberPlanWriteTx(ctx, tx, st.policy, plan, false, now); e != nil {
			return e
		}
		current.DispatchStartedAt = &now
		current.Revision++
		if e = nativeMemberWriteTx(ctx, tx, st.policy, *current, false, now); e != nil {
			return e
		}
		claimed = true
		return nil
	})
	st.mu.RUnlock()
	if e != nil {
		return e
	}
	if claimed {
		_ = send()
	}
	// Neither RPC acceptance nor its safe Output is a deletion/billing fact.
	return nil
}

// This is a GET-only, Go-owned continuation. It cannot expose a second send,
// mint a grant or use the old pre-admission Abort callback resource.
func (s *CapacityNativeWorkerMemberStore) observeAdmittedProvider(ctx context.Context, planID uuid.UUID, a model.CapacityNativeWorkerAttempt) (bool, error) {
	st, e := s.acquire()
	if e != nil {
		return false, e
	}
	reader, policy := st.retirementReader, st.policy
	st.mu.RUnlock()
	if reader == nil || reader.SourceCommit() != a.SourceCommit {
		return false, ErrCapacityDisabled
	}
	o, e := reader.ObserveAdmittedRetirement(ctx, policy, a)
	if e != nil {
		return false, e
	}
	st, e = s.acquire()
	if e != nil {
		return false, e
	}
	defer st.mu.RUnlock()
	absent := false
	e = st.workers.tx(ctx, policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		actual, _, e := nativeAttemptLoadTx(ctx, tx, policy, a.ID)
		if e != nil {
			return e
		}
		plan, e := nativeMemberPlanLoadTx(ctx, tx, policy, planID)
		if e != nil || plan.State != "active" || plan.Identity.Mode != "admitted" || plan.ProviderPermitID == uuid.Nil || plan.ProviderDispatchStartedAt == nil {
			return errNativeMember
		}
		r, e := nativeMemberLoadTx(ctx, tx, policy, plan.ProviderPermitID)
		if e != nil || !nativeMemberAdmittedProviderBound(p, actual, plan, r) || r.DispatchStartedAt == nil {
			return errNativeMember
		}
		if !capacity.NativeWorkerAbortObservationValid(p, actual, o, now) {
			return errNativeMember
		}
		complete := st.admittedOriginalComplete(actual, r)
		absent = complete && nativeMemberPhysicalAbsent(o)
		if absent {
			if plan.PhysicalAbsence == nil {
				plan.PhysicalAbsence = &o
				plan.Revision++
				if e = nativeMemberPlanWriteTx(ctx, tx, policy, plan, false, now); e != nil {
					return e
				}
			}
			if r.State != "observed" {
				r.State = "observed"
				r.Revision++
				return nativeMemberWriteTx(ctx, tx, policy, r, false, now)
			}
		} else if r.State == "redeemed" || r.State == "received" {
			r.State = "unknown"
			r.Revision++
			return nativeMemberWriteTx(ctx, tx, policy, r, false, now)
		}
		return nil
	})
	return absent, e
}
