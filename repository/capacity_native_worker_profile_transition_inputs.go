package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

type nativeProfileCurrentInputs struct {
	Schema                 string                                           `json:"schema"`
	TransitionID           string                                           `json:"transition_id"`
	OriginalDecisionSHA256 string                                           `json:"original_decision_sha256"`
	ControllerClaim        model.CapacityNativeWorkerProfileTransitionClaim `json:"controller_claim"`
	Assessment             model.CapacityAssessment                         `json:"assessment"`
	Pool                   model.CapacityNativeWorkerPoolObservation        `json:"pool"`
	ValidUntil             time.Time                                        `json:"valid_until"`
}

func (st *nativeProfileStoreState) assess(ctx context.Context) (model.CapacityAssessment, error) {
	var owned model.CapacityAssessment
	a, err := st.life.ports.Assess(ctx, st.life.policy)
	if err != nil || ctx.Err() != nil {
		return owned, ErrCapacityConflict
	}
	raw, err := nativeMemberRecordBytes(a)
	if err != nil || json.Unmarshal(raw, &owned) != nil ||
		capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, owned.Evidence, time.Now().UTC()) != nil {
		return model.CapacityAssessment{}, ErrCapacityConflict
	}
	return owned, nil
}

// Reuse here means independently proved physical quota usage, never useful
// capacity or an ordinary allocation snapshot. The full mixed observation is
// preserved and every Node joins its original or mapped replacement birth.
func (st *nativeProfileStoreState) currentInputsTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord, a model.CapacityAssessment, pool model.CapacityNativeWorkerPoolObservation, phase string, now time.Time) (nativeProfileCurrentInputs, error) {
	var out nativeProfileCurrentInputs
	view, err := capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now)
	if err != nil || capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, a.Evidence, now) != nil || a.Market == nil {
		return out, ErrCapacityConflict
	}
	expected := r.Identity.FromProfile
	if r.State == "unknown" || r.State == "cancelled" || r.State == "observed" {
		return out, ErrCapacityConflict
	}
	if r.State == "promoting" || len(r.Identity.OriginalCohort) == 0 && (r.State == "creating" || r.State == "warming") {
		expected = r.Identity.ToProfile
	}
	if view.CurrentProfile != expected {
		return out, ErrCapacityConflict
	}
	if len(view.Unregistered) != 0 ||
		phase != "empty" && phase != "migration" && phase != "growth" && phase != "retirement" {
		return out, ErrCapacityConflict
	}
	if len(view.Absent) != 0 {
		if phase != "retirement" || st.retirementAbsencesTx(ctx, tx, r, pool) != nil {
			return out, ErrCapacityConflict
		}
	}
	if phase == "empty" {
		if len(view.Nodes) != 0 || len(r.Identity.OriginalCohort) != 0 {
			return out, ErrCapacityConflict
		}
		if err = st.emptyHistoryTx(ctx, tx, r.Identity.ID); err != nil {
			return out, err
		}
	}
	children, physical, err := st.replacementHistoryTx(ctx, tx, r)
	if err != nil {
		return out, err
	}
	if !nativeProfileCurrentNodesBound(r, view.Nodes, children) {
		return out, ErrCapacityConflict
	}
	if err = marketCatalogCurrentTx(ctx, tx, st.life.spec); err != nil {
		return out, err
	}
	snapshot := model.CapacitySnapshot{TargetIdentity: st.life.spec.TargetIdentity, ResourceUID: pool.RegistryRef.UID, ResourceVersion: pool.CollectionResourceVersion,
		WorkloadUID: pool.PoolUID, WorkloadResourceVersion: pool.OwnerResourceVersion, Owner: st.life.spec.Owner, Profile: r.Identity.ToProfile, Units: physical, ObservedAt: pool.ObservedAt}
	a.NativeWorkerPool, a.Snapshot = &pool, snapshot
	ledger, err := st.life.workers.Capacity.marketLedgerObservedTx(ctx, tx, st.life.policy, st.life.spec, a, snapshot, now)
	if err != nil {
		return out, err
	}
	ledger, err = nativeProfileLedgerWithoutOriginalReservation(ledger, &r.Identity.Reservation)
	if err != nil {
		return out, err
	}
	profiles, err := capacity.EffectiveProfiles(st.life.spec, a.Market, ledger, now)
	if err != nil {
		return out, err
	}
	end := nativeMemberMin(view.ValidUntil, a.Market.ValidUntil)
	for _, e := range a.Evidence {
		end = nativeMemberMin(end, e.SourceSampledAt.Add(time.Duration(st.life.spec.MaxEvidenceAgeSeconds)*time.Second), e.WindowEnd.Add(time.Duration(st.life.spec.MaxEvidenceAgeSeconds)*time.Second))
	}
	matched := false
	for _, p := range profiles {
		if p.Profile.Name != r.Identity.ToProfile {
			continue
		}
		reservation, err := capacity.MarketReservationFor(p, r.Identity.ReplacementUnits, now)
		if err != nil || !nativeProfileReservationCovered(r.Identity.Reservation, reservation) {
			return out, ErrCapacityConflict
		}
		matched = true
		q := p.Quote
		end = nativeMemberMin(end, q.ValidUntil, q.ValidationValidUntil, q.Stock.ValidUntil, q.Registration.ValidUntil, q.Network.ValidUntil)
		for _, cost := range q.Costs {
			if cost.State == "known" {
				end = nativeMemberMin(end, cost.ValidUntil)
			}
		}
		for _, quota := range q.Quotas {
			end = nativeMemberMin(end, quota.ValidUntil)
		}
	}
	if !matched || !end.After(now) {
		return out, ErrCapacityConflict
	}
	return nativeProfileCurrentInputs{Schema: "native_worker_profile_current_inputs_v1", TransitionID: r.Identity.ID.String(), OriginalDecisionSHA256: r.Identity.OriginalPrepare.DecisionSHA256,
		ControllerClaim: r.ControllerClaim, Assessment: a, Pool: pool, ValidUntil: end}, nil
}

func (st *nativeProfileStoreState) retainInputsTx(ctx context.Context, tx *sql.Tx, r *nativeProfileTransitionRecord, in nativeProfileCurrentInputs, now time.Time) error {
	raw, err := nativeMemberRecordBytes(in)
	if err != nil {
		return err
	}
	defer clear(raw)
	sealed, _, err := st.crypt(r.Identity.ID, nativeMemberDigest(r.Identity), "current-inputs", nil, raw)
	if err != nil {
		return err
	}
	r.Current = sealed
	r.Revision++
	return nativeProfileTransitionWriteTx(ctx, tx, st.life.policy, *r, false, now)
}
