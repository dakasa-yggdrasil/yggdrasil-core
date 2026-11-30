package repository

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// The original prepare remains the immutable demand/decision identity. This
// private path spends its explicitly reserved physical replacement group;
// it never pretends that the prepare became a legacy expand/drain intent.
func (s *CapacityNativeWorkerProfileTransitionStore) reserveReplacement(ctx context.Context, owner CapacityStore, id uuid.UUID) (model.CapacityNativeWorkerAttempt, error) {
	var out model.CapacityNativeWorkerAttempt
	st, release, err := s.borrow(true)
	if err != nil {
		return out, err
	}
	defer release()
	assessment, err := st.assess(ctx)
	if err != nil {
		return out, err
	}
	pool, err := st.observe(ctx)
	if err != nil {
		return out, err
	}
	err = st.tx(ctx, func(tx *sql.Tx) error {
		o, err := st.ownerTx(ctx, tx)
		if err != nil {
			return err
		}
		r, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, id)
		if err != nil || r.State != "creating" && r.State != "warming" {
			return ErrCapacityConflict
		}
		job, err := st.currentClaimTx(ctx, tx, r, o)
		if err != nil || owner.DB != st.life.db || owner.ExecutorID != r.ControllerClaim.LeaseExecutorID || owner.WorkflowID.String() != r.ControllerClaim.WorkflowID || owner.OriginalRunID.String() != r.ControllerClaim.DispatchRunID {
			return ErrCapacityLease
		}
		children, _, err := st.replacementHistoryTx(ctx, tx, r)
		if err != nil {
			return err
		}
		for _, child := range children {
			if child.State != "admitted" {
				// Absent still consumes the original call slot too; a new parent
				// needs explicit disposition and a genuine new planner decision.
				return ErrCapacityNativeReturnPending
			}
		}
		if len(children) >= r.Identity.ReplacementUnits {
			return sql.ErrNoRows
		}
		if err = st.noOtherRightsTx(ctx, tx, id); err != nil {
			return err
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, assessment, pool, "growth", now)
		if err != nil {
			return err
		}
		original, err := st.original(r)
		if err != nil {
			return err
		}
		exec, profile, physical, market, quote := nativeProfileCreationInputs(st.life.spec, assessment, r.Identity.ToProfile)
		reservation, fixed, err := capacity.NativeWorkerUnitReservation(capacity.MarketProfile{Profile: profile, Quote: quote, Currency: st.life.spec.Currency, HorizonSeconds: st.life.spec.MarketBinding.HorizonSeconds, BudgetScope: st.life.spec.MarketBinding.BudgetScope}, now)
		if err != nil || exec.Profile == "" || physical.Profile == "" || market.Profile == "" {
			return ErrCapacityConflict
		}
		ip, err := allocateNativeOverlayTx(ctx, tx, exec)
		if err != nil {
			return err
		}
		// IPAM/row locks may wait. Every time-dependent operand is checked
		// against the final DB clock, not the time before that wait.
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || !inputs.ValidUntil.After(now) ||
			capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, assessment.Evidence, now) != nil {
			return ErrCapacityLease
		}
		end := nativeMemberMin(r.ControllerClaim.LeaseExpiresAt, inputs.ValidUntil)
		if deadline, ok := ctx.Deadline(); ok {
			end = nativeMemberMin(end, deadline.UTC())
		}
		if !end.After(now) {
			return ErrCapacityLease
		}
		if exec.ExcludedIPv4 != nil {
			exec.ExcludedIPv4 = append([]string{}, exec.ExcludedIPv4...)
		}
		out = model.CapacityNativeWorkerAttempt{ID: uuid.New(), PolicyID: r.Identity.PolicyID, PolicyChecksum: r.Identity.PolicyChecksum, Namespace: r.Identity.Namespace,
			Environment: st.life.spec.Environment, Domain: st.life.spec.Domain, Dimension: st.life.spec.Dimension,
			Generation: r.Identity.OriginalPrepare.IntentGeneration, FencingToken: r.Identity.OriginalPrepare.IntentFencingToken,
			PoolUID: r.Identity.PoolUID, PoolEpoch: r.Identity.Epoch, Registry: r.Identity.Registry, Profile: r.Identity.ToProfile,
			Provider: profile.Provider, Region: profile.Region, ProviderIDPrefix: physical.ProviderIDPrefix, SourceCommit: st.life.source, Execution: exec,
			NetworkBindingSHA256: market.NetworkBindingSHA, PhysicalSpecSHA256: market.PhysicalSpecSHA256, OverlayIPv4: ip,
			State: "reserved", Revision: 1, Reservation: reservation, GroupFixedCostMicros: fixed,
			QualificationEvidenceSHA256: quote.QualificationEvidenceSHA256, QualificationValidUntil: quote.ValidationValidUntil,
			CreatedAt: now, UpdatedAt: now}
		out.IntentSHA256 = capacity.NativeWorkerIntentSHA(original.Intent, out.PoolUID, out.PoolEpoch)
		preparedAttempt := out
		if out.Execution.ExcludedIPv4 != nil {
			preparedAttempt.Execution.ExcludedIPv4 = append([]string{}, out.Execution.ExcludedIPv4...)
		}
		launch, err := st.life.workers.Runtime.Prepare(preparedAttempt) // Pure protected Source, no WAN.
		if err != nil || capacity.ValidateNativeWorkerLaunch(out, launch) != nil {
			return ErrCapacityConflict
		}
		out.LaunchSHA256 = fmt.Sprintf("%x", sha256.Sum256(launch.PublicJSON))
		if err = nativeAttemptWriteTx(ctx, tx, out, nil, true, launch.PublicJSON); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_profile_children(transition_id,policy_id,namespace,attempt_id,kind)
 VALUES($1,$2,$3,$4,'replacement')`, id, out.PolicyID, out.Namespace, out.ID); err != nil {
			return err
		}
		command := nativeWorkerCommandContext{AttemptID: out.ID, PolicyID: out.PolicyID, PolicyChecksum: out.PolicyChecksum, Namespace: out.Namespace,
			ExecutorID: r.ControllerClaim.LeaseExecutorID, WorkflowID: owner.WorkflowID, Generation: out.Generation, FencingToken: out.FencingToken,
			Execution: out.Execution, ExpiresAt: end}
		raw, err := nativeMemberRecordBytes(command)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO public.capacity_native_worker_command_contexts(attempt_id,record) VALUES($1,$2)", out.ID, raw); err != nil {
			return err
		}
		return st.eventTx(ctx, tx, id, uuid.Nil, "replacement_reserved", out)
	})
	return out, err
}

func nativeProfileCreationInputs(p model.CapacityPolicySpec, a model.CapacityAssessment, name string) (model.CapacityNativeWorkerExecutionProfile, model.CapacityProfile, model.CapacityNativeWorkerProfileBinding, model.CapacityMarketProfileBinding, model.CapacityMarketProfileQuote) {
	var execution model.CapacityNativeWorkerExecutionProfile
	var profile model.CapacityProfile
	var physical model.CapacityNativeWorkerProfileBinding
	var market model.CapacityMarketProfileBinding
	var quote model.CapacityMarketProfileQuote
	for _, v := range p.NativeWorkerLifecycleBinding.Profiles {
		if v.Profile == name {
			execution = v
		}
	}
	for _, v := range p.Profiles {
		if v.Name == name {
			profile = v
		}
	}
	for _, v := range p.NativeWorkerPoolBinding.Profiles {
		if v.Profile == name {
			physical = v
		}
	}
	for _, v := range p.MarketBinding.Profiles {
		if v.Profile == name {
			market = v
		}
	}
	for _, v := range a.Market.Profiles {
		if v.Profile == name {
			quote = v
		}
	}
	return execution, profile, physical, market, quote
}
