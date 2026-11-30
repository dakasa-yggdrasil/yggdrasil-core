package repository

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func (st *nativeProfileStoreState) original(r nativeProfileTransitionRecord) (nativeProfileOriginal, error) {
	var out nativeProfileOriginal
	_, raw, err := st.crypt(r.Identity.ID, nativeMemberDigest(r.Identity), "original-parent", r.Original, nil)
	defer clear(raw)
	if err != nil || json.Unmarshal(raw, &out) != nil || out.Intent.PolicyID != r.Identity.PolicyID ||
		out.Intent.PolicyChecksum != r.Identity.PolicyChecksum || out.Intent.Generation != r.Identity.OriginalPrepare.IntentGeneration ||
		out.Intent.FencingToken != r.Identity.OriginalPrepare.IntentFencingToken || nativeMemberDigest(out.Intent.Decision) != r.Identity.OriginalPrepare.DecisionSHA256 ||
		nativeMemberDigest(out.Assessment) != r.Identity.OriginalAssessmentSHA256 || nativeMemberDigest(r.Identity.OriginalCohort) != r.Identity.OriginalCohortSHA256 {
		return out, ErrCapacityMutationAuthorization
	}
	return out, nil
}

// The caller already owns policy/catalog, owner and parent locks. Current
// dispatch/claim validation is independent of the historical original lease.
func (st *nativeProfileStoreState) currentClaimTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord, o nativeProfileOwner) (CapacityDispatchJob, error) {
	var empty CapacityDispatchJob
	c := r.ControllerClaim
	id, err := nativeMemberUUID(c.DispatchJobID)
	if err != nil || o.ID != st.life.owner || r.Identity.SourceCommit != st.life.source || r.Identity.OwnerScopeSHA256 != st.life.scope ||
		r.Identity.PolicyChecksum != st.life.policy.Checksum || r.State == "observed" || r.State == "cancelled" ||
		o.Source != st.life.source || o.Scope != st.life.scope || o.Generation != c.ControllerGeneration || o.Fence != c.ControllerFencingToken ||
		o.Executor.String() != c.LeaseExecutorID || o.LeaseOwner != c.LeaseOwner || c.LeaseExpiresAt.After(o.ExpiresAt) {
		return empty, ErrCapacityLease
	}
	job, err := readCapacityDispatchJob(ctx, tx, id, true)
	if err != nil || job.RunID.String() != c.DispatchRunID || job.Workflow.ID.String() != c.WorkflowID || job.Workflow.Checksum != c.WorkflowChecksum ||
		job.Policy.ID != st.life.policy.ID || job.Policy.Checksum != st.life.policy.Checksum || job.LeaseOwner.String() != c.LeaseOwner ||
		job.FencingToken != c.DispatchFencingToken || job.EnvelopeSHA256 != c.DispatchEnvelopeSHA256 || job.LeaseExpiresAt == nil ||
		c.LeaseExpiresAt.After(*job.LeaseExpiresAt) || checkCapacityDispatchOriginal(ctx, tx, job) != nil {
		return empty, ErrCapacityLease
	}
	if _, err = st.original(r); err != nil {
		return empty, err
	}
	if err = nativeProfileDispatchPinsTx(ctx, tx, job); err != nil {
		return empty, err
	}
	return job, nil
}

func nativeProfileClaimAt(r nativeProfileTransitionRecord, o nativeProfileOwner, job CapacityDispatchJob, now time.Time) bool {
	return o.ExpiresAt.After(now) && r.ControllerClaim.LeaseExpiresAt.After(now) && liveCapacityDispatchClaim(job, now, true)
}

// A same-holder lease renewal can extend the current parent's availability,
// but never any captured child deadline. Changing generation, holder or actual
// dispatch is a different claim and cannot adopt the old issued child.
func nativeProfileCapturedClaimMatches(captured, current model.CapacityNativeWorkerProfileTransitionClaim) bool {
	if !nativeMemberRevisionUTC(captured.LeaseExpiresAt) || !nativeMemberRevisionUTC(current.LeaseExpiresAt) ||
		captured.LeaseExpiresAt.After(current.LeaseExpiresAt) {
		return false
	}
	captured.LeaseExpiresAt, current.LeaseExpiresAt = time.Time{}, time.Time{}
	return captured == current
}

func (st *nativeProfileStoreState) casPoolTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord, pool model.CapacityNativeWorkerPoolObservation, phase string, now time.Time) (capacity.NativeWorkerProfileTransitionPool, error) {
	view, err := capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now)
	if err != nil || view.CurrentProfile != r.Identity.FromProfile || len(view.Absent) != 0 || len(view.Unregistered) != 0 {
		return view, ErrCapacityConflict
	}
	if phase == "empty" {
		if len(r.Identity.OriginalCohort) != 0 || len(view.Nodes) != 0 {
			return view, ErrCapacityConflict
		}
		err = st.emptyHistoryTx(ctx, tx, r.Identity.ID)
	} else if phase == "migration" {
		err = st.migrationReadyTx(ctx, tx, r, view)
	} else {
		err = ErrCapacityConflict
	}
	return view, err
}

// Issue is an internal controller step; no HTTP caller chooses the parent,
// source/target profile or the observation used to authorize a profile CAS.
func (s *CapacityNativeWorkerProfileTransitionStore) issueCAS(ctx context.Context, id uuid.UUID, phase string) (model.CapacityNativeWorkerProfileTransitionContext, error) {
	var out model.CapacityNativeWorkerProfileTransitionContext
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
		if err != nil {
			return err
		}
		job, err := st.currentClaimTx(ctx, tx, r, o)
		if err != nil {
			return err
		}
		var pending bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_permits WHERE transition_id=$1 AND state NOT IN('observed','no_effect'))", id).Scan(&pending); err != nil || pending {
			return ErrCapacityNativeReturnPending
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		view, err := st.casPoolTx(ctx, tx, r, pool, phase, now)
		if err != nil {
			return err
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, assessment, pool, phase, now)
		if err != nil {
			return err
		}
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || !inputs.ValidUntil.After(now) || capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, assessment.Evidence, now) != nil {
			return ErrCapacityLease
		}
		if _, err = capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now); err != nil {
			return err
		}
		end := nativeMemberMin(r.ControllerClaim.LeaseExpiresAt, view.ValidUntil, inputs.ValidUntil)
		end = nativeMemberMin(end, now.Add(time.Duration(st.life.spec.NativeWorkerLifecycleBinding.ProfileTransition.Writer.MaxPermitSeconds)*time.Second))
		if deadline, ok := ctx.Deadline(); ok {
			end = nativeMemberMin(end, deadline.UTC())
		}
		b := st.life.spec.NativeWorkerPoolBinding
		c := model.CapacityNativeWorkerProfileTransitionContext{Schema: model.CapacityNativeWorkerProfileTransitionContextSchema,
			PermitOrigin: model.CapacityNativeWorkerProfileTransitionOrigin, TransitionID: id.String(), PermitID: uuid.NewString(),
			CoreSourceCommit: st.life.source, Actor: st.life.writer, PolicyID: st.life.policy.ID.String(), PolicyChecksum: st.life.policy.Checksum,
			RealmNamespace: b.RegistryRef.Namespace, RealmUID: b.RealmUID, PoolUID: b.PoolUID, Owner: b.Owner, Epoch: b.ExpectedPoolEpoch,
			FromProfile: r.Identity.FromProfile, ToProfile: r.Identity.ToProfile, Registry: b.RegistryRef, RegistryResourceVersion: pool.OwnerResourceVersion,
			RegistrySHA256: view.RegistrySHA256, Phase: phase, PoolEvidenceSHA256: view.PoolEvidenceSHA,
			Parent: model.CapacityNativeWorkerProfileTransitionParent{Schema: model.CapacityNativeWorkerProfileTransitionParentSchema, TransitionID: id.String(), OriginalPrepare: r.Identity.OriginalPrepare, ControllerClaim: r.ControllerClaim}, NotAfter: end}
		if capacity.NativeWorkerProfileTransitionContextValid(st.life.spec, c, now) != nil {
			return ErrCapacityMutationAuthorization
		}
		if err = st.retainInputsTx(ctx, tx, &r, inputs, now); err != nil {
			return err
		}
		raw, err := nativeMemberRecordBytes(pool)
		if err != nil {
			return err
		}
		defer clear(raw)
		permitID := uuid.MustParse(c.PermitID)
		sealed, _, err := st.crypt(permitID, nativeMemberDigest(c), "issued-pool", nil, raw)
		if err != nil {
			return err
		}
		permit := nativeProfilePermitRecord{Context: c, State: "issued", Revision: 1, Pool: sealed}
		if err = nativeProfilePermitWriteTx(ctx, tx, st.life.policy, permit, true, now); err != nil {
			return err
		}
		out = c
		return st.eventTx(ctx, tx, id, permitID, "profile_cas_issued", permit)
	})
	return out, err
}

func (s *CapacityNativeWorkerProfileTransitionStore) Redeem(ctx context.Context, in model.CapacityNativeWorkerMemberSelectors, caller NativeWorkerProfileTransitionCaller) (model.CapacityNativeWorkerProfileTransitionPermit, error) {
	var out model.CapacityNativeWorkerProfileTransitionPermit
	id, err := nativeMemberUUID(in.PermitID)
	if err != nil || in.BindingName != caller.Binding.BindingName {
		return out, ErrCapacityMutationAuthorization
	}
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
	random := make([]byte, 32)
	defer clear(random)
	if _, err = rand.Read(random); err != nil {
		return out, err
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	tokenSHA, ok := nativeReadinessTokenSHA(token)
	if !ok {
		return out, ErrCapacityMutationAuthorization
	}
	err = st.tx(ctx, func(tx *sql.Tx) error {
		o, err := st.ownerTx(ctx, tx)
		if err != nil {
			return err
		}
		// Discover only the FK before taking the established parent→child order.
		var parentID uuid.UUID
		if err = tx.QueryRowContext(ctx, "SELECT transition_id FROM public.capacity_native_worker_profile_permits WHERE id=$1 AND policy_id=$2 AND namespace=$3", id, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&parentID); err != nil {
			return err
		}
		r, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, parentID)
		if err != nil {
			return err
		}
		job, err := st.currentClaimTx(ctx, tx, r, o)
		if err != nil {
			return err
		}
		permit, err := nativeProfilePermitLoadTx(ctx, tx, st.life.policy, id)
		if err != nil || permit.State != "issued" || permit.DispatchStartedAt == nil || permit.Original != nil || permit.SettlementTokenSHA256 != "" ||
			permit.Pool == nil || !nativeProfileCaller(permit.Context, caller) || !nativeProfileCapturedClaimMatches(permit.Context.Parent.ControllerClaim, r.ControllerClaim) {
			return ErrCapacityMutationAuthorization
		}
		c := permit.Context
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		view, err := st.casPoolTx(ctx, tx, r, pool, c.Phase, now)
		if err != nil || pool.OwnerResourceVersion != c.RegistryResourceVersion || view.RegistrySHA256 != c.RegistrySHA256 {
			return ErrCapacityConflict
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, assessment, pool, c.Phase, now)
		if err != nil {
			return err
		}
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || capacity.NativeWorkerProfileTransitionContextValid(st.life.spec, c, now) != nil ||
			!view.ValidUntil.After(now) || !inputs.ValidUntil.After(now) || inputs.ValidUntil.Before(c.NotAfter) ||
			capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, assessment.Evidence, now) != nil {
			return ErrCapacityLease
		}
		if err = st.retainInputsTx(ctx, tx, &r, inputs, now); err != nil {
			return err
		}
		permit.SettlementTokenSHA256 = tokenSHA
		permit.RedeemedAt = &now
		permit.State = "redeemed"
		permit.Revision++
		out, err = model.NewCapacityNativeWorkerProfileTransitionPermit(c, token)
		if err != nil {
			return err
		}
		if err = nativeProfilePermitWriteTx(ctx, tx, st.life.policy, permit, false, now); err != nil {
			return err
		}
		return st.eventTx(ctx, tx, parentID, id, "profile_cas_redeemed", permit)
	})
	if err != nil {
		_ = out.Close()
		return model.CapacityNativeWorkerProfileTransitionPermit{}, err
	}
	return out, nil
}
