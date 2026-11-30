package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// No TTL is a disposition of a prior effect. This stricter takeover barrier
// includes the SAME parent's126 CAS rights and every possible creation, in
// addition to the cross-family permits/readiness checks used by final CAS.
func (st *nativeProfileStoreState) previousRightsClosedTx(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	if err := st.noOtherRightsTx(ctx, tx, id); err != nil {
		return err
	}
	if err := st.custodyJoinedTx(ctx, tx); err != nil {
		return err
	}
	b := st.life.spec.NativeWorkerPoolBinding
	var unsafe int64
	err := tx.QueryRowContext(ctx, `WITH a AS (
 SELECT id,state FROM public.capacity_native_worker_attempts
 WHERE attempt->>'pool_uid'=$1 OR attempt#>>'{registry,uid}'=$2
), unsafe AS (
 SELECT 1 FROM public.capacity_native_worker_profile_permits WHERE transition_id=$3 AND state NOT IN('observed','no_effect')
 UNION ALL SELECT 1 FROM a WHERE state NOT IN('admitted','draining','absent')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_member_permits m JOIN a ON a.id=m.attempt_id
 WHERE (m.record ? 'dispatch_started_at' OR COALESCE(m.record->>'settlement_token_sha256','')<>'')
  AND NOT(m.state='no_effect' AND COALESCE(m.record->>'settlement_token_sha256','')='')
  AND jsonb_typeof(m.record->'original') IS DISTINCT FROM 'object'
) SELECT count(*) FROM unsafe`, b.PoolUID, b.RegistryRef.UID, id).Scan(&unsafe)
	if err != nil {
		return err
	}
	if unsafe != 0 {
		return ErrCapacityNativeReturnPending
	}
	return nil
}

// resume is called only by the protected actual workflow invocation. It never
// adopts a previous child, seed UUID, dispatch slot or deadline. External reads
// finish first; owner+parent+dispatch, all history and final DB clock follow.
func (s *CapacityNativeWorkerProfileTransitionStore) resume(ctx context.Context, owner CapacityStore, id uuid.UUID) error {
	st, release, err := s.borrow(true)
	if err != nil {
		return err
	}
	defer release()
	// Goal-observed is not joined sender/pipe custody. In particular an
	// observed Member effect can still retain a partial original. These actual
	// protected parsers/decryptors must join before any replacement controller
	// is allowed to introduce a new right; lease expiry cannot do this work.
	if st.life.workers.Members == nil {
		return ErrCapacityDisabled
	}
	member, err := st.life.workers.Members.acquire()
	if err != nil {
		return err
	}
	joinedAt := time.Now().UTC()
	err = member.memberOriginalJoins(ctx, joinedAt)
	if err == nil {
		err = member.providerOriginalJoins(ctx)
	}
	if err == nil {
		err = member.networkOriginalJoins(ctx, joinedAt)
	}
	member.mu.RUnlock()
	if err != nil {
		return ErrCapacityNativeReturnPending
	}
	a, err := st.assess(ctx)
	if err != nil {
		return err
	}
	pool, err := st.observe(ctx)
	if err != nil {
		return err
	}
	return st.tx(ctx, func(tx *sql.Tx) error {
		o, err := st.ownerTx(ctx, tx)
		if err != nil {
			return err
		}
		r, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, id)
		if err != nil || r.State == "observed" || r.State == "cancelled" {
			return ErrCapacityConflict
		}
		if _, err = st.original(r); err != nil {
			return err
		}
		job, err := st.dispatchTx(ctx, tx, owner)
		if err != nil {
			return err
		}
		same := o.ID == st.life.owner && o.Executor.String() == owner.ExecutorID && o.LeaseOwner == job.LeaseOwner.String() &&
			o.Source == st.life.source && o.Scope == st.life.scope
		if same && (r.ControllerClaim.DispatchJobID != job.JobID.String() || r.ControllerClaim.DispatchRunID != job.RunID.String() ||
			r.ControllerClaim.WorkflowID != job.Workflow.ID.String() || r.ControllerClaim.WorkflowChecksum != job.Workflow.Checksum ||
			r.ControllerClaim.DispatchEnvelopeSHA256 != job.EnvelopeSHA256 || r.ControllerClaim.DispatchFencingToken != job.FencingToken) {
			return ErrCapacityLease
		}
		if !same {
			if err = st.previousRightsClosedTx(ctx, tx, id); err != nil {
				return err
			}
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil || !same && o.ExpiresAt.After(now) {
			return ErrCapacityLease
		}
		phase := "growth"
		if r.State == "retiring" {
			phase = "retirement"
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, a, pool, phase, now)
		if err != nil {
			return err
		}
		if r.State == "retiring" && !nativeProfileReplacementUsefulFloor(r.Identity, pool.Nodes) {
			return ErrCapacityConflict
		}
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !inputs.ValidUntil.After(now) || !liveCapacityDispatchClaim(job, now, true) {
			return ErrCapacityLease
		}
		previous := r.ControllerClaim
		claim, err := st.claimTx(ctx, tx, o, true, owner, job, now)
		if err != nil {
			return err
		}
		if same && !nativeProfileCapturedClaimMatches(previous, claim) || !same &&
			(claim.ControllerGeneration != previous.ControllerGeneration+1 || claim.ControllerFencingToken != previous.ControllerFencingToken+1) {
			return ErrCapacityLease
		}
		r.ControllerClaim, inputs.ControllerClaim = claim, claim
		if err = st.retainInputsTx(ctx, tx, &r, inputs, now); err != nil {
			return err
		}
		if same {
			return st.eventTx(ctx, tx, id, uuid.Nil, "claim_renewed", claim)
		}
		change := nativeProfileClaimChange{Schema: "native_worker_profile_claim_change_v1", TransitionID: id.String(),
			OriginalDecisionSHA256: r.Identity.OriginalPrepare.DecisionSHA256, PreviousClaim: previous, CurrentClaim: claim,
			ParentRevision: r.Revision, OwnerRevision: o.Revision + 1, CurrentInputsSHA256: nativeMemberDigest(inputs), CurrentInputs: *r.Current}
		return st.eventTx(ctx, tx, id, uuid.Nil, "claim_change", change)
	})
}
