package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Close the actual original prepare only after the current ordinary reader
// independently observes the final unmixed group. A profile-inventory read is
// never relabelled as an ordinary allocation observation to make this pass.
func (s *CapacityNativeWorkerProfileTransitionStore) completeTransition(ctx context.Context, owner CapacityStore, id uuid.UUID) (model.CapacityIntent, error) {
	st, release, err := s.borrow(true)
	if err != nil {
		return model.CapacityIntent{}, err
	}
	defer release()
	a, err := st.assess(ctx)
	if err != nil {
		return model.CapacityIntent{}, err
	}
	ordinary, err := st.ordinaryPool(ctx)
	if err != nil {
		return model.CapacityIntent{}, err
	}
	a.NativeWorkerPool = &ordinary
	pool, err := st.observe(ctx)
	if err != nil {
		return model.CapacityIntent{}, err
	}
	if owner.DB != st.life.db || !owner.ExecutionEnabled {
		return model.CapacityIntent{}, ErrCapacityDisabled
	}
	return owner.transactionWithTx(ctx, st.life.policy, func(p model.CapacityPolicySpec, old *model.CapacityIntent, now time.Time, tx *sql.Tx) (model.CapacityIntent, string, error) {
		if old == nil || st.policyCatalogTx(ctx, tx) != nil {
			return model.CapacityIntent{}, "", ErrCapacityConflict
		}
		o, err := st.ownerTx(ctx, tx)
		if err != nil {
			return model.CapacityIntent{}, "", err
		}
		r, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, id)
		if err != nil || r.State != "promoting" || old.PolicyID != st.life.policy.ID || old.PolicyChecksum != st.life.policy.Checksum ||
			old.Phase != "preparing" || old.Generation != r.Identity.OriginalPrepare.IntentGeneration ||
			old.FencingToken != r.Identity.OriginalPrepare.IntentFencingToken || nativeMemberDigest(old.Decision) != r.Identity.OriginalPrepare.DecisionSHA256 {
			return model.CapacityIntent{}, "", ErrCapacityConflict
		}
		job, err := st.currentClaimTx(ctx, tx, r, o)
		if err != nil || owner.ExecutorID != r.ControllerClaim.LeaseExecutorID || owner.WorkflowID.String() != r.ControllerClaim.WorkflowID || owner.OriginalRunID.String() != r.ControllerClaim.DispatchRunID {
			return model.CapacityIntent{}, "", ErrCapacityLease
		}
		view, err := capacity.NativeWorkerProfileTransitionPoolView(p, &pool, now)
		if err != nil || len(view.Absent) != 0 || len(view.Unregistered) != 0 || view.CurrentProfile != r.Identity.ToProfile || len(view.Nodes) != r.Identity.ReplacementUnits {
			return model.CapacityIntent{}, "", ErrCapacityConflict
		}
		if err = st.previousRightsClosedTx(ctx, tx, id); err != nil {
			return model.CapacityIntent{}, "", err
		}
		if len(r.Identity.OriginalCohort) != 0 {
			if err = st.migrationReadyTx(ctx, tx, r, view); err != nil {
				return model.CapacityIntent{}, "", err
			}
		} else {
			children, _, err := st.replacementHistoryTx(ctx, tx, r)
			if err != nil || len(children) != r.Identity.ReplacementUnits || !nativeProfileCurrentNodesBound(r, pool.Nodes, children) {
				return model.CapacityIntent{}, "", ErrCapacityConflict
			}
			for _, child := range children {
				if child.State != "admitted" {
					return model.CapacityIntent{}, "", ErrCapacityConflict
				}
			}
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, a, pool, "growth", now)
		if err != nil || a.NativeWorkerPool == nil || !nativeProfileSameObservedNodes(a.NativeWorkerPool.Nodes, pool.Nodes) || a.NativeWorkerPool.CurrentProfile != pool.CurrentProfile {
			return model.CapacityIntent{}, "", ErrCapacityConflict
		}
		snapshot, err := capacity.NativeWorkerPoolSnapshot(p, a.NativeWorkerPool, now)
		if err != nil || snapshot.Profile != r.Identity.ToProfile || snapshot.Units != r.Identity.ReplacementUnits {
			return model.CapacityIntent{}, "", ErrCapacityConflict
		}
		a.Snapshot = snapshot
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || !inputs.ValidUntil.After(now) || capacity.ValidateAssessment(p, a, now) != nil {
			return model.CapacityIntent{}, "", ErrCapacityLease
		}
		if _, err = capacity.NativeWorkerProfileTransitionPoolView(p, &pool, now); err != nil {
			return model.CapacityIntent{}, "", err
		}
		r.State = "observed"
		if err = st.retainInputsTx(ctx, tx, &r, inputs, now); err != nil {
			return model.CapacityIntent{}, "", err
		}
		if err = st.eventTx(ctx, tx, id, uuid.Nil, "transition_observed", inputs); err != nil {
			return model.CapacityIntent{}, "", err
		}
		next := *old
		next.Phase, next.Assessment, next.UpdatedAt = "promoted", a, now
		next.LeaseOwner, next.LeaseExecutorID, next.LeaseExpiresAt = "", "", nil
		next.Decision.ExecutionPermitted = false
		next.Decision.Clock.LastActionAt = now
		next.Decision.Clock.UpSince, next.Decision.Clock.DownSince = time.Time{}, time.Time{}
		return next, "", nil
	})
}
