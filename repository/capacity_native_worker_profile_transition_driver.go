package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Installed by the protected process factory. The workflow/SDK cannot supply
// a callback, actor, child target or purported observation through JSON.
type NativeWorkerProfileReplacementStep func(context.Context, *NativeWorkerExecutionSession, model.CapacityNativeWorkerAttempt) error

// RunProfileTransition owns one real claimed workflow invocation synchronously.
// Both empty-CAS/grow and overlap grow/old-admitted-retire/final-CAS use this
// path. No partial phase is separately enabled as production functionality.
func (s *CapacityNativeWorkerProfileTransitionStore) RunProfileTransition(ctx context.Context, owner CapacityStore, step NativeWorkerProfileReplacementStep) (model.CapacityIntent, error) {
	var out model.CapacityIntent
	if ctx == nil || ctx.Err() != nil || step == nil {
		return out, ErrCapacityDisabled
	}
	if end, ok := ctx.Deadline(); !ok || !end.After(time.Now().UTC()) {
		return out, ErrCapacityDisabled
	}
	st, release, err := s.borrow(true)
	if err != nil {
		return out, err
	}
	defer release()
	r, err := st.activeTransition(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		a, err := st.assess(ctx)
		if err != nil {
			return out, err
		}
		ordinary, err := st.ordinaryPool(ctx)
		if err != nil {
			return out, err
		}
		a.NativeWorkerPool = &ordinary
		a.Snapshot, err = capacity.NativeWorkerPoolSnapshot(st.life.spec, &ordinary, time.Now().UTC())
		if err != nil {
			return out, err
		}
		id, err := s.begin(ctx, owner, a)
		if err != nil {
			return out, err
		}
		r.Identity.ID = id
	} else if err != nil {
		return out, err
	}
	id := r.Identity.ID
	for ctx.Err() == nil {
		if err = s.resume(ctx, owner, id); err != nil {
			return out, err
		}
		r, err = st.activeTransition(ctx)
		if err != nil || r.Identity.ID != id {
			return out, ErrCapacityConflict
		}
		advanced := true
		switch r.State {
		case "preparing":
			if len(r.Identity.OriginalCohort) == 0 {
				advanced, err = s.driveProfileCAS(ctx, r.Identity.ID, "empty")
			} else {
				err = s.advanceReplacementGroup(ctx, id)
			}
		case "creating", "warming":
			var session *NativeWorkerExecutionSession
			var child model.CapacityNativeWorkerAttempt
			session, child, err = s.replacementSession(ctx, owner, id)
			if errors.Is(err, sql.ErrNoRows) {
				err = s.advanceReplacementGroup(ctx, id)
			} else if err == nil {
				err = step(ctx, session, child)
				advanced = err == nil
			}
		case "retiring":
			var planID uuid.UUID
			planID, err = s.beginProfileRetirement(ctx, owner, id)
			if errors.Is(err, sql.ErrNoRows) {
				advanced, err = s.driveProfileCAS(ctx, id, "migration")
			} else if err == nil {
				advanced, err = st.life.workers.Members.stepAdmittedRetirement(ctx, planID)
			}
		case "promoting":
			return s.completeTransition(ctx, owner, id)
		default:
			return out, ErrCapacityNativeReturnPending
		}
		if err != nil && !errors.Is(err, ErrCapacityNativeReturnPending) {
			return out, err
		}
		if !advanced || errors.Is(err, ErrCapacityNativeReturnPending) {
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return out, ErrCapacityNativeReturnPending
			case <-timer.C:
			}
		}
	}
	return out, ErrCapacityNativeReturnPending
}

func (s *CapacityNativeWorkerProfileTransitionStore) driveProfileCAS(ctx context.Context, transition uuid.UUID, phase string) (bool, error) {
	st, release, err := s.borrow(true)
	if err != nil {
		return false, err
	}
	defer release()
	c, state, err := st.currentCAS(ctx, transition, phase)
	if errors.Is(err, sql.ErrNoRows) {
		c, err = s.issueCAS(ctx, transition, phase)
		state = "issued"
	}
	if err != nil {
		return false, err
	}
	id, err := nativeMemberUUID(c.PermitID)
	if err != nil {
		return false, err
	}
	switch state {
	case "observed":
		return true, nil
	case "issued":
		if !c.NotAfter.After(time.Now().UTC()) {
			return true, s.cancelUnexposedCAS(ctx, id)
		}
		// An existing durable call slot never calls Mutate a second time.
		if err = s.callCAS(ctx, c); err != nil && !errors.Is(err, ErrCapacityNativeReturnPending) {
			return false, err
		}
	case "redeemed", "unknown":
	default:
		return false, ErrCapacityConflict
	}
	state, err = s.reconcileCAS(ctx, id)
	return state == "observed" || state == "no_effect", err
}
