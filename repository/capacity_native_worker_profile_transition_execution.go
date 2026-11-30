package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// A replacement session is a protected Go borrow over the actual 126 child.
// Its original creation capture is restored; a current controller is not
// allowed to adopt an old creation UUID after a different holder takes over.
func (s *CapacityNativeWorkerProfileTransitionStore) replacementSession(ctx context.Context, owner CapacityStore, transition uuid.UUID) (*NativeWorkerExecutionSession, model.CapacityNativeWorkerAttempt, error) {
	var out model.CapacityNativeWorkerAttempt
	st, release, err := s.borrow(true)
	if err != nil {
		return nil, out, err
	}
	defer release()
	var complete bool
	err = st.tx(ctx, func(tx *sql.Tx) error {
		r, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, transition)
		if err != nil || r.State != "creating" && r.State != "warming" {
			return ErrCapacityConflict
		}
		children, _, err := st.replacementHistoryTx(ctx, tx, r)
		if err != nil {
			return err
		}
		for _, child := range children {
			if child.State == "admitted" {
				continue
			}
			if out.ID != uuid.Nil || child.State == "absent" || child.State == "draining" || child.State == "aborting" {
				return ErrCapacityNativeReturnPending
			}
			out = child
		}
		complete = out.ID == uuid.Nil && len(children) == r.Identity.ReplacementUnits
		return nil
	})
	if err != nil || complete {
		if complete && err == nil {
			err = sql.ErrNoRows
		}
		return nil, out, err
	}
	if out.ID == uuid.Nil {
		out, err = s.reserveReplacement(ctx, owner, transition)
		if err != nil {
			return nil, out, err
		}
	}
	w := st.life.workers
	w.Capacity.ExecutorID, w.Capacity.WorkflowID, w.Capacity.OriginalRunID = owner.ExecutorID, owner.WorkflowID, owner.OriginalRunID
	w, err = w.profileRight(ctx, st.life.policy, out.ID, "capacity_native_worker_attempts", out.ID)
	if err != nil || w.profileUse == nil || w.profileUse.transitionID != transition {
		return nil, out, ErrCapacityMutationAuthorization
	}
	w, err = w.authenticate(ctx, st.life.policy)
	if err != nil {
		return nil, out, err
	}
	authority := model.CapacityNativeWorkerAuthority{Generation: out.Generation, FencingToken: out.FencingToken}
	err = w.tx(ctx, st.life.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		_, err := w.current(ctx, tx, st.life.policy, p, authority, now)
		return err
	})
	if err != nil {
		return nil, out, err
	}
	return &NativeWorkerExecutionSession{workers: w, policy: st.life.policy, authority: authority}, out, nil
}

func (s *NativeWorkerExecutionSession) profileNewRight(attempt uuid.UUID) (CapacityNativeWorkerStore, error) {
	if s.workers.profileUse == nil {
		return s.workers, nil
	}
	u := s.workers.profileUse
	if u.attemptID != attempt {
		return CapacityNativeWorkerStore{}, ErrCapacityMutationAuthorization
	}
	return u.store.newWorkerRight(s.workers, s.workers.Capacity, u.transitionID, attempt)
}

func (s *NativeWorkerExecutionSession) profileDispatchRight(ctx context.Context, attempt uuid.UUID, operation string, target uuid.UUID) (CapacityNativeWorkerStore, error) {
	if s.workers.profileUse == nil {
		return s.workers, nil
	}
	kind := ""
	switch operation {
	case "provider_create":
		kind = "capacity_native_worker_attempts"
	case "registry_phase":
		kind = "capacity_native_worker_phase_permits"
	case "network_install":
		kind = "capacity_native_worker_network_permits"
	default:
		return CapacityNativeWorkerStore{}, ErrCapacityDisabled
	}
	return s.workers.profileRight(ctx, s.policy, attempt, kind, target)
}
