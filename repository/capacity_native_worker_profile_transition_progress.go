package repository

import (
	"context"
	"database/sql"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Every state change is based on newly read current inputs. The state name is
// bookkeeping, never a replacement for actual admitted births/resource vectors.
func (s *CapacityNativeWorkerProfileTransitionStore) advanceReplacementGroup(ctx context.Context, id uuid.UUID) error {
	st, release, err := s.borrow(true)
	if err != nil {
		return err
	}
	defer release()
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
		if err != nil {
			return err
		}
		job, err := st.currentClaimTx(ctx, tx, r, o)
		if err != nil {
			return err
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, a, pool, "growth", now)
		if err != nil {
			return err
		}
		switch r.State {
		case "preparing":
			if len(r.Identity.OriginalCohort) == 0 || pool.CurrentProfile != r.Identity.FromProfile {
				return ErrCapacityConflict // Empty first needs its actual observed CAS.
			}
			r.State = "creating"
		case "creating", "warming":
			children, _, err := st.replacementHistoryTx(ctx, tx, r)
			if err != nil || len(children) != r.Identity.ReplacementUnits {
				return ErrCapacityNativeReturnPending
			}
			for _, child := range children {
				if child.State != "admitted" {
					return ErrCapacityNativeReturnPending
				}
			}
			for _, node := range pool.Nodes {
				if node.Profile == r.Identity.ToProfile && (!node.Ready || !node.SchedulingAdmitted || node.Deleting || node.Unschedulable) {
					return ErrCapacityConflict
				}
			}
			if len(r.Identity.OriginalCohort) == 0 {
				if len(pool.Nodes) != r.Identity.ReplacementUnits || pool.CurrentProfile != r.Identity.ToProfile {
					return ErrCapacityConflict
				}
				r.State = "promoting"
			} else {
				if !nativeProfileReplacementUsefulFloor(r.Identity, pool.Nodes) {
					return ErrCapacityConflict
				}
				r.State = "retiring"
			}
		default:
			return ErrCapacityConflict
		}
		if err = st.noOtherRightsTx(ctx, tx, r.Identity.ID); err != nil {
			return err
		}
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || !inputs.ValidUntil.After(now) ||
			capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, a.Evidence, now) != nil {
			return ErrCapacityLease
		}
		if _, err = capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now); err != nil {
			return err
		}
		if err = st.retainInputsTx(ctx, tx, &r, inputs, now); err != nil {
			return err
		}
		return st.eventTx(ctx, tx, id, uuid.Nil, "replacement_group_"+r.State, inputs)
	})
}

func (st *nativeProfileStoreState) activeTransition(ctx context.Context) (nativeProfileTransitionRecord, error) {
	var r nativeProfileTransitionRecord
	var id uuid.UUID
	err := st.life.db.QueryRowContext(ctx, `SELECT id FROM public.capacity_native_worker_profile_transitions
 WHERE policy_id=$1 AND namespace=$2 AND state NOT IN('observed','cancelled')`, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&id)
	if err != nil {
		return r, err
	}
	err = st.custodyTx(ctx, func(tx *sql.Tx) error {
		var err error
		r, err = nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, id)
		return err
	})
	return r, err
}

// This selects only the already installed protected store's own durable
// bookkeeping. It is not a selector for a transition, policy or SDK target.
func (s *CapacityNativeWorkerProfileTransitionStore) HasPendingTransition(ctx context.Context) (bool, error) {
	st, release, err := s.borrow(false)
	if err != nil {
		return false, err
	}
	defer release()
	_, err = st.activeTransition(ctx)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// No caller supplies capacity, an old cohort or an arbitrary target profile.
// This helper also owns the rows needed by the controller's restored CAS step.
func (st *nativeProfileStoreState) currentCAS(ctx context.Context, transition uuid.UUID, phase string) (model.CapacityNativeWorkerProfileTransitionContext, string, error) {
	var raw []byte
	err := st.life.db.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END
 FROM public.capacity_native_worker_profile_permits WHERE transition_id=$1 AND policy_id=$2 AND namespace=$3
 AND context->>'phase'=$4 AND state<>'no_effect' ORDER BY created_at,id LIMIT 1`, transition, st.life.policy.ID, st.life.policy.Metadata.Namespace, phase).Scan(&raw)
	var r nativeProfilePermitRecord
	if err != nil {
		return r.Context, "", err
	}
	if nativeMemberDecode(raw, &r) != nil || r.Context.TransitionID != transition.String() || r.Context.Phase != phase {
		return r.Context, "", ErrCapacityConflict
	}
	return r.Context, r.State, nil
}
