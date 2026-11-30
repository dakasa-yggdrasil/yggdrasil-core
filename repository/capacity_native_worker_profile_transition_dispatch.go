package repository

import (
	"context"
	"database/sql"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// One durable call slot, before the one synchronous RPC. Error/uncertain commit
// returns no permission to call; an existing slot always means read/receive.
func (s *CapacityNativeWorkerProfileTransitionStore) dispatchCAS(ctx context.Context, id uuid.UUID) (bool, error) {
	st, release, err := s.borrow(true)
	if err != nil {
		return false, err
	}
	defer release()
	won := false
	err = st.tx(ctx, func(tx *sql.Tx) error {
		o, err := st.ownerTx(ctx, tx)
		if err != nil {
			return err
		}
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
		p, err := nativeProfilePermitLoadTx(ctx, tx, st.life.policy, id)
		if err != nil {
			return err
		}
		if p.DispatchStartedAt != nil || p.State != "issued" {
			return nil
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || !nativeProfileCapturedClaimMatches(p.Context.Parent.ControllerClaim, r.ControllerClaim) ||
			capacity.NativeWorkerProfileTransitionContextValid(st.life.spec, p.Context, now) != nil {
			return ErrCapacityLease
		}
		p.DispatchStartedAt = &now
		p.Revision++
		if err = nativeProfilePermitWriteTx(ctx, tx, st.life.policy, p, false, now); err != nil {
			return err
		}
		if err = st.eventTx(ctx, tx, parentID, id, "profile_cas_dispatch_started", p); err != nil {
			return err
		}
		won = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return won, nil
}

func (s *CapacityNativeWorkerProfileTransitionStore) callCAS(ctx context.Context, c model.CapacityNativeWorkerProfileTransitionContext) error {
	id, err := nativeMemberUUID(c.PermitID)
	if err != nil {
		return err
	}
	st, release, err := s.borrow(true)
	if err != nil {
		return err
	}
	defer release()
	caller := NativeWorkerProfileTransitionCaller{Role: model.CapacityNativeWorkerProfileTransitionWriterClass, Binding: st.life.spec.NativeWorkerLifecycleBinding.ProfileTransition.Writer}
	retained, err := s.Read(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: st.life.writer.BindingName, PermitID: id.String()}, caller)
	if err != nil || retained.Context != c {
		return ErrCapacityMutationAuthorization
	}
	won, err := s.dispatchCAS(ctx, id)
	if err != nil {
		return err
	}
	if !won {
		return ErrCapacityNativeReturnPending
	}
	child, cancel := context.WithDeadline(ctx, c.NotAfter)
	defer cancel()
	// Return/ACK failure never resets dispatch, creates another permit, or
	// authorizes a retry. The fixed SDK Receive route retains the original.
	_ = st.life.ports.Mutate(child, st.life.writer, model.CapacityNativeWorkerProfileTransitionSelectors{
		BindingName: st.life.writer.BindingName, PermitID: id.String(), PermitOrigin: model.CapacityNativeWorkerProfileTransitionOrigin})
	return ErrCapacityNativeReturnPending
}
