package repository

import (
	"context"
	"database/sql"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/google/uuid"
)

// A fresh independent read plus the locked never-dispatched/never-redeemed
// row permits an explicit unsent disposition. Expiry by itself proves nothing.
// This creates no right and requires no new authority from an expired holder.
func (s *CapacityNativeWorkerProfileTransitionStore) cancelUnexposedCAS(ctx context.Context, id uuid.UUID) error {
	st, release, err := s.borrow(false)
	if err != nil {
		return err
	}
	defer release()
	pool, err := st.observe(ctx)
	if err != nil {
		return err
	}
	return st.custodyTx(ctx, func(tx *sql.Tx) error {
		var parentID uuid.UUID
		if err := tx.QueryRowContext(ctx, `SELECT transition_id FROM public.capacity_native_worker_profile_permits
 WHERE id=$1 AND policy_id=$2 AND namespace=$3`, id, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&parentID); err != nil {
			return err
		}
		if _, err = nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, parentID); err != nil {
			return err
		}
		r, err := nativeProfilePermitLoadTx(ctx, tx, st.life.policy, id)
		if err != nil || r.State != "issued" || r.DispatchStartedAt != nil || r.RedeemedAt != nil || r.SettlementTokenSHA256 != "" || r.Original != nil || r.Observed != nil {
			return ErrCapacityNativeReturnPending
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		view, err := capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now)
		if err != nil || view.CurrentProfile != r.Context.FromProfile || view.RegistrySHA256 != r.Context.RegistrySHA256 ||
			pool.OwnerResourceVersion != r.Context.RegistryResourceVersion || len(view.Absent) != 0 || len(view.Unregistered) != 0 {
			return ErrCapacityConflict
		}
		observation := nativeProfileIndependentObservation{Schema: "native_worker_profile_independent_observation_v1", ContextSHA256: nativeMemberDigest(r.Context), Pool: pool, State: "no_effect"}
		raw, err := nativeMemberRecordBytes(observation)
		if err != nil {
			return err
		}
		defer clear(raw)
		r.Observed, _, err = st.crypt(id, nativeMemberDigest(r.Context), "independent-observation", nil, raw)
		if err != nil {
			return err
		}
		r.State, r.Revision = "no_effect", r.Revision+1
		if err = nativeProfilePermitWriteTx(ctx, tx, st.life.policy, r, false, now); err != nil {
			return err
		}
		return st.eventTx(ctx, tx, parentID, id, "cas_explicit_never_exposed_disposition", observation)
	})
}
