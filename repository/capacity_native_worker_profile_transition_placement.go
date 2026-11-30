package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// A replacement remains eligible for ordinary stock-scheduler placement during
// overlap. This adds only the real active126 lease cap; it neither turns a
// placement into admitted retirement nor supplies a target or SDK authority.
// The caller owns the common mutation-scope lock before taking these rows.
func (st *nativeMemberStoreState) profilePlacementCapTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, end time.Time) (time.Time, error) {
	if st.profileTransitions == nil {
		return end, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM public.capacity_native_worker_profile_transitions
 WHERE state NOT IN('observed','cancelled') AND (identity->>'pool_uid'=$1 OR identity#>>'{registry,uid}'=$2) ORDER BY id LIMIT 2`, a.PoolUID, a.Registry.UID)
	if err != nil {
		return time.Time{}, err
	}
	var id uuid.UUID
	count := 0
	for rows.Next() {
		count++
		if count > 1 || rows.Scan(&id) != nil {
			_ = rows.Close()
			return time.Time{}, errNativeMember
		}
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil || closeErr != nil {
		return time.Time{}, errNativeMember
	}
	if count == 0 {
		return end, nil // No active transition: preserve the legacy deadline.
	}
	profile, release, err := st.profileTransitions.borrow(true)
	if err != nil {
		return time.Time{}, err
	}
	defer release()
	o, err := profile.ownerTx(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	r, err := nativeProfileTransitionLoadTx(ctx, tx, st.policy, id)
	if err != nil || r.Identity.SourceCommit != a.SourceCommit || r.Identity.PolicyID != a.PolicyID ||
		r.Identity.PolicyChecksum != a.PolicyChecksum || r.Identity.PoolUID != a.PoolUID || r.Identity.Registry != a.Registry ||
		r.Identity.Epoch != a.PoolEpoch || r.Identity.ToProfile != a.Profile {
		return time.Time{}, errNativeMember
	}
	var mapped bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children
 WHERE transition_id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4 AND kind='replacement')`,
		id, a.ID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&mapped); err != nil || !mapped {
		return time.Time{}, errNativeMember
	}
	job, err := profile.currentClaimTx(ctx, tx, r, o)
	if err != nil {
		return time.Time{}, err
	}
	now, err := nativeProfileClockTx(ctx, tx)
	if err != nil || !nativeProfileClaimAt(r, o, job, now) {
		return time.Time{}, ErrCapacityLease
	}
	end = nativeMemberMin(end.UTC(), r.ControllerClaim.LeaseExpiresAt, o.ExpiresAt.UTC(), job.LeaseExpiresAt.UTC())
	if deadline, ok := ctx.Deadline(); ok {
		end = nativeMemberMin(end, deadline.UTC())
	}
	if !end.After(now) {
		return time.Time{}, ErrCapacityLease
	}
	return end, nil
}
