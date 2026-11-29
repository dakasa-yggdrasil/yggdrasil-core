package repository

import (
	"context"
	"database/sql"
)

// One realm/Pod arbiter covers both VM-backed Member122 and workerless125.
// Callers already hold their own policy/catalog/owner/row locks; neither query
// takes a row lock in the other family. Taking cross-family FOR UPDATE here
// would invert their existing row/advisory lock order.
func nativeWorkloadEvictionPodLockTx(ctx context.Context, tx *sql.Tx, realmUID, podUID string) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !nativeMemberRevisionUUID(realmUID) || !nativeMemberRevisionUUID(podUID) {
		return ErrCapacityConflict
	}
	key := "native-workload-eviction-realm-pod-v1/" + realmUID + "/" + podUID
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
		return err
	}
	return nil
}

// Existing Member Bind/Evict callers use this before their final DB clock.
// No timeout or expired Context releases an issued/redeemed/UNKNOWN right.
func nativeWorkloadEvictionBindFreeTx(ctx context.Context, tx *sql.Tx, realmUID, podUID string) error {
	if err := nativeWorkloadEvictionPodLockTx(ctx, tx, realmUID, podUID); err != nil {
		return err
	}
	var occupied bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM public.capacity_native_worker_workload_permits
		WHERE realm_uid=$1::uuid AND pod_uid=$2::uuid
		  AND state NOT IN ('no_effect','observed'))`, realmUID, podUID).Scan(&occupied)
	if err != nil {
		return err
	}
	if occupied {
		return ErrCapacityConflict
	}
	return nil
}

// New workerless Issue/Redeem uses this reciprocal check, while holding the
// same advisory key. Preparing Member seeds are data only; every possible send,
// including UNKNOWN and expired issued rows, stays fenced until normal closure.
func nativeWorkloadEvictionMemberFreeTx(ctx context.Context, tx *sql.Tx, realmUID, podUID string) error {
	if err := nativeWorkloadEvictionPodLockTx(ctx, tx, realmUID, podUID); err != nil {
		return err
	}
	var occupied bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM public.capacity_native_worker_member_permits
		WHERE context->>'realm_uid'=$1 AND subject_uid=$2::uuid
		  AND action IN ('bind_pod','evict_pod')
		  AND state NOT IN ('preparing','no_effect','observed','member_absent'))`, realmUID, podUID).Scan(&occupied)
	if err != nil {
		return err
	}
	if occupied {
		return ErrCapacityConflict
	}
	return nil
}
