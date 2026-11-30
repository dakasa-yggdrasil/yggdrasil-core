package repository

import (
	"context"
	"database/sql"
)

// The caller already owns the exact four-string dispatch advisory key. All
// workload Issue/Redeem paths take that key BEFORE any catalog/owner row lock.
// Receiving originals stays available and never takes cross-family row locks.
func guardWorkloadPolicyPublicationTx(ctx context.Context, tx *sql.Tx, scope [4]string) error {
	var installed bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('public.capacity_native_worker_workload_permits') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	if !installed {
		// Earlier schema/legacy fixtures cannot contain a125 send: its grant
		// requires a persisted125 row. This is not a current-owner zero fact.
		return nil
	}
	var exposed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM public.capacity_native_worker_workload_permits w
		JOIN public.manifests m ON m.id=w.policy_id
		WHERE m.kind='capacity_policy' AND m.namespace=$1
		  AND m.spec->>'environment'=$2 AND m.spec->>'domain'=$3 AND m.spec->>'dimension'=$4
		  AND w.state NOT IN ('no_effect','observed'))`, scope[0], scope[1], scope[2], scope[3]).Scan(&exposed)
	if err != nil {
		return err
	}
	if exposed {
		return ErrCapacityPolicyPublicationConflict
	}
	return nil
}
