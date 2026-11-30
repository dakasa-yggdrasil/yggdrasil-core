package repository

import (
	"context"
	"database/sql"
)

// Same four-string dispatch key, before manifest locks. Original receive and
// independent observation use custodyTx and stay available while sealed.
func guardNativeProfilePolicyPublicationTx(ctx context.Context, tx *sql.Tx, scope [4]string) error {
	var installed bool
	if err := tx.QueryRowContext(ctx, "SELECT to_regclass('public.capacity_native_worker_profile_transitions') IS NOT NULL").Scan(&installed); err != nil {
		return err
	}
	if !installed {
		return nil
	} // Such a schema cannot contain a126 grant.
	var held bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM public.capacity_native_worker_profile_transitions p JOIN public.manifests m ON m.id=p.policy_id
 WHERE m.kind='capacity_policy' AND m.namespace=$1 AND m.spec->>'environment'=$2
  AND m.spec->>'domain'=$3 AND m.spec->>'dimension'=$4
  AND (p.state NOT IN('observed','cancelled') OR EXISTS(
   SELECT 1 FROM public.capacity_native_worker_profile_permits c
   WHERE c.transition_id=p.id AND c.state NOT IN('observed','no_effect'))))`, scope[0], scope[1], scope[2], scope[3]).Scan(&held)
	if err != nil {
		return err
	}
	if held {
		return ErrCapacityPolicyPublicationConflict
	}
	return nil
}
