package repository

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
)

// All retained epochs and policy versions which name this real pool/registry
// participate. There is deliberately no lease, expiry, Source or age filter.
// Read seeds/plans do not grant a mutation; every introduced child right and
// unclosed readiness run is checked separately. Full records remain in DB.
const nativeProfileUnsafeRightsSQL = `WITH attempts AS (
 SELECT id,state FROM public.capacity_native_worker_attempts
 WHERE attempt->>'pool_uid'=$1 OR attempt#>>'{registry,uid}'=$2
), unsafe AS (
 SELECT 1 FROM public.capacity_native_worker_phase_permits x JOIN attempts a ON a.id=x.attempt_id
  WHERE x.state NOT IN('observed','no_effect')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_abort_permits x JOIN attempts a ON a.id=x.attempt_id
  WHERE x.state NOT IN('observed','no_effect')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_network_permits x JOIN attempts a ON a.id=x.attempt_id
  WHERE x.state NOT IN('observed','no_effect')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_member_permits x JOIN attempts a ON a.id=x.attempt_id
  WHERE x.state NOT IN('preparing','observed','no_effect','member_absent')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_readiness_runs x JOIN attempts a ON a.id=x.attempt_id
  WHERE x.record->'closed' IS DISTINCT FROM 'true'::jsonb
 UNION ALL SELECT 1 FROM public.capacity_native_worker_workload_permits
  WHERE (context->>'pool_uid'=$1 OR context#>>'{registry,uid}'=$2)
   AND state NOT IN('observed','no_effect')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_profile_permits
  WHERE (context->>'pool_uid'=$1 OR context#>>'{registry,uid}'=$2) AND transition_id<>$3
   AND state NOT IN('observed','no_effect')
) SELECT count(*) FROM unsafe`

func (st *nativeProfileStoreState) noOtherRightsTx(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	b := st.life.spec.NativeWorkerPoolBinding
	var count int64
	if err := tx.QueryRowContext(ctx, nativeProfileUnsafeRightsSQL, b.PoolUID, b.RegistryRef.UID, id).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrCapacityNativeReturnPending
	}
	return nil
}

// Empty is derived from both the current independent ALL-Node/registry view
// and ALL retained possible physical effects. Neither an expired reservation
// nor a record from another Source/policy can disappear from this check.
func (st *nativeProfileStoreState) emptyHistoryTx(ctx context.Context, tx *sql.Tx, id uuid.UUID) error {
	if err := st.noOtherRightsTx(ctx, tx, id); err != nil {
		return err
	}
	b := st.life.spec.NativeWorkerPoolBinding
	var unsafe int64
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_attempts
 WHERE (attempt->>'pool_uid'=$1 OR attempt#>>'{registry,uid}'=$2) AND state<>'absent'`, b.PoolUID, b.RegistryRef.UID).Scan(&unsafe)
	if err != nil {
		return err
	}
	if unsafe != 0 {
		return ErrCapacityConflict
	}
	return nil
}
