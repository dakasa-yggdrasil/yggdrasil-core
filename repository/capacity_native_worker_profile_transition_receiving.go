package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// Terminal effects and joined transport custody are separate. In particular,
// an observed phase can precede its sender's original, and no TTL disposes of
// either. This query covers every retained policy/epoch naming this pool; it
// neither grants a send nor classifies a missing body as no-effect.
const nativeProfileUnjoinedCustodySQL = `WITH a AS (
 SELECT id,state FROM public.capacity_native_worker_attempts
 WHERE attempt->>'pool_uid'=$1 OR attempt#>>'{registry,uid}'=$2
), unjoined AS (
 SELECT 1 FROM a LEFT JOIN public.capacity_native_worker_original_returns r ON r.attempt_id=a.id
 WHERE a.state NOT IN('reserved','absent') AND
  (r.attempt_id IS NULL OR NOT r.capture_complete OR r.error_class<>'' OR octet_length(r.wire)=0)
 UNION ALL SELECT 1 FROM public.capacity_native_worker_phase_permits p JOIN a ON a.id=p.attempt_id
 WHERE COALESCE(p.record->>'settlement_token_sha256','')<>'' AND
  (jsonb_typeof(p.record->'original') IS DISTINCT FROM 'object' OR
   p.record#>'{original,transport_completed}' IS DISTINCT FROM 'true'::jsonb OR
   COALESCE(p.record#>>'{original,original_return}','')='')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_abort_permits p JOIN a ON a.id=p.attempt_id
 WHERE COALESCE(p.record->>'token_sha256','')<>'' AND
  (jsonb_typeof(p.record->'original') IS DISTINCT FROM 'object' OR
   p.record#>'{original,capture_complete}' IS DISTINCT FROM 'true'::jsonb OR
   COALESCE(p.record#>>'{original,error_class}','')<>'' OR
   COALESCE(p.record#>>'{original,original_return}','')='')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_network_permits p JOIN a ON a.id=p.attempt_id
 WHERE (p.record ? 'original' OR p.state<>'issued') AND
  (p.record->'original_caller_closed' IS DISTINCT FROM 'true'::jsonb OR
   jsonb_typeof(p.record->'original') IS DISTINCT FROM 'object' OR
   p.record#>'{original,capture_complete}' IS DISTINCT FROM 'true'::jsonb OR
   COALESCE(p.record#>>'{original,error_class}','')<>'')
 UNION ALL SELECT 1 FROM public.capacity_native_worker_member_permits p JOIN a ON a.id=p.attempt_id
 WHERE (p.record ? 'dispatch_started_at' OR COALESCE(p.record->>'settlement_token_sha256','')<>'')
  AND NOT(p.state='no_effect' AND COALESCE(p.record->>'settlement_token_sha256','')='')
  AND jsonb_typeof(p.record->'original') IS DISTINCT FROM 'object'
) SELECT count(*) FROM unjoined`

func (st *nativeProfileStoreState) custodyJoinedTx(ctx context.Context, tx *sql.Tx) error {
	b := st.life.spec.NativeWorkerPoolBinding
	var count int64
	if err := tx.QueryRowContext(ctx, nativeProfileUnjoinedCustodySQL, b.PoolUID, b.RegistryRef.UID).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrCapacityNativeReturnPending
	}
	return nil
}

// Member owns the separate AEAD originals. An open owner must run its existing
// typed parsers. A closed owner already passed exactly that join before wiping
// its own key; the surrounding Native runtime closes Member before Profile.
func (st *nativeProfileStoreState) memberCustodyJoined(ctx context.Context) error {
	s := st.life.workers.Members
	if s == nil {
		var children int64
		if err := st.life.db.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_profile_children
 WHERE policy_id=$1 AND namespace=$2 AND kind='retirement'`, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&children); err != nil || children != 0 {
			return ErrCapacityNativeReturnPending
		}
		return nil
	}
	if s.state == nil {
		return ErrCapacityNativeReturnPending
	}
	s.state.mu.RLock()
	defer s.state.mu.RUnlock()
	if s.state.closed {
		if !s.state.receivingJoined.Load() {
			return ErrCapacityNativeReturnPending
		}
		return nil
	}
	now := time.Now().UTC()
	for _, join := range []func() error{
		func() error { return s.state.memberOriginalJoins(ctx, now) },
		func() error { return s.state.readOriginalJoins(ctx, now) },
		func() error { return s.state.providerOriginalJoins(ctx) },
		func() error { return s.state.networkOriginalJoins(ctx, now) },
	} {
		if err := join(); err != nil {
			return ErrCapacityNativeReturnPending
		}
	}
	return nil
}

func (st *nativeProfileStoreState) allFamiliesJoined(ctx context.Context) error {
	if err := st.memberCustodyJoined(ctx); err != nil {
		return err
	}
	return st.custodyTx(ctx, func(tx *sql.Tx) error {
		// uuid.Nil deliberately excludes no parent: every CAS and every family
		// must be settled before this owner releases its shared private key.
		if err := st.noOtherRightsTx(ctx, tx, uuid.Nil); err != nil {
			return err
		}
		if err := st.custodyJoinedTx(ctx, tx); err != nil {
			return err
		}
		var creating int64
		err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id
 WHERE c.policy_id=$1 AND c.namespace=$2 AND a.state NOT IN('admitted','absent')`, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&creating)
		if err != nil || creating != 0 {
			return ErrCapacityNativeReturnPending
		}
		return nil
	})
}
