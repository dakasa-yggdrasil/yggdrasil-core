package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"unicode/utf8"
)

// PostgreSQL classifies every retained 122 row while the existing policy fence
// is held. No encrypted record or sealed eight-MiB cut is copied to stdout.
// CURRENT means managed by the exact current Source/policy/pool/roles; it is
// never a grant, an absence fact, or a claim that UNKNOWN has settled.
type nativeMemberInstallationHistoryCounts struct {
	TotalRows            int64 `json:"total_rows"`
	CurrentRows          int64 `json:"current_rows"`
	HistoricalRows       int64 `json:"historical_rows"`
	UnsafeCurrentRows    int64 `json:"unsafe_current_rows"`
	UnsafeHistoricalRows int64 `json:"unsafe_historical_rows"`
	MalformedRows        int64 `json:"malformed_rows"`
}

type nativeMemberInstallationMemberHistory struct {
	Schema  string                                `json:"schema"`
	Plans   nativeMemberInstallationHistoryCounts `json:"plans"`
	Permits nativeMemberInstallationHistoryCounts `json:"permits"`
	Reads   nativeMemberInstallationHistoryCounts `json:"reads"`
	Events  nativeMemberInstallationHistoryCounts `json:"events"`
}

// The only parameter is the already locked policy UUID. All clocks/expiry
// fields are deliberately absent from classification. A retained old right
// does not disappear when its lease or parent command expires.
const nativeMemberInstallationMemberHistorySQL = `WITH policy AS (
 SELECT id,namespace,checksum,spec FROM public.manifests WHERE id=$1 AND kind='capacity_policy'
), attempts AS (
 SELECT a.*,m.spec,m.checksum,
  COALESCE(a.policy_id=m.id AND a.namespace=m.namespace
   AND a.attempt->>'id'=a.id::text AND a.attempt->>'policy_id'=a.policy_id::text
   AND a.attempt->>'namespace'=a.namespace AND a.attempt->>'environment'=a.environment
   AND a.attempt->>'domain'=a.domain AND a.attempt->>'dimension'=a.dimension
   AND a.attempt->'generation'=to_jsonb(a.generation) AND a.attempt->'fencing_token'=to_jsonb(a.fencing_token)
   AND a.attempt->>'state'=a.state AND a.attempt->'revision'=to_jsonb(a.revision)
   AND a.attempt->>'source_commit'=m.spec#>>'{native_worker_lifecycle_binding,source_commit}'
   AND a.attempt->>'policy_checksum'=m.checksum
   AND a.attempt->>'pool_uid'=m.spec#>>'{native_worker_pool_binding,pool_uid}'
   AND a.attempt->'pool_epoch'=m.spec#>'{native_worker_pool_binding,expected_pool_epoch}'
   AND a.attempt->'registry'=m.spec#>'{native_worker_pool_binding,registry_ref}'
   AND EXISTS(SELECT 1 FROM jsonb_array_elements(m.spec#>'{native_worker_lifecycle_binding,profiles}') q
    WHERE q->>'profile'=a.attempt->>'profile'
     AND (q- 'excluded_ipv4')=((a.attempt->'execution') - 'excluded_ipv4')
     AND COALESCE(q->'excluded_ipv4','null'::jsonb)=COALESCE(a.attempt#>'{execution,excluded_ipv4}','null'::jsonb)),false) AS managed
 FROM public.capacity_native_worker_attempts a CROSS JOIN policy m WHERE a.policy_id=$1
), plan_base AS (
 SELECT x.*,a.attempt,a.spec,a.checksum,a.managed,
  COALESCE(a.id IS NOT NULL AND x.policy_id=a.policy_id AND x.namespace=a.namespace
   AND x.identity->>'schema'='native_worker_member_plan_v1'
   AND x.identity->>'plan_id'=x.id::text AND x.identity->>'attempt_id'=x.attempt_id::text
   AND x.identity->>'policy_id'=x.policy_id::text AND x.identity->>'namespace'=x.namespace
   AND x.identity->>'kind'=x.kind AND x.identity->>'mode'=x.mode
   AND x.identity->>'subject_uid'=x.subject_uid::text
   AND x.identity->'generation'=to_jsonb(a.generation) AND x.identity->'fence'=to_jsonb(a.fencing_token)
   AND x.record->'identity'=x.identity AND x.record->>'state'=x.state
   AND x.record->'revision'=to_jsonb(x.revision),false) AS valid
 FROM public.capacity_native_worker_member_plans x LEFT JOIN attempts a ON a.id=x.attempt_id
 WHERE x.policy_id=$1 OR a.policy_id=$1
), plans AS (
 SELECT x.*,COALESCE(valid AND managed
  AND identity->>'source_commit'=spec#>>'{native_worker_lifecycle_binding,source_commit}'
  AND identity->>'policy_checksum'=checksum
  AND identity->>'realm_uid'=spec#>>'{native_worker_pool_binding,realm_uid}'
  AND identity->>'pool_uid'=spec#>>'{native_worker_pool_binding,pool_uid}'
  AND identity->'epoch'=spec#>'{native_worker_pool_binding,expected_pool_epoch}',false) AS managed_current,
  state IN ('settled','cancelled') AS settled
 FROM plan_base x
), permit_base AS (
 SELECT x.*,p.spec,p.checksum,p.kind AS plan_kind,p.managed_current AS parent_current,
  COALESCE(p.valid AND x.plan_id=p.id AND x.attempt_id=p.attempt_id AND x.policy_id=p.policy_id AND x.namespace=p.namespace
   AND x.context->>'schema'='native_worker_member_context_v1'
   AND x.context->>'permit_id'=x.id::text AND x.context->>'plan_id'=x.plan_id::text
   AND x.context->>'attempt_id'=x.attempt_id::text AND x.context->>'policy_id'=x.policy_id::text
   AND x.context->>'action'=x.action AND x.context#>>'{actor,capability}'=x.capability
   AND x.context->>'mode'=p.mode
   AND x.context->'intent_generation'=p.identity->'generation' AND x.context->'fencing_token'=p.identity->'fence'
   AND x.record->'context'=x.context AND x.record->>'state'=x.state
   AND x.record->'revision'=to_jsonb(x.revision),false) AS valid,
  CASE WHEN x.action='cordon' AND p.kind='retirement' THEN 'ensure_native_worker_pool_member'
   WHEN x.action='bind_pod' AND p.kind='placement' THEN 'ensure_native_worker_pod_placement'
   WHEN x.action='evict_pod' AND p.kind='placement' THEN 'destroy_native_worker_pod_placement'
   WHEN x.action IN ('evict_pod','delete_node','retire_registry') AND p.kind='retirement' THEN 'destroy_native_worker_pool_member'
   ELSE '' END AS expected_capability
 FROM public.capacity_native_worker_member_permits x LEFT JOIN plans p ON p.id=x.plan_id
 WHERE x.policy_id=$1 OR p.policy_id=$1 OR x.attempt_id IN (SELECT id FROM attempts)
), permits AS (
 SELECT x.*,COALESCE(valid AND parent_current AND expected_capability<>'' AND capability=expected_capability
  AND context->>'core_source_commit'=spec#>>'{native_worker_lifecycle_binding,source_commit}'
  AND context->>'policy_checksum'=checksum
  AND context->>'realm_uid'=spec#>>'{native_worker_pool_binding,realm_uid}'
  AND context->>'pool_uid'=spec#>>'{native_worker_pool_binding,pool_uid}'
  AND context->>'owner'=spec#>>'{native_worker_pool_binding,owner}'
  AND context->'epoch'=spec#>'{native_worker_pool_binding,expected_pool_epoch}'
  AND context->'registry'=spec#>'{native_worker_pool_binding,registry_ref}'
  AND context->'actor'=jsonb_build_object('adapter',spec#>'{native_worker_lifecycle_binding,members,writer,adapter}',
   'binding_name',spec#>'{native_worker_lifecycle_binding,members,writer,name}',
   'source_commit',spec#>'{native_worker_lifecycle_binding,members,writer,source_commit}',
   'scope_sha256',spec#>'{native_worker_lifecycle_binding,members,writer,scope_sha256}','capability',expected_capability)
  AND context->'observer'=jsonb_build_object('adapter',spec#>'{native_worker_lifecycle_binding,members,reader,adapter}',
   'binding_name',spec#>'{native_worker_lifecycle_binding,members,reader,name}',
   'source_commit',spec#>'{native_worker_lifecycle_binding,members,reader,source_commit}',
   'scope_sha256',spec#>'{native_worker_lifecycle_binding,members,reader,scope_sha256}',
   'capability',CASE WHEN action='bind_pod' THEN 'observe_native_worker_pod_placement' ELSE 'observe_native_worker_pool_member' END),false) AS managed_current,
  state IN ('no_effect','observed','member_absent') OR
   (state='preparing' AND COALESCE(record->>'settlement_token_sha256','')='' AND NOT record ? 'original' AND NOT record ? 'dispatch_started_at') AS settled
 FROM permit_base x
), reads AS (
 SELECT x.*,p.managed_current,
  COALESCE(p.valid AND x.permit_id=p.id AND x.policy_id=p.policy_id AND x.namespace=p.namespace
   AND x.subject_node_uid::text=p.context#>>'{node,uid}'
   AND x.source_commit=p.context#>>'{observer,source_commit}' AND x.scope_sha256=p.context#>>'{observer,scope_sha256}'
   AND x.record->>'read_id'=x.id::text AND x.record->>'permit_id'=x.permit_id::text
   AND x.record->>'context_sha256'=x.context_sha256 AND x.record->>'subject_node_uid'=x.subject_node_uid::text
   AND x.record->>'sdk_source_commit'=x.source_commit AND x.record->>'scope_sha256'=x.scope_sha256
   AND x.record->>'kind'=x.endpoint_kind,false) AS valid,
  true AS settled
 FROM public.capacity_native_worker_member_reads x LEFT JOIN permits p ON p.id=x.permit_id
 WHERE x.policy_id=$1 OR p.policy_id=$1
), events AS (
 SELECT x.*,COALESCE(p.valid AND x.policy_id=p.policy_id AND x.namespace=p.namespace
   AND (x.permit_id IS NULL OR (q.valid AND q.plan_id=x.plan_id AND q.policy_id=x.policy_id AND q.namespace=x.namespace))
   AND (x.read_id IS NULL OR (r.valid AND (x.permit_id IS NULL OR r.permit_id=x.permit_id) AND r.policy_id=x.policy_id AND r.namespace=x.namespace
    AND EXISTS(SELECT 1 FROM permits rp WHERE rp.id=r.permit_id AND rp.plan_id=x.plan_id))),false) AS valid,
  COALESCE(p.managed_current AND (x.permit_id IS NULL OR q.managed_current) AND (x.read_id IS NULL OR r.managed_current),false) AS managed_current,
  CASE WHEN x.read_id IS NOT NULL THEN true WHEN x.permit_id IS NOT NULL THEN q.settled ELSE p.settled END AS settled
 FROM public.capacity_native_worker_member_events x LEFT JOIN plans p ON p.id=x.plan_id
 LEFT JOIN permits q ON q.id=x.permit_id LEFT JOIN reads r ON r.id=x.read_id
 WHERE x.policy_id=$1 OR p.policy_id=$1 OR q.policy_id=$1 OR r.policy_id=$1
), all_rows AS (
 SELECT 'plans' AS lane,valid,managed_current,settled FROM plans
 UNION ALL SELECT 'permits',valid,managed_current,settled FROM permits
 UNION ALL SELECT 'reads',valid,managed_current,settled FROM reads
 UNION ALL SELECT 'events',valid,managed_current,settled FROM events
), lanes AS (SELECT unnest(ARRAY['plans','permits','reads','events']) AS lane), counts AS (
 SELECT l.lane,jsonb_build_object(
  'total_rows',count(a.lane),
  'current_rows',count(a.lane) FILTER(WHERE a.valid AND a.managed_current),
  'historical_rows',count(a.lane) FILTER(WHERE a.valid AND NOT a.managed_current),
  'unsafe_current_rows',count(a.lane) FILTER(WHERE a.valid AND a.managed_current AND NOT COALESCE(a.settled,false)),
  'unsafe_historical_rows',count(a.lane) FILTER(WHERE a.valid AND NOT a.managed_current AND NOT COALESCE(a.settled,false)),
  'malformed_rows',count(a.lane) FILTER(WHERE NOT a.valid)) AS value
 FROM lanes l LEFT JOIN all_rows a ON a.lane=l.lane GROUP BY l.lane
)
SELECT jsonb_build_object('schema','native_placement_core_member_history_v1',
 'plans',(SELECT value FROM counts WHERE lane='plans'),'permits',(SELECT value FROM counts WHERE lane='permits'),
 'reads',(SELECT value FROM counts WHERE lane='reads'),'events',(SELECT value FROM counts WHERE lane='events'))`

func nativeMemberInstallationHistoryValid(h nativeMemberInstallationMemberHistory) bool {
	if h.Schema != "native_placement_core_member_history_v1" {
		return false
	}
	for _, c := range []nativeMemberInstallationHistoryCounts{h.Plans, h.Permits, h.Reads, h.Events} {
		if c.TotalRows < 0 || c.CurrentRows < 0 || c.HistoricalRows < 0 || c.MalformedRows < 0 || c.UnsafeCurrentRows < 0 || c.UnsafeHistoricalRows < 0 || c.CurrentRows > c.TotalRows || c.HistoricalRows > c.TotalRows-c.CurrentRows || c.MalformedRows != c.TotalRows-c.CurrentRows-c.HistoricalRows || c.UnsafeCurrentRows > c.CurrentRows || c.UnsafeHistoricalRows > c.HistoricalRows {
			return false
		}
	}
	return true
}

// jsonb_build_object returns PostgreSQL's object order, not Go struct order.
// Keep the closed field/type/null/duplicate/count grammar without treating
// an ordinary DB jsonb result as a producer-canonical HTTP private envelope.
func nativeMemberInstallationHistoryDecode(raw []byte) (nativeMemberInstallationMemberHistory, error) {
	var h nativeMemberInstallationMemberHistory
	if len(raw) == 0 || len(raw) > 4096 || !utf8.Valid(raw) || !json.Valid(raw) || nativeMemberCustodyDecode(raw, &h) != nil || !nativeMemberInstallationHistoryValid(h) {
		return h, errNativeMember
	}
	return h, nil
}

func nativeMemberInstallationHistory(ctx context.Context, tx *sql.Tx, policyID string) (nativeMemberInstallationMemberHistory, error) {
	var raw []byte
	if e := tx.QueryRowContext(ctx, nativeMemberInstallationMemberHistorySQL, policyID).Scan(&raw); e != nil {
		return nativeMemberInstallationMemberHistory{}, nativeMemberInstallationFailure("member_history_query", e)
	}
	h, e := nativeMemberInstallationHistoryDecode(raw)
	if e != nil {
		return h, nativeMemberInstallationFailure("member_history_decode", nil)
	}
	if ctx.Err() != nil {
		return h, nativeMemberInstallationFailure("member_history_context", nil)
	}
	return h, nil
}
