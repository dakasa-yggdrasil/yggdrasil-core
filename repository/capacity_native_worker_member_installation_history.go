package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"unicode/utf8"
)

// PostgreSQL classifies every retained 122/125/126 row while the existing policy fence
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
// fields are deliberately absent from classification. Workload125 owners and
// requests are bookkeeping/read custody, not rights; every child permit/event
// is counted independently. A retained old right
// does not disappear when its lease or parent command expires.
const nativeMemberInstallationMemberHistorySQL = `WITH RECURSIVE policy AS (
 SELECT id,namespace,checksum,spec FROM public.manifests WHERE id=$1 AND kind='capacity_policy'
)` + nativeProfileInstallationHistoryScopeSQL + `, attempts AS (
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
 FROM public.capacity_native_worker_attempts a CROSS JOIN policy m
 WHERE a.id IN(SELECT id FROM history_attempt_scope) OR a.id::text IN(SELECT id FROM profile_history_attempt_refs)
), plan_base AS (
 SELECT x.*,a.attempt,a.spec,a.checksum,a.managed,
  COALESCE(a.id IS NOT NULL AND x.policy_id=a.policy_id AND x.namespace=a.namespace
   AND x.identity->>'schema'='native_worker_member_plan_v1'
   AND x.identity->>'plan_id'=x.id::text AND x.identity->>'attempt_id'=x.attempt_id::text
   AND x.identity->>'policy_id'=x.policy_id::text AND x.identity->>'namespace'=x.namespace
   AND x.identity->>'kind'=x.kind AND x.identity->>'mode'=x.mode
   AND x.identity->>'subject_uid'=x.subject_uid::text
   AND ((x.kind='retirement' AND x.mode='admitted'
     AND x.identity->>'parent_kind' IN('admitted_retirement_v1','profile_transition_v1')
     AND jsonb_typeof(x.identity->'admitted_parent')='object'
     AND x.identity#>>'{admitted_parent,schema}'='native_worker_admitted_retirement_parent_v1'
     AND x.identity#>'{admitted_parent,intent_generation}'=x.identity->'generation'
     AND x.identity#>'{admitted_parent,intent_fencing_token}'=x.identity->'fence'
     AND x.identity#>>'{admitted_parent,lease_executor_id}'=x.identity->>'executor_id'
     AND x.identity#>>'{admitted_parent,workflow_id}'=x.identity->>'workflow_id'
     AND ((x.identity->>'parent_kind'='admitted_retirement_v1' AND NOT x.identity ? 'profile_parent')
      OR (x.identity->>'parent_kind'='profile_transition_v1'
       AND jsonb_typeof(x.identity->'profile_parent')='object'
       AND (x.identity->'profile_parent')-ARRAY['schema','transition_id','original_prepare','controller_claim']='{}'::jsonb
       AND x.identity#>>'{profile_parent,schema}'='native_worker_profile_retirement_parent_v1'
       AND public.capacity_native_profile_original_shape(x.identity#>'{profile_parent,original_prepare}')
       AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(x.identity#>'{profile_parent,controller_claim}')::text AND h.valid)
       AND EXISTS(SELECT 1 FROM profile_history_claim_journal h
        WHERE h.transition_id::text=x.identity#>>'{profile_parent,transition_id}'
         AND h.claim_text=(x.identity#>'{profile_parent,controller_claim}')::text)
       AND x.identity->'admitted_parent'=((x.identity#>'{profile_parent,controller_claim}')-ARRAY['controller_generation','controller_fencing_token'])
        ||jsonb_build_object('schema','native_worker_admitted_retirement_parent_v1',
         'intent_generation',x.identity#>'{profile_parent,controller_claim,controller_generation}',
         'intent_fencing_token',x.identity#>'{profile_parent,controller_claim,controller_fencing_token}',
         'decision_sha256',x.identity#>'{profile_parent,original_prepare,decision_sha256}')
       AND EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions r
        JOIN profile_history_children c ON c.transition_id=r.id
        WHERE r.id::text=x.identity#>>'{profile_parent,transition_id}' AND c.member_plan_id=x.id
         AND c.kind='retirement' AND c.attempt_id=x.attempt_id AND c.policy_id=x.policy_id AND c.namespace=x.namespace
         AND r.policy_id=x.policy_id AND r.namespace=x.namespace
         AND r.identity->'original_prepare'=x.identity#>'{profile_parent,original_prepare}'))))
    OR ((x.kind<>'retirement' OR x.mode<>'admitted') AND NOT x.identity ? 'admitted_parent'
     AND NOT x.identity ? 'profile_parent'
     AND COALESCE(x.identity->>'parent_kind','') NOT IN('admitted_retirement_v1','profile_transition_v1')
     AND x.identity->'generation'=to_jsonb(a.generation) AND x.identity->'fence'=to_jsonb(a.fencing_token)))
   AND x.record->'identity'=x.identity AND x.record->>'state'=x.state
   AND x.record->'revision'=to_jsonb(x.revision),false) AS valid
 FROM public.capacity_native_worker_member_plans x LEFT JOIN attempts a ON a.id=x.attempt_id
 WHERE x.policy_id=$1 OR a.id IS NOT NULL OR x.id IN(SELECT member_plan_id FROM profile_history_children)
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
   AND x.context->'intent_generation'=CASE WHEN p.kind='retirement' AND p.mode='admitted' THEN p.attempt->'generation' ELSE p.identity->'generation' END
   AND x.context->'fencing_token'=CASE WHEN p.kind='retirement' AND p.mode='admitted' THEN p.attempt->'fencing_token' ELSE p.identity->'fence' END
   AND (x.action<>'provider_destroy' OR (p.kind='retirement' AND p.mode='admitted'
    AND x.record#>>'{provider_context,schema}'='native_worker_admitted_retirement_context_v1'
    AND x.record#>>'{provider_context,permit_origin}'='admitted_retirement_v1'
    AND x.record#>>'{provider_context,permit_id}'=x.id::text
    AND x.record#>>'{provider_context,plan_id}'=x.plan_id::text
    AND x.record#>>'{provider_context,attempt_id}'=x.attempt_id::text
    AND x.record#>>'{provider_context,policy_id}'=x.policy_id::text
    AND x.record#>'{provider_context,actor}'=x.context->'actor'
    AND x.record#>'{provider_context,core_source_commit}'=x.context->'core_source_commit'
    AND x.record#>'{provider_context,policy_checksum}'=x.context->'policy_checksum'
    AND x.record#>'{provider_context,realm_namespace}'=x.context->'realm_namespace'
    AND x.record#>'{provider_context,realm_uid}'=x.context->'realm_uid'
    AND x.record#>'{provider_context,pool_uid}'=x.context->'pool_uid'
    AND x.record#>'{provider_context,owner}'=x.context->'owner'
    AND x.record#>'{provider_context,epoch}'=x.context->'epoch'
    AND x.record#>'{provider_context,profile}'=x.context->'profile'
    AND x.record#>'{provider_context,birth_sha256}'=x.context->'birth_sha256'
    AND x.record#>'{provider_context,physical}'=x.context->'physical'
    AND x.record#>'{provider_context,node}'=x.context->'node'
    AND x.record#>'{provider_context,registry}'=x.context->'registry'
    AND x.record#>'{provider_context,registry_resource_version}'=x.context->'registry_resource_version'
    AND x.record#>'{provider_context,registry_sha256}'=x.context->'registry_sha256'
    AND x.record#>'{provider_context,admission_receipt_sha256}'=x.context->'admission_receipt_sha256'
    AND x.record#>'{provider_context,drain_evidence_sha256}'=x.context->'drain_evidence_sha256'
    AND x.record#>'{provider_context,not_after}'=x.context->'not_after'
    AND ((p.identity->>'parent_kind'='admitted_retirement_v1'
      AND (x.record#>'{provider_context,parent}')-'lease_expires_at'=(p.identity->'admitted_parent')-'lease_expires_at')
     OR (p.identity->>'parent_kind'='profile_transition_v1'
      AND x.record#>'{provider_context,parent}'=((x.record->'profile_claim')-ARRAY['controller_generation','controller_fencing_token'])
       ||jsonb_build_object('schema','native_worker_admitted_retirement_parent_v1',
        'intent_generation',x.record#>'{profile_claim,controller_generation}',
        'intent_fencing_token',x.record#>'{profile_claim,controller_fencing_token}',
        'decision_sha256',p.identity#>'{profile_parent,original_prepare,decision_sha256}')))
    AND jsonb_typeof(x.record->'retirement_evidence')='object'
    AND x.record#>'{retirement_evidence,original_decision_sha256}'=x.record#>'{provider_context,parent,decision_sha256}'))
   AND ((p.identity->>'parent_kind'='profile_transition_v1'
     AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(x.record->'profile_claim')::text AND h.valid)
     AND EXISTS(SELECT 1 FROM profile_history_claim_journal h
      WHERE h.transition_id::text=p.identity#>>'{profile_parent,transition_id}'
       AND h.claim_text=(x.record->'profile_claim')::text)
     AND jsonb_typeof(x.context->'not_after')='string'
     AND x.context->>'not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
     AND CASE WHEN x.context->>'not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
      THEN pg_input_is_valid(x.context->>'not_after','timestamp with time zone')
       AND (left(x.context->>'not_after',19)||rpad(COALESCE(substring(x.context->>'not_after' from '[.]([0-9]+)Z$'),''),9,'0'))
        <=(left(x.record#>>'{profile_claim,lease_expires_at}',19)||rpad(COALESCE(substring(x.record#>>'{profile_claim,lease_expires_at}' from '[.]([0-9]+)Z$'),''),9,'0'))
      ELSE false END)
    OR (COALESCE(p.identity->>'parent_kind','')<>'profile_transition_v1' AND NOT x.record ? 'profile_claim'))
   AND x.record->'context'=x.context AND x.record->>'state'=x.state
   AND x.record->'revision'=to_jsonb(x.revision),false) AS valid,
  CASE WHEN x.action='cordon' AND p.kind='retirement' THEN 'ensure_native_worker_pool_member'
   WHEN x.action='bind_pod' AND p.kind='placement' THEN 'ensure_native_worker_pod_placement'
   WHEN x.action='evict_pod' AND p.kind='placement' THEN 'destroy_native_worker_pod_placement'
   WHEN x.action IN ('evict_pod','delete_node','retire_registry') AND p.kind='retirement' THEN 'destroy_native_worker_pool_member'
   WHEN x.action='provider_destroy' AND p.kind='retirement' AND p.mode='admitted' THEN 'destroy_native_worker'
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
  AND ((action='provider_destroy' AND EXISTS(SELECT 1 FROM jsonb_array_elements(spec#>'{native_worker_lifecycle_binding,profiles}') actor
    WHERE actor->>'profile'=context->>'profile'
     AND context->'actor'=jsonb_build_object('adapter',actor->'adapter','binding_name',actor->'binding_name',
      'source_commit',actor->'sdk_source_commit','scope_sha256',actor->'scope_sha256','capability',actor->'destroy_capability')
     AND actor->>'destroy_capability'='destroy_native_worker'))
   OR (action<>'provider_destroy' AND context->'actor'=jsonb_build_object('adapter',spec#>'{native_worker_lifecycle_binding,members,writer,adapter}',
   'binding_name',spec#>'{native_worker_lifecycle_binding,members,writer,name}',
   'source_commit',spec#>'{native_worker_lifecycle_binding,members,writer,source_commit}',
   'scope_sha256',spec#>'{native_worker_lifecycle_binding,members,writer,scope_sha256}','capability',expected_capability)))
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
 WHERE x.policy_id=$1 OR p.id IS NOT NULL
), events AS (
 SELECT x.*,COALESCE(p.valid AND x.policy_id=p.policy_id AND x.namespace=p.namespace
   AND (x.permit_id IS NULL OR (q.valid AND q.plan_id=x.plan_id AND q.policy_id=x.policy_id AND q.namespace=x.namespace))
   AND (x.read_id IS NULL OR (r.valid AND (x.permit_id IS NULL OR r.permit_id=x.permit_id) AND r.policy_id=x.policy_id AND r.namespace=x.namespace
    AND EXISTS(SELECT 1 FROM permits rp WHERE rp.id=r.permit_id AND rp.plan_id=x.plan_id))),false) AS valid,
  COALESCE(p.managed_current AND (x.permit_id IS NULL OR q.managed_current) AND (x.read_id IS NULL OR r.managed_current),false) AS managed_current,
  CASE WHEN x.read_id IS NOT NULL THEN true WHEN x.permit_id IS NOT NULL THEN q.settled ELSE p.settled END AS settled
 FROM public.capacity_native_worker_member_events x LEFT JOIN plans p ON p.id=x.plan_id
 LEFT JOIN permits q ON q.id=x.permit_id LEFT JOIN reads r ON r.id=x.read_id
 WHERE x.policy_id=$1 OR p.id IS NOT NULL OR q.id IS NOT NULL OR r.id IS NOT NULL
), workload_owners AS (
 SELECT x.*,m.spec,m.checksum,
  COALESCE(actual.id IS NOT NULL AND x.lease_owner<>'00000000-0000-0000-0000-000000000000'::uuid
   AND x.generation>0 AND x.fencing_token>0 AND x.revision>0
   AND octet_length(x.namespace) BETWEEN 1 AND 253 AND octet_length(x.contract_id) BETWEEN 1 AND 256
   AND x.source_commit ~ '^[0-9a-f]{40}$' AND x.scope_sha256 ~ '^[0-9a-f]{64}$',false) AS valid,
  COALESCE(x.policy_id=m.id AND x.source_commit=m.spec#>>'{native_worker_lifecycle_binding,source_commit}',false) AS managed_current,
  true AS settled
 FROM public.capacity_native_worker_workload_owners x CROSS JOIN policy m
 LEFT JOIN public.manifests actual ON actual.id=x.policy_id AND actual.kind='capacity_policy'
 WHERE x.policy_id=$1 OR EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_requests r
  WHERE r.id IN(SELECT id FROM workload_history_scope) AND r.policy_id=x.policy_id AND r.contract_id=x.contract_id)
), workload_request_base AS (
 SELECT x.*,o.spec,o.checksum,o.managed_current AS owner_current,
  COALESCE(o.valid AND x.policy_id=o.policy_id AND x.namespace=o.namespace AND x.contract_id=o.contract_id
   AND x.controller_generation>0 AND x.controller_generation<=o.generation
   AND x.controller_fencing_token>0 AND x.controller_fencing_token<=o.fencing_token
   AND x.context->>'schema'='native_worker_workload_observe_context_v1'
   AND x.context->>'request_id'=x.id::text AND x.context->>'policy_id'=x.policy_id::text
   AND x.context->>'namespace'=x.namespace AND x.context->>'contract_id'=x.contract_id
   AND x.context#>>'{observer,capability}'='observe_native_worker_pod_placement'
   AND x.record->'context'=x.context AND x.record->>'state'=x.state
   AND x.record->'revision'=to_jsonb(x.revision),false) AS valid,
  true AS settled
 FROM public.capacity_native_worker_workload_requests x LEFT JOIN workload_owners o
  ON o.policy_id=x.policy_id AND o.contract_id=x.contract_id
 WHERE x.policy_id=$1 OR x.id IN(SELECT id FROM workload_history_scope)
), workload_requests AS (
 SELECT x.*,COALESCE(valid AND owner_current
  AND context->>'core_source_commit'=spec#>>'{native_worker_lifecycle_binding,source_commit}'
  AND context->>'policy_checksum'=checksum
  AND context->>'realm_namespace'=spec#>>'{native_worker_pool_binding,registry_ref,namespace}'
  AND context->>'realm_uid'=spec#>>'{native_worker_pool_binding,realm_uid}'
  AND context->>'pool_uid'=spec#>>'{native_worker_pool_binding,pool_uid}'
  AND context->>'owner'=spec#>>'{native_worker_pool_binding,owner}'
  AND context->'epoch'=spec#>'{native_worker_pool_binding,expected_pool_epoch}'
  AND COALESCE(context#>>'{observer,binding_name}','')<>''
  AND context#>>'{observer,binding_name}'<>spec#>>'{native_worker_lifecycle_binding,members,reader,name}'
  AND (context->'observer')-'binding_name'=jsonb_build_object(
   'adapter',spec#>'{native_worker_lifecycle_binding,members,reader,adapter}',
   'source_commit',spec#>'{native_worker_lifecycle_binding,members,reader,source_commit}',
   'scope_sha256',spec#>'{native_worker_lifecycle_binding,members,reader,scope_sha256}',
   'capability','observe_native_worker_pod_placement'),false) AS managed_current
 FROM workload_request_base x
), workload_permit_base AS (
 SELECT x.*,r.spec,r.checksum,r.managed_current AS parent_current,
  COALESCE(r.valid AND x.request_id=r.id AND x.policy_id=r.policy_id AND x.namespace=r.namespace AND x.contract_id=r.contract_id
   AND x.context->>'schema'='native_worker_workload_eviction_context_v1'
   AND x.context->>'permit_origin'='workload_zero_idle_v1'
   AND x.context->>'permit_id'=x.id::text AND x.context->>'request_id'=x.request_id::text
   AND x.context->>'policy_id'=x.policy_id::text AND x.context->>'realm_uid'=x.realm_uid::text
   AND x.context#>>'{pod,namespace}'=x.namespace AND x.context#>>'{pod,uid}'=x.pod_uid::text
   AND x.context#>>'{workload_down_proof,contract_id}'=x.contract_id
   AND x.context#>'{workload_down_proof,desired_replicas}'='0'::jsonb
   AND x.context#>>'{workload_down_proof,namespace}'=x.namespace
   AND x.context#>>'{workload_down_proof,deployment_name}'=r.context->>'deployment_name'
   AND x.context#>>'{workload_down_proof,deployment_uid}'=r.context->>'deployment_uid'
   AND x.context->'controller_generation'=to_jsonb(r.controller_generation)
   AND x.context->'controller_fencing_token'=to_jsonb(r.controller_fencing_token)
   AND x.context->'core_source_commit'=r.context->'core_source_commit'
   AND x.context->'policy_checksum'=r.context->'policy_checksum'
   AND x.context->'observer'=r.context->'observer'
   AND x.context->'realm_namespace'=r.context->'realm_namespace'
   AND x.context->'realm_uid'=r.context->'realm_uid' AND x.context->'pool_uid'=r.context->'pool_uid'
   AND x.context->'owner'=r.context->'owner' AND x.context->'epoch'=r.context->'epoch'
   AND x.context#>>'{actor,capability}'='destroy_native_worker_pod_placement'
   AND x.record->'context'=x.context AND x.record->>'state'=x.state
   AND x.record->'revision'=to_jsonb(x.revision),false) AS valid,
  x.state IN ('no_effect','observed') AS settled
 FROM public.capacity_native_worker_workload_permits x LEFT JOIN workload_requests r ON r.id=x.request_id
 WHERE x.policy_id=$1 OR r.id IS NOT NULL
), workload_permits AS (
 SELECT x.*,COALESCE(valid AND parent_current
  AND COALESCE(context#>>'{actor,binding_name}','')<>''
  AND context#>>'{actor,binding_name}'<>context#>>'{observer,binding_name}'
  AND context#>>'{actor,binding_name}'<>spec#>>'{native_worker_lifecycle_binding,members,writer,name}'
  AND (context->'actor')-'binding_name'=jsonb_build_object(
   'adapter',spec#>'{native_worker_lifecycle_binding,members,writer,adapter}',
   'source_commit',spec#>'{native_worker_lifecycle_binding,members,writer,source_commit}',
   'scope_sha256',spec#>'{native_worker_lifecycle_binding,members,writer,scope_sha256}',
   'capability','destroy_native_worker_pod_placement'),false) AS managed_current
 FROM workload_permit_base x
), workload_events AS (
 SELECT x.*,
  COALESCE(x.record->>'policy_id'=x.policy_id::text AND x.record->>'namespace'=x.namespace
   AND x.record->'revision'=to_jsonb(x.revision) AND x.revision>0 AND
   CASE x.entity_kind
    WHEN 'capacity_native_worker_workload_owners' THEN o.valid
     AND x.entity_id=x.policy_id::text||'/'||(x.record->>'contract_id')
     AND x.record->>'contract_id'=o.contract_id AND x.namespace=o.namespace AND x.revision<=o.revision
     AND x.record->>'source_commit' ~ '^[0-9a-f]{40}$' AND x.record->>'scope_sha256' ~ '^[0-9a-f]{64}$'
    WHEN 'capacity_native_worker_workload_requests' THEN r.valid
     AND x.entity_id=r.id::text AND x.namespace=r.namespace AND x.revision<=r.revision
     AND x.record->>'id'=r.id::text AND x.record->>'contract_id'=r.contract_id
     AND x.record->'context'=r.context AND x.record#>'{record,context}'=r.context
     AND x.record#>'{record,revision}'=to_jsonb(x.revision)
     AND x.record#>'{record,state}'=x.record->'state'
    WHEN 'capacity_native_worker_workload_permits' THEN q.valid
     AND x.entity_id=q.id::text AND x.namespace=q.namespace AND x.revision<=q.revision
     AND x.record->>'id'=q.id::text AND x.record->>'request_id'=q.request_id::text
     AND x.record->>'contract_id'=q.contract_id AND x.record->'context'=q.context
     AND x.record#>'{record,context}'=q.context AND x.record#>'{record,revision}'=to_jsonb(x.revision)
     AND x.record#>'{record,state}'=x.record->'state'
    ELSE false END,false) AS valid,
  COALESCE(CASE x.entity_kind
    WHEN 'capacity_native_worker_workload_owners' THEN o.managed_current AND x.record->>'source_commit'=o.spec#>>'{native_worker_lifecycle_binding,source_commit}'
    WHEN 'capacity_native_worker_workload_requests' THEN r.managed_current
    WHEN 'capacity_native_worker_workload_permits' THEN q.managed_current ELSE false END,false) AS managed_current,
  CASE WHEN x.entity_kind='capacity_native_worker_workload_permits' THEN q.settled ELSE true END AS settled
 FROM public.capacity_native_worker_workload_events x
 LEFT JOIN workload_owners o ON x.entity_kind='capacity_native_worker_workload_owners'
  AND o.policy_id=x.policy_id AND o.contract_id=x.record->>'contract_id'
 LEFT JOIN workload_requests r ON x.entity_kind='capacity_native_worker_workload_requests' AND r.id::text=x.entity_id
 LEFT JOIN workload_permits q ON x.entity_kind='capacity_native_worker_workload_permits' AND q.id::text=x.entity_id
 WHERE x.policy_id=$1 OR o.policy_id IS NOT NULL OR r.id IS NOT NULL OR q.id IS NOT NULL
)` + nativeProfileInstallationHistoryCTEsSQL + `, all_rows AS (
 SELECT 'plans' AS lane,valid,managed_current,settled FROM plans
 UNION ALL SELECT 'permits',valid,managed_current,settled FROM permits
 UNION ALL SELECT 'reads',valid,managed_current,settled FROM reads
 UNION ALL SELECT 'events',valid,managed_current,settled FROM events
 UNION ALL SELECT 'plans',valid,managed_current,settled FROM workload_owners
 UNION ALL SELECT 'plans',valid,managed_current,settled FROM workload_requests
 UNION ALL SELECT 'permits',valid,managed_current,settled FROM workload_permits
 UNION ALL SELECT 'events',valid,managed_current,settled FROM workload_events
 UNION ALL SELECT 'plans',valid,managed_current,settled FROM profile_owners
 UNION ALL SELECT 'plans',valid,managed_current,settled FROM profile_parent_rows
 UNION ALL SELECT 'plans',valid,managed_current,settled FROM profile_children
 UNION ALL SELECT 'permits',valid,managed_current,settled FROM profile_permits
 UNION ALL SELECT 'events',valid,managed_current,settled FROM profile_events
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
