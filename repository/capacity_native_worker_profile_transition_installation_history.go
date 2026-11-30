package repository

// These CTEs belong to the compiled 126 producer. Every one of the five 126
// tables is referenced explicitly: an absent/partial migration fails the query
// and HOLDs. No table-presence inference silently selects the old classifier.
// The historical 124/125 DTO, equations, four lanes and 4096-byte cap remain.
// Scope follows actual pool/registry identities and retained references, never
// a namespace-wide foreign policy, a newest-row rule, Source age or a lease TTL.
// Claim identity uses normalized JSONB text to preserve integral-number shape.
const nativeProfileInstallationHistoryScopeSQL = `, history_attempt_scope AS (
 SELECT a.id FROM public.capacity_native_worker_attempts a CROSS JOIN policy m
 WHERE a.policy_id=$1 OR a.attempt->>'pool_uid'=m.spec#>>'{native_worker_pool_binding,pool_uid}'
  OR a.attempt#>>'{registry,uid}'=m.spec#>>'{native_worker_pool_binding,registry_ref,uid}'
), profile_history_scope AS (
 SELECT p.id FROM public.capacity_native_worker_profile_transitions p CROSS JOIN policy m
 WHERE p.policy_id=$1 OR p.identity->>'pool_uid'=m.spec#>>'{native_worker_pool_binding,pool_uid}'
  OR p.identity#>>'{registry,uid}'=m.spec#>>'{native_worker_pool_binding,registry_ref,uid}'
 UNION SELECT c.transition_id FROM public.capacity_native_worker_profile_children c
 WHERE c.policy_id=$1 OR c.attempt_id IN(SELECT id FROM history_attempt_scope)
  OR EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans p WHERE p.id=c.member_plan_id
   AND (p.policy_id=$1 OR p.attempt_id IN(SELECT id FROM history_attempt_scope)))
 UNION SELECT r.id FROM public.capacity_native_worker_profile_transitions r
 JOIN public.capacity_native_worker_member_plans p ON p.identity#>>'{profile_parent,transition_id}'=r.id::text
 WHERE p.policy_id=$1 OR p.attempt_id IN(SELECT id FROM history_attempt_scope)
 UNION SELECT q.transition_id FROM public.capacity_native_worker_profile_permits q CROSS JOIN policy m
 WHERE q.policy_id=$1 OR q.context->>'pool_uid'=m.spec#>>'{native_worker_pool_binding,pool_uid}'
  OR q.context#>>'{registry,uid}'=m.spec#>>'{native_worker_pool_binding,registry_ref,uid}'
 UNION SELECT e.transition_id FROM public.capacity_native_worker_profile_events e
 WHERE e.policy_id=$1 OR EXISTS(SELECT 1 FROM history_attempt_scope a WHERE a.id::text=e.payload->>'attempt_id')
  OR EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits q
   WHERE e.payload->>'entity_kind'='capacity_native_worker_member_permits' AND q.id::text=e.payload->>'entity_id'
    AND (q.policy_id=$1 OR q.attempt_id IN(SELECT id FROM history_attempt_scope)))
), profile_history_children AS (
 SELECT c.* FROM public.capacity_native_worker_profile_children c
 WHERE c.transition_id IN(SELECT id FROM profile_history_scope) OR c.policy_id=$1
  OR c.attempt_id IN(SELECT id FROM history_attempt_scope)
), profile_history_attempt_refs AS (
 SELECT c.attempt_id::text AS id FROM profile_history_children c
 UNION SELECT member->>'attempt_id' FROM public.capacity_native_worker_profile_transitions p
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(p.identity->'original_cohort')='array'
  THEN p.identity->'original_cohort' ELSE '[]'::jsonb END) member
 WHERE p.id IN(SELECT id FROM profile_history_scope)
 UNION SELECT e.payload->>'attempt_id' FROM public.capacity_native_worker_profile_events e
 WHERE e.transition_id IN(SELECT id FROM profile_history_scope)
 UNION SELECT q.attempt_id::text FROM public.capacity_native_worker_member_permits q
 JOIN public.capacity_native_worker_profile_events e ON e.payload->>'entity_kind'='capacity_native_worker_member_permits'
  AND e.payload->>'entity_id'=q.id::text WHERE e.transition_id IN(SELECT id FROM profile_history_scope)
), profile_history_claim_values AS (
 SELECT p.record->'controller_claim' AS claim FROM public.capacity_native_worker_profile_transitions p
 WHERE p.id IN(SELECT id FROM profile_history_scope)
 UNION ALL SELECT q.context#>'{parent,controller_claim}' FROM public.capacity_native_worker_profile_permits q
 WHERE q.transition_id IN(SELECT id FROM profile_history_scope) OR q.policy_id=$1
 UNION ALL SELECT e.payload->'controller_claim' FROM public.capacity_native_worker_profile_events e
 WHERE e.transition_id IN(SELECT id FROM profile_history_scope)
 UNION ALL SELECT e.payload->'previous_claim' FROM public.capacity_native_worker_profile_events e
 WHERE e.transition_id IN(SELECT id FROM profile_history_scope) AND e.action='claim_change'
 UNION ALL SELECT e.payload->'current_claim' FROM public.capacity_native_worker_profile_events e
 WHERE e.transition_id IN(SELECT id FROM profile_history_scope) AND e.action='claim_change'
 UNION ALL SELECT e.payload FROM public.capacity_native_worker_profile_events e
 WHERE e.transition_id IN(SELECT id FROM profile_history_scope) AND e.action='claim_renewed'
 UNION ALL SELECT p.identity#>'{profile_parent,controller_claim}' FROM public.capacity_native_worker_member_plans p
 WHERE p.attempt_id IN(SELECT id FROM history_attempt_scope) OR p.attempt_id::text IN(SELECT id FROM profile_history_attempt_refs)
  OR p.id IN(SELECT member_plan_id FROM profile_history_children)
 UNION ALL SELECT q.record->'profile_claim' FROM public.capacity_native_worker_member_permits q
 WHERE q.attempt_id IN(SELECT id FROM history_attempt_scope)
  OR q.attempt_id::text IN(SELECT id FROM profile_history_attempt_refs)
  OR q.plan_id IN(SELECT member_plan_id FROM profile_history_children)
), profile_history_claims AS (
 SELECT c.claim,c.claim_text,
 COALESCE(public.capacity_native_profile_claim_shape(c.claim)
  AND NOT EXISTS(SELECT 1 FROM (VALUES('controller_generation'),('controller_fencing_token'),('dispatch_fencing_token')) k(name)
   WHERE NOT CASE WHEN c.claim->>k.name ~ '^[1-9][0-9]{0,18}$'
    THEN (c.claim->>k.name)::numeric<=9223372036854775807 ELSE false END)
  AND CASE WHEN c.claim->>'lease_expires_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
   THEN pg_input_is_valid(c.claim->>'lease_expires_at','timestamp with time zone')
    AND c.claim->>'lease_expires_at' !~ '^0001-01-01T00:00:00([.]0+)?Z$' ELSE false END,false) AS valid
 FROM (
  SELECT DISTINCT ON (v.claim::text COLLATE "C") v.claim,v.claim::text COLLATE "C" AS claim_text
  FROM profile_history_claim_values v
  WHERE jsonb_typeof(v.claim)='object' AND octet_length(v.claim::text)<=65536
 ) c
), profile_history_claim_chain AS (
 SELECT p.id AS transition_id,e.payload->'controller_claim' AS claim,e.id AS last_event
 FROM public.capacity_native_worker_profile_transitions p
 JOIN public.capacity_native_worker_profile_events e ON e.transition_id=p.id AND e.policy_id=p.policy_id AND e.namespace=p.namespace
 JOIN profile_history_claims h ON h.claim_text=(e.payload->'controller_claim')::text AND h.valid
 WHERE p.id IN(SELECT id FROM profile_history_scope) AND e.action='original_prepare_retained'
  AND e.permit_id IS NULL AND e.payload->'identity'=p.identity AND e.payload->'original'=p.record->'original'
  AND e.payload->>'revision'='1' AND jsonb_typeof(e.payload->'revision')='number' AND e.payload->>'state'='preparing'
 UNION ALL SELECT c.transition_id,e.payload->'current_claim',e.id
 FROM profile_history_claim_chain c
 JOIN public.capacity_native_worker_profile_events e ON e.transition_id=c.transition_id AND e.id>c.last_event
 JOIN profile_history_claims previous ON previous.claim_text=(e.payload->'previous_claim')::text AND previous.valid
 JOIN profile_history_claims next_claim ON next_claim.claim_text=(e.payload->'current_claim')::text AND next_claim.valid
 JOIN public.capacity_native_worker_profile_transitions p ON p.id=c.transition_id AND p.policy_id=e.policy_id AND p.namespace=e.namespace
 WHERE e.action='claim_change' AND e.permit_id IS NULL
  AND e.payload->>'schema'='native_worker_profile_claim_change_v1' AND e.payload->>'transition_id'=p.id::text
  AND e.payload->'original_decision_sha256'=p.identity#>'{original_prepare,decision_sha256}'
  AND (previous.claim-'lease_expires_at')=(c.claim-'lease_expires_at')
  AND (left(c.claim->>'lease_expires_at',19)||rpad(COALESCE(substring(c.claim->>'lease_expires_at' from '[.]([0-9]+)Z$'),''),9,'0'))
   <=(left(previous.claim->>'lease_expires_at',19)||rpad(COALESCE(substring(previous.claim->>'lease_expires_at' from '[.]([0-9]+)Z$'),''),9,'0'))
  AND CASE WHEN next_claim.claim->>'controller_generation' ~ '^[1-9][0-9]{0,18}$'
    AND previous.claim->>'controller_generation' ~ '^[1-9][0-9]{0,18}$'
    AND next_claim.claim->>'controller_fencing_token' ~ '^[1-9][0-9]{0,18}$'
    AND previous.claim->>'controller_fencing_token' ~ '^[1-9][0-9]{0,18}$'
   THEN (next_claim.claim->>'controller_generation')::numeric=(previous.claim->>'controller_generation')::numeric+1
    AND (next_claim.claim->>'controller_fencing_token')::numeric=(previous.claim->>'controller_fencing_token')::numeric+1 ELSE false END
), profile_history_claim_journal AS (
 SELECT transition_id,claim::text COLLATE "C" AS claim_text FROM profile_history_claim_chain
 UNION SELECT e.transition_id,h.claim_text FROM public.capacity_native_worker_profile_events e
 JOIN profile_history_claims h ON h.claim_text=e.payload::text AND h.valid
 JOIN public.capacity_native_worker_profile_transitions p ON p.id=e.transition_id AND p.policy_id=e.policy_id AND p.namespace=e.namespace
 JOIN profile_history_claim_chain c ON c.transition_id=e.transition_id AND (c.claim-'lease_expires_at')=(e.payload-'lease_expires_at')
 WHERE e.action='claim_renewed' AND e.permit_id IS NULL
  AND (left(c.claim->>'lease_expires_at',19)||rpad(COALESCE(substring(c.claim->>'lease_expires_at' from '[.]([0-9]+)Z$'),''),9,'0'))
   <=(left(e.payload->>'lease_expires_at',19)||rpad(COALESCE(substring(e.payload->>'lease_expires_at' from '[.]([0-9]+)Z$'),''),9,'0'))
), profile_history_cipher_values AS (
 SELECT p.record->k.name AS value FROM public.capacity_native_worker_profile_transitions p
 CROSS JOIN (VALUES('original'),('current')) k(name) WHERE p.id IN(SELECT id FROM profile_history_scope)
 UNION SELECT q.record->k.name FROM public.capacity_native_worker_profile_permits q
 CROSS JOIN (VALUES('pool'),('original'),('observed')) k(name)
 WHERE q.transition_id IN(SELECT id FROM profile_history_scope) OR q.policy_id=$1
 UNION SELECT e.payload->k.name FROM public.capacity_native_worker_profile_events e
 CROSS JOIN (VALUES('original'),('current'),('pool'),('observed'),('current_inputs')) k(name)
 WHERE e.transition_id IN(SELECT id FROM profile_history_scope)
), profile_history_ciphers AS (
 SELECT CASE WHEN jsonb_typeof(v.value)='object' THEN v.value ELSE NULL END AS value,
 COALESCE(CASE WHEN jsonb_typeof(v.value)='object' THEN v.value-ARRAY['nonce','ciphertext']='{}'::jsonb
  AND jsonb_typeof(v.value->'nonce')='string' AND v.value->>'nonce' ~ '^[A-Za-z0-9+/]{16}$'
  AND jsonb_typeof(v.value->'ciphertext')='string'
  AND octet_length(v.value->>'ciphertext') BETWEEN 24 AND 8388608
  AND octet_length(v.value->>'ciphertext')%4=0 AND v.value->>'ciphertext' ~ '^[A-Za-z0-9+/]+={0,2}$'
  ELSE false END,false) AS valid
 FROM profile_history_cipher_values v
), workload_history_scope AS (
 SELECT r.id FROM public.capacity_native_worker_workload_requests r CROSS JOIN policy m
 WHERE r.policy_id=$1 OR r.context->>'pool_uid'=m.spec#>>'{native_worker_pool_binding,pool_uid}'
 UNION SELECT q.request_id FROM public.capacity_native_worker_workload_permits q CROSS JOIN policy m
 WHERE q.policy_id=$1 OR q.context->>'pool_uid'=m.spec#>>'{native_worker_pool_binding,pool_uid}'
)`

// Counts only metadata/custody shape. Ciphertext remains in its original DB
// archive; neither this classification nor managed_current is an SDK absence
// proof, successful decryption, a fresh controller claim or a mutation grant.
const nativeProfileInstallationHistoryCTEsSQL = `, profile_owners AS (
 SELECT o.*,m.spec,m.checksum,
  COALESCE(mp.id IS NOT NULL AND mp.namespace=o.namespace AND o.owner_id<>'00000000-0000-0000-0000-000000000000'::uuid
   AND o.lease_executor_id<>'00000000-0000-0000-0000-000000000000'::uuid
   AND octet_length(o.lease_owner) BETWEEN 1 AND 256 AND btrim(o.lease_owner)=o.lease_owner
   AND o.generation>0 AND o.fencing_token>0 AND o.revision>0
   AND o.source_commit ~ '^[0-9a-f]{40}$' AND o.scope_sha256 ~ '^[0-9a-f]{64}$',false) AS valid,
  COALESCE(o.policy_id=m.id AND o.namespace=m.namespace
   AND o.source_commit=m.spec#>>'{native_worker_lifecycle_binding,source_commit}'
   AND m.spec#>>'{native_worker_lifecycle_binding,profile_transition,mode}'='native_worker_profile_transition_v1',false) AS managed_current,
  true AS settled
 FROM public.capacity_native_worker_profile_owners o CROSS JOIN policy m
 LEFT JOIN public.manifests mp ON mp.id=o.policy_id AND mp.kind='capacity_policy'
 WHERE o.policy_id=$1 OR EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions p
  WHERE p.id IN(SELECT id FROM profile_history_scope) AND p.policy_id=o.policy_id AND p.namespace=o.namespace)
), profile_parent_base AS (
 SELECT p.*,m.spec,m.checksum,o.managed_current AS owner_current,o.scope_sha256 AS current_owner_scope,
  COALESCE(o.valid AND mp.id IS NOT NULL AND p.namespace=mp.namespace
   AND p.identity-ARRAY['schema','id','policy_id','namespace','policy_checksum','source_commit','owner_scope_sha256',
    'realm_uid','pool_uid','epoch','owner','registry','reader','writer','from_profile','to_profile','target_units',
    'replacement_units','reservation','original_reservation_sha256','original_prepare','original_cohort',
    'original_cohort_sha256','original_assessment_sha256']='{}'::jsonb
   AND p.identity->>'schema'='native_worker_profile_transition_identity_v1'
   AND p.identity->>'id'=p.id::text AND p.identity->>'policy_id'=p.policy_id::text
   AND p.identity->>'namespace'=p.namespace AND p.identity->>'source_commit'=p.source_commit
   AND p.identity->>'owner_scope_sha256'=p.owner_scope_sha256
   AND p.source_commit ~ '^[0-9a-f]{40}$' AND p.owner_scope_sha256 ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(p.identity->'policy_checksum')='string' AND p.identity->>'policy_checksum' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(p.identity->'realm_uid')='string' AND octet_length(p.identity->>'realm_uid') BETWEEN 1 AND 253
   AND jsonb_typeof(p.identity->'pool_uid')='string' AND octet_length(p.identity->>'pool_uid') BETWEEN 1 AND 253
   AND jsonb_typeof(p.identity->'owner')='string' AND octet_length(p.identity->>'owner') BETWEEN 1 AND 256
   AND jsonb_typeof(p.identity->'epoch')='number' AND CASE WHEN p.identity->>'epoch' ~ '^[1-9][0-9]{0,18}$'
    THEN (p.identity->>'epoch')::numeric<=9223372036854775807 ELSE false END
   AND jsonb_typeof(p.identity->'target_units')='number' AND p.identity->>'target_units' ~ '^[1-9][0-9]{0,5}$'
   AND jsonb_typeof(p.identity->'replacement_units')='number' AND p.identity->>'replacement_units' ~ '^[1-9][0-9]{0,5}$'
   AND CASE WHEN p.identity->>'target_units' ~ '^[1-9][0-9]{0,5}$' AND p.identity->>'replacement_units' ~ '^[1-9][0-9]{0,5}$'
    THEN (p.identity->>'target_units')::integer<=100000 AND (p.identity->>'replacement_units')::integer
     BETWEEN (p.identity->>'target_units')::integer AND 100000 ELSE false END
   AND jsonb_typeof(p.identity->'from_profile')='string' AND octet_length(p.identity->>'from_profile') BETWEEN 1 AND 256
   AND jsonb_typeof(p.identity->'to_profile')='string' AND octet_length(p.identity->>'to_profile') BETWEEN 1 AND 256
   AND p.identity->>'from_profile'<>p.identity->>'to_profile'
   AND jsonb_typeof(p.identity->'registry')='object'
   AND (p.identity->'registry')-ARRAY['kind','namespace','name','uid']='{}'::jsonb
   AND p.identity#>>'{registry,kind}'='Lease'
   AND jsonb_typeof(p.identity#>'{registry,namespace}')='string' AND octet_length(p.identity#>>'{registry,namespace}') BETWEEN 1 AND 253
   AND jsonb_typeof(p.identity#>'{registry,name}')='string' AND octet_length(p.identity#>>'{registry,name}') BETWEEN 1 AND 253
   AND jsonb_typeof(p.identity#>'{registry,uid}')='string' AND octet_length(p.identity#>>'{registry,uid}') BETWEEN 1 AND 253
   AND public.capacity_native_profile_original_shape(p.identity->'original_prepare')
   AND p.identity#>>'{original_prepare,intent_generation}'=p.generation::text
   AND p.identity#>>'{original_prepare,intent_fencing_token}'=p.fencing_token::text
   AND jsonb_typeof(p.identity->'original_cohort')='array'
   AND CASE WHEN jsonb_typeof(p.identity->'original_cohort')='array' THEN jsonb_array_length(p.identity->'original_cohort')<=100000 ELSE false END
   AND jsonb_typeof(p.identity->'original_cohort_sha256')='string' AND p.identity->>'original_cohort_sha256' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(p.identity->'original_assessment_sha256')='string' AND p.identity->>'original_assessment_sha256' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(p.identity->'original_reservation_sha256')='string' AND p.identity->>'original_reservation_sha256' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(p.identity->'reservation')='object'
   AND p.identity#>>'{reservation,schema}'='capacity_market_v1'
   AND p.identity#>'{reservation,profile}'=p.identity->'to_profile'
   AND p.identity#>'{reservation,units}'=p.identity->'replacement_units'
   AND p.record-ARRAY['identity','state','revision','controller_claim','original','current']='{}'::jsonb
   AND p.record->'identity'=p.identity AND p.record->>'state'=p.state
   AND jsonb_typeof(p.record->'revision')='number' AND p.record->>'revision'=p.revision::text
   AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(p.record->'controller_claim')::text AND h.valid)
   AND EXISTS(SELECT 1 FROM profile_history_claim_journal h WHERE h.transition_id=p.id AND h.claim_text=(p.record->'controller_claim')::text)
   AND jsonb_typeof(p.record->'original')='object'
   AND (p.record->'original')-ARRAY['nonce','ciphertext']='{}'::jsonb
   AND jsonb_typeof(p.record#>'{original,nonce}')='string' AND octet_length(p.record#>>'{original,nonce}')>0
   AND jsonb_typeof(p.record#>'{original,ciphertext}')='string' AND octet_length(p.record#>>'{original,ciphertext}')>0
   AND EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=p.record->'original' AND v.valid)
   AND (NOT p.record ? 'current' OR (jsonb_typeof(p.record->'current')='object'
    AND (p.record->'current')-ARRAY['nonce','ciphertext']='{}'::jsonb
    AND jsonb_typeof(p.record#>'{current,nonce}')='string' AND octet_length(p.record#>>'{current,nonce}')>0
    AND jsonb_typeof(p.record#>'{current,ciphertext}')='string' AND octet_length(p.record#>>'{current,ciphertext}')>0
    AND EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=p.record->'current' AND v.valid)))
   AND octet_length(p.record::text)<=8388608 AND p.revision>0
   AND p.state IN('preparing','creating','warming','retiring','promoting','observed','cancelled','unknown'),false) AS valid
 FROM public.capacity_native_worker_profile_transitions p CROSS JOIN policy m
 LEFT JOIN public.manifests mp ON mp.id=p.policy_id AND mp.kind='capacity_policy'
 LEFT JOIN profile_owners o ON o.policy_id=p.policy_id AND o.namespace=p.namespace
 WHERE p.id IN(SELECT id FROM profile_history_scope)
), profile_parent_endpoints AS (
 SELECT p.id,COALESCE(bool_and(jsonb_typeof(e.value)='object'
  AND e.value-ARRAY['adapter','binding_name','source_commit','scope_sha256','capability']='{}'::jsonb
  AND jsonb_typeof(e.value->'binding_name')='string' AND e.value->>'binding_name' ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$'
  AND jsonb_typeof(e.value->'source_commit')='string' AND e.value->>'source_commit' ~ '^[0-9a-f]{40}$'
  AND jsonb_typeof(e.value->'scope_sha256')='string' AND e.value->>'scope_sha256' ~ '^[0-9a-f]{64}$'
  AND e.value->>'capability'=e.capability AND jsonb_typeof(e.value->'adapter')='object'
  AND (e.value->'adapter')-ARRAY['manifest_id','version','checksum','integration_type_id','type_checksum']='{}'::jsonb
  AND jsonb_typeof(e.value#>'{adapter,manifest_id}')='string'
  AND e.value#>>'{adapter,manifest_id}' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  AND e.value#>>'{adapter,manifest_id}'<>'00000000-0000-0000-0000-000000000000'
  AND jsonb_typeof(e.value#>'{adapter,integration_type_id}')='string'
  AND e.value#>>'{adapter,integration_type_id}' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  AND e.value#>>'{adapter,integration_type_id}'<>'00000000-0000-0000-0000-000000000000'
  AND jsonb_typeof(e.value#>'{adapter,version}')='number' AND CASE WHEN e.value#>>'{adapter,version}' ~ '^[1-9][0-9]{0,18}$'
   THEN (e.value#>>'{adapter,version}')::numeric<=9223372036854775807 ELSE false END
  AND jsonb_typeof(e.value#>'{adapter,checksum}')='string' AND e.value#>>'{adapter,checksum}' ~ '^[0-9a-f]{64}$'
  AND jsonb_typeof(e.value#>'{adapter,type_checksum}')='string' AND e.value#>>'{adapter,type_checksum}' ~ '^[0-9a-f]{64}$'),false) AS valid
 FROM profile_parent_base p CROSS JOIN LATERAL (VALUES
  (p.identity->'reader','observe_native_worker_pool'),(p.identity->'writer','ensure_native_worker_pool')) e(value,capability)
 GROUP BY p.id
), profile_parent_cohorts AS (
 SELECT p.id,COALESCE(NOT EXISTS(
  SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p.identity->'original_cohort')='array'
   THEN p.identity->'original_cohort' ELSE '[]'::jsonb END) c
  LEFT JOIN attempts a ON a.id::text=c->>'attempt_id'
  WHERE NOT COALESCE(jsonb_typeof(c)='object'
   AND c-ARRAY['attempt_id','node_uid','provider_id','profile','birth_sha256','admission_receipt_sha256',
    'physical_spec_sha256','registration_binding_sha256','allocatable_millicpu','allocatable_memory_bytes']='{}'::jsonb
   AND a.id IS NOT NULL AND a.policy_id=p.policy_id AND a.namespace=p.namespace
   AND c->>'node_uid'=a.attempt->>'node_uid' AND c->>'provider_id'=a.attempt#>>'{physical,provider_id}'
   AND c->>'profile'=p.identity->>'from_profile' AND c->>'profile'=a.attempt->>'profile'
   AND c->>'birth_sha256'=a.attempt->>'birth_sha256'
   AND c->>'physical_spec_sha256'=a.attempt->>'physical_spec_sha256'
   AND jsonb_typeof(c->'admission_receipt_sha256')='string' AND c->>'admission_receipt_sha256' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(c->'registration_binding_sha256')='string' AND c->>'registration_binding_sha256' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(c->'allocatable_millicpu')='number' AND CASE WHEN c->>'allocatable_millicpu' ~ '^[1-9][0-9]{0,18}$'
    THEN (c->>'allocatable_millicpu')::numeric<=9223372036854775807 ELSE false END
   AND jsonb_typeof(c->'allocatable_memory_bytes')='number' AND CASE WHEN c->>'allocatable_memory_bytes' ~ '^[1-9][0-9]{0,18}$'
    THEN (c->>'allocatable_memory_bytes')::numeric<=9223372036854775807 ELSE false END,false))
  AND NOT EXISTS(SELECT c->>'node_uid' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p.identity->'original_cohort')='array'
   THEN p.identity->'original_cohort' ELSE '[]'::jsonb END) c GROUP BY c->>'node_uid' HAVING count(*)>1)
  AND NOT EXISTS(SELECT c->>'attempt_id' FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p.identity->'original_cohort')='array'
   THEN p.identity->'original_cohort' ELSE '[]'::jsonb END) c GROUP BY c->>'attempt_id' HAVING count(*)>1),false) AS valid
 FROM profile_parent_base p
), profile_parent_reservations AS (
 SELECT p.id,COALESCE(jsonb_typeof(r.value)='object'
  AND r.value-ARRAY['schema','profile','provider','region','currency','budget_scope','units','cost_micros','horizon_seconds',
   'quote_evidence_sha256','observed_at','quotas']='{}'::jsonb
  AND r.value->>'schema'='capacity_market_v1' AND r.value->'profile'=p.identity->'to_profile'
  AND jsonb_typeof(r.value->'units')='number' AND r.value->>'units'=p.identity->>'replacement_units'
  AND NOT EXISTS(SELECT 1 FROM (VALUES('provider'),('region'),('budget_scope')) k(name)
   WHERE NOT COALESCE(jsonb_typeof(r.value->k.name)='string' AND r.value->>k.name ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$',false))
  AND jsonb_typeof(r.value->'currency')='string' AND octet_length(r.value->>'currency') BETWEEN 1 AND 256
  AND jsonb_typeof(r.value->'quote_evidence_sha256')='string' AND r.value->>'quote_evidence_sha256' ~ '^[0-9a-f]{64}$'
  AND jsonb_typeof(r.value->'cost_micros')='number' AND CASE WHEN r.value->>'cost_micros' ~ '^(0|[1-9][0-9]{0,18})$'
   THEN (r.value->>'cost_micros')::numeric<=9223372036854775807 ELSE false END
  AND jsonb_typeof(r.value->'horizon_seconds')='number' AND CASE WHEN r.value->>'horizon_seconds' ~ '^[1-9][0-9]{0,18}$'
   THEN (r.value->>'horizon_seconds')::numeric<=9223372036854775807 ELSE false END
  AND jsonb_typeof(r.value->'observed_at')='string'
  AND r.value->>'observed_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
  AND CASE WHEN r.value->>'observed_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
   THEN pg_input_is_valid(r.value->>'observed_at','timestamp with time zone') ELSE false END
  AND jsonb_typeof(r.value->'quotas')='array'
  AND CASE WHEN jsonb_typeof(r.value->'quotas')='array' THEN jsonb_array_length(r.value->'quotas') BETWEEN 1 AND 256 ELSE false END
  AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(r.value->'quotas')='array'
   THEN r.value->'quotas' ELSE '[]'::jsonb END) q WHERE NOT COALESCE(jsonb_typeof(q)='object'
    AND q-ARRAY['provider','region','scope','dimension','amount']='{}'::jsonb
    AND jsonb_typeof(q->'amount')='number' AND CASE WHEN q->>'amount' ~ '^(0|[1-9][0-9]{0,18})$'
     THEN (q->>'amount')::numeric<=9223372036854775807 ELSE false END
    AND NOT EXISTS(SELECT 1 FROM (VALUES('provider'),('region'),('scope'),('dimension')) k(name)
     WHERE NOT COALESCE(jsonb_typeof(q->k.name)='string' AND q->>k.name ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$',false)),false)),false) AS valid
 FROM profile_parent_base p CROSS JOIN LATERAL (VALUES(p.identity->'reservation')) r(value)
), profile_parents AS (
 SELECT p.*,COALESCE(p.valid AND e.valid AND c.valid AND r.valid,false) AS complete_valid,
  COALESCE(p.valid AND e.valid AND c.valid AND r.valid AND p.owner_current AND p.owner_scope_sha256=p.current_owner_scope
   AND p.policy_id=$1 AND p.namespace=mp.namespace
   AND p.identity->>'source_commit'=p.spec#>>'{native_worker_lifecycle_binding,source_commit}'
   AND p.identity->>'policy_checksum'=p.checksum
   AND p.identity->>'realm_uid'=p.spec#>>'{native_worker_pool_binding,realm_uid}'
   AND p.identity->>'pool_uid'=p.spec#>>'{native_worker_pool_binding,pool_uid}'
   AND p.identity->>'owner'=p.spec#>>'{native_worker_pool_binding,owner}'
   AND p.identity->'epoch'=p.spec#>'{native_worker_pool_binding,expected_pool_epoch}'
   AND p.identity->'registry'=p.spec#>'{native_worker_pool_binding,registry_ref}'
   AND p.identity->'reader'=jsonb_build_object(
    'adapter',p.spec#>'{native_worker_lifecycle_binding,profile_transition,reader,adapter}',
    'binding_name',p.spec#>'{native_worker_lifecycle_binding,profile_transition,reader,binding_name}',
    'source_commit',p.spec#>'{native_worker_lifecycle_binding,profile_transition,reader,source_commit}',
    'scope_sha256',p.spec#>'{native_worker_lifecycle_binding,profile_transition,reader,scope_sha256}',
    'capability','observe_native_worker_pool')
   AND p.identity->'writer'=jsonb_build_object(
    'adapter',p.spec#>'{native_worker_lifecycle_binding,profile_transition,writer,adapter}',
    'binding_name',p.spec#>'{native_worker_lifecycle_binding,profile_transition,writer,binding_name}',
    'source_commit',p.spec#>'{native_worker_lifecycle_binding,profile_transition,writer,source_commit}',
    'scope_sha256',p.spec#>'{native_worker_lifecycle_binding,profile_transition,writer,scope_sha256}',
    'capability','ensure_native_worker_pool'),false) AS managed_current
 FROM profile_parent_base p LEFT JOIN profile_parent_endpoints e ON e.id=p.id
 LEFT JOIN profile_parent_cohorts c ON c.id=p.id
 LEFT JOIN profile_parent_reservations r ON r.id=p.id
 LEFT JOIN public.manifests mp ON mp.id=p.policy_id
), profile_children AS (
 SELECT c.*,COALESCE(p.complete_valid AND a.id IS NOT NULL
  AND c.policy_id=p.policy_id AND c.namespace=p.namespace AND a.policy_id=p.policy_id AND a.namespace=p.namespace
  AND a.attempt->>'source_commit'=p.source_commit AND a.attempt->>'policy_checksum'=p.identity->>'policy_checksum'
  AND a.attempt->>'pool_uid'=p.identity->>'pool_uid' AND a.attempt->'pool_epoch'=p.identity->'epoch'
  AND a.attempt->'registry'=p.identity->'registry'
  AND ((c.kind='replacement' AND c.member_plan_id IS NULL AND a.attempt->>'profile'=p.identity->>'to_profile'
    AND to_jsonb(a.generation)=p.identity#>'{original_prepare,intent_generation}'
    AND to_jsonb(a.fencing_token)=p.identity#>'{original_prepare,intent_fencing_token}')
   OR (c.kind='retirement' AND m.id IS NOT NULL AND m.valid AND m.attempt_id=a.id
    AND m.policy_id=p.policy_id AND m.namespace=p.namespace AND m.kind='retirement' AND m.mode='admitted'
    AND m.identity->>'parent_kind'='profile_transition_v1'
    AND m.identity#>>'{profile_parent,transition_id}'=p.id::text
    AND m.identity#>'{profile_parent,original_prepare}'=p.identity->'original_prepare'
    AND a.attempt->>'profile'=p.identity->>'from_profile')),false) AS valid,
  COALESCE(p.managed_current AND a.managed,false) AS managed_current,
  COALESCE(CASE WHEN c.kind='replacement' THEN
    (p.state='cancelled' AND a.state='absent') OR (p.state='observed' AND a.state='admitted')
   WHEN c.kind='retirement' THEN a.state='absent' AND m.state='settled' ELSE false END,false) AS settled
 FROM profile_history_children c LEFT JOIN profile_parents p ON p.id=c.transition_id
 LEFT JOIN attempts a ON a.id=c.attempt_id LEFT JOIN plans m ON m.id=c.member_plan_id
), profile_permit_base AS (
 SELECT q.*,p.managed_current AS parent_current,
  COALESCE(p.complete_valid AND q.policy_id=p.policy_id AND q.namespace=p.namespace
   AND q.context-ARRAY['schema','permit_origin','transition_id','permit_id','core_source_commit','actor','policy_id','policy_checksum',
    'realm_namespace','realm_uid','pool_uid','owner','epoch','from_profile','to_profile','registry','registry_resource_version',
    'registry_sha256','phase','pool_evidence_sha256','parent','not_after']='{}'::jsonb
   AND q.context->>'schema'='native_worker_profile_transition_context_v1'
   AND q.context->>'permit_origin'='profile_transition_v1'
   AND q.context->>'transition_id'=q.transition_id::text AND q.context->>'permit_id'=q.id::text
   AND q.context->>'policy_id'=q.policy_id::text AND q.context->>'policy_checksum'=p.identity->>'policy_checksum'
   AND q.context->>'core_source_commit'=p.source_commit AND q.context->'actor'=p.identity->'writer'
   AND q.context#>>'{actor,capability}'='ensure_native_worker_pool'
   AND q.context->'realm_namespace'=p.identity#>'{registry,namespace}'
   AND q.context->'realm_uid'=p.identity->'realm_uid' AND q.context->'pool_uid'=p.identity->'pool_uid'
   AND q.context->'owner'=p.identity->'owner' AND q.context->'epoch'=p.identity->'epoch'
   AND q.context->'from_profile'=p.identity->'from_profile' AND q.context->'to_profile'=p.identity->'to_profile'
   AND q.context->'registry'=p.identity->'registry'
   AND jsonb_typeof(q.context->'registry_resource_version')='string' AND octet_length(q.context->>'registry_resource_version') BETWEEN 1 AND 253
   AND jsonb_typeof(q.context->'registry_sha256')='string' AND q.context->>'registry_sha256' ~ '^[0-9a-f]{64}$'
   AND jsonb_typeof(q.context->'pool_evidence_sha256')='string' AND q.context->>'pool_evidence_sha256' ~ '^[0-9a-f]{64}$'
   AND q.context->>'phase' IN('empty','migration')
   AND jsonb_typeof(q.context->'parent')='object'
   AND (q.context->'parent')-ARRAY['schema','transition_id','original_prepare','controller_claim']='{}'::jsonb
   AND q.context#>>'{parent,schema}'='native_worker_profile_transition_parent_v1'
   AND q.context#>>'{parent,transition_id}'=p.id::text
   AND q.context#>'{parent,original_prepare}'=p.identity->'original_prepare'
   AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(q.context#>'{parent,controller_claim}')::text AND h.valid)
   AND jsonb_typeof(q.context->'not_after')='string'
   AND q.context->>'not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
   AND CASE WHEN q.context->>'not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
    THEN pg_input_is_valid(q.context->>'not_after','timestamp with time zone')
     AND (left(q.context->>'not_after',19)||rpad(COALESCE(substring(q.context->>'not_after' from '[.]([0-9]+)Z$'),''),9,'0'))
      <=(left(q.context#>>'{parent,controller_claim,lease_expires_at}',19)||rpad(COALESCE(substring(q.context#>>'{parent,controller_claim,lease_expires_at}' from '[.]([0-9]+)Z$'),''),9,'0'))
     AND (left(q.context->>'not_after',19)||rpad(COALESCE(substring(q.context->>'not_after' from '[.]([0-9]+)Z$'),''),9,'0'))
      >(to_char(q.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS')||to_char(q.created_at AT TIME ZONE 'UTC','US')||'000')
     AND (left(q.context->>'not_after',19)||rpad(COALESCE(substring(q.context->>'not_after' from '[.]([0-9]+)Z$'),''),9,'0'))
      <=(to_char((q.created_at+interval '30 seconds') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS')||to_char((q.created_at+interval '30 seconds') AT TIME ZONE 'UTC','US')||'000')
    ELSE false END
   AND q.record-ARRAY['context','state','revision','settlement_token_sha256','dispatch_started_at','redeemed_at','original','observed','pool']='{}'::jsonb
   AND q.record->'context'=q.context AND q.record->>'state'=q.state
   AND jsonb_typeof(q.record->'revision')='number' AND q.record->>'revision'=q.revision::text AND q.revision>0
   AND q.state IN('issued','redeemed','unknown','observed','no_effect')
   AND jsonb_typeof(q.record->'pool')='object'
   AND (q.record->'pool')-ARRAY['nonce','ciphertext']='{}'::jsonb
   AND jsonb_typeof(q.record#>'{pool,nonce}')='string' AND octet_length(q.record#>>'{pool,nonce}')>0
   AND jsonb_typeof(q.record#>'{pool,ciphertext}')='string' AND octet_length(q.record#>>'{pool,ciphertext}')>0
   AND EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=q.record->'pool' AND v.valid)
   AND (NOT q.record ? 'original' OR EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=q.record->'original' AND v.valid))
   AND (NOT q.record ? 'observed' OR EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=q.record->'observed' AND v.valid))
   AND (NOT q.record ? 'settlement_token_sha256' OR (jsonb_typeof(q.record->'settlement_token_sha256')='string'
    AND q.record->>'settlement_token_sha256' ~ '^[0-9a-f]{64}$'))
   AND (NOT q.record ? 'dispatch_started_at' OR jsonb_typeof(q.record->'dispatch_started_at')='string')
   AND (NOT q.record ? 'redeemed_at' OR jsonb_typeof(q.record->'redeemed_at')='string')
   AND octet_length(q.record::text)<=8388608
   AND (q.state NOT IN('redeemed','unknown','observed') OR
    (jsonb_typeof(q.record->'settlement_token_sha256')='string' AND q.record->>'settlement_token_sha256' ~ '^[0-9a-f]{64}$'
     AND jsonb_typeof(q.record->'redeemed_at')='string'))
   AND (q.state<>'observed' OR (jsonb_typeof(q.record->'original')='object' AND jsonb_typeof(q.record->'observed')='object'))
   AND (q.state<>'no_effect' OR jsonb_typeof(q.record->'observed')='object'),false) AS valid,
  q.state IN('observed','no_effect') AS settled
 FROM public.capacity_native_worker_profile_permits q LEFT JOIN profile_parents p ON p.id=q.transition_id
 WHERE q.policy_id=$1 OR q.transition_id IN(SELECT id FROM profile_history_scope)
), profile_permits AS (
 SELECT q.*,COALESCE(q.valid AND q.parent_current,false) AS managed_current FROM profile_permit_base q
), profile_parent_rows AS (
 SELECT p.id,p.complete_valid AS valid,p.managed_current,
  COALESCE(p.state IN('observed','cancelled')
   AND NOT EXISTS(SELECT 1 FROM profile_children c WHERE c.transition_id=p.id AND (NOT c.valid OR NOT c.settled))
   AND NOT EXISTS(SELECT 1 FROM profile_permits q WHERE q.transition_id=p.id AND (NOT q.valid OR NOT q.settled))
   AND (p.state<>'observed' OR
    ((SELECT count(*) FROM profile_children c WHERE c.transition_id=p.id AND c.kind='replacement' AND c.valid AND c.settled)::text
      =p.identity->>'replacement_units'
     AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p.identity->'original_cohort')='array'
       THEN p.identity->'original_cohort' ELSE '[]'::jsonb END) member
      WHERE NOT EXISTS(SELECT 1 FROM profile_children c WHERE c.transition_id=p.id AND c.kind='retirement'
       AND c.attempt_id::text=member->>'attempt_id' AND c.valid AND c.settled)))),false) AS settled
 FROM profile_parents p
), profile_right_rows AS (
 SELECT 'capacity_native_worker_attempts' AS kind,a.id::text AS id,a.id AS attempt_id,a.policy_id,a.namespace,
  a.state,a.attempt AS value,a.state='absent' AS settled FROM public.capacity_native_worker_attempts a
 UNION ALL SELECT 'capacity_native_worker_phase_permits',q.id::text,q.attempt_id,q.policy_id,q.namespace,
  q.state,q.record->'context',q.state IN('observed','no_effect') FROM public.capacity_native_worker_phase_permits q
 UNION ALL SELECT 'capacity_native_worker_abort_permits',q.id::text,q.attempt_id,q.policy_id,q.namespace,
  q.state,q.record->'context',q.state IN('observed','no_effect') FROM public.capacity_native_worker_abort_permits q
 UNION ALL SELECT 'capacity_native_worker_network_permits',q.id::text,q.attempt_id,q.policy_id,q.namespace,
  q.state,q.record->'context',q.state IN('observed','no_effect') FROM public.capacity_native_worker_network_permits q
 UNION ALL SELECT 'capacity_native_worker_member_permits',q.id::text,q.attempt_id,q.policy_id,q.namespace,
  q.state,q.context,q.state IN('observed','no_effect','member_absent') FROM public.capacity_native_worker_member_permits q
), profile_event_pools AS (
 SELECT e.id,COALESCE(CASE WHEN jsonb_typeof(v.value)='object' THEN
  v.value-ARRAY['schema','source_commit','adapter','realm_uid','pool_uid','owner','current_profile','owner_epoch','registry_ref',
   'owner_resource_uid','owner_resource_version','collection_resource_version','evidence_sha256','observed_at','complete',
   'nodes','absent_registrations','profile_inventory']='{}'::jsonb
  AND v.value->>'schema'='native_worker_pool_v1'
  AND v.value->'source_commit'=p.identity#>'{reader,source_commit}' AND v.value->'adapter'=p.identity#>'{reader,adapter}'
  AND v.value->'realm_uid'=p.identity->'realm_uid' AND v.value->'pool_uid'=p.identity->'pool_uid'
  AND v.value->'owner'=p.identity->'owner' AND v.value->'owner_epoch'=p.identity->'epoch'
  AND jsonb_typeof(v.value->'owner_epoch')='number' AND v.value->>'owner_epoch'=p.identity->>'epoch'
  AND v.value->'registry_ref'=p.identity->'registry' AND v.value->'owner_resource_uid'=p.identity#>'{registry,uid}'
  AND v.value->>'current_profile' IN(p.identity->>'from_profile',p.identity->>'to_profile')
  AND jsonb_typeof(v.value->'owner_resource_version')='string' AND octet_length(v.value->>'owner_resource_version') BETWEEN 1 AND 253
  AND jsonb_typeof(v.value->'collection_resource_version')='string' AND octet_length(v.value->>'collection_resource_version') BETWEEN 1 AND 253
  AND jsonb_typeof(v.value->'evidence_sha256')='string' AND v.value->>'evidence_sha256' ~ '^[0-9a-f]{64}$'
  AND jsonb_typeof(v.value->'observed_at')='string'
  AND v.value->>'observed_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
  AND CASE WHEN v.value->>'observed_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
   THEN pg_input_is_valid(v.value->>'observed_at','timestamp with time zone') ELSE false END
  AND v.value->'complete'='true'::jsonb AND jsonb_typeof(v.value->'nodes')='array'
  AND (NOT v.value ? 'absent_registrations' OR jsonb_typeof(v.value->'absent_registrations')='array')
  AND jsonb_typeof(v.value->'profile_inventory')='object'
  AND v.value#>>'{profile_inventory,schema}'='native_worker_profile_inventory_v1'
  AND jsonb_typeof(v.value#>'{profile_inventory,registry_annotation_sha256}')='string'
  AND v.value#>>'{profile_inventory,registry_annotation_sha256}' ~ '^[0-9a-f]{64}$'
  AND jsonb_typeof(v.value#>'{profile_inventory,unregistered_nodes}')='array'
  ELSE false END,false) AS valid
 FROM public.capacity_native_worker_profile_events e JOIN profile_parents p ON p.id=e.transition_id
 CROSS JOIN LATERAL (VALUES(e.payload->'pool')) v(value)
 WHERE e.action IN('replacement_group_creating','replacement_group_retiring','replacement_group_promoting',
  'transition_observed','cas_explicit_never_exposed_disposition')
), profile_events AS (
 SELECT e.*,COALESCE(CASE WHEN jsonb_typeof(e.payload)='object' THEN p.complete_valid AND e.policy_id=p.policy_id AND e.namespace=p.namespace
  AND octet_length(e.payload::text)<=8388608 AND CASE
   WHEN e.action='right_captured' THEN e.permit_id IS NULL
    AND e.payload-ARRAY['schema','transition_id','entity_kind','entity_id','attempt_id','state','core_source_commit','controller_claim','right']='{}'::jsonb
    AND e.payload->>'schema'='native_worker_profile_right_capture_v1'
    AND e.payload->>'transition_id'=p.id::text AND e.payload->>'core_source_commit'=p.source_commit
    AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(e.payload->'controller_claim')::text AND h.valid)
    AND right_row.id IS NOT NULL AND right_row.policy_id=e.policy_id AND right_row.namespace=e.namespace
    AND right_row.attempt_id::text=e.payload->>'attempt_id'
    AND a.id IS NOT NULL AND a.attempt->>'source_commit'=p.source_commit
    AND a.attempt->>'pool_uid'=p.identity->>'pool_uid' AND a.attempt->'registry'=p.identity->'registry'
    AND jsonb_typeof(e.payload->'right')='object'
    AND CASE WHEN jsonb_typeof(e.payload->'right') IS DISTINCT FROM 'object' THEN false
    WHEN right_row.kind='capacity_native_worker_attempts' THEN
     e.payload->>'state' IN('reserved','send_started') AND e.payload#>>'{right,state}'=e.payload->>'state'
     AND ((e.payload->'right')-ARRAY['state','revision','physical','birth_sha256','hcloud_witness','node_uid','updated_at'])::text
      =(right_row.value-ARRAY['state','revision','physical','birth_sha256','hcloud_witness','node_uid','updated_at'])::text
     AND jsonb_typeof(e.payload#>'{right,revision}')='number'
     AND CASE WHEN e.payload#>>'{right,revision}' ~ '^[1-9][0-9]{0,18}$'
      THEN (e.payload#>>'{right,revision}')::numeric<=a.revision ELSE false END
     AND (NOT (e.payload->'right') ? 'physical' OR e.payload#>'{right,physical}'=a.attempt->'physical')
     AND (NOT (e.payload->'right') ? 'birth_sha256' OR e.payload#>'{right,birth_sha256}'=a.attempt->'birth_sha256')
     AND (NOT (e.payload->'right') ? 'hcloud_witness' OR e.payload#>'{right,hcloud_witness}'=a.attempt->'hcloud_witness')
     AND (NOT (e.payload->'right') ? 'node_uid' OR e.payload#>'{right,node_uid}'=a.attempt->'node_uid')
    WHEN right_row.kind='capacity_native_worker_member_permits' THEN
     e.payload->>'state' IN('issued','redeemed') AND (e.payload->'right')::text=right_row.value::text
    ELSE e.payload->>'state' IN('issued','redeemed') AND e.payload#>>'{right,state}'=e.payload->>'state'
     AND ((e.payload->'right')-'state')::text=(right_row.value-'state')::text END
   WHEN e.action='replacement_reserved' THEN e.permit_id IS NULL AND replacement_mapping.valid
    AND replacement_a.policy_id=e.policy_id AND replacement_a.namespace=e.namespace
    AND e.payload->>'state'='reserved' AND e.payload->>'id'=replacement_a.id::text
    AND (e.payload-ARRAY['state','revision','physical','birth_sha256','hcloud_witness','node_uid','updated_at'])::text
     =(replacement_a.attempt-ARRAY['state','revision','physical','birth_sha256','hcloud_witness','node_uid','updated_at'])::text
    AND jsonb_typeof(e.payload->'revision')='number' AND CASE WHEN e.payload->>'revision' ~ '^[1-9][0-9]{0,18}$'
     THEN (e.payload->>'revision')::numeric<=replacement_a.revision ELSE false END
    AND (NOT e.payload ? 'physical' OR e.payload->'physical'=replacement_a.attempt->'physical')
    AND (NOT e.payload ? 'birth_sha256' OR e.payload->'birth_sha256'=replacement_a.attempt->'birth_sha256')
    AND (NOT e.payload ? 'hcloud_witness' OR e.payload->'hcloud_witness'=replacement_a.attempt->'hcloud_witness')
    AND (NOT e.payload ? 'node_uid' OR e.payload->'node_uid'=replacement_a.attempt->'node_uid')
   WHEN e.action IN('replacement_group_creating','replacement_group_retiring','replacement_group_promoting','transition_observed') THEN
    e.permit_id IS NULL AND event_pool.valid
    AND e.payload-ARRAY['schema','transition_id','original_decision_sha256','controller_claim','assessment','pool','valid_until']='{}'::jsonb
    AND e.payload->>'schema'='native_worker_profile_current_inputs_v1' AND e.payload->>'transition_id'=p.id::text
    AND e.payload->'original_decision_sha256'=p.identity#>'{original_prepare,decision_sha256}'
    AND EXISTS(SELECT 1 FROM profile_history_claim_journal h WHERE h.transition_id=p.id AND h.claim_text=(e.payload->'controller_claim')::text)
    AND jsonb_typeof(e.payload->'assessment')='object'
    AND e.payload#>'{assessment,native_worker_pool}'=e.payload->'pool'
    AND jsonb_typeof(e.payload#>'{assessment,snapshot}')='object' AND jsonb_typeof(e.payload#>'{assessment,evidence}')='array'
    AND jsonb_typeof(e.payload#>'{assessment,market}')='object'
    AND e.payload#>>'{assessment,market,schema}'='capacity_market_v1'
    AND jsonb_typeof(e.payload->'valid_until')='string'
    AND e.payload->>'valid_until' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
    AND CASE WHEN e.payload->>'valid_until' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'
     THEN pg_input_is_valid(e.payload->>'valid_until','timestamp with time zone')
      AND e.payload->>'valid_until' !~ '^0001-01-01T00:00:00([.]0+)?Z$' ELSE false END
    AND (e.action<>'transition_observed' OR p.state='observed')
   WHEN e.action='retirement_seed_retained' THEN e.permit_id IS NULL AND retirement_mapping.valid
    AND retirement_plan.valid AND retirement_plan.id=retirement_mapping.member_plan_id
    AND e.payload::text=retirement_plan.identity::text
   WHEN e.action='cas_explicit_never_exposed_disposition' THEN q.valid AND q.state='no_effect' AND q.settled
    AND e.permit_id=q.id AND event_pool.valid
    AND e.payload-ARRAY['schema','context_sha256','pool','state']='{}'::jsonb
    AND e.payload->>'schema'='native_worker_profile_independent_observation_v1' AND e.payload->>'state'='no_effect'
    AND jsonb_typeof(e.payload->'context_sha256')='string' AND e.payload->>'context_sha256' ~ '^[0-9a-f]{64}$'
    AND NOT q.record ? 'dispatch_started_at' AND NOT q.record ? 'redeemed_at'
    AND NOT q.record ? 'settlement_token_sha256' AND NOT q.record ? 'original'
    AND e.payload#>'{pool,current_profile}'=q.context->'from_profile'
    AND e.payload#>'{pool,owner_resource_version}'=q.context->'registry_resource_version'
    AND e.payload#>'{pool,profile_inventory,registry_annotation_sha256}'=q.context->'registry_sha256'
   WHEN e.action='claim_change' THEN e.permit_id IS NULL
    AND e.payload-ARRAY['schema','transition_id','original_decision_sha256','previous_claim','current_claim',
     'parent_revision','owner_revision','current_inputs_sha256','current_inputs']='{}'::jsonb
    AND e.payload->>'schema'='native_worker_profile_claim_change_v1' AND e.payload->>'transition_id'=p.id::text
    AND e.payload->'original_decision_sha256'=p.identity#>'{original_prepare,decision_sha256}'
    AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(e.payload->'previous_claim')::text AND h.valid)
    AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(e.payload->'current_claim')::text AND h.valid)
    AND CASE WHEN e.payload#>>'{previous_claim,controller_generation}' ~ '^[1-9][0-9]{0,18}$'
      AND e.payload#>>'{previous_claim,controller_fencing_token}' ~ '^[1-9][0-9]{0,18}$'
      AND e.payload#>>'{current_claim,controller_generation}' ~ '^[1-9][0-9]{0,18}$'
      AND e.payload#>>'{current_claim,controller_fencing_token}' ~ '^[1-9][0-9]{0,18}$'
     THEN (e.payload#>>'{current_claim,controller_generation}')::numeric=(e.payload#>>'{previous_claim,controller_generation}')::numeric+1
      AND (e.payload#>>'{current_claim,controller_fencing_token}')::numeric=(e.payload#>>'{previous_claim,controller_fencing_token}')::numeric+1 ELSE false END
    AND jsonb_typeof(e.payload->'parent_revision')='number' AND CASE WHEN e.payload->>'parent_revision' ~ '^[1-9][0-9]{0,18}$'
     THEN (e.payload->>'parent_revision')::numeric<=p.revision ELSE false END
    AND jsonb_typeof(e.payload->'owner_revision')='number' AND CASE WHEN e.payload->>'owner_revision' ~ '^[1-9][0-9]{0,18}$'
     THEN (e.payload->>'owner_revision')::numeric<=o.revision ELSE false END
    AND jsonb_typeof(e.payload->'current_inputs_sha256')='string' AND e.payload->>'current_inputs_sha256' ~ '^[0-9a-f]{64}$'
    AND EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=e.payload->'current_inputs' AND v.valid)
   WHEN e.action='claim_renewed' THEN e.permit_id IS NULL
    AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=e.payload::text AND h.valid)
   WHEN e.action='original_prepare_retained' THEN e.permit_id IS NULL
    AND e.payload-ARRAY['identity','state','revision','controller_claim','original','current']='{}'::jsonb
    AND e.payload->'identity'=p.identity AND e.payload->'original'=p.record->'original'
    AND jsonb_typeof(e.payload->'revision')='number' AND e.payload->>'revision'='1'
    AND e.payload->>'state'='preparing'
    AND EXISTS(SELECT 1 FROM profile_history_claims h WHERE h.claim_text=(e.payload->'controller_claim')::text AND h.valid)
    AND (NOT e.payload ? 'current' OR EXISTS(SELECT 1 FROM profile_history_ciphers v WHERE v.value=e.payload->'current' AND v.valid))
   WHEN e.action IN('profile_cas_issued','profile_cas_redeemed','profile_cas_dispatch_started',
    'original_return_retained','profile_cas_observed','profile_cas_no_effect') THEN q.valid AND e.permit_id=q.id
    AND e.payload-ARRAY['context','state','revision','settlement_token_sha256','dispatch_started_at','redeemed_at','original','observed','pool']='{}'::jsonb
    AND e.payload->'context'=q.context AND e.payload->'pool'=q.record->'pool'
    AND jsonb_typeof(e.payload->'revision')='number' AND CASE WHEN e.payload->>'revision' ~ '^[1-9][0-9]{0,18}$'
     THEN (e.payload->>'revision')::numeric<=q.revision ELSE false END
    AND e.payload->>'state' IN('issued','redeemed','unknown','observed','no_effect')
    AND (NOT e.payload ? 'original' OR e.payload->'original'=q.record->'original')
    AND (NOT e.payload ? 'observed' OR e.payload->'observed'=q.record->'observed')
   ELSE false END ELSE false END,false) AS valid,
  COALESCE(p.managed_current AND (e.permit_id IS NULL OR q.managed_current),false) AS managed_current,
  CASE WHEN e.action='right_captured' THEN COALESCE(right_row.settled,false)
   WHEN e.action='replacement_reserved' THEN COALESCE(replacement_mapping.settled,false)
   WHEN e.action='retirement_seed_retained' THEN COALESCE(retirement_mapping.settled,false)
   WHEN e.permit_id IS NOT NULL THEN COALESCE(q.settled,false) ELSE COALESCE(pr.settled,false) END AS settled
 FROM public.capacity_native_worker_profile_events e LEFT JOIN profile_parents p ON p.id=e.transition_id
 LEFT JOIN profile_parent_rows pr ON pr.id=e.transition_id
 LEFT JOIN profile_owners o ON o.policy_id=e.policy_id AND o.namespace=e.namespace
 LEFT JOIN profile_permits q ON q.id=e.permit_id
 LEFT JOIN profile_right_rows right_row ON e.action='right_captured' AND right_row.kind=e.payload->>'entity_kind'
  AND right_row.id=e.payload->>'entity_id'
 LEFT JOIN attempts a ON a.id=right_row.attempt_id
 LEFT JOIN attempts replacement_a ON e.action='replacement_reserved' AND replacement_a.id::text=e.payload->>'id'
 LEFT JOIN profile_children replacement_mapping ON replacement_mapping.transition_id=e.transition_id
  AND replacement_mapping.attempt_id=replacement_a.id AND replacement_mapping.kind='replacement'
 LEFT JOIN plans retirement_plan ON e.action='retirement_seed_retained' AND retirement_plan.id::text=e.payload->>'plan_id'
 LEFT JOIN profile_children retirement_mapping ON retirement_mapping.transition_id=e.transition_id
  AND retirement_mapping.member_plan_id=retirement_plan.id AND retirement_mapping.kind='retirement'
 LEFT JOIN profile_event_pools event_pool ON event_pool.id=e.id
 WHERE e.policy_id=$1 OR e.transition_id IN(SELECT id FROM profile_history_scope)
)`
