-- +goose Up
-- Dedicated profile transition control and custody. No Attempt/Node is invented
-- for an empty registry CAS; provider children keep their original113 identities.
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_profile_owners (
    policy_id UUID NOT NULL REFERENCES public.manifests(id),
    namespace TEXT NOT NULL,
    owner_id UUID NOT NULL,
	lease_owner TEXT NOT NULL,
	lease_executor_id UUID NOT NULL,
    source_commit TEXT NOT NULL CHECK (source_commit ~ '^[a-f0-9]{40}$'),
    scope_sha256 TEXT NOT NULL CHECK (scope_sha256 ~ '^[a-f0-9]{64}$'),
    generation BIGINT NOT NULL CHECK (generation > 0),
    fencing_token BIGINT NOT NULL CHECK (fencing_token > 0),
    revision BIGINT NOT NULL CHECK (revision > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (policy_id, namespace)
);

CREATE TABLE IF NOT EXISTS public.capacity_native_worker_profile_transitions (
    id UUID PRIMARY KEY,
    policy_id UUID NOT NULL REFERENCES public.manifests(id),
    namespace TEXT NOT NULL,
    source_commit TEXT NOT NULL CHECK (source_commit ~ '^[a-f0-9]{40}$'),
    owner_scope_sha256 TEXT NOT NULL CHECK (owner_scope_sha256 ~ '^[a-f0-9]{64}$'),
    generation BIGINT NOT NULL CHECK (generation > 0),
    fencing_token BIGINT NOT NULL CHECK (fencing_token > 0),
    state TEXT NOT NULL CHECK (state IN ('preparing','creating','warming','retiring','promoting','observed','cancelled','unknown')),
    revision BIGINT NOT NULL CHECK (revision > 0),
    identity JSONB NOT NULL CHECK (jsonb_typeof(identity) = 'object'),
    record JSONB NOT NULL CHECK (jsonb_typeof(record) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, policy_id, namespace),
    UNIQUE (policy_id, namespace, generation, fencing_token)
);
CREATE UNIQUE INDEX IF NOT EXISTS capacity_native_profile_one_active
    ON public.capacity_native_worker_profile_transitions(policy_id, namespace)
    WHERE state NOT IN ('observed','cancelled');
CREATE UNIQUE INDEX IF NOT EXISTS capacity_native_profile_one_active_pool
    ON public.capacity_native_worker_profile_transitions((identity->>'pool_uid'))
    WHERE state NOT IN ('observed','cancelled');
CREATE UNIQUE INDEX IF NOT EXISTS capacity_native_profile_one_active_registry
    ON public.capacity_native_worker_profile_transitions((identity#>>'{registry,uid}'))
    WHERE state NOT IN ('observed','cancelled');

CREATE TABLE IF NOT EXISTS public.capacity_native_worker_profile_children (
    transition_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    namespace TEXT NOT NULL,
    attempt_id UUID NOT NULL REFERENCES public.capacity_native_worker_attempts(id),
    kind TEXT NOT NULL CHECK (kind IN ('replacement','retirement')),
    member_plan_id UUID REFERENCES public.capacity_native_worker_member_plans(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (transition_id, attempt_id, kind),
    UNIQUE (attempt_id, kind),
    FOREIGN KEY (transition_id, policy_id, namespace)
        REFERENCES public.capacity_native_worker_profile_transitions(id, policy_id, namespace)
);
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_profile_permits (
    id UUID PRIMARY KEY,
    transition_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    namespace TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('issued','redeemed','unknown','observed','no_effect')),
    revision BIGINT NOT NULL CHECK (revision > 0),
    context JSONB NOT NULL CHECK (jsonb_typeof(context) = 'object'),
    record JSONB NOT NULL CHECK (jsonb_typeof(record) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (transition_id, policy_id, namespace)
        REFERENCES public.capacity_native_worker_profile_transitions(id, policy_id, namespace)
);
CREATE UNIQUE INDEX IF NOT EXISTS capacity_native_profile_one_unsettled_cas
    ON public.capacity_native_worker_profile_permits(transition_id)
    WHERE state NOT IN ('observed','no_effect');

CREATE TABLE IF NOT EXISTS public.capacity_native_worker_profile_events (
    id BIGSERIAL PRIMARY KEY,
    transition_id UUID NOT NULL REFERENCES public.capacity_native_worker_profile_transitions(id),
    permit_id UUID REFERENCES public.capacity_native_worker_profile_permits(id),
    policy_id UUID NOT NULL REFERENCES public.manifests(id),
    namespace TEXT NOT NULL,
    action TEXT NOT NULL,
    payload JSONB NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS capacity_native_profile_events_scope
    ON public.capacity_native_worker_profile_events(policy_id, namespace, id);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_claim_shape(v JSONB)
RETURNS BOOLEAN LANGUAGE SQL IMMUTABLE AS $$
 SELECT COALESCE(jsonb_typeof(v)='object'
  AND v-ARRAY['controller_generation','controller_fencing_token','lease_owner','lease_executor_id',
   'lease_expires_at','workflow_id','workflow_checksum','dispatch_job_id','dispatch_run_id',
   'dispatch_fencing_token','dispatch_envelope_sha256']='{}'::jsonb
  AND jsonb_typeof(v->'controller_generation')='number' AND (v->>'controller_generation') ~ '^[1-9][0-9]*$'
  AND jsonb_typeof(v->'controller_fencing_token')='number' AND (v->>'controller_fencing_token') ~ '^[1-9][0-9]*$'
  AND jsonb_typeof(v->'dispatch_fencing_token')='number' AND (v->>'dispatch_fencing_token') ~ '^[1-9][0-9]*$'
  AND jsonb_typeof(v->'lease_owner')='string' AND octet_length(v->>'lease_owner') BETWEEN 1 AND 256
  AND btrim(v->>'lease_owner')=v->>'lease_owner'
  AND jsonb_typeof(v->'lease_executor_id')='string'
  AND (v->>'lease_executor_id') ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'
  AND (v->>'lease_executor_id')<>'00000000-0000-0000-0000-000000000000'
  AND jsonb_typeof(v->'workflow_id')='string'
  AND (v->>'workflow_id') ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'
  AND (v->>'workflow_id')<>'00000000-0000-0000-0000-000000000000'
  AND jsonb_typeof(v->'dispatch_job_id')='string'
  AND (v->>'dispatch_job_id') ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'
  AND (v->>'dispatch_job_id')<>'00000000-0000-0000-0000-000000000000'
  AND jsonb_typeof(v->'dispatch_run_id')='string'
  AND (v->>'dispatch_run_id') ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'
  AND (v->>'dispatch_run_id')<>'00000000-0000-0000-0000-000000000000'
  AND jsonb_typeof(v->'workflow_checksum')='string' AND (v->>'workflow_checksum') ~ '^[a-f0-9]{64}$'
  AND jsonb_typeof(v->'dispatch_envelope_sha256')='string' AND (v->>'dispatch_envelope_sha256') ~ '^[a-f0-9]{64}$'
  AND jsonb_typeof(v->'lease_expires_at')='string'
  AND (v->>'lease_expires_at') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$',false)
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_original_shape(v JSONB)
RETURNS BOOLEAN LANGUAGE SQL IMMUTABLE AS $$
 SELECT COALESCE(jsonb_typeof(v)='object'
  AND v-ARRAY['intent_generation','intent_fencing_token','lease_owner','lease_executor_id','lease_expires_at',
   'workflow_id','workflow_checksum','dispatch_job_id','dispatch_run_id','dispatch_fencing_token',
   'dispatch_envelope_sha256','decision_sha256']='{}'::jsonb
  AND jsonb_typeof(v->'decision_sha256')='string' AND (v->>'decision_sha256') ~ '^[a-f0-9]{64}$'
  AND public.capacity_native_profile_claim_shape((v-ARRAY['intent_generation','intent_fencing_token','decision_sha256'])
   ||jsonb_build_object('controller_generation',v->'intent_generation','controller_fencing_token',v->'intent_fencing_token')),false)
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_retained()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Native profile history is retained';
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_child_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p public.capacity_native_worker_profile_transitions%ROWTYPE;
        a public.capacity_native_worker_attempts%ROWTYPE;
BEGIN
    IF TG_OP<>'INSERT' THEN
        RAISE EXCEPTION 'Native profile child identity is retained';
    END IF;
    SELECT * INTO p FROM public.capacity_native_worker_profile_transitions
        WHERE id=NEW.transition_id AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND OR p.state IN('observed','cancelled') THEN
        RAISE EXCEPTION 'same current Native profile parent required';
    END IF;
    SELECT * INTO a FROM public.capacity_native_worker_attempts WHERE id=NEW.attempt_id;
    IF NOT FOUND OR a.policy_id<>p.policy_id OR a.namespace<>p.namespace
       OR a.attempt->>'source_commit' IS DISTINCT FROM p.source_commit
       OR a.attempt->>'policy_checksum' IS DISTINCT FROM p.identity->>'policy_checksum'
       OR a.attempt->>'pool_uid' IS DISTINCT FROM p.identity->>'pool_uid'
       OR a.attempt->>'pool_epoch' IS DISTINCT FROM p.identity->>'epoch'
       OR NEW.kind='replacement' AND (a.attempt->>'profile' IS DISTINCT FROM p.identity->>'to_profile'
          OR a.generation<>p.generation OR a.fencing_token<>p.fencing_token OR NEW.member_plan_id IS NOT NULL)
       OR NEW.kind='retirement' AND (a.attempt->>'profile' IS DISTINCT FROM p.identity->>'from_profile'
          OR NEW.member_plan_id IS NULL) THEN
        RAISE EXCEPTION 'original same-profile-parent attempt required';
    END IF;
    IF NEW.kind='retirement' AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans
       WHERE id=NEW.member_plan_id AND attempt_id=NEW.attempt_id AND policy_id=NEW.policy_id
       AND namespace=NEW.namespace AND kind='retirement' AND mode='admitted') THEN
        RAISE EXCEPTION 'separate admitted retirement child required';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_owner_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE changed BOOLEAN;
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'Native profile controller identity is retained';
    END IF;
    IF COALESCE(NEW.lease_owner,'')='' THEN
        RAISE EXCEPTION 'actual Native profile lease owner required';
    END IF;
    IF TG_OP='UPDATE' THEN
        changed := NEW.owner_id<>OLD.owner_id OR NEW.lease_owner<>OLD.lease_owner
                   OR NEW.lease_executor_id<>OLD.lease_executor_id
                   OR NEW.source_commit<>OLD.source_commit OR NEW.scope_sha256<>OLD.scope_sha256;
        IF NEW.policy_id<>OLD.policy_id OR NEW.namespace<>OLD.namespace OR NEW.revision<>OLD.revision+1
           OR changed AND (NEW.generation<>OLD.generation+1 OR NEW.fencing_token<>OLD.fencing_token+1)
           OR NOT changed AND (NEW.generation<>OLD.generation OR NEW.fencing_token<>OLD.fencing_token) THEN
            RAISE EXCEPTION 'monotone Native profile controller claim required';
        END IF;
        IF changed AND EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_permits
            WHERE policy_id=OLD.policy_id AND namespace=OLD.namespace AND state IN('issued','redeemed','unknown')) THEN
            RAISE EXCEPTION 'old Native profile rights require explicit closure, never lease expiry';
        END IF;
        -- The controller owns the whole physical transition, not only its
        -- most recent registry CAS. Another family/lane cannot be forgotten
        -- when the old controller lease expires. Read selectors are not rights.
        IF changed AND EXISTS(
            WITH scopes AS (
                SELECT identity->>'pool_uid' AS pool,identity#>>'{registry,uid}' AS registry
                FROM public.capacity_native_worker_profile_transitions
                WHERE policy_id=OLD.policy_id AND namespace=OLD.namespace
            ), a AS (
                SELECT DISTINCT x.id,x.state FROM public.capacity_native_worker_attempts x
                JOIN scopes s ON x.attempt->>'pool_uid'=s.pool OR x.attempt#>>'{registry,uid}'=s.registry
            ), unsafe AS (
                SELECT 1 FROM a WHERE state NOT IN('admitted','draining','absent')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_phase_permits x JOIN a ON a.id=x.attempt_id
                    WHERE x.state NOT IN('observed','no_effect')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_abort_permits x JOIN a ON a.id=x.attempt_id
                    WHERE x.state NOT IN('observed','no_effect')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_network_permits x JOIN a ON a.id=x.attempt_id
                    WHERE x.state NOT IN('observed','no_effect')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_member_permits x JOIN a ON a.id=x.attempt_id
                    WHERE x.state NOT IN('preparing','observed','no_effect','member_absent')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_readiness_runs x JOIN a ON a.id=x.attempt_id
                    WHERE x.record->'closed' IS DISTINCT FROM 'true'::jsonb
                UNION ALL SELECT 1 FROM public.capacity_native_worker_workload_permits x JOIN scopes s
                    ON x.context->>'pool_uid'=s.pool OR x.context#>>'{registry,uid}'=s.registry
                    WHERE x.state NOT IN('observed','no_effect')
                UNION ALL SELECT 1 FROM a LEFT JOIN public.capacity_native_worker_original_returns r ON r.attempt_id=a.id
                    WHERE a.state NOT IN('reserved','absent') AND
                    (r.attempt_id IS NULL OR NOT r.capture_complete OR r.error_class<>'' OR octet_length(r.wire)=0)
                UNION ALL SELECT 1 FROM public.capacity_native_worker_phase_permits x JOIN a ON a.id=x.attempt_id
                    WHERE COALESCE(x.record->>'settlement_token_sha256','')<>'' AND
                    (jsonb_typeof(x.record->'original') IS DISTINCT FROM 'object'
                     OR x.record#>'{original,transport_completed}' IS DISTINCT FROM 'true'::jsonb
                     OR COALESCE(x.record#>>'{original,original_return}','')='')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_abort_permits x JOIN a ON a.id=x.attempt_id
                    WHERE COALESCE(x.record->>'token_sha256','')<>'' AND
                    (jsonb_typeof(x.record->'original') IS DISTINCT FROM 'object'
                     OR x.record#>'{original,capture_complete}' IS DISTINCT FROM 'true'::jsonb
                     OR COALESCE(x.record#>>'{original,error_class}','')<>''
                     OR COALESCE(x.record#>>'{original,original_return}','')='')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_network_permits x JOIN a ON a.id=x.attempt_id
                    WHERE (x.record ? 'original' OR x.state<>'issued') AND
                    (x.record->'original_caller_closed' IS DISTINCT FROM 'true'::jsonb
                     OR jsonb_typeof(x.record->'original') IS DISTINCT FROM 'object'
                     OR x.record#>'{original,capture_complete}' IS DISTINCT FROM 'true'::jsonb
                     OR COALESCE(x.record#>>'{original,error_class}','')<>'')
                UNION ALL SELECT 1 FROM public.capacity_native_worker_member_permits x JOIN a ON a.id=x.attempt_id
                    WHERE (x.record ? 'dispatch_started_at' OR COALESCE(x.record->>'settlement_token_sha256','')<>'')
                    AND NOT(x.state='no_effect' AND COALESCE(x.record->>'settlement_token_sha256','')='')
                    AND jsonb_typeof(x.record->'original') IS DISTINCT FROM 'object'
            ) SELECT 1 FROM unsafe
        ) THEN
            RAISE EXCEPTION 'every Native physical family and original must close before controller takeover';
        END IF;
        IF (NEW.source_commit<>OLD.source_commit OR NEW.scope_sha256<>OLD.scope_sha256)
           AND EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions
             WHERE policy_id=OLD.policy_id AND namespace=OLD.namespace AND state NOT IN('observed','cancelled')) THEN
            RAISE EXCEPTION 'active Native profile parent prevents Source replacement';
        END IF;
    ELSIF NEW.generation<>1 OR NEW.fencing_token<>1 OR NEW.revision<>1 THEN
        RAISE EXCEPTION 'first Native profile controller claim starts once';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_parent_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE i JSONB; r JSONB;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Native profile parent is retained';
    END IF;
    i := NEW.identity; r := NEW.record;
    IF i->>'schema' IS DISTINCT FROM 'native_worker_profile_transition_identity_v1'
       OR i->>'id' IS DISTINCT FROM NEW.id::text
       OR i->>'policy_id' IS DISTINCT FROM NEW.policy_id::text
       OR i->>'namespace' IS DISTINCT FROM NEW.namespace
       OR i->>'source_commit' IS DISTINCT FROM NEW.source_commit
       OR i->>'owner_scope_sha256' IS DISTINCT FROM NEW.owner_scope_sha256
       OR i#>>'{original_prepare,intent_generation}' IS DISTINCT FROM NEW.generation::text
       OR i#>>'{original_prepare,intent_fencing_token}' IS DISTINCT FROM NEW.fencing_token::text
       OR COALESCE(i->>'policy_checksum','') !~ '^[a-f0-9]{64}$'
       OR COALESCE(i->>'original_cohort_sha256','') !~ '^[a-f0-9]{64}$'
       OR COALESCE(i->>'original_assessment_sha256','') !~ '^[a-f0-9]{64}$'
       OR COALESCE(i->>'original_reservation_sha256','') !~ '^[a-f0-9]{64}$'
       OR COALESCE(i->>'owner','') = '' OR jsonb_typeof(i->'registry') IS DISTINCT FROM 'object'
       OR jsonb_typeof(i->'reader') IS DISTINCT FROM 'object' OR jsonb_typeof(i->'writer') IS DISTINCT FROM 'object'
       OR jsonb_typeof(i->'target_units') IS DISTINCT FROM 'number' OR (i->>'target_units')::bigint NOT BETWEEN 1 AND 100000
       OR jsonb_typeof(i->'replacement_units') IS DISTINCT FROM 'number' OR (i->>'replacement_units')::bigint NOT BETWEEN 1 AND 100000
       OR (i->>'replacement_units')::bigint < (i->>'target_units')::bigint
       OR jsonb_typeof(i->'reservation') IS DISTINCT FROM 'object'
       OR i#>>'{reservation,schema}' IS DISTINCT FROM 'capacity_market_v1'
       OR i#>>'{reservation,profile}' IS DISTINCT FROM i->>'to_profile'
       OR jsonb_typeof(i#>'{reservation,units}') IS DISTINCT FROM 'number'
       OR i#>>'{reservation,units}' IS DISTINCT FROM i->>'replacement_units'
       OR jsonb_typeof(i#>'{reservation,cost_micros}') IS DISTINCT FROM 'number'
       OR (i#>>'{reservation,cost_micros}')::bigint < 0
       OR jsonb_typeof(i#>'{reservation,quotas}') IS DISTINCT FROM 'array'
       OR jsonb_array_length(i#>'{reservation,quotas}') NOT BETWEEN 1 AND 256
       OR jsonb_typeof(i->'original_cohort') IS DISTINCT FROM 'array'
       OR jsonb_array_length(i->'original_cohort') > 100000
       OR COALESCE(i->>'from_profile','') = '' OR COALESCE(i->>'to_profile','') = ''
       OR i->>'from_profile' = i->>'to_profile'
       OR r->'identity' IS DISTINCT FROM i
       OR r->>'state' IS DISTINCT FROM NEW.state
       OR r->>'revision' IS DISTINCT FROM NEW.revision::text
       OR jsonb_typeof(r->'original') IS DISTINCT FROM 'object'
       OR public.capacity_native_profile_original_shape(i->'original_prepare') IS NOT TRUE
       OR public.capacity_native_profile_claim_shape(r->'controller_claim') IS NOT TRUE THEN
        RAISE EXCEPTION 'exact Native profile parent identity and custody required';
    END IF;
    IF TG_OP = 'UPDATE' AND
       (NEW.id <> OLD.id OR NEW.policy_id <> OLD.policy_id OR NEW.namespace <> OLD.namespace
        OR NEW.source_commit <> OLD.source_commit OR NEW.owner_scope_sha256 <> OLD.owner_scope_sha256
        OR NEW.generation <> OLD.generation OR NEW.fencing_token <> OLD.fencing_token
        OR NEW.identity IS DISTINCT FROM OLD.identity OR NEW.created_at <> OLD.created_at
        OR NEW.record->'original' IS DISTINCT FROM OLD.record->'original'
        OR NEW.revision <> OLD.revision + 1
        OR OLD.state IN ('observed','cancelled') AND NEW.state <> OLD.state) THEN
        RAISE EXCEPTION 'Native profile original parent is immutable';
    END IF;
    IF NEW.state IN('observed','cancelled') AND EXISTS(
        SELECT 1 FROM public.capacity_native_worker_profile_permits
        WHERE transition_id=NEW.id AND state NOT IN('observed','no_effect')) THEN
        RAISE EXCEPTION 'Native profile terminal parent cannot hide an unresolved original';
    END IF;
    IF NEW.state='cancelled' AND EXISTS(
        SELECT 1 FROM public.capacity_native_worker_profile_children c
        JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id
        WHERE c.transition_id=NEW.id AND c.kind='replacement' AND a.state<>'absent') THEN
        RAISE EXCEPTION 'Native profile cancellation retains every possible replacement';
    END IF;
    IF NEW.state='observed' AND EXISTS(
        SELECT 1 FROM public.capacity_native_worker_profile_children c
        JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id
        LEFT JOIN public.capacity_native_worker_member_plans m ON m.id=c.member_plan_id
        WHERE c.transition_id=NEW.id AND
          (c.kind='replacement' AND a.state<>'admitted'
            OR c.kind='retirement' AND (a.state<>'absent' OR m.state IS DISTINCT FROM 'settled'))) THEN
        RAISE EXCEPTION 'Native profile completion requires exact settled cohorts';
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_permit_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p public.capacity_native_worker_profile_transitions%ROWTYPE;
        o public.capacity_native_worker_profile_owners%ROWTYPE;
        c JSONB; r JSONB; claim JSONB; deadline TIMESTAMPTZ;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Native profile permit is retained';
    END IF;
    c := NEW.context; r := NEW.record; claim := c#>'{parent,controller_claim}';
    SELECT * INTO p FROM public.capacity_native_worker_profile_transitions
        WHERE id=NEW.transition_id AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'same Native profile parent required';
    END IF;
    IF c->>'schema' IS DISTINCT FROM 'native_worker_profile_transition_context_v1'
       OR c->>'permit_origin' IS DISTINCT FROM 'profile_transition_v1'
       OR c->>'permit_id' IS DISTINCT FROM NEW.id::text
       OR c->>'transition_id' IS DISTINCT FROM NEW.transition_id::text
       OR c->>'policy_id' IS DISTINCT FROM NEW.policy_id::text
       OR c->>'policy_checksum' IS DISTINCT FROM p.identity->>'policy_checksum'
       OR c->>'core_source_commit' IS DISTINCT FROM p.source_commit
       OR c->>'realm_uid' IS DISTINCT FROM p.identity->>'realm_uid'
       OR c->>'pool_uid' IS DISTINCT FROM p.identity->>'pool_uid'
       OR c->>'epoch' IS DISTINCT FROM p.identity->>'epoch'
       OR c->>'owner' IS DISTINCT FROM p.identity->>'owner'
       OR c->'registry' IS DISTINCT FROM p.identity->'registry'
       OR c->'actor' IS DISTINCT FROM p.identity->'writer'
       OR c->>'from_profile' IS DISTINCT FROM p.identity->>'from_profile'
       OR c->>'to_profile' IS DISTINCT FROM p.identity->>'to_profile'
       OR c#>>'{actor,capability}' IS DISTINCT FROM 'ensure_native_worker_pool'
       OR c#>>'{parent,schema}' IS DISTINCT FROM 'native_worker_profile_transition_parent_v1'
       OR c#>>'{parent,transition_id}' IS DISTINCT FROM NEW.transition_id::text
       OR c#>'{parent,original_prepare}' IS DISTINCT FROM p.identity->'original_prepare'
       OR COALESCE(c->>'phase','') NOT IN ('empty','migration')
       OR COALESCE(c->>'registry_sha256','') !~ '^[a-f0-9]{64}$'
       OR COALESCE(c->>'pool_evidence_sha256','') !~ '^[a-f0-9]{64}$'
       OR jsonb_typeof(c->'not_after') IS DISTINCT FROM 'string'
       OR c->>'not_after' !~ 'Z$'
       OR public.capacity_native_profile_claim_shape(claim) IS NOT TRUE
       OR r->'context' IS DISTINCT FROM c
       OR r->>'state' IS DISTINCT FROM NEW.state
       OR r->>'revision' IS DISTINCT FROM NEW.revision::text
       OR jsonb_typeof(r->'pool') IS DISTINCT FROM 'object'
       OR octet_length(r::text)>8388608 THEN
        RAISE EXCEPTION 'closed same-parent Native profile CAS context required';
    END IF;
    deadline := (c->>'not_after')::timestamptz;
    IF (deadline <= (claim->>'lease_expires_at')::timestamptz) IS NOT TRUE THEN
        RAISE EXCEPTION 'Native profile child cannot exceed captured lease';
    END IF;
    IF TG_OP = 'UPDATE' AND
       (NEW.id <> OLD.id OR NEW.transition_id <> OLD.transition_id OR NEW.policy_id <> OLD.policy_id
        OR NEW.namespace <> OLD.namespace OR NEW.context IS DISTINCT FROM OLD.context
        OR NEW.created_at <> OLD.created_at OR NEW.revision <> OLD.revision + 1
        OR OLD.record ? 'settlement_token_sha256'
           AND NEW.record->'settlement_token_sha256' IS DISTINCT FROM OLD.record->'settlement_token_sha256'
        OR OLD.record ? 'original' AND NEW.record->'original' IS DISTINCT FROM OLD.record->'original'
        OR OLD.record ? 'observed' AND NEW.record->'observed' IS DISTINCT FROM OLD.record->'observed'
        OR NEW.record->'pool' IS DISTINCT FROM OLD.record->'pool'
        OR OLD.state IN ('observed','no_effect') AND NEW.state <> OLD.state) THEN
        RAISE EXCEPTION 'Native profile issued child and custody are immutable';
    END IF;
    IF NEW.state IN('redeemed','unknown','observed') AND
       (COALESCE(r->>'settlement_token_sha256','') !~ '^[a-f0-9]{64}$'
        OR jsonb_typeof(r->'redeemed_at') IS DISTINCT FROM 'string') THEN
        RAISE EXCEPTION 'Native profile exposed right retains its one redemption';
    END IF;
    IF NEW.state='observed' AND (jsonb_typeof(r->'original') IS DISTINCT FROM 'object'
        OR jsonb_typeof(r->'observed') IS DISTINCT FROM 'object') THEN
        RAISE EXCEPTION 'Native profile observation requires original and independent read';
    END IF;
    IF NEW.state='no_effect' AND jsonb_typeof(r->'observed') IS DISTINCT FROM 'object' THEN
        RAISE EXCEPTION 'Native profile explicit cancellation requires retained fresh read';
    END IF;
    IF TG_OP='UPDATE' AND NOT (
        OLD.state='issued' AND NEW.state IN('issued','redeemed','no_effect')
        OR OLD.state='redeemed' AND NEW.state IN('unknown')
        OR OLD.state='unknown' AND NEW.state IN('unknown','observed','no_effect')
        OR OLD.state IN('observed','no_effect') AND NEW.state=OLD.state) THEN
        RAISE EXCEPTION 'Native profile original right cannot be reset';
    END IF;
    -- A current lease gates only introduction/redeem of a right. Late custody
    -- and independent reconciliation remain receivable without a new claim.
    IF TG_OP = 'INSERT' OR (TG_OP = 'UPDATE' AND NEW.state='redeemed' AND OLD.state='issued') THEN
        SELECT * INTO o FROM public.capacity_native_worker_profile_owners
            WHERE policy_id=NEW.policy_id AND namespace=NEW.namespace FOR SHARE;
        IF NOT FOUND OR (p.state IN ('preparing','creating','warming','retiring','promoting')
           AND ((p.record->'controller_claim')-'lease_expires_at')=(claim-'lease_expires_at')
           AND (claim->>'lease_expires_at')::timestamptz <= (p.record#>>'{controller_claim,lease_expires_at}')::timestamptz
           AND o.source_commit=p.source_commit AND o.scope_sha256=p.owner_scope_sha256
           AND claim->>'controller_generation'=o.generation::text
           AND claim->>'controller_fencing_token'=o.fencing_token::text
           AND claim->>'lease_owner'=o.lease_owner
           AND claim->>'lease_executor_id'=o.lease_executor_id::text
           AND (claim->>'lease_expires_at')::timestamptz<=o.expires_at
           AND o.expires_at>clock_timestamp() AND deadline>clock_timestamp()) IS NOT TRUE THEN
            RAISE EXCEPTION 'fresh same-controller Native profile claim required';
        END IF;
        IF TG_OP='INSERT' AND (NEW.state<>'issued' OR NEW.revision<>1) THEN
            RAISE EXCEPTION 'Native profile child starts issued once';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS capacity_native_profile_parent_guard ON public.capacity_native_worker_profile_transitions;
DROP TRIGGER IF EXISTS capacity_native_profile_owner_guard ON public.capacity_native_worker_profile_owners;
CREATE TRIGGER capacity_native_profile_owner_guard BEFORE INSERT OR UPDATE OR DELETE
    ON public.capacity_native_worker_profile_owners FOR EACH ROW
    EXECUTE FUNCTION public.capacity_native_profile_owner_guard();
CREATE TRIGGER capacity_native_profile_parent_guard BEFORE INSERT OR UPDATE OR DELETE
    ON public.capacity_native_worker_profile_transitions FOR EACH ROW
    EXECUTE FUNCTION public.capacity_native_profile_parent_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_permit_guard ON public.capacity_native_worker_profile_permits;
CREATE TRIGGER capacity_native_profile_permit_guard BEFORE INSERT OR UPDATE OR DELETE
    ON public.capacity_native_worker_profile_permits FOR EACH ROW
    EXECUTE FUNCTION public.capacity_native_profile_permit_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_children_retained ON public.capacity_native_worker_profile_children;
DROP TRIGGER IF EXISTS capacity_native_profile_child_guard ON public.capacity_native_worker_profile_children;
CREATE TRIGGER capacity_native_profile_child_guard BEFORE INSERT
    ON public.capacity_native_worker_profile_children FOR EACH ROW
    EXECUTE FUNCTION public.capacity_native_profile_child_guard();
CREATE TRIGGER capacity_native_profile_children_retained BEFORE UPDATE OR DELETE
    ON public.capacity_native_worker_profile_children FOR EACH ROW
    EXECUTE FUNCTION public.capacity_native_profile_retained();

-- A durable parent fences the gap between the SQL grant and the remote CAS.
-- Only introductions/redeems participate: late return/observation/absence
-- custody remains writable, even after the controller lease has expired.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_right_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE x JSONB; prior JSONB; a JSONB; target_attempt UUID;
        p public.capacity_native_worker_profile_transitions%ROWTYPE;
        o public.capacity_native_worker_profile_owners%ROWTYPE;
        claim JSONB; retirement BOOLEAN; right_context JSONB; deadline TIMESTAMPTZ;
BEGIN
    x:=to_jsonb(NEW);
    IF TG_OP='UPDATE' THEN prior:=to_jsonb(OLD); END IF;
    IF TG_TABLE_NAME='capacity_native_worker_attempts' THEN
        IF NOT (TG_OP='INSERT' OR (prior->>'state'='reserved' AND x->>'state'='send_started')) THEN RETURN NEW; END IF;
        a:=x->'attempt'; target_attempt:=(x->>'id')::uuid;
    ELSE
        IF NOT ((x->>'state'='issued' AND (TG_OP='INSERT' OR prior->>'state'='preparing'))
            OR (TG_OP='UPDATE' AND prior->>'state'='issued' AND x->>'state'='redeemed')) THEN RETURN NEW; END IF;
        target_attempt:=(x->>'attempt_id')::uuid;
        SELECT attempt INTO a FROM public.capacity_native_worker_attempts WHERE id=target_attempt;
        IF NOT FOUND THEN RAISE EXCEPTION 'Native profile right requires real Attempt'; END IF;
    END IF;
    SELECT * INTO p FROM public.capacity_native_worker_profile_transitions
        WHERE state NOT IN('observed','cancelled')
          AND (identity->>'pool_uid'=a->>'pool_uid'
            OR identity#>>'{registry,uid}'=a#>>'{registry,uid}');
    IF NOT FOUND THEN RETURN NEW; END IF;
    IF a->>'policy_id' IS DISTINCT FROM p.policy_id::text
       OR a->>'source_commit' IS DISTINCT FROM p.source_commit
       OR a->>'policy_checksum' IS DISTINCT FROM p.identity->>'policy_checksum'
       OR a->>'pool_epoch' IS DISTINCT FROM p.identity->>'epoch' THEN
        RAISE EXCEPTION 'Native profile parent fences foreign or old physical rights';
    END IF;
    -- Stock scheduler placement for an exact serving incumbent is not a
    -- transition-created physical right. Keep its original placement deadline
    -- and existing Member guards; begin retirement fences this route.
    IF TG_TABLE_NAME='capacity_native_worker_member_permits' AND x->>'action'='bind_pod'
       AND a->>'profile'=p.identity->>'from_profile' THEN
        right_context:=x->'context';
        IF (p.state IN('preparing','creating','warming','retiring')
           AND a->>'state'='admitted' AND a->>'namespace'=p.namespace
           AND a->'pool_uid'=p.identity->'pool_uid' AND a->'registry'=p.identity->'registry'
           AND x->>'capability'='ensure_native_worker_pod_placement'
           AND x->>'policy_id'=p.policy_id::text AND x->>'namespace'=p.namespace
           AND NOT (x->'record' ? 'profile_claim')
           AND right_context->>'mode'='admitted'
           AND right_context->'profile'=a->'profile' AND right_context->'physical'=a->'physical'
           AND right_context->'birth_sha256'=a->'birth_sha256'
           AND right_context->'policy_checksum'=a->'policy_checksum'
           AND right_context->'core_source_commit'=a->'source_commit'
           AND right_context->'intent_generation'=a->'generation'
           AND right_context->'fencing_token'=a->'fencing_token'
           AND right_context->'pool_uid'=p.identity->'pool_uid' AND right_context->'epoch'=p.identity->'epoch'
           AND right_context->'registry'=p.identity->'registry'
           AND right_context->'realm_namespace'=p.identity#>'{registry,namespace}'
           AND right_context->'realm_uid'=p.identity->'realm_uid' AND right_context->'owner'=p.identity->'owner'
           AND right_context#>'{node,uid}'=a->'node_uid'
           AND right_context#>'{node,provider_id}'=a#>'{physical,provider_id}'
           AND COALESCE(right_context->>'admission_receipt_sha256','') ~ '^[0-9a-f]{64}$'
           AND EXISTS(SELECT 1 FROM jsonb_array_elements(p.identity->'original_cohort') cohort
               JOIN public.manifests binding ON binding.id=p.policy_id AND binding.kind='capacity_policy'
               CROSS JOIN LATERAL jsonb_array_elements(binding.spec#>'{native_worker_pool_binding,profiles}') profile
               WHERE binding.active AND binding.checksum=p.identity->>'policy_checksum'
                 AND cohort->>'attempt_id'=target_attempt::text AND cohort->'node_uid'=a->'node_uid'
                 AND cohort->'provider_id'=a#>'{physical,provider_id}' AND cohort->'profile'=a->'profile'
                 AND cohort->'birth_sha256'=a->'birth_sha256' AND cohort->'physical_spec_sha256'=a->'physical_spec_sha256'
                 AND cohort->'admission_receipt_sha256'=right_context->'admission_receipt_sha256'
                 AND profile->'profile'=a->'profile'
                 AND profile->'registration_binding_sha256'=cohort->'registration_binding_sha256')
           AND EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans placement
               WHERE placement.id::text=x->>'plan_id' AND placement.attempt_id=target_attempt
                 AND placement.policy_id=p.policy_id AND placement.namespace=p.namespace
                 AND placement.kind='placement' AND placement.mode='admitted'
                 AND placement.subject_uid::text=x->>'subject_uid'
                 AND placement.identity->>'parent_kind'='stock_scheduler_v1'
                 AND placement.identity->'source_commit'=a->'source_commit'
                 AND placement.identity->'policy_checksum'=a->'policy_checksum'
                 AND placement.identity->'generation'=a->'generation' AND placement.identity->'fence'=a->'fencing_token'
                 AND placement.identity->'realm_uid'=p.identity->'realm_uid'
                 AND placement.identity->'pool_uid'=p.identity->'pool_uid' AND placement.identity->'epoch'=p.identity->'epoch'
                 AND placement.identity->'birth_sha256'=a->'birth_sha256'
                 AND (placement.state='active' OR (TG_OP='INSERT' AND placement.state='preparing'))
                 AND (right_context->>'not_after')::timestamptz>clock_timestamp()
                 AND (right_context->>'not_after')::timestamptz<=(placement.identity->>'parent_not_after')::timestamptz)
           AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans retiring
               WHERE retiring.attempt_id=target_attempt AND retiring.kind='retirement'
                 AND retiring.state NOT IN('settled','cancelled'))) IS NOT TRUE THEN
            RAISE EXCEPTION 'incumbent placement requires its exact serving cohort and ordinary plan';
        END IF;
        RETURN NEW;
    END IF;
    claim:=p.record->'controller_claim';
    SELECT * INTO o FROM public.capacity_native_worker_profile_owners
        WHERE policy_id=p.policy_id AND namespace=p.namespace;
    IF NOT FOUND OR (public.capacity_native_profile_claim_shape(claim)
       AND o.source_commit=p.source_commit AND o.scope_sha256=p.owner_scope_sha256
       AND claim->>'controller_generation'=o.generation::text
       AND claim->>'controller_fencing_token'=o.fencing_token::text
       AND claim->>'lease_owner'=o.lease_owner
       AND claim->>'lease_executor_id'=o.lease_executor_id::text
       AND (claim->>'lease_expires_at')::timestamptz<=o.expires_at
       AND o.expires_at>clock_timestamp() AND (claim->>'lease_expires_at')::timestamptz>clock_timestamp()) IS NOT TRUE THEN
        RAISE EXCEPTION 'same current Native profile controller required';
    END IF;
    retirement:=EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children c
        WHERE c.transition_id=p.id AND c.attempt_id=target_attempt AND c.kind='retirement'
          AND c.member_plan_id::text=COALESCE(x->>'plan_id',x#>>'{record,admitted_plan_id}'));
    IF TG_TABLE_NAME='capacity_native_worker_attempts' AND TG_OP='INSERT' THEN
        IF p.state<>'creating' OR a->>'profile' IS DISTINCT FROM p.identity->>'to_profile'
           OR a->'generation' IS DISTINCT FROM p.identity#>'{original_prepare,intent_generation}'
           OR a->'fencing_token' IS DISTINCT FROM p.identity#>'{original_prepare,intent_fencing_token}' THEN
            RAISE EXCEPTION 'Native replacement must derive from original prepare';
        END IF;
    ELSIF NOT retirement AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children c
        WHERE c.transition_id=p.id AND c.attempt_id=target_attempt AND c.kind='replacement') THEN
        RAISE EXCEPTION 'unmapped Native right cannot cross active profile transition';
    END IF;
    IF TG_TABLE_NAME='capacity_native_worker_attempts' THEN
        right_context:=a;
        IF TG_OP='UPDATE' THEN
            SELECT (record->>'expires_at')::timestamptz INTO deadline
              FROM public.capacity_native_worker_command_contexts WHERE attempt_id=target_attempt;
            IF NOT FOUND OR (deadline>clock_timestamp()
                AND deadline<=(claim->>'lease_expires_at')::timestamptz) IS NOT TRUE THEN
                RAISE EXCEPTION 'original Native creation command remains capped by its captured claim';
            END IF;
        END IF;
    ELSE
        right_context:=COALESCE(x->'context',x#>'{record,context}');
        deadline:=COALESCE(right_context->>'not_after',right_context->>'expires_at')::timestamptz;
        IF (jsonb_typeof(right_context)='object' AND deadline>clock_timestamp()
            AND deadline<=(claim->>'lease_expires_at')::timestamptz) IS NOT TRUE THEN
            RAISE EXCEPTION 'Native child right must retain its own finite claim cap';
        END IF;
    END IF;
    -- Exact native SQL custody of each right introduction/redeem, including
    -- the actual126 claim. This never grants a send by itself. Existing
    -- immutable114/phase/network contexts remain in their own source tables.
    INSERT INTO public.capacity_native_worker_profile_events(transition_id,policy_id,namespace,action,payload)
    VALUES(p.id,p.policy_id,p.namespace,'right_captured',jsonb_build_object(
      'schema','native_worker_profile_right_capture_v1','transition_id',p.id::text,
      'entity_kind',TG_TABLE_NAME,'entity_id',x->>'id','attempt_id',target_attempt::text,
      'state',x->>'state','core_source_commit',p.source_commit,
      'controller_claim',claim,'right',right_context));
    RETURN NEW;
END
$$;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS capacity_native_profile_attempt_right ON public.capacity_native_worker_attempts;
CREATE TRIGGER capacity_native_profile_attempt_right BEFORE INSERT OR UPDATE ON public.capacity_native_worker_attempts
    FOR EACH ROW EXECUTE FUNCTION public.capacity_native_profile_right_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_phase_right ON public.capacity_native_worker_phase_permits;
CREATE TRIGGER capacity_native_profile_phase_right BEFORE INSERT OR UPDATE ON public.capacity_native_worker_phase_permits
    FOR EACH ROW EXECUTE FUNCTION public.capacity_native_profile_right_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_abort_right ON public.capacity_native_worker_abort_permits;
CREATE TRIGGER capacity_native_profile_abort_right BEFORE INSERT OR UPDATE ON public.capacity_native_worker_abort_permits
    FOR EACH ROW EXECUTE FUNCTION public.capacity_native_profile_right_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_network_right ON public.capacity_native_worker_network_permits;
CREATE TRIGGER capacity_native_profile_network_right BEFORE INSERT OR UPDATE ON public.capacity_native_worker_network_permits
    FOR EACH ROW EXECUTE FUNCTION public.capacity_native_profile_right_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_member_right ON public.capacity_native_worker_member_permits;
CREATE TRIGGER capacity_native_profile_member_right BEFORE INSERT OR UPDATE ON public.capacity_native_worker_member_permits
    FOR EACH ROW EXECUTE FUNCTION public.capacity_native_profile_right_guard();
DROP TRIGGER IF EXISTS capacity_native_profile_events_retained ON public.capacity_native_worker_profile_events;
CREATE TRIGGER capacity_native_profile_events_retained BEFORE UPDATE OR DELETE
    ON public.capacity_native_worker_profile_events FOR EACH ROW
    EXECUTE FUNCTION public.capacity_native_profile_retained();


-- Append-only successors for the explicit private126 admitted parent.
-- Source fragment only; included in migration126 after its tables/shape helpers.
-- Shape and relational fences do not replace Go's AEAD original/claim-chain,
-- protected demand, independent ALL-Pod/PDB cuts or final authorization clock.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_profile_retirement_scope(
    i JSONB, plan UUID, target UUID, policy UUID, ns TEXT,
    captured JSONB, require_current BOOLEAN, require_mapping BOOLEAN)
RETURNS BOOLEAN LANGUAGE plpgsql AS $$
DECLARE h JSONB; original JSONB; header JSONB; claim JSONB; admitted JSONB;
        a public.capacity_native_worker_attempts%ROWTYPE;
        p public.capacity_native_worker_profile_transitions%ROWTYPE;
        o public.capacity_native_worker_profile_owners%ROWTYPE;
        j public.capacity_dispatch_jobs%ROWTYPE;
BEGIN
    IF require_current IS NULL OR require_mapping IS NULL
       OR jsonb_typeof(i) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
    h:=i->'profile_parent';
    IF jsonb_typeof(h) IS DISTINCT FROM 'object'
       OR i->>'parent_kind' IS DISTINCT FROM 'profile_transition_v1' THEN RETURN false; END IF;
    IF (h-ARRAY['schema','transition_id','original_prepare','controller_claim'])<>'{}'::jsonb
       OR h->>'schema' IS DISTINCT FROM 'native_worker_profile_retirement_parent_v1'
       OR (h->>'transition_id' ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$') IS NOT TRUE
       OR h->>'transition_id'='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
    original:=h->'original_prepare'; header:=h->'controller_claim';
    IF jsonb_typeof(original) IS DISTINCT FROM 'object'
       OR jsonb_typeof(header) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
    IF public.capacity_native_profile_original_shape(original) IS NOT TRUE
       OR public.capacity_native_profile_claim_shape(header) IS NOT TRUE THEN RETURN false; END IF;
    admitted:=(header-ARRAY['controller_generation','controller_fencing_token'])
       ||jsonb_build_object('schema','native_worker_admitted_retirement_parent_v1',
           'intent_generation',header->'controller_generation',
           'intent_fencing_token',header->'controller_fencing_token',
           'decision_sha256',original->'decision_sha256');
    IF i->'admitted_parent' IS DISTINCT FROM admitted
       OR i->'generation' IS DISTINCT FROM header->'controller_generation'
       OR i->'fence' IS DISTINCT FROM header->'controller_fencing_token'
       OR i->'executor_id' IS DISTINCT FROM header->'lease_executor_id'
       OR i->'workflow_id' IS DISTINCT FROM header->'workflow_id'
       OR i->>'plan_id' IS DISTINCT FROM plan::text
       OR i->>'attempt_id' IS DISTINCT FROM target::text
       OR i->>'policy_id' IS DISTINCT FROM policy::text
       OR i->>'namespace' IS DISTINCT FROM ns
       OR i->>'kind' IS DISTINCT FROM 'retirement'
       OR i->>'mode' IS DISTINCT FROM 'admitted'
       OR jsonb_typeof(i->'parent_not_after') IS DISTINCT FROM 'string' THEN RETURN false; END IF;
    IF ((i->>'parent_not_after')::timestamptz<=(header->>'lease_expires_at')::timestamptz
       AND (header->>'controller_generation')::bigint>=(original->>'intent_generation')::bigint
       AND (header->>'controller_fencing_token')::bigint>=(original->>'intent_fencing_token')::bigint) IS NOT TRUE THEN RETURN false; END IF;
    -- Match the actual persisted original cohort, never a caller's Node/Attempt.
    SELECT * INTO p FROM public.capacity_native_worker_profile_transitions
      WHERE id::text=h->>'transition_id' AND policy_id=policy AND namespace=ns;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT * INTO a FROM public.capacity_native_worker_attempts
      WHERE id=target AND policy_id=policy AND namespace=ns;
    IF NOT FOUND THEN RETURN false; END IF;
    IF p.identity->'original_prepare' IS DISTINCT FROM original
       OR p.record->'identity' IS DISTINCT FROM p.identity
       OR p.identity->>'source_commit' IS DISTINCT FROM p.source_commit
       OR p.identity->>'owner_scope_sha256' IS DISTINCT FROM p.owner_scope_sha256
       OR i->>'source_commit' IS DISTINCT FROM p.source_commit
       OR a.attempt->>'source_commit' IS DISTINCT FROM p.source_commit
       OR i->'policy_checksum' IS DISTINCT FROM p.identity->'policy_checksum'
       OR a.attempt->'policy_checksum' IS DISTINCT FROM p.identity->'policy_checksum'
       OR i->'realm_uid' IS DISTINCT FROM p.identity->'realm_uid'
       OR i->'pool_uid' IS DISTINCT FROM p.identity->'pool_uid'
       OR a.attempt->'pool_uid' IS DISTINCT FROM p.identity->'pool_uid'
       OR i->'epoch' IS DISTINCT FROM p.identity->'epoch'
       OR a.attempt->'pool_epoch' IS DISTINCT FROM p.identity->'epoch'
       OR a.attempt->'registry' IS DISTINCT FROM p.identity->'registry'
       OR a.attempt->'profile' IS DISTINCT FROM p.identity->'from_profile'
       OR i->'subject_uid' IS DISTINCT FROM a.attempt->'node_uid'
       OR i->'birth_sha256' IS DISTINCT FROM a.attempt->'birth_sha256'
       OR jsonb_typeof(p.identity->'original_cohort') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
    IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(p.identity->'original_cohort') c
       WHERE c->>'attempt_id'=target::text
         AND c->'node_uid'=a.attempt->'node_uid'
         AND c->'provider_id'=a.attempt#>'{physical,provider_id}'
         AND c->'profile'=a.attempt->'profile'
         AND c->'birth_sha256'=a.attempt->'birth_sha256'
         AND c->'physical_spec_sha256'=a.attempt->'physical_spec_sha256') THEN RETURN false; END IF;
    IF require_mapping AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children c
       WHERE c.transition_id=p.id AND c.policy_id=policy AND c.namespace=ns
         AND c.attempt_id=target AND c.member_plan_id=plan AND c.kind='retirement') THEN RETURN false; END IF;
    -- A NULL capture is used only for the immutable plan header itself.
    IF captured IS NULL THEN captured:=header; END IF;
    IF jsonb_typeof(captured) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
    IF public.capacity_native_profile_claim_shape(captured) IS NOT TRUE THEN RETURN false; END IF;
    IF (((captured-'lease_expires_at')=(header-'lease_expires_at')
           AND (captured->>'lease_expires_at')::timestamptz>=(header->>'lease_expires_at')::timestamptz)
       OR ((captured->>'controller_generation')::bigint>(header->>'controller_generation')::bigint
           AND (captured->>'controller_fencing_token')::bigint>(header->>'controller_fencing_token')::bigint)) IS NOT TRUE THEN RETURN false; END IF;
    IF NOT require_current THEN RETURN true; END IF;
    -- Lock in the Store's owner -> transition -> dispatch order. Late custody
    -- never enters this branch and is independent of live holder/lease expiry.
    SELECT * INTO o FROM public.capacity_native_worker_profile_owners
      WHERE policy_id=policy AND namespace=ns FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT * INTO p FROM public.capacity_native_worker_profile_transitions
      WHERE id::text=h->>'transition_id' AND policy_id=policy AND namespace=ns FOR SHARE;
    IF NOT FOUND OR p.state<>'retiring' OR a.state NOT IN('admitted','draining') THEN RETURN false; END IF;
    claim:=p.record->'controller_claim';
    IF jsonb_typeof(claim) IS DISTINCT FROM 'object' THEN RETURN false; END IF;
    IF public.capacity_native_profile_claim_shape(claim) IS NOT TRUE THEN RETURN false; END IF;
    IF ((captured-'lease_expires_at')=(claim-'lease_expires_at')
       AND (captured->>'lease_expires_at')::timestamptz<=(claim->>'lease_expires_at')::timestamptz
       AND o.source_commit=p.source_commit AND o.scope_sha256=p.owner_scope_sha256
       AND claim->>'controller_generation'=o.generation::text
       AND claim->>'controller_fencing_token'=o.fencing_token::text
       AND claim->>'lease_owner'=o.lease_owner
       AND claim->>'lease_executor_id'=o.lease_executor_id::text
       AND (claim->>'lease_expires_at')::timestamptz<=o.expires_at) IS NOT TRUE THEN RETURN false; END IF;
    SELECT * INTO j FROM public.capacity_dispatch_jobs
      WHERE id::text=claim->>'dispatch_job_id' FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF (j.protocol='capacity_dispatch_prestart_v1'
       AND ((j.state='queued' AND j.started_at IS NULL)
         OR (j.state='started' AND j.started_at IS NOT NULL AND j.returned_at IS NULL))
       AND j.run_id::text=claim->>'dispatch_run_id'
       AND j.lease_owner::text=claim->>'lease_owner'
       AND j.fencing_token::text=claim->>'dispatch_fencing_token'
       AND j.envelope_sha256=claim->>'dispatch_envelope_sha256'
       AND encode(sha256(convert_to(j.envelope,'UTF8')),'hex')=j.envelope_sha256
       AND j.envelope::jsonb#>>'{policy,id}'=policy::text
       AND j.envelope::jsonb#>'{policy,checksum}'=p.identity->'policy_checksum'
       AND j.envelope::jsonb#>'{workflow,id}'=claim->'workflow_id'
       AND j.envelope::jsonb#>'{workflow,checksum}'=claim->'workflow_checksum'
       AND (claim->>'lease_expires_at')::timestamptz<=j.lease_expires_at
       AND (captured->>'lease_expires_at')::timestamptz>clock_timestamp()
       AND (claim->>'lease_expires_at')::timestamptz>clock_timestamp()
       AND o.expires_at>clock_timestamp() AND j.lease_expires_at>clock_timestamp()) IS NOT TRUE THEN RETURN false; END IF;
    RETURN true;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_member_plan_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN RAISE EXCEPTION 'native member plan history is retained'; END IF;
    IF NOT EXISTS (SELECT 1 FROM public.capacity_native_worker_attempts a
        WHERE a.id=NEW.attempt_id AND a.policy_id=NEW.policy_id AND a.namespace=NEW.namespace)
    THEN RAISE EXCEPTION 'native member plan attempt scope differs'; END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.revision<>1 OR NEW.state NOT IN ('preparing','active')
        THEN RAISE EXCEPTION 'native member plan must start before settlement'; END IF;
        IF NEW.record ?| ARRAY['provider_dispatch_started_at','network_dispatch_started_at','sealed_facts','physical_absence','node_absence']
        THEN RAISE EXCEPTION 'native member plan cannot insert prior dispatch or evidence'; END IF;
    ELSE
        IF NEW.id IS DISTINCT FROM OLD.id OR NEW.attempt_id IS DISTINCT FROM OLD.attempt_id
            OR NEW.policy_id IS DISTINCT FROM OLD.policy_id OR NEW.namespace IS DISTINCT FROM OLD.namespace
            OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.mode IS DISTINCT FROM OLD.mode
            OR NEW.subject_uid IS DISTINCT FROM OLD.subject_uid OR NEW.identity IS DISTINCT FROM OLD.identity
            OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.revision<>OLD.revision+1
            OR OLD.state IN ('settled','cancelled')
        THEN RAISE EXCEPTION 'native member plan identity or terminal history changed'; END IF;
        IF (OLD.record ? 'sealed_facts' AND NEW.record->'sealed_facts' IS DISTINCT FROM OLD.record->'sealed_facts')
            OR (OLD.record ? 'physical_absence' AND NEW.record->'physical_absence' IS DISTINCT FROM OLD.record->'physical_absence')
            OR (OLD.record ? 'node_absence' AND NEW.record->'node_absence' IS DISTINCT FROM OLD.record->'node_absence')
            OR (OLD.record ? 'provider_dispatch_started_at' AND
                (NEW.record->'provider_dispatch_started_at' IS DISTINCT FROM OLD.record->'provider_dispatch_started_at'
                 OR NEW.record->'provider_permit_id' IS DISTINCT FROM OLD.record->'provider_permit_id'))
            OR (OLD.record ? 'network_dispatch_started_at' AND
                (NEW.record->'network_dispatch_started_at' IS DISTINCT FROM OLD.record->'network_dispatch_started_at'
                 OR NEW.record->'network_permit_id' IS DISTINCT FROM OLD.record->'network_permit_id'))
        THEN RAISE EXCEPTION 'native member plan evidence or dispatch is immutable'; END IF;
        IF NEW.record ? 'provider_dispatch_started_at' AND NOT (OLD.record ? 'provider_dispatch_started_at') THEN
            IF ((NEW.kind='retirement' AND NEW.mode='never_admitted' AND OLD.state='active' AND NEW.state='active'
                AND jsonb_typeof(NEW.record->'provider_dispatch_started_at')='string'
                AND (NEW.record->>'provider_dispatch_started_at')::timestamptz IS NOT NULL
                AND (NEW.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])=
                    (OLD.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])
                AND EXISTS(SELECT 1 FROM public.capacity_native_worker_abort_permits a
                    WHERE a.id::text=NEW.record->>'provider_permit_id' AND a.attempt_id=NEW.attempt_id
                      AND a.policy_id=NEW.policy_id AND a.namespace=NEW.namespace AND a.state='issued'))
                OR (NEW.kind='retirement' AND NEW.mode='admitted' AND OLD.state='active' AND NEW.state='active'
                    AND NEW.identity->>'parent_kind' IN('admitted_retirement_v1','profile_transition_v1')
                    AND jsonb_typeof(NEW.record->'provider_dispatch_started_at')='string'
                    AND (NEW.record->>'provider_dispatch_started_at')::timestamptz IS NOT NULL
                    AND (NEW.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])=
                        (OLD.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])
                    AND EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits m
                        WHERE m.id::text=NEW.record->>'provider_permit_id'
                          AND m.plan_id=NEW.id AND m.attempt_id=NEW.attempt_id
                          AND m.policy_id=NEW.policy_id AND m.namespace=NEW.namespace
                          AND m.action='provider_destroy' AND m.capability='destroy_native_worker'
                          AND m.state='issued'
                          AND m.record#>>'{provider_context,permit_origin}'='admitted_retirement_v1'
                          AND m.record#>>'{provider_context,plan_id}'=NEW.id::text
                          AND ((NEW.identity->>'parent_kind'='admitted_retirement_v1'
                            AND NOT NEW.identity ? 'profile_parent'
                            AND (m.record#>'{provider_context,parent}')-'lease_expires_at'=
                              (NEW.identity->'admitted_parent')-'lease_expires_at')
                          OR (NEW.identity->>'parent_kind'='profile_transition_v1'
                            AND jsonb_typeof(m.record->'profile_claim')='object'
                            AND (m.context->>'not_after')::timestamptz>clock_timestamp()
                            AND public.capacity_native_profile_retirement_scope(
                              NEW.identity,NEW.id,NEW.attempt_id,NEW.policy_id,NEW.namespace,
                              m.record->'profile_claim',true,true)))))) IS NOT TRUE
            THEN
                IF NEW.mode='admitted' THEN
                    RAISE EXCEPTION 'native admitted provider dispatch requires its original issued retirement child';
                END IF;
                RAISE EXCEPTION 'native member provider dispatch requires its original issued abort permit';
            END IF;
        END IF;
        IF NEW.record ? 'network_dispatch_started_at' AND NOT (OLD.record ? 'network_dispatch_started_at') THEN
            IF ((NEW.kind='retirement' AND NEW.mode='never_admitted' AND OLD.state='active' AND NEW.state='active'
                AND jsonb_typeof(NEW.record->'network_dispatch_started_at')='string'
                AND (NEW.record->>'network_dispatch_started_at')::timestamptz IS NOT NULL
                AND (NEW.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])=
                    (OLD.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])
                AND EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits n
                    WHERE n.id::text=NEW.record->>'network_permit_id' AND n.attempt_id=NEW.attempt_id
                      AND n.policy_id=NEW.policy_id AND n.namespace=NEW.namespace AND n.action='remove' AND n.state='issued'))
                OR (NEW.kind='retirement' AND NEW.mode='admitted' AND OLD.state='active' AND NEW.state='active'
                    AND NEW.identity->>'parent_kind' IN('admitted_retirement_v1','profile_transition_v1')
                    AND jsonb_typeof(NEW.record->'network_dispatch_started_at')='string'
                    AND (NEW.record->>'network_dispatch_started_at')::timestamptz IS NOT NULL
                    AND (NEW.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])=
                        (OLD.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])
                    AND EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits n
                        WHERE n.id::text=NEW.record->>'network_permit_id' AND n.attempt_id=NEW.attempt_id
                          AND n.policy_id=NEW.policy_id AND n.namespace=NEW.namespace
                          AND n.action='remove' AND n.state='issued'
                          AND n.record->>'admitted_plan_id'=NEW.id::text
                          AND (NEW.identity->>'parent_kind'='admitted_retirement_v1'
                            AND NOT NEW.identity ? 'profile_parent'
                            OR NEW.identity->>'parent_kind'='profile_transition_v1'
                            AND n.expires_at>clock_timestamp()
                            AND EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_events e
                              WHERE e.transition_id::text=NEW.identity#>>'{profile_parent,transition_id}'
                                AND e.policy_id=NEW.policy_id AND e.namespace=NEW.namespace
                                AND e.action='right_captured'
                                AND e.payload->>'entity_kind'='capacity_native_worker_network_permits'
                                AND e.payload->>'entity_id'=n.id::text
                                AND e.payload->>'attempt_id'=NEW.attempt_id::text
                                AND e.payload->>'state'='issued'
                                AND e.payload->>'schema'='native_worker_profile_right_capture_v1'
                                AND e.payload->>'core_source_commit'=NEW.identity->>'source_commit'
                                AND jsonb_typeof(e.payload->'controller_claim')='object'
                                AND e.payload->'right'=jsonb_set(n.record->'context','{state}','"issued"'::jsonb)
                                AND public.capacity_native_profile_retirement_scope(
                                  NEW.identity,NEW.id,NEW.attempt_id,NEW.policy_id,NEW.namespace,
                                  e.payload->'controller_claim',true,true))
                            AND (SELECT count(*) FROM public.capacity_native_worker_profile_events e
                              WHERE e.transition_id::text=NEW.identity#>>'{profile_parent,transition_id}'
                                AND e.policy_id=NEW.policy_id AND e.namespace=NEW.namespace
                                AND e.action='right_captured'
                                AND e.payload->>'entity_kind'='capacity_native_worker_network_permits'
                                AND e.payload->>'entity_id'=n.id::text
                                AND e.payload->>'attempt_id'=NEW.attempt_id::text
                                AND e.payload->>'state'='issued')=1)))) IS NOT TRUE
            THEN RAISE EXCEPTION 'native member network dispatch requires its original issued remove permit'; END IF;
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_admitted_plan_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE parent jsonb;
BEGIN
    IF NEW.kind='retirement' AND NEW.mode='admitted'
       AND NEW.identity->>'parent_kind'='profile_transition_v1' THEN
        IF public.capacity_native_profile_retirement_scope(
            NEW.identity,NEW.id,NEW.attempt_id,NEW.policy_id,NEW.namespace,
            NULL,TG_OP='INSERT',TG_OP<>'INSERT') IS NOT TRUE THEN
            RAISE EXCEPTION 'profile retirement requires its exact retained historical parent and cohort';
        END IF;
        IF TG_OP='INSERT' AND (NEW.identity->>'parent_not_after')::timestamptz<=clock_timestamp() THEN
            RAISE EXCEPTION 'new profile retirement plan must retain a finite live cap';
        END IF;
        IF TG_OP='INSERT' AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions p
            WHERE p.id::text=NEW.identity#>>'{profile_parent,transition_id}'
              AND p.record->'controller_claim'=NEW.identity#>'{profile_parent,controller_claim}') THEN
            RAISE EXCEPTION 'new profile retirement header must capture the actual current claim';
        END IF;
    ELSIF NEW.identity ? 'profile_parent' OR NEW.identity->>'parent_kind'='profile_transition_v1' THEN
        RAISE EXCEPTION 'profile parent cannot authorize another member plan';
    ELSIF NEW.kind='retirement' AND NEW.mode='admitted' THEN
        parent := NEW.identity->'admitted_parent';
        IF (NEW.identity->>'parent_kind'='admitted_retirement_v1'
            AND jsonb_typeof(parent)='object'
            AND parent->>'schema'='native_worker_admitted_retirement_parent_v1'
            AND parent->'intent_generation'=NEW.identity->'generation'
            AND parent->'intent_fencing_token'=NEW.identity->'fence'
            AND parent->>'lease_executor_id'=NEW.identity->>'executor_id'
            AND parent->>'workflow_id'=NEW.identity->>'workflow_id'
            AND jsonb_typeof(parent->'lease_owner')='string'
            AND octet_length(parent->>'lease_owner') BETWEEN 1 AND 256
            AND btrim(parent->>'lease_owner')=parent->>'lease_owner'
            AND parent->>'lease_owner'<>''
            AND jsonb_typeof(parent->'lease_executor_id')='string'
            AND octet_length(parent->>'lease_executor_id') BETWEEN 1 AND 256
            AND btrim(parent->>'lease_executor_id')=parent->>'lease_executor_id'
            AND parent->>'lease_executor_id'<>''
            AND jsonb_typeof(parent->'intent_generation')='number'
            AND (parent->>'intent_generation')::bigint>0
            AND jsonb_typeof(parent->'intent_fencing_token')='number'
            AND (parent->>'intent_fencing_token')::bigint>0
            AND jsonb_typeof(parent->'dispatch_fencing_token')='number'
            AND (parent->>'dispatch_fencing_token')::bigint>0
            AND parent->>'workflow_checksum' ~ '^[0-9a-f]{64}$'
            AND parent->>'dispatch_envelope_sha256' ~ '^[0-9a-f]{64}$'
            AND parent->>'decision_sha256' ~ '^[0-9a-f]{64}$'
            AND parent->>'workflow_id' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND parent->>'workflow_id'<>'00000000-0000-0000-0000-000000000000'
            AND jsonb_typeof(parent->'dispatch_job_id')='string'
            AND octet_length(parent->>'dispatch_job_id') BETWEEN 1 AND 256
            AND btrim(parent->>'dispatch_job_id')=parent->>'dispatch_job_id'
            AND parent->>'dispatch_job_id'<>''
            AND jsonb_typeof(parent->'dispatch_run_id')='string'
            AND octet_length(parent->>'dispatch_run_id') BETWEEN 1 AND 256
            AND btrim(parent->>'dispatch_run_id')=parent->>'dispatch_run_id'
            AND parent->>'dispatch_run_id'<>''
            AND jsonb_typeof(parent->'lease_expires_at')='string'
            AND (parent->>'lease_expires_at')::timestamptz IS NOT NULL
            AND (parent-ARRAY['schema','intent_generation','intent_fencing_token',
                'lease_owner','lease_executor_id','lease_expires_at','workflow_id',
                'workflow_checksum','dispatch_job_id','dispatch_run_id',
                'dispatch_fencing_token','dispatch_envelope_sha256','decision_sha256'])='{}'::jsonb) IS NOT TRUE
        THEN RAISE EXCEPTION 'admitted retirement requires its immutable shrink parent'; END IF;
    ELSIF NEW.identity ? 'admitted_parent' OR NEW.identity->>'parent_kind'='admitted_retirement_v1' THEN
        RAISE EXCEPTION 'admitted shrink parent cannot authorize another plan kind or mode';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_admitted_provider_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p record; pc jsonb; captured jsonb; expected_parent jsonb; fresh boolean;
BEGIN
    pc := NEW.record->'provider_context';
    IF TG_OP='UPDATE' AND NEW.record->'retirement_evidence' IS DISTINCT FROM OLD.record->'retirement_evidence' THEN
        RAISE EXCEPTION 'admitted retirement evidence is immutable';
    END IF;
    IF NEW.record ? 'retirement_evidence' THEN
        IF (jsonb_typeof(NEW.record->'retirement_evidence')='object'
            AND jsonb_typeof(NEW.record#>'{retirement_evidence,assessment}')='object'
            AND NEW.record#>>'{retirement_evidence,original_decision_sha256}' ~ '^[0-9a-f]{64}$'
            AND NEW.record#>>'{retirement_evidence,workload_snapshot_sha256}' ~ '^[0-9a-f]{64}$'
            AND (NEW.record->'retirement_evidence')-ARRAY['assessment','original_decision_sha256','workload_snapshot_sha256']='{}'::jsonb) IS NOT TRUE
        THEN RAISE EXCEPTION 'admitted retirement evidence requires its complete original carrier'; END IF;
    END IF;
    -- Every profile Member child (including a preparing read seed) has its
    -- own immutable capture. A seed is closed separately; it never becomes a
    -- fresh issued grant under its old UUID.
    SELECT kind,mode,identity INTO p FROM public.capacity_native_worker_member_plans
      WHERE id=NEW.plan_id AND attempt_id=NEW.attempt_id
        AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND THEN RAISE EXCEPTION 'member child has no exact parent plan'; END IF;
    IF p.identity->>'parent_kind'='profile_transition_v1' THEN
        captured:=NEW.record->'profile_claim';
        IF jsonb_typeof(captured) IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'profile Member child requires its own exact captured claim';
        END IF;
        fresh:=TG_OP='INSERT' OR (TG_OP='UPDATE' AND OLD.state='issued' AND NEW.state='redeemed');
        IF public.capacity_native_profile_retirement_scope(
            p.identity,NEW.plan_id,NEW.attempt_id,NEW.policy_id,NEW.namespace,
            captured,fresh,true) IS NOT TRUE THEN
            RAISE EXCEPTION 'profile Member child differs from retained or current authority';
        END IF;
        IF TG_OP='INSERT' AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions t
            WHERE t.id::text=p.identity#>>'{profile_parent,transition_id}'
              AND t.record->'controller_claim'=captured) THEN
            RAISE EXCEPTION 'new profile Member child must capture the actual current claim';
        END IF;
        IF TG_OP='UPDATE' THEN
            IF captured IS DISTINCT FROM OLD.record->'profile_claim'
               OR (OLD.state='preparing' AND NEW.state='issued') THEN
                RAISE EXCEPTION 'profile Member capture and seed UUID cannot be adopted';
            END IF;
        END IF;
        IF (jsonb_typeof(NEW.context->'not_after')='string'
            AND (NEW.context->>'not_after')::timestamptz<=(captured->>'lease_expires_at')::timestamptz
            AND (NOT fresh OR (NEW.context->>'not_after')::timestamptz>clock_timestamp())) IS NOT TRUE THEN
            RAISE EXCEPTION 'profile Member deadline exceeds its captured claim';
        END IF;
        expected_parent:=(captured-ARRAY['controller_generation','controller_fencing_token'])
            ||jsonb_build_object('schema','native_worker_admitted_retirement_parent_v1',
              'intent_generation',captured->'controller_generation',
              'intent_fencing_token',captured->'controller_fencing_token',
              'decision_sha256',p.identity#>'{profile_parent,original_prepare,decision_sha256}');
    ELSIF NEW.record ? 'profile_claim' OR p.identity ? 'profile_parent' THEN
        RAISE EXCEPTION 'profile child capture cannot authorize a legacy plan';
    END IF;
    IF NEW.action<>'provider_destroy' THEN
        IF NEW.record ? 'provider_context' THEN
            RAISE EXCEPTION 'admitted provider context cannot authorize a member action';
        END IF;
        RETURN NEW;
    END IF;
    SELECT kind,mode,identity INTO p FROM public.capacity_native_worker_member_plans
    WHERE id=NEW.plan_id AND attempt_id=NEW.attempt_id
      AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND THEN RAISE EXCEPTION 'admitted provider context has no exact parent plan'; END IF;
    IF (p.kind='retirement' AND p.mode='admitted'
        AND p.identity->>'parent_kind' IN('admitted_retirement_v1','profile_transition_v1')
        AND jsonb_typeof(pc)='object'
        AND jsonb_typeof(NEW.record->'retirement_evidence')='object'
        AND NEW.record#>'{retirement_evidence,original_decision_sha256}'=pc#>'{parent,decision_sha256}'
        AND pc->>'schema'='native_worker_admitted_retirement_context_v1'
        AND pc->>'permit_origin'='admitted_retirement_v1'
        AND pc->>'plan_id'=NEW.plan_id::text
        AND pc->>'permit_id'=NEW.id::text
        AND pc->>'attempt_id'=NEW.attempt_id::text
        AND pc->>'policy_id'=NEW.policy_id::text
        AND pc->'actor'=NEW.context->'actor'
        AND pc#>>'{actor,capability}'='destroy_native_worker'
        AND pc->'core_source_commit'=NEW.context->'core_source_commit'
        AND pc->'policy_checksum'=NEW.context->'policy_checksum'
        AND pc->'realm_namespace'=NEW.context->'realm_namespace'
        AND pc->'realm_uid'=NEW.context->'realm_uid'
        AND pc->'pool_uid'=NEW.context->'pool_uid'
        AND pc->'owner'=NEW.context->'owner'
        AND pc->'epoch'=NEW.context->'epoch'
        AND pc->'profile'=NEW.context->'profile'
        AND pc->'birth_sha256'=NEW.context->'birth_sha256'
        AND pc->'physical'=NEW.context->'physical'
        AND pc->'node'=NEW.context->'node'
        AND pc->'registry'=NEW.context->'registry'
        AND pc->'registry_resource_version'=NEW.context->'registry_resource_version'
        AND pc->'registry_sha256'=NEW.context->'registry_sha256'
        AND pc->'admission_receipt_sha256'=NEW.context->'admission_receipt_sha256'
        AND pc->'drain_evidence_sha256'=NEW.context->'drain_evidence_sha256'
        AND pc->'not_after'=NEW.context->'not_after'
        AND pc->>'registry_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'admission_receipt_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'drain_evidence_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'zero_pod_roster_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'capacity_evidence_sha256' ~ '^[0-9a-f]{64}$'
        AND jsonb_typeof(pc->'parent')='object'
        AND ((p.identity->>'parent_kind'='admitted_retirement_v1'
             AND (pc->'parent')-'lease_expires_at'=(p.identity->'admitted_parent')-'lease_expires_at')
          OR (p.identity->>'parent_kind'='profile_transition_v1' AND pc->'parent'=expected_parent))
        AND jsonb_typeof(pc#>'{parent,lease_expires_at}')='string'
        AND (pc->>'not_after')::timestamptz <= (pc#>>'{parent,lease_expires_at}')::timestamptz
        AND jsonb_typeof(pc->'not_after')='string'
        AND (pc-ARRAY['schema','permit_origin','plan_id','permit_id','attempt_id',
            'core_source_commit','actor','policy_id','policy_checksum','realm_namespace',
            'realm_uid','pool_uid','owner','epoch','profile','birth_sha256','physical',
            'node','registry','registry_resource_version','registry_sha256',
            'admission_receipt_sha256','drain_evidence_sha256','zero_pod_roster_sha256',
            'capacity_evidence_sha256','parent','not_after'])='{}'::jsonb) IS NOT TRUE
    THEN RAISE EXCEPTION 'admitted provider context or shrink parent differs'; END IF;
    IF TG_OP='UPDATE' AND pc IS DISTINCT FROM OLD.record->'provider_context' THEN
        RAISE EXCEPTION 'admitted provider context is immutable, including its deadline';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_admitted_network_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p public.capacity_native_worker_member_plans%ROWTYPE;
        captured jsonb; event jsonb; fresh boolean; n bigint;
BEGIN
    IF TG_OP='UPDATE' AND OLD.record ? 'admitted_plan_id'
       AND NEW.record->'admitted_plan_id' IS DISTINCT FROM OLD.record->'admitted_plan_id' THEN
        RAISE EXCEPTION 'admitted network removal parent is immutable';
    END IF;
    IF NOT (NEW.record ? 'admitted_plan_id') THEN RETURN NEW; END IF;
    IF (jsonb_typeof(NEW.record->'admitted_plan_id')='string'
        AND NEW.action='remove'
        AND EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans plan_row
            WHERE plan_row.id::text=NEW.record->>'admitted_plan_id'
              AND plan_row.attempt_id=NEW.attempt_id AND plan_row.policy_id=NEW.policy_id
              AND plan_row.namespace=NEW.namespace AND plan_row.kind='retirement' AND plan_row.mode='admitted'
              AND plan_row.identity->>'parent_kind' IN('admitted_retirement_v1','profile_transition_v1'))) IS NOT TRUE
    THEN RAISE EXCEPTION 'admitted network removal requires its exact retirement plan'; END IF;
    IF TG_OP='UPDATE' AND NEW.record->'admitted_plan_id' IS DISTINCT FROM OLD.record->'admitted_plan_id' THEN
        RAISE EXCEPTION 'admitted network removal parent is immutable';
    END IF;
    SELECT * INTO p FROM public.capacity_native_worker_member_plans
      WHERE id::text=NEW.record->>'admitted_plan_id' AND attempt_id=NEW.attempt_id
        AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND THEN RAISE EXCEPTION 'admitted network plan disappeared'; END IF;
    IF p.identity->>'parent_kind'='profile_transition_v1' THEN
        fresh:=TG_OP='INSERT' OR (TG_OP='UPDATE' AND OLD.state='issued' AND NEW.state='redeemed');
        IF TG_OP='INSERT' THEN
            -- Capture and admitted guards may run in either order. Require
            -- current relational authority; INSERT never depends on an event.
            SELECT t.record->'controller_claim' INTO captured
              FROM public.capacity_native_worker_profile_transitions t
              WHERE t.id::text=p.identity#>>'{profile_parent,transition_id}';
        ELSE
            SELECT count(*) INTO n FROM public.capacity_native_worker_profile_events e
              WHERE e.transition_id::text=p.identity#>>'{profile_parent,transition_id}'
                AND e.policy_id=NEW.policy_id AND e.namespace=NEW.namespace AND e.action='right_captured'
                AND e.payload->>'entity_kind'='capacity_native_worker_network_permits'
                AND e.payload->>'entity_id'=NEW.id::text
                AND e.payload->>'attempt_id'=NEW.attempt_id::text AND e.payload->>'state'='issued';
            IF n<>1 THEN RAISE EXCEPTION 'profile network requires exactly one original issued capture'; END IF;
            SELECT e.payload INTO event FROM public.capacity_native_worker_profile_events e
              WHERE e.transition_id::text=p.identity#>>'{profile_parent,transition_id}'
                AND e.policy_id=NEW.policy_id AND e.namespace=NEW.namespace AND e.action='right_captured'
                AND e.payload->>'entity_kind'='capacity_native_worker_network_permits'
                AND e.payload->>'entity_id'=NEW.id::text
                AND e.payload->>'attempt_id'=NEW.attempt_id::text AND e.payload->>'state'='issued';
            IF jsonb_typeof(event) IS DISTINCT FROM 'object' THEN
                RAISE EXCEPTION 'profile network capture must be an object';
            END IF;
            IF (event-ARRAY['schema','transition_id','entity_kind','entity_id','attempt_id','state',
                 'core_source_commit','controller_claim','right'])<>'{}'::jsonb
               OR event->>'schema' IS DISTINCT FROM 'native_worker_profile_right_capture_v1'
               OR event->>'transition_id' IS DISTINCT FROM p.identity#>>'{profile_parent,transition_id}'
               OR event->>'core_source_commit' IS DISTINCT FROM p.identity->>'source_commit'
               OR event->'right' IS DISTINCT FROM jsonb_set(NEW.record->'context','{state}','"issued"'::jsonb) THEN
                RAISE EXCEPTION 'profile network original context or capture differs';
            END IF;
            captured:=event->'controller_claim';
        END IF;
        IF jsonb_typeof(captured) IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'profile network requires its captured actual claim';
        END IF;
        IF public.capacity_native_profile_retirement_scope(
            p.identity,p.id,NEW.attempt_id,NEW.policy_id,NEW.namespace,captured,fresh,true) IS NOT TRUE
           OR NEW.record->'executor_id' IS DISTINCT FROM captured->'lease_executor_id'
           OR NEW.record->'workflow_id' IS DISTINCT FROM captured->'workflow_id'
           OR jsonb_typeof(NEW.record#>'{context,expires_at}') IS DISTINCT FROM 'string' THEN
            RAISE EXCEPTION 'profile network differs from retained or current authority';
        END IF;
        IF ((NEW.record#>>'{context,expires_at}')::timestamptz<=(captured->>'lease_expires_at')::timestamptz
            AND (NOT fresh OR (NEW.record#>>'{context,expires_at}')::timestamptz>clock_timestamp())) IS NOT TRUE THEN
            RAISE EXCEPTION 'profile network deadline exceeds its original capture';
        END IF;
    ELSIF p.identity ? 'profile_parent' THEN
        RAISE EXCEPTION 'profile network parent cannot authorize a legacy plan';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions)
       OR EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_permits)
       OR EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children)
       OR EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_events)
       OR EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_owners) THEN
        RAISE EXCEPTION 'Native profile history/controller/custody prevents downgrade';
    END IF;
END
$$;
-- +goose StatementEnd

-- Restore exactly the historical124 definitions only after the empty126
-- history barrier above. No retained profile authority can be downgraded.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_member_plan_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN RAISE EXCEPTION 'native member plan history is retained'; END IF;
    IF NOT EXISTS (SELECT 1 FROM public.capacity_native_worker_attempts a
        WHERE a.id=NEW.attempt_id AND a.policy_id=NEW.policy_id AND a.namespace=NEW.namespace)
    THEN RAISE EXCEPTION 'native member plan attempt scope differs'; END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.revision<>1 OR NEW.state NOT IN ('preparing','active')
        THEN RAISE EXCEPTION 'native member plan must start before settlement'; END IF;
        IF NEW.record ?| ARRAY['provider_dispatch_started_at','network_dispatch_started_at','sealed_facts','physical_absence','node_absence']
        THEN RAISE EXCEPTION 'native member plan cannot insert prior dispatch or evidence'; END IF;
    ELSE
        IF NEW.id IS DISTINCT FROM OLD.id OR NEW.attempt_id IS DISTINCT FROM OLD.attempt_id
            OR NEW.policy_id IS DISTINCT FROM OLD.policy_id OR NEW.namespace IS DISTINCT FROM OLD.namespace
            OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.mode IS DISTINCT FROM OLD.mode
            OR NEW.subject_uid IS DISTINCT FROM OLD.subject_uid OR NEW.identity IS DISTINCT FROM OLD.identity
            OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.revision<>OLD.revision+1
            OR OLD.state IN ('settled','cancelled')
        THEN RAISE EXCEPTION 'native member plan identity or terminal history changed'; END IF;
        IF (OLD.record ? 'sealed_facts' AND NEW.record->'sealed_facts' IS DISTINCT FROM OLD.record->'sealed_facts')
            OR (OLD.record ? 'physical_absence' AND NEW.record->'physical_absence' IS DISTINCT FROM OLD.record->'physical_absence')
            OR (OLD.record ? 'node_absence' AND NEW.record->'node_absence' IS DISTINCT FROM OLD.record->'node_absence')
            OR (OLD.record ? 'provider_dispatch_started_at' AND
                (NEW.record->'provider_dispatch_started_at' IS DISTINCT FROM OLD.record->'provider_dispatch_started_at'
                 OR NEW.record->'provider_permit_id' IS DISTINCT FROM OLD.record->'provider_permit_id'))
            OR (OLD.record ? 'network_dispatch_started_at' AND
                (NEW.record->'network_dispatch_started_at' IS DISTINCT FROM OLD.record->'network_dispatch_started_at'
                 OR NEW.record->'network_permit_id' IS DISTINCT FROM OLD.record->'network_permit_id'))
        THEN RAISE EXCEPTION 'native member plan evidence or dispatch is immutable'; END IF;
        IF NEW.record ? 'provider_dispatch_started_at' AND NOT (OLD.record ? 'provider_dispatch_started_at') THEN
            IF ((NEW.kind='retirement' AND NEW.mode='never_admitted' AND OLD.state='active' AND NEW.state='active'
                AND jsonb_typeof(NEW.record->'provider_dispatch_started_at')='string'
                AND (NEW.record->>'provider_dispatch_started_at')::timestamptz IS NOT NULL
                AND (NEW.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])=
                    (OLD.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])
                AND EXISTS(SELECT 1 FROM public.capacity_native_worker_abort_permits a
                    WHERE a.id::text=NEW.record->>'provider_permit_id' AND a.attempt_id=NEW.attempt_id
                      AND a.policy_id=NEW.policy_id AND a.namespace=NEW.namespace AND a.state='issued'))
                OR (NEW.kind='retirement' AND NEW.mode='admitted' AND OLD.state='active' AND NEW.state='active'
                    AND NEW.identity->>'parent_kind'='admitted_retirement_v1'
                    AND jsonb_typeof(NEW.record->'provider_dispatch_started_at')='string'
                    AND (NEW.record->>'provider_dispatch_started_at')::timestamptz IS NOT NULL
                    AND (NEW.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])=
                        (OLD.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])
                    AND EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits m
                        WHERE m.id::text=NEW.record->>'provider_permit_id'
                          AND m.plan_id=NEW.id AND m.attempt_id=NEW.attempt_id
                          AND m.policy_id=NEW.policy_id AND m.namespace=NEW.namespace
                          AND m.action='provider_destroy' AND m.capability='destroy_native_worker'
                          AND m.state='issued'
                          AND m.record#>>'{provider_context,permit_origin}'='admitted_retirement_v1'
                          AND m.record#>>'{provider_context,plan_id}'=NEW.id::text
                          AND (m.record#>'{provider_context,parent}')-'lease_expires_at'=
                              (NEW.identity->'admitted_parent')-'lease_expires_at'))) IS NOT TRUE
            THEN
                IF NEW.mode='admitted' THEN
                    RAISE EXCEPTION 'native admitted provider dispatch requires its original issued retirement child';
                END IF;
                RAISE EXCEPTION 'native member provider dispatch requires its original issued abort permit';
            END IF;
        END IF;
        IF NEW.record ? 'network_dispatch_started_at' AND NOT (OLD.record ? 'network_dispatch_started_at') THEN
            IF ((NEW.kind='retirement' AND NEW.mode='never_admitted' AND OLD.state='active' AND NEW.state='active'
                AND jsonb_typeof(NEW.record->'network_dispatch_started_at')='string'
                AND (NEW.record->>'network_dispatch_started_at')::timestamptz IS NOT NULL
                AND (NEW.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])=
                    (OLD.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])
                AND EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits n
                    WHERE n.id::text=NEW.record->>'network_permit_id' AND n.attempt_id=NEW.attempt_id
                      AND n.policy_id=NEW.policy_id AND n.namespace=NEW.namespace AND n.action='remove' AND n.state='issued'))
                OR (NEW.kind='retirement' AND NEW.mode='admitted' AND OLD.state='active' AND NEW.state='active'
                    AND NEW.identity->>'parent_kind'='admitted_retirement_v1'
                    AND jsonb_typeof(NEW.record->'network_dispatch_started_at')='string'
                    AND (NEW.record->>'network_dispatch_started_at')::timestamptz IS NOT NULL
                    AND (NEW.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])=
                        (OLD.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])
                    AND EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits n
                        WHERE n.id::text=NEW.record->>'network_permit_id' AND n.attempt_id=NEW.attempt_id
                          AND n.policy_id=NEW.policy_id AND n.namespace=NEW.namespace
                          AND n.action='remove' AND n.state='issued'
                          AND n.record->>'admitted_plan_id'=NEW.id::text))) IS NOT TRUE
            THEN RAISE EXCEPTION 'native member network dispatch requires its original issued remove permit'; END IF;
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_admitted_plan_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE parent jsonb;
BEGIN
    IF NEW.kind='retirement' AND NEW.mode='admitted' THEN
        parent := NEW.identity->'admitted_parent';
        IF (NEW.identity->>'parent_kind'='admitted_retirement_v1'
            AND jsonb_typeof(parent)='object'
            AND parent->>'schema'='native_worker_admitted_retirement_parent_v1'
            AND parent->'intent_generation'=NEW.identity->'generation'
            AND parent->'intent_fencing_token'=NEW.identity->'fence'
            AND parent->>'lease_executor_id'=NEW.identity->>'executor_id'
            AND parent->>'workflow_id'=NEW.identity->>'workflow_id'
            AND jsonb_typeof(parent->'lease_owner')='string'
            AND octet_length(parent->>'lease_owner') BETWEEN 1 AND 256
            AND btrim(parent->>'lease_owner')=parent->>'lease_owner'
            AND parent->>'lease_owner'<>''
            AND jsonb_typeof(parent->'lease_executor_id')='string'
            AND octet_length(parent->>'lease_executor_id') BETWEEN 1 AND 256
            AND btrim(parent->>'lease_executor_id')=parent->>'lease_executor_id'
            AND parent->>'lease_executor_id'<>''
            AND jsonb_typeof(parent->'intent_generation')='number'
            AND (parent->>'intent_generation')::bigint>0
            AND jsonb_typeof(parent->'intent_fencing_token')='number'
            AND (parent->>'intent_fencing_token')::bigint>0
            AND jsonb_typeof(parent->'dispatch_fencing_token')='number'
            AND (parent->>'dispatch_fencing_token')::bigint>0
            AND parent->>'workflow_checksum' ~ '^[0-9a-f]{64}$'
            AND parent->>'dispatch_envelope_sha256' ~ '^[0-9a-f]{64}$'
            AND parent->>'decision_sha256' ~ '^[0-9a-f]{64}$'
            AND parent->>'workflow_id' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND parent->>'workflow_id'<>'00000000-0000-0000-0000-000000000000'
            AND jsonb_typeof(parent->'dispatch_job_id')='string'
            AND octet_length(parent->>'dispatch_job_id') BETWEEN 1 AND 256
            AND btrim(parent->>'dispatch_job_id')=parent->>'dispatch_job_id'
            AND parent->>'dispatch_job_id'<>''
            AND jsonb_typeof(parent->'dispatch_run_id')='string'
            AND octet_length(parent->>'dispatch_run_id') BETWEEN 1 AND 256
            AND btrim(parent->>'dispatch_run_id')=parent->>'dispatch_run_id'
            AND parent->>'dispatch_run_id'<>''
            AND jsonb_typeof(parent->'lease_expires_at')='string'
            AND (parent->>'lease_expires_at')::timestamptz IS NOT NULL
            AND (parent-ARRAY['schema','intent_generation','intent_fencing_token',
                'lease_owner','lease_executor_id','lease_expires_at','workflow_id',
                'workflow_checksum','dispatch_job_id','dispatch_run_id',
                'dispatch_fencing_token','dispatch_envelope_sha256','decision_sha256'])='{}'::jsonb) IS NOT TRUE
        THEN RAISE EXCEPTION 'admitted retirement requires its immutable shrink parent'; END IF;
    ELSIF NEW.identity ? 'admitted_parent' OR NEW.identity->>'parent_kind'='admitted_retirement_v1' THEN
        RAISE EXCEPTION 'admitted shrink parent cannot authorize another plan kind or mode';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_admitted_provider_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p record; pc jsonb;
BEGIN
    pc := NEW.record->'provider_context';
    IF TG_OP='UPDATE' AND NEW.record->'retirement_evidence' IS DISTINCT FROM OLD.record->'retirement_evidence' THEN
        RAISE EXCEPTION 'admitted retirement evidence is immutable';
    END IF;
    IF NEW.record ? 'retirement_evidence' THEN
        IF (jsonb_typeof(NEW.record->'retirement_evidence')='object'
            AND jsonb_typeof(NEW.record#>'{retirement_evidence,assessment}')='object'
            AND NEW.record#>>'{retirement_evidence,original_decision_sha256}' ~ '^[0-9a-f]{64}$'
            AND NEW.record#>>'{retirement_evidence,workload_snapshot_sha256}' ~ '^[0-9a-f]{64}$'
            AND (NEW.record->'retirement_evidence')-ARRAY['assessment','original_decision_sha256','workload_snapshot_sha256']='{}'::jsonb) IS NOT TRUE
        THEN RAISE EXCEPTION 'admitted retirement evidence requires its complete original carrier'; END IF;
    END IF;
    IF NEW.action<>'provider_destroy' THEN
        IF NEW.record ? 'provider_context' THEN
            RAISE EXCEPTION 'admitted provider context cannot authorize a member action';
        END IF;
        RETURN NEW;
    END IF;
    SELECT kind,mode,identity INTO p FROM public.capacity_native_worker_member_plans
    WHERE id=NEW.plan_id AND attempt_id=NEW.attempt_id
      AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND THEN RAISE EXCEPTION 'admitted provider context has no exact parent plan'; END IF;
    IF (p.kind='retirement' AND p.mode='admitted'
        AND p.identity->>'parent_kind'='admitted_retirement_v1'
        AND jsonb_typeof(pc)='object'
        AND jsonb_typeof(NEW.record->'retirement_evidence')='object'
        AND NEW.record#>'{retirement_evidence,original_decision_sha256}'=pc#>'{parent,decision_sha256}'
        AND pc->>'schema'='native_worker_admitted_retirement_context_v1'
        AND pc->>'permit_origin'='admitted_retirement_v1'
        AND pc->>'plan_id'=NEW.plan_id::text
        AND pc->>'permit_id'=NEW.id::text
        AND pc->>'attempt_id'=NEW.attempt_id::text
        AND pc->>'policy_id'=NEW.policy_id::text
        AND pc->'actor'=NEW.context->'actor'
        AND pc#>>'{actor,capability}'='destroy_native_worker'
        AND pc->'core_source_commit'=NEW.context->'core_source_commit'
        AND pc->'policy_checksum'=NEW.context->'policy_checksum'
        AND pc->'realm_namespace'=NEW.context->'realm_namespace'
        AND pc->'realm_uid'=NEW.context->'realm_uid'
        AND pc->'pool_uid'=NEW.context->'pool_uid'
        AND pc->'owner'=NEW.context->'owner'
        AND pc->'epoch'=NEW.context->'epoch'
        AND pc->'profile'=NEW.context->'profile'
        AND pc->'birth_sha256'=NEW.context->'birth_sha256'
        AND pc->'physical'=NEW.context->'physical'
        AND pc->'node'=NEW.context->'node'
        AND pc->'registry'=NEW.context->'registry'
        AND pc->'registry_resource_version'=NEW.context->'registry_resource_version'
        AND pc->'registry_sha256'=NEW.context->'registry_sha256'
        AND pc->'admission_receipt_sha256'=NEW.context->'admission_receipt_sha256'
        AND pc->'drain_evidence_sha256'=NEW.context->'drain_evidence_sha256'
        AND pc->'not_after'=NEW.context->'not_after'
        AND pc->>'registry_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'admission_receipt_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'drain_evidence_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'zero_pod_roster_sha256' ~ '^[0-9a-f]{64}$'
        AND pc->>'capacity_evidence_sha256' ~ '^[0-9a-f]{64}$'
        AND jsonb_typeof(pc->'parent')='object'
        AND (pc->'parent')-'lease_expires_at'=(p.identity->'admitted_parent')-'lease_expires_at'
        AND jsonb_typeof(pc#>'{parent,lease_expires_at}')='string'
        AND (pc->>'not_after')::timestamptz <= (pc#>>'{parent,lease_expires_at}')::timestamptz
        AND jsonb_typeof(pc->'not_after')='string'
        AND (pc-ARRAY['schema','permit_origin','plan_id','permit_id','attempt_id',
            'core_source_commit','actor','policy_id','policy_checksum','realm_namespace',
            'realm_uid','pool_uid','owner','epoch','profile','birth_sha256','physical',
            'node','registry','registry_resource_version','registry_sha256',
            'admission_receipt_sha256','drain_evidence_sha256','zero_pod_roster_sha256',
            'capacity_evidence_sha256','parent','not_after'])='{}'::jsonb) IS NOT TRUE
    THEN RAISE EXCEPTION 'admitted provider context or shrink parent differs'; END IF;
    IF TG_OP='UPDATE' AND pc IS DISTINCT FROM OLD.record->'provider_context' THEN
        RAISE EXCEPTION 'admitted provider context is immutable, including its deadline';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_admitted_network_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT (NEW.record ? 'admitted_plan_id') THEN RETURN NEW; END IF;
    IF (jsonb_typeof(NEW.record->'admitted_plan_id')='string'
        AND NEW.action='remove'
        AND EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans p
            WHERE p.id::text=NEW.record->>'admitted_plan_id'
              AND p.attempt_id=NEW.attempt_id AND p.policy_id=NEW.policy_id
              AND p.namespace=NEW.namespace AND p.kind='retirement' AND p.mode='admitted'
              AND p.identity->>'parent_kind'='admitted_retirement_v1')) IS NOT TRUE
    THEN RAISE EXCEPTION 'admitted network removal requires its exact retirement plan'; END IF;
    IF TG_OP='UPDATE' AND NEW.record->'admitted_plan_id' IS DISTINCT FROM OLD.record->'admitted_plan_id' THEN
        RAISE EXCEPTION 'admitted network removal parent is immutable';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP FUNCTION IF EXISTS public.capacity_native_profile_retirement_scope(jsonb,uuid,uuid,uuid,text,jsonb,boolean,boolean);

DROP TRIGGER IF EXISTS capacity_native_profile_attempt_right ON public.capacity_native_worker_attempts;
DROP TRIGGER IF EXISTS capacity_native_profile_phase_right ON public.capacity_native_worker_phase_permits;
DROP TRIGGER IF EXISTS capacity_native_profile_abort_right ON public.capacity_native_worker_abort_permits;
DROP TRIGGER IF EXISTS capacity_native_profile_network_right ON public.capacity_native_worker_network_permits;
DROP TRIGGER IF EXISTS capacity_native_profile_member_right ON public.capacity_native_worker_member_permits;
DROP FUNCTION IF EXISTS public.capacity_native_profile_right_guard();
DROP TABLE IF EXISTS public.capacity_native_worker_profile_events;
DROP TABLE IF EXISTS public.capacity_native_worker_profile_permits;
DROP TABLE IF EXISTS public.capacity_native_worker_profile_children;
DROP TABLE IF EXISTS public.capacity_native_worker_profile_transitions;
DROP TABLE IF EXISTS public.capacity_native_worker_profile_owners;
DROP FUNCTION IF EXISTS public.capacity_native_profile_permit_guard();
DROP FUNCTION IF EXISTS public.capacity_native_profile_parent_guard();
DROP FUNCTION IF EXISTS public.capacity_native_profile_owner_guard();
DROP FUNCTION IF EXISTS public.capacity_native_profile_child_guard();
DROP FUNCTION IF EXISTS public.capacity_native_profile_retained();
DROP FUNCTION IF EXISTS public.capacity_native_profile_original_shape(JSONB);
DROP FUNCTION IF EXISTS public.capacity_native_profile_claim_shape(JSONB);
