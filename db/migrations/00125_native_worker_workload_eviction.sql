-- +goose Up
-- Workerless, policy-owned zero-idle cleanup. No table or context borrows a VM
-- Attempt, Node, admission or provider identity. Go verifies the independent
-- signed workload cut; SQL retains its immutable lease/UID/original custody.
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_workload_owners (
    policy_id uuid NOT NULL REFERENCES public.manifests(id) ON DELETE RESTRICT,
    namespace text NOT NULL CHECK (octet_length(namespace) BETWEEN 1 AND 253),
    contract_id text NOT NULL CHECK (octet_length(contract_id) BETWEEN 1 AND 256),
    lease_owner uuid NOT NULL CHECK (lease_owner<>'00000000-0000-0000-0000-000000000000'),
    generation bigint NOT NULL CHECK (generation>0),
    fencing_token bigint NOT NULL CHECK (fencing_token>0),
    revision bigint NOT NULL CHECK (revision>0),
    source_commit text NOT NULL CHECK (source_commit ~ '^[0-9a-f]{40}$'),
    scope_sha256 text NOT NULL CHECK (scope_sha256 ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY(policy_id,contract_id)
);
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_workload_requests (
    id uuid PRIMARY KEY,
    policy_id uuid NOT NULL REFERENCES public.manifests(id) ON DELETE RESTRICT,
    namespace text NOT NULL CHECK (octet_length(namespace) BETWEEN 1 AND 253),
    contract_id text NOT NULL CHECK (octet_length(contract_id) BETWEEN 1 AND 256),
    controller_generation bigint NOT NULL CHECK (controller_generation>0),
    controller_fencing_token bigint NOT NULL CHECK (controller_fencing_token>0),
    state text NOT NULL CHECK (state IN ('preparing','observed','expired','unknown')),
    revision bigint NOT NULL CHECK (revision>0),
    context jsonb NOT NULL CHECK (jsonb_typeof(context)='object' AND octet_length(context::text)<=65536),
    record jsonb NOT NULL CHECK (jsonb_typeof(record)='object' AND octet_length(record::text)<=8388608),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    FOREIGN KEY(policy_id,contract_id) REFERENCES public.capacity_native_worker_workload_owners(policy_id,contract_id) ON DELETE RESTRICT,
    CHECK ((context->>'schema'='native_worker_workload_observe_context_v1'
        AND context->>'request_id'=id::text AND context->>'policy_id'=policy_id::text
        AND context->>'namespace'=namespace AND context->>'contract_id'=contract_id
        AND (context->>'not_after')::timestamptz=expires_at
        AND record->'context'=context AND record->>'state'=state
        AND record->'revision'=to_jsonb(revision)) IS TRUE)
);
CREATE INDEX IF NOT EXISTS capacity_native_worker_workload_request_owner
    ON public.capacity_native_worker_workload_requests(policy_id,contract_id,created_at);
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_workload_permits (
    id uuid PRIMARY KEY,
    request_id uuid NOT NULL REFERENCES public.capacity_native_worker_workload_requests(id) ON DELETE RESTRICT,
    policy_id uuid NOT NULL REFERENCES public.manifests(id) ON DELETE RESTRICT,
    namespace text NOT NULL CHECK (octet_length(namespace) BETWEEN 1 AND 253),
    contract_id text NOT NULL CHECK (octet_length(contract_id) BETWEEN 1 AND 256),
    realm_uid uuid NOT NULL,
    pod_uid uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('issued','redeemed','unknown','observed','no_effect')),
    revision bigint NOT NULL CHECK (revision>0),
    context jsonb NOT NULL CHECK (jsonb_typeof(context)='object' AND octet_length(context::text)<=65536),
    record jsonb NOT NULL CHECK (jsonb_typeof(record)='object' AND octet_length(record::text)<=8388608),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((context->>'schema'='native_worker_workload_eviction_context_v1'
        AND context->>'permit_origin'='workload_zero_idle_v1'
        AND context->>'permit_id'=id::text AND context->>'request_id'=request_id::text
        AND context->>'policy_id'=policy_id::text AND context->>'realm_uid'=realm_uid::text
        AND context#>>'{pod,namespace}'=namespace AND context#>>'{pod,uid}'=pod_uid::text
        AND context#>>'{workload_down_proof,contract_id}'=contract_id
        AND context#>'{workload_down_proof,desired_replicas}'='0'::jsonb
        AND context#>>'{actor,capability}'='destroy_native_worker_pod_placement'
        AND (context->>'not_after')::timestamptz=expires_at
        AND record->'context'=context AND record->>'state'=state
        AND record->'revision'=to_jsonb(revision)
        AND NOT(record ? 'settlement_token')) IS TRUE),
    CHECK ((NOT(record ? 'original') OR
        (jsonb_typeof(record->'original')='object'
         AND (record->'original')-ARRAY['nonce','ciphertext']='{}'::jsonb
         AND jsonb_typeof(record#>'{original,nonce}')='string'
         AND jsonb_typeof(record#>'{original,ciphertext}')='string'
         AND length(record#>>'{original,nonce}')>0
         AND length(record#>>'{original,ciphertext}')>0)) IS TRUE)
);
CREATE UNIQUE INDEX IF NOT EXISTS capacity_native_worker_workload_one_exposed_pod
    ON public.capacity_native_worker_workload_permits(realm_uid,pod_uid)
    WHERE state NOT IN ('no_effect','observed');
CREATE INDEX IF NOT EXISTS capacity_native_worker_workload_permit_request
    ON public.capacity_native_worker_workload_permits(request_id);
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_workload_events (
    id bigserial PRIMARY KEY,
    policy_id uuid NOT NULL REFERENCES public.manifests(id) ON DELETE RESTRICT,
    namespace text NOT NULL,
    entity_kind text NOT NULL,
    entity_id text NOT NULL,
    revision bigint NOT NULL,
    record jsonb NOT NULL,
    created_at timestamptz NOT NULL
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_workload_owner_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE db_now timestamptz;
BEGIN
    IF TG_OP='DELETE' THEN RAISE EXCEPTION 'workload owner history is retained'; END IF;
    db_now := clock_timestamp();
    IF TG_OP='INSERT' THEN
        IF NEW.generation<>1 OR NEW.fencing_token<>1 OR NEW.revision<>1 OR NEW.expires_at<=db_now
        THEN RAISE EXCEPTION 'workload owner starts with its first live fence'; END IF;
    ELSE
        IF NEW.policy_id IS DISTINCT FROM OLD.policy_id OR NEW.namespace IS DISTINCT FROM OLD.namespace
           OR NEW.contract_id IS DISTINCT FROM OLD.contract_id OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.revision<>OLD.revision+1 OR NEW.expires_at<=db_now
        THEN RAISE EXCEPTION 'workload owner identity or lease revision differs'; END IF;
        IF OLD.expires_at>db_now THEN
            IF NEW.lease_owner IS DISTINCT FROM OLD.lease_owner
               OR NEW.generation<>OLD.generation OR NEW.fencing_token<>OLD.fencing_token
               OR NEW.source_commit IS DISTINCT FROM OLD.source_commit OR NEW.scope_sha256 IS DISTINCT FROM OLD.scope_sha256
            THEN RAISE EXCEPTION 'live workload owner cannot be replaced'; END IF;
        ELSIF NEW.generation<>OLD.generation+1 OR NEW.fencing_token<>OLD.fencing_token+1 THEN
            RAISE EXCEPTION 'expired workload owner cannot resurrect its previous fence';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_workload_owner_guard ON public.capacity_native_worker_workload_owners;
CREATE TRIGGER capacity_native_worker_workload_owner_guard BEFORE INSERT OR UPDATE OR DELETE
ON public.capacity_native_worker_workload_owners FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_owner_guard();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_workload_request_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN RAISE EXCEPTION 'workload observation custody is retained'; END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.revision<>1 OR NEW.state<>'preparing'
           OR NEW.record ?| ARRAY['snapshot','original_observation']
           OR NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_owners o
               WHERE o.policy_id=NEW.policy_id AND o.contract_id=NEW.contract_id AND o.namespace=NEW.namespace
                 AND o.generation=NEW.controller_generation AND o.fencing_token=NEW.controller_fencing_token
                 AND o.source_commit=NEW.context->>'core_source_commit'
                 AND o.expires_at>=NEW.expires_at AND NEW.expires_at>clock_timestamp())
        THEN RAISE EXCEPTION 'workload observation requires its current original owner'; END IF;
    ELSE
        IF NEW.id IS DISTINCT FROM OLD.id OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
           OR NEW.namespace IS DISTINCT FROM OLD.namespace OR NEW.contract_id IS DISTINCT FROM OLD.contract_id
           OR NEW.controller_generation<>OLD.controller_generation OR NEW.controller_fencing_token<>OLD.controller_fencing_token
           OR NEW.context IS DISTINCT FROM OLD.context OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.revision<>OLD.revision+1
           OR (OLD.record ? 'snapshot' AND NEW.record->'snapshot' IS DISTINCT FROM OLD.record->'snapshot')
           OR (OLD.record ? 'original_observation' AND NEW.record->'original_observation' IS DISTINCT FROM OLD.record->'original_observation')
        THEN RAISE EXCEPTION 'workload observation identity or first custody is immutable'; END IF;
        IF NOT ((OLD.state='preparing' AND NEW.state IN ('observed','expired','unknown'))
            OR (OLD.state=NEW.state AND (NEW.record-ARRAY['revision','original_observation'])=(OLD.record-ARRAY['revision','original_observation'])))
        THEN RAISE EXCEPTION 'workload observation cannot reopen or renew a request'; END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_workload_request_guard ON public.capacity_native_worker_workload_requests;
CREATE TRIGGER capacity_native_worker_workload_request_guard BEFORE INSERT OR UPDATE OR DELETE
ON public.capacity_native_worker_workload_requests FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_request_guard();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_workload_pod_arbiter_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE realm text; pod text;
BEGIN
    IF TG_TABLE_NAME='capacity_native_worker_member_permits' THEN
        IF NEW.action NOT IN ('bind_pod','evict_pod') OR NEW.state NOT IN ('issued','redeemed') THEN RETURN NEW; END IF;
        IF TG_OP='UPDATE' AND NOT(OLD.state='issued' AND NEW.state='redeemed') THEN RETURN NEW; END IF;
        realm := NEW.context->>'realm_uid'; pod := NEW.subject_uid::text;
        PERFORM pg_advisory_xact_lock(hashtextextended('native-workload-eviction-realm-pod-v1/'||realm||'/'||pod,0));
        IF EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_permits p
            WHERE p.realm_uid::text=realm AND p.pod_uid::text=pod AND p.state NOT IN ('no_effect','observed'))
        THEN RAISE EXCEPTION 'member send is fenced by workerless workload custody'; END IF;
    ELSE
        IF NEW.state NOT IN ('issued','redeemed') THEN RETURN NEW; END IF;
        IF TG_OP='UPDATE' AND NOT(OLD.state='issued' AND NEW.state='redeemed') THEN RETURN NEW; END IF;
        realm := NEW.realm_uid::text; pod := NEW.pod_uid::text;
        PERFORM pg_advisory_xact_lock(hashtextextended('native-workload-eviction-realm-pod-v1/'||realm||'/'||pod,0));
        IF EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits p
            WHERE p.context->>'realm_uid'=realm AND p.subject_uid::text=pod
              AND p.action IN ('bind_pod','evict_pod')
              AND p.state NOT IN ('preparing','no_effect','observed','member_absent'))
        THEN RAISE EXCEPTION 'workerless workload send is fenced by member custody'; END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_member_workload_pod_arbiter ON public.capacity_native_worker_member_permits;
CREATE TRIGGER capacity_native_worker_member_workload_pod_arbiter BEFORE INSERT OR UPDATE
ON public.capacity_native_worker_member_permits FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_pod_arbiter_guard();
DROP TRIGGER IF EXISTS capacity_native_worker_workload_cross_pod_arbiter ON public.capacity_native_worker_workload_permits;
CREATE TRIGGER capacity_native_worker_workload_cross_pod_arbiter BEFORE INSERT OR UPDATE
ON public.capacity_native_worker_workload_permits FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_pod_arbiter_guard();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_workload_permit_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE db_now timestamptz; r record;
BEGIN
    IF TG_OP='DELETE' THEN RAISE EXCEPTION 'workload effect and original custody is retained'; END IF;
    SELECT context,controller_generation,controller_fencing_token,state,contract_id INTO r
    FROM public.capacity_native_worker_workload_requests
    WHERE id=NEW.request_id AND policy_id=NEW.policy_id AND namespace=NEW.namespace;
    IF NOT FOUND OR r.contract_id IS DISTINCT FROM NEW.contract_id
       OR (NEW.context->'controller_generation') IS DISTINCT FROM to_jsonb(r.controller_generation)
       OR (NEW.context->'controller_fencing_token') IS DISTINCT FROM to_jsonb(r.controller_fencing_token)
       OR NEW.context->'core_source_commit' IS DISTINCT FROM r.context->'core_source_commit'
       OR NEW.context->'policy_checksum' IS DISTINCT FROM r.context->'policy_checksum'
       OR NEW.context->'observer' IS DISTINCT FROM r.context->'observer'
       OR NEW.context->'realm_uid' IS DISTINCT FROM r.context->'realm_uid'
       OR NEW.context->'pool_uid' IS DISTINCT FROM r.context->'pool_uid'
       OR NEW.context->'owner' IS DISTINCT FROM r.context->'owner'
       OR NEW.context->'epoch' IS DISTINCT FROM r.context->'epoch'
       OR NEW.expires_at>(r.context->>'not_after')::timestamptz
    THEN RAISE EXCEPTION 'workload effect differs from its original observation request'; END IF;
    IF TG_OP='INSERT' THEN
        IF NEW.state<>'issued' OR NEW.revision<>1 OR r.state<>'observed'
           OR NEW.record ?| ARRAY['original','settlement_token_sha256','redeemed_at','dispatch_started_at']
        THEN RAISE EXCEPTION 'workload effect must start with one fresh unexposed right'; END IF;
    ELSE
        IF NEW.id IS DISTINCT FROM OLD.id OR NEW.request_id IS DISTINCT FROM OLD.request_id
           OR NEW.policy_id IS DISTINCT FROM OLD.policy_id OR NEW.namespace IS DISTINCT FROM OLD.namespace
           OR NEW.contract_id IS DISTINCT FROM OLD.contract_id OR NEW.realm_uid IS DISTINCT FROM OLD.realm_uid
           OR NEW.pod_uid IS DISTINCT FROM OLD.pod_uid OR NEW.context IS DISTINCT FROM OLD.context
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.revision<>OLD.revision+1
           OR (OLD.record ? 'original' AND NEW.record->'original' IS DISTINCT FROM OLD.record->'original')
           OR (OLD.record ? 'dispatch_started_at' AND NEW.record->'dispatch_started_at' IS DISTINCT FROM OLD.record->'dispatch_started_at')
		   OR (OLD.record ? 'closure' AND NEW.record->'closure' IS DISTINCT FROM OLD.record->'closure')
           OR (COALESCE(OLD.record->>'settlement_token_sha256','')<>'' AND NEW.record->'settlement_token_sha256' IS DISTINCT FROM OLD.record->'settlement_token_sha256')
        THEN RAISE EXCEPTION 'workload context, token or original cannot change'; END IF;
        IF NOT (
            (OLD.state='issued' AND NEW.state IN ('redeemed','no_effect')) OR
            (OLD.state='issued' AND NEW.state='issued' AND NOT(OLD.record ? 'dispatch_started_at')
                AND jsonb_typeof(NEW.record->'dispatch_started_at')='string'
                AND (NEW.record-ARRAY['revision','dispatch_started_at'])=(OLD.record-'revision')) OR
            (OLD.state='redeemed' AND NEW.state='unknown') OR
            (OLD.state='unknown' AND NEW.state IN ('unknown','observed','no_effect')) OR
            (OLD.state IN ('observed','no_effect') AND NEW.state=OLD.state
                AND (NEW.record-ARRAY['revision','original'])=(OLD.record-ARRAY['revision','original']))
        ) THEN RAISE EXCEPTION 'workload effect cannot reopen an exposed right'; END IF;
        IF COALESCE(OLD.record->>'settlement_token_sha256','')='' AND COALESCE(NEW.record->>'settlement_token_sha256','')<>''
           AND NOT(OLD.state='issued' AND NEW.state='redeemed')
        THEN RAISE EXCEPTION 'workload token belongs only to original redemption'; END IF;
    END IF;
    IF NEW.state IN ('redeemed','unknown','observed') AND COALESCE(NEW.record->>'settlement_token_sha256','') !~ '^[0-9a-f]{64}$'
    THEN RAISE EXCEPTION 'exposed workload custody needs its original token hash'; END IF;
    -- This trigger runs after the cross-family advisory arbiter. Do not sample
    -- before its possible wait and then use that stale clock to expose a right.
    IF TG_OP='INSERT' OR (OLD.state='issued' AND NEW.state='redeemed') THEN
        db_now := clock_timestamp();
        IF NEW.expires_at<=db_now OR NOT EXISTS(
            SELECT 1 FROM public.capacity_native_worker_workload_owners o
            WHERE o.policy_id=NEW.policy_id AND o.contract_id=NEW.contract_id
              AND o.generation=r.controller_generation AND o.fencing_token=r.controller_fencing_token
              AND o.expires_at>=NEW.expires_at AND o.expires_at>db_now)
        THEN RAISE EXCEPTION 'workload effect lost its original owner or final database deadline'; END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_workload_permit_guard ON public.capacity_native_worker_workload_permits;
CREATE TRIGGER capacity_native_worker_workload_permit_guard BEFORE INSERT OR UPDATE OR DELETE
ON public.capacity_native_worker_workload_permits FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_permit_guard();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_workload_event_append()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE entity text;
BEGIN
    IF TG_TABLE_NAME='capacity_native_worker_workload_owners' THEN
        -- Renewal is mutable lease bookkeeping, never a child deadline change.
        IF TG_OP='UPDATE' AND NEW.generation=OLD.generation AND NEW.fencing_token=OLD.fencing_token THEN RETURN NEW; END IF;
        entity := NEW.policy_id::text||'/'||NEW.contract_id;
    ELSE entity := NEW.id::text; END IF;
    INSERT INTO public.capacity_native_worker_workload_events(policy_id,namespace,entity_kind,entity_id,revision,record,created_at)
    VALUES(NEW.policy_id,NEW.namespace,TG_TABLE_NAME,entity,NEW.revision,to_jsonb(NEW),clock_timestamp());
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_workload_owner_event ON public.capacity_native_worker_workload_owners;
CREATE TRIGGER capacity_native_worker_workload_owner_event AFTER INSERT OR UPDATE
ON public.capacity_native_worker_workload_owners FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_event_append();
DROP TRIGGER IF EXISTS capacity_native_worker_workload_request_event ON public.capacity_native_worker_workload_requests;
CREATE TRIGGER capacity_native_worker_workload_request_event AFTER INSERT OR UPDATE
ON public.capacity_native_worker_workload_requests FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_event_append();
DROP TRIGGER IF EXISTS capacity_native_worker_workload_permit_event ON public.capacity_native_worker_workload_permits;
CREATE TRIGGER capacity_native_worker_workload_permit_event AFTER INSERT OR UPDATE
ON public.capacity_native_worker_workload_permits FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_event_append();
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_workload_event_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'workload original history is append-only'; END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_workload_event_guard ON public.capacity_native_worker_workload_events;
CREATE TRIGGER capacity_native_worker_workload_event_guard BEFORE UPDATE OR DELETE
ON public.capacity_native_worker_workload_events FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_workload_event_guard();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    LOCK TABLE public.capacity_native_worker_member_permits,
        public.capacity_native_worker_workload_owners,
        public.capacity_native_worker_workload_requests,
        public.capacity_native_worker_workload_permits,
        public.capacity_native_worker_workload_events IN ACCESS EXCLUSIVE MODE;
    IF EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_owners)
        OR EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_requests)
        OR EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_permits)
        OR EXISTS(SELECT 1 FROM public.capacity_native_worker_workload_events)
    THEN RAISE EXCEPTION 'workerless workload authority and original history cannot be discarded'; END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_member_workload_pod_arbiter ON public.capacity_native_worker_member_permits;
DROP TABLE IF EXISTS public.capacity_native_worker_workload_events;
DROP TABLE IF EXISTS public.capacity_native_worker_workload_permits;
DROP TABLE IF EXISTS public.capacity_native_worker_workload_requests;
DROP TABLE IF EXISTS public.capacity_native_worker_workload_owners;
DROP FUNCTION IF EXISTS public.capacity_native_worker_workload_event_guard();
DROP FUNCTION IF EXISTS public.capacity_native_worker_workload_event_append();
DROP FUNCTION IF EXISTS public.capacity_native_worker_workload_permit_guard();
DROP FUNCTION IF EXISTS public.capacity_native_worker_workload_pod_arbiter_guard();
DROP FUNCTION IF EXISTS public.capacity_native_worker_workload_request_guard();
DROP FUNCTION IF EXISTS public.capacity_native_worker_workload_owner_guard();
