-- +goose Up
-- Admitted retirement has its own shrink parent and provider context. The
-- never-admitted Abort branch, custody barriers and member/network wire remain
-- unchanged. These guards validate immutable joins; Go alone supplies current
-- demand/floor/PDB/absence and final database-clock authorization.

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
DROP TRIGGER IF EXISTS capacity_native_worker_admitted_plan_guard ON public.capacity_native_worker_member_plans;
CREATE TRIGGER capacity_native_worker_admitted_plan_guard BEFORE INSERT OR UPDATE
ON public.capacity_native_worker_member_plans FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_admitted_plan_guard();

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
DROP TRIGGER IF EXISTS capacity_native_worker_admitted_provider_guard ON public.capacity_native_worker_member_permits;
CREATE TRIGGER capacity_native_worker_admitted_provider_guard BEFORE INSERT OR UPDATE
ON public.capacity_native_worker_member_permits FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_admitted_provider_guard();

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
DROP TRIGGER IF EXISTS capacity_native_worker_admitted_network_guard ON public.capacity_native_worker_network_permits;
CREATE TRIGGER capacity_native_worker_admitted_network_guard BEFORE INSERT OR UPDATE
ON public.capacity_native_worker_network_permits FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_admitted_network_guard();

-- +goose Down
-- A rollback cannot discard even terminal admitted-parent or provider/network
-- custody. Restore the exact migration122 plan guard only in the empty case.
-- +goose StatementBegin
DO $$ BEGIN
    LOCK TABLE public.capacity_native_worker_attempts IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE public.capacity_native_worker_member_plans,
        public.capacity_native_worker_member_permits,
        public.capacity_native_worker_network_permits IN ACCESS EXCLUSIVE MODE;
    IF EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans
        WHERE (kind='retirement' AND mode='admitted') OR identity ? 'admitted_parent')
        OR EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits WHERE record ? 'provider_context')
        OR EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits WHERE record ? 'admitted_plan_id')
    THEN RAISE EXCEPTION 'admitted retirement authority and custody cannot be discarded'; END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_admitted_network_guard ON public.capacity_native_worker_network_permits;
DROP FUNCTION IF EXISTS public.capacity_native_worker_admitted_network_guard();
DROP TRIGGER IF EXISTS capacity_native_worker_admitted_provider_guard ON public.capacity_native_worker_member_permits;
DROP FUNCTION IF EXISTS public.capacity_native_worker_admitted_provider_guard();
DROP TRIGGER IF EXISTS capacity_native_worker_admitted_plan_guard ON public.capacity_native_worker_member_plans;
DROP FUNCTION IF EXISTS public.capacity_native_worker_admitted_plan_guard();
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
            IF (NEW.kind='retirement' AND NEW.mode='never_admitted' AND OLD.state='active' AND NEW.state='active'
                AND jsonb_typeof(NEW.record->'provider_dispatch_started_at')='string'
                AND (NEW.record->>'provider_dispatch_started_at')::timestamptz IS NOT NULL
                AND (NEW.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])=
                    (OLD.record-ARRAY['revision','provider_permit_id','provider_dispatch_started_at'])
                AND EXISTS(SELECT 1 FROM public.capacity_native_worker_abort_permits a
                    WHERE a.id::text=NEW.record->>'provider_permit_id' AND a.attempt_id=NEW.attempt_id
                      AND a.policy_id=NEW.policy_id AND a.namespace=NEW.namespace AND a.state='issued')) IS NOT TRUE
            THEN RAISE EXCEPTION 'native member provider dispatch requires its original issued abort permit'; END IF;
        END IF;
        IF NEW.record ? 'network_dispatch_started_at' AND NOT (OLD.record ? 'network_dispatch_started_at') THEN
            IF (NEW.kind='retirement' AND NEW.mode='never_admitted' AND OLD.state='active' AND NEW.state='active'
                AND jsonb_typeof(NEW.record->'network_dispatch_started_at')='string'
                AND (NEW.record->>'network_dispatch_started_at')::timestamptz IS NOT NULL
                AND (NEW.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])=
                    (OLD.record-ARRAY['revision','network_permit_id','network_dispatch_started_at'])
                AND EXISTS(SELECT 1 FROM public.capacity_native_worker_network_permits n
                    WHERE n.id::text=NEW.record->>'network_permit_id' AND n.attempt_id=NEW.attempt_id
                      AND n.policy_id=NEW.policy_id AND n.namespace=NEW.namespace AND n.action='remove' AND n.state='issued')) IS NOT TRUE
            THEN RAISE EXCEPTION 'native member network dispatch requires its original issued remove permit'; END IF;
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
