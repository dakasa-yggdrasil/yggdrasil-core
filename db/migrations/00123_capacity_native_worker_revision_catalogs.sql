-- +goose Up
-- Signed public-template approval history, never provider/SDK return custody.
-- Every changing Deployment has an independent sequence; snapshots are immutable.
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_revision_snapshots (
    policy_id uuid NOT NULL REFERENCES public.manifests(id) ON DELETE RESTRICT,
    catalog_id text NOT NULL CHECK (octet_length(catalog_id) BETWEEN 1 AND 256),
    contract_id text NOT NULL CHECK (octet_length(contract_id) BETWEEN 1 AND 256),
    sequence bigint NOT NULL CHECK (sequence > 0),
    snapshot_sha256 text NOT NULL CHECK (snapshot_sha256 ~ '^[0-9a-f]{64}$' AND snapshot_sha256 <> repeat('0',64)),
    previous_snapshot_sha256 text NOT NULL CHECK (previous_snapshot_sha256 ~ '^[0-9a-f]{64}$' AND previous_snapshot_sha256 <> repeat('0',64)),
    binding_sha256 text NOT NULL CHECK (binding_sha256 ~ '^[0-9a-f]{64}$' AND binding_sha256 <> repeat('0',64)),
    owner_scope_sha256 text NOT NULL CHECK (owner_scope_sha256 ~ '^[0-9a-f]{64}$' AND owner_scope_sha256 <> repeat('0',64)),
    policy_checksum text NOT NULL CHECK (policy_checksum ~ '^[0-9a-f]{64}$' AND policy_checksum <> repeat('0',64)),
    record bytea NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 32768),
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (policy_id,catalog_id,contract_id,sequence),
    UNIQUE (policy_id,catalog_id,contract_id,snapshot_sha256)
);
CREATE TABLE IF NOT EXISTS public.capacity_native_worker_revision_heads (
    policy_id uuid NOT NULL,
    catalog_id text NOT NULL,
    contract_id text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    snapshot_sha256 text NOT NULL,
    PRIMARY KEY (policy_id,catalog_id,contract_id),
    FOREIGN KEY (policy_id,catalog_id,contract_id,sequence)
      REFERENCES public.capacity_native_worker_revision_snapshots(policy_id,catalog_id,contract_id,sequence) ON DELETE RESTRICT
);
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_revision_immutable()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'native_revision_history_immutable';
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_revision_immutable ON public.capacity_native_worker_revision_snapshots;
CREATE TRIGGER capacity_native_worker_revision_immutable
BEFORE UPDATE OR DELETE ON public.capacity_native_worker_revision_snapshots
FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_revision_immutable();

-- The row lock/CAS in Go is independently guarded against direct SQL rollback,
-- deletion, skipping a predecessor, or a head that points at another digest.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.capacity_native_worker_revision_head_guard()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE s public.capacity_native_worker_revision_snapshots%ROWTYPE;
BEGIN
    IF TG_OP='DELETE' THEN RAISE EXCEPTION 'native_revision_head_retained'; END IF;
    SELECT * INTO s FROM public.capacity_native_worker_revision_snapshots
      WHERE policy_id=NEW.policy_id AND catalog_id=NEW.catalog_id
        AND contract_id=NEW.contract_id AND sequence=NEW.sequence;
    IF NOT FOUND OR s.snapshot_sha256 IS DISTINCT FROM NEW.snapshot_sha256 THEN
        RAISE EXCEPTION 'native_revision_head_snapshot_mismatch';
    END IF;
    IF TG_OP='UPDATE' AND (
       (NEW.policy_id,NEW.catalog_id,NEW.contract_id) IS DISTINCT FROM (OLD.policy_id,OLD.catalog_id,OLD.contract_id)
       OR NEW.sequence <> OLD.sequence+1
       OR s.previous_snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256) THEN
        RAISE EXCEPTION 'native_revision_head_not_successor';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
DROP TRIGGER IF EXISTS capacity_native_worker_revision_head_guard ON public.capacity_native_worker_revision_heads;
CREATE TRIGGER capacity_native_worker_revision_head_guard
BEFORE INSERT OR UPDATE OR DELETE ON public.capacity_native_worker_revision_heads
FOR EACH ROW EXECUTE FUNCTION public.capacity_native_worker_revision_head_guard();

-- +goose Down
-- Never erase accepted approval history or silently permit rollback after reuse.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM public.capacity_native_worker_revision_snapshots)
       OR EXISTS (SELECT 1 FROM public.capacity_native_worker_revision_heads) THEN
        RAISE EXCEPTION 'native_revision_history_prevents_down';
    END IF;
END $$;
-- +goose StatementEnd
DROP TABLE IF EXISTS public.capacity_native_worker_revision_heads;
DROP TABLE IF EXISTS public.capacity_native_worker_revision_snapshots;
DROP FUNCTION IF EXISTS public.capacity_native_worker_revision_head_guard();
DROP FUNCTION IF EXISTS public.capacity_native_worker_revision_immutable();
