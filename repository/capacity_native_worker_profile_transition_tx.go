package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	manifestengine "github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func nativeProfileCatalogSupports(spec model.IntegrationTypeManifestSpec, capability string) bool {
	if spec.Provider != "kubernetes" || spec.Adapter.Transport != "http_json" || !slices.Contains(spec.Capabilities, "execute") {
		return false
	}
	idempotent := capability == "observe_native_worker_pool"
	actions, resources := 0, 0
	for _, a := range spec.ActionCatalog {
		if a.Name == capability {
			actions++
			if a.Idempotent != idempotent || len(a.ResourceTypes) != 1 || a.ResourceTypes[0] != "native_worker_pool" ||
				a.Category != "" && a.Category != "capability" {
				return false
			}
		}
	}
	if slices.Contains(spec.Execution.IdempotentActions, capability) != idempotent {
		return false
	}
	for _, r := range spec.ResourceTypes {
		if r.Name == "native_worker_pool" && slices.Contains(r.DefaultActions, capability) {
			resources++
		}
	}
	return actions == 1 && resources == 1
}

func (st *nativeProfileStoreState) publicationLockTx(ctx context.Context, tx *sql.Tx) error {
	return lockNativeProfilePublicationTx(ctx, tx, st.life.policy)
}

func lockNativeProfilePublicationTx(ctx context.Context, tx *sql.Tx, policy model.Manifest) error {
	scope, present, err := capacityPolicyPublicationScope(policy.Metadata.Namespace, policy.Spec)
	if err != nil || !present {
		return ErrCapacityMutationAuthorization
	}
	key, err := json.Marshal(scope)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", string(key))
	return err
}

// Source has already read/closed the protected current SDK observations before
// this transaction. Only SQL and pure typed checks run while these locks live.
func (st *nativeProfileStoreState) policyCatalogTx(ctx context.Context, tx *sql.Tx) error {
	var active bool
	var checksum string
	var raw []byte
	err := tx.QueryRowContext(ctx, "SELECT active,checksum,spec FROM public.manifests WHERE id=$1 AND kind='capacity_policy' FOR SHARE", st.life.policy.ID).Scan(&active, &checksum, &raw)
	if err != nil || !active || !st.life.spec.ExecutionEnabled || checksum != st.life.policy.Checksum || !nativeWorkloadJSONEqual(raw, st.life.policy.Spec) {
		return ErrCapacityMutationAuthorization
	}
	for _, e := range []model.CapacityNativeWorkerMemberEndpoint{st.life.reader, st.life.writer} {
		var iv, tv int
		var ic, tc, typeName, typeNS string
		var ia, ta bool
		var instanceRaw, typeRaw []byte
		err = tx.QueryRowContext(ctx, "SELECT i.version,i.checksum,i.active,i.spec,t.version,t.checksum,t.active,t.spec,t.name,t.namespace FROM public.manifests i JOIN public.manifests t ON t.id=$2 WHERE i.id=$1 AND i.kind='integration_instance' AND t.kind='integration_type' FOR SHARE OF i,t", e.Adapter.ManifestID, e.Adapter.IntegrationTypeID).Scan(&iv, &ic, &ia, &instanceRaw, &tv, &tc, &ta, &typeRaw, &typeName, &typeNS)
		if err != nil || !ia || !ta || iv != e.Adapter.Version || ic != e.Adapter.Checksum || tc != e.Adapter.TypeChecksum {
			return ErrCapacityMutationAuthorization
		}
		instance, err := manifestengine.ParseIntegrationInstanceSpec(instanceRaw)
		if err != nil || instance.Status != "active" {
			return ErrCapacityMutationAuthorization
		}
		ref := instance.TypeRef
		if ref.ManifestID != "" && ref.ManifestID != e.Adapter.IntegrationTypeID ||
			ref.ManifestID == "" && (ref.Name != typeName || ref.Namespace != typeNS) ||
			ref.Version != nil && *ref.Version != tv {
			return ErrCapacityMutationAuthorization
		}
		typ, err := manifestengine.ParseIntegrationTypeSpec(typeRaw)
		if err != nil || manifestengine.ValidateIntegrationTypeSpec(typ) != nil || !nativeProfileCatalogSupports(typ, e.Capability) {
			return ErrCapacityMutationAuthorization
		}
	}
	return nil
}

// Callers take owner, original dispatch/intent, parent and child locks inside
// fn, then call nativeProfileClockTx after the LAST lock and before any grant.
func (st *nativeProfileStoreState) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := st.life.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = st.publicationLockTx(ctx, tx); err != nil {
		return err
	}
	if err = lockMutationScope(ctx, tx, st.life.policy.Metadata.Namespace, st.life.spec); err != nil {
		return err
	}
	if err = st.policyCatalogTx(ctx, tx); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	// An uncertain commit is an error, never permission to call a mutator.
	return tx.Commit()
}

func nativeProfileClockTx(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now)
	return now.UTC(), err
}

func (st *nativeProfileStoreState) eventTx(ctx context.Context, tx *sql.Tx, transitionID, permitID uuid.UUID, action string, payload any) error {
	raw, err := nativeMemberRecordBytes(payload)
	if err != nil || transitionID == uuid.Nil || action == "" {
		return errNativeMember
	}
	var permit any
	if permitID != uuid.Nil {
		permit = permitID
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO public.capacity_native_worker_profile_events(transition_id,permit_id,policy_id,namespace,action,payload) VALUES($1,$2,$3,$4,$5,$6)",
		transitionID, permit, st.life.policy.ID, st.life.policy.Metadata.Namespace, action, raw)
	return err
}
