package repository

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	manifestengine "github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type NativeWorkerWorkloadSDKPorts struct {
	Observe func(context.Context, model.CapacityNativeWorkerMemberEndpoint, model.CapacityNativeWorkerWorkloadObserveSelectors) (model.CapacityNativeWorkerWorkloadObservation, error)
	Mutate  func(context.Context, model.CapacityNativeWorkerMemberEndpoint, model.CapacityNativeWorkerWorkloadEvictionSelectors) error
}

type NativeWorkerWorkloadEvictionConfig struct {
	DB        *sql.DB
	Policy    model.Manifest
	Reader    model.CapacityNativeWorkerMemberEndpoint
	Writer    model.CapacityNativeWorkerMemberEndpoint
	Authority *NativeWorkerWorkloadAuthority
	Ports     NativeWorkerWorkloadSDKPorts
	Key       []byte
	ScopeSHA  string
	Enabled   bool
}

type CapacityNativeWorkerWorkloadEvictionStore struct{ state *nativeWorkloadStoreState }
type nativeWorkloadStoreState struct {
	*nativeWorkloadStoreLife
}
type nativeWorkloadStoreLife struct {
	mu             sync.RWMutex
	sealed, closed bool
	db             *sql.DB
	policy         model.Manifest
	spec           model.CapacityPolicySpec
	reader, writer model.CapacityNativeWorkerMemberEndpoint
	authority      *NativeWorkerWorkloadAuthority
	ports          NativeWorkerWorkloadSDKPorts
	key            []byte
	source, scope  string
	owner          uuid.UUID
	enabled        bool
}

type NativeWorkerWorkloadEvictionCaller struct {
	Role     string
	Endpoint model.CapacityNativeWorkerMemberEndpoint
}

type nativeWorkloadLease struct {
	Generation, Fence, Revision int64
	ExpiresAt                   time.Time
}

type nativeWorkloadRequestRecord struct {
	Context             model.CapacityNativeWorkerWorkloadObserveContext `json:"context"`
	State               string                                           `json:"state"`
	Revision            int64                                            `json:"revision"`
	Snapshot            *nativeMemberCipher                              `json:"snapshot,omitempty"`
	OriginalObservation *nativeMemberCipher                              `json:"original_observation,omitempty"`
}

type nativeWorkloadPermitRecord struct {
	Context               model.CapacityNativeWorkerWorkloadEvictionContext `json:"context"`
	State                 string                                            `json:"state"`
	Revision              int64                                             `json:"revision"`
	SettlementTokenSHA256 string                                            `json:"settlement_token_sha256,omitempty"`
	Original              *nativeMemberCipher                               `json:"original,omitempty"`
	DispatchStartedAt     *time.Time                                        `json:"dispatch_started_at,omitempty"`
	RedeemedAt            *time.Time                                        `json:"redeemed_at,omitempty"`
	Closure               *nativeWorkloadClosureRecord                      `json:"closure,omitempty"`
}

type nativeWorkloadClosureRecord struct {
	RequestID      string    `json:"request_id"`
	ContextSHA256  string    `json:"context_sha256"`
	SnapshotSHA256 string    `json:"snapshot_sha256"`
	Reason         string    `json:"reason"`
	ObservedAt     time.Time `json:"observed_at"`
}

func (CapacityNativeWorkerWorkloadEvictionStore) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workerless workload store]")
}
func (CapacityNativeWorkerWorkloadEvictionStore) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeWorkloadStoreState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workerless workload store state]")
}
func (nativeWorkloadStoreState) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (NativeWorkerWorkloadEvictionConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workerless workload configuration]")
}
func (NativeWorkerWorkloadEvictionConfig) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeWorkloadRequestRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workerless observation journal]")
}
func (nativeWorkloadPermitRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workerless effect journal]")
}

// Source composition supplies a real, independently usable workload authority.
// An HTTP/JSON caller cannot construct its unexported owner or install ports.
func NewCapacityNativeWorkerWorkloadEvictionStore(c NativeWorkerWorkloadEvictionConfig) (*CapacityNativeWorkerWorkloadEvictionStore, error) {
	p, err := parseCapacityPolicy(c.Policy)
	if err != nil || capacity.ValidatePolicy(p) != nil || c.DB == nil || c.Policy.ID == uuid.Nil ||
		p.NativeWorkerPoolBinding == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil ||
		len(c.Key) != 32 || !nativeMemberRevisionHash(c.ScopeSHA) || c.Authority == nil ||
		c.Ports.Observe == nil || c.Ports.Mutate == nil {
		return nil, ErrCapacityDisabled
	}
	source := p.NativeWorkerLifecycleBinding.SourceCommit
	m := p.NativeWorkerLifecycleBinding.Members
	if source != capacity.CurrentGuestCoreSource() || !c.Authority.bound(c.DB, c.Policy, c.Reader, c.ScopeSHA) ||
		c.Reader.Adapter != m.Reader.Adapter || c.Reader.SourceCommit != m.Reader.SourceCommit || c.Reader.ScopeSHA256 != m.Reader.ScopeSHA256 ||
		c.Writer.Adapter != m.Writer.Adapter || c.Writer.SourceCommit != m.Writer.SourceCommit || c.Writer.ScopeSHA256 != m.Writer.ScopeSHA256 ||
		c.Reader.BindingName == m.Reader.Name || c.Writer.BindingName == m.Writer.Name || c.Reader.BindingName == c.Writer.BindingName ||
		c.Reader.Capability != "observe_native_worker_pod_placement" || c.Writer.Capability != "destroy_native_worker_pod_placement" {
		return nil, ErrCapacityDisabled
	}
	if !capacity.NativeWorkerWorkloadEndpointsValid(c.Reader, c.Writer) {
		return nil, ErrCapacityDisabled
	}
	st := &nativeWorkloadStoreState{nativeWorkloadStoreLife: &nativeWorkloadStoreLife{db: c.DB, policy: c.Policy, spec: p, reader: c.Reader, writer: c.Writer,
		authority: c.Authority, ports: c.Ports, key: append([]byte(nil), c.Key...), source: source, scope: c.ScopeSHA,
		owner: uuid.New(), enabled: c.Enabled}}
	return &CapacityNativeWorkerWorkloadEvictionStore{state: st}, nil
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) usable(effect bool) (*nativeWorkloadStoreState, error) {
	if s == nil || s.state == nil || s.state.nativeWorkloadStoreLife == nil {
		return nil, ErrCapacityDisabled
	}
	st := s.state
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || len(st.key) != 32 || effect && (st.sealed || !st.enabled) || !st.authority.usable() {
		return nil, ErrCapacityDisabled
	}
	return st, nil
}

func nativeWorkloadJSONEqual(a, b []byte) bool {
	// PostgreSQL JSONB changes whitespace and key order. Decode the original
	// JSON, not the base64 encoding produced by json.Marshal on a byte slice.
	// The existing archive canonicalizer preserves json.Number precision.
	var av, bv json.RawMessage
	if capacity.DecodeNativeCapacity(json.RawMessage(a), &av) != nil ||
		capacity.DecodeNativeCapacity(json.RawMessage(b), &bv) != nil {
		return false
	}
	sha := nativeCanonicalArchiveSHA(av)
	return sha != "" && sha == nativeCanonicalArchiveSHA(bv)
}

func nativeWorkloadCatalogSupports(spec model.IntegrationTypeManifestSpec, op string) bool {
	if !slices.Contains(spec.Capabilities, "execute") {
		return false
	}
	n := 0
	for _, a := range spec.ActionCatalog {
		if a.Name != op {
			continue
		}
		n++
		if a.Idempotent != (op == "observe_native_worker_pod_placement") || len(a.ResourceTypes) != 1 ||
			a.ResourceTypes[0] != "native_worker_pod_placement" || a.Category != "" && a.Category != "capability" {
			return false
		}
	}
	if n != 1 {
		return false
	}
	n = 0
	for _, r := range spec.ResourceTypes {
		if r.Name == "native_worker_pod_placement" && slices.Contains(r.DefaultActions, op) {
			n++
		}
	}
	return n == 1
}

// These row locks precede owner/advisory locks and the final database clock.
// Endpoint identity is protected configuration; it never comes from selectors.
func (st *nativeWorkloadStoreState) policyCatalogTx(ctx context.Context, tx *sql.Tx) error {
	scope, present, err := capacityPolicyPublicationScope(st.policy.Metadata.Namespace, st.policy.Spec)
	if err != nil || !present {
		return ErrCapacityMutationAuthorization
	}
	key, err := json.Marshal(scope)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, string(key)); err != nil {
		return err
	}
	var active bool
	var checksum string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT active,checksum,spec FROM public.manifests
		WHERE id=$1 AND kind='capacity_policy' FOR SHARE`, st.policy.ID).Scan(&active, &checksum, &raw)
	if err != nil || !active || checksum != st.policy.Checksum || !nativeWorkloadJSONEqual(raw, st.policy.Spec) ||
		!st.spec.ExecutionEnabled {
		return ErrCapacityMutationAuthorization
	}
	for _, endpoint := range []model.CapacityNativeWorkerMemberEndpoint{st.reader, st.writer} {
		var iv, tv int
		var ic, tc, typeName, typeNS string
		var ia, ta bool
		var instanceRaw, typeRaw []byte
		err = tx.QueryRowContext(ctx, `SELECT i.version,i.checksum,i.active,i.spec,t.version,t.checksum,t.active,t.spec,t.name,t.namespace
			FROM public.manifests i JOIN public.manifests t ON t.id=$2
			WHERE i.id=$1 AND i.kind='integration_instance' AND t.kind='integration_type' FOR SHARE OF i,t`,
			endpoint.Adapter.ManifestID, endpoint.Adapter.IntegrationTypeID).Scan(&iv, &ic, &ia, &instanceRaw, &tv, &tc, &ta, &typeRaw, &typeName, &typeNS)
		if err != nil || !ia || !ta || iv != endpoint.Adapter.Version || ic != endpoint.Adapter.Checksum || tc != endpoint.Adapter.TypeChecksum {
			return ErrCapacityMutationAuthorization
		}
		instance, err := manifestengine.ParseIntegrationInstanceSpec(instanceRaw)
		if err != nil || instance.Status != "active" {
			return ErrCapacityMutationAuthorization
		}
		ref := instance.TypeRef
		if ref.ManifestID != "" && ref.ManifestID != endpoint.Adapter.IntegrationTypeID ||
			ref.ManifestID == "" && (ref.Name != typeName || ref.Namespace != typeNS) || ref.Version != nil && *ref.Version != tv {
			return ErrCapacityMutationAuthorization
		}
		typ, err := manifestengine.ParseIntegrationTypeSpec(typeRaw)
		if err != nil || !nativeWorkloadCatalogSupports(typ, endpoint.Capability) {
			return ErrCapacityMutationAuthorization
		}
	}
	return nil
}

func (st *nativeWorkloadStoreState) ownerTx(ctx context.Context, tx *sql.Tx, contract model.CapacityNativeWorkerMemberPodContract, acquire bool) (nativeWorkloadLease, error) {
	var out nativeWorkloadLease
	var holder, source, scope string
	err := tx.QueryRowContext(ctx, `SELECT lease_owner::text,generation,fencing_token,revision,expires_at,source_commit,scope_sha256
		FROM public.capacity_native_worker_workload_owners WHERE policy_id=$1 AND contract_id=$2 FOR UPDATE`,
		st.policy.ID, contract.ID).Scan(&holder, &out.Generation, &out.Fence, &out.Revision, &out.ExpiresAt, &source, &scope)
	var now time.Time
	if e := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
		return out, e
	}
	now = now.UTC()
	if err == sql.ErrNoRows && acquire {
		out = nativeWorkloadLease{Generation: 1, Fence: 1, Revision: 1, ExpiresAt: now.Add(45 * time.Second)}
		_, err = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_workload_owners
			(policy_id,namespace,contract_id,lease_owner,generation,fencing_token,revision,source_commit,scope_sha256,expires_at,created_at,updated_at)
			VALUES($1,$2,$3,$4,1,1,1,$5,$6,$7,$8,$8)`,
			st.policy.ID, contract.Namespace, contract.ID, st.owner, st.source, st.scope, out.ExpiresAt, now)
		return out, err
	}
	if err != nil {
		return out, err
	}
	if !acquire {
		if holder != st.owner.String() || source != st.source || scope != st.scope || !out.ExpiresAt.After(now) {
			return out, ErrCapacityConflict
		}
		return out, nil
	}
	if out.ExpiresAt.After(now) && (holder != st.owner.String() || source != st.source || scope != st.scope) {
		return out, ErrCapacityConflict
	}
	if !out.ExpiresAt.After(now) {
		out.Generation++
		out.Fence++
	}
	out.Revision++
	out.ExpiresAt = now.Add(45 * time.Second)
	_, err = tx.ExecContext(ctx, `UPDATE public.capacity_native_worker_workload_owners
		SET lease_owner=$3,generation=$4,fencing_token=$5,revision=$6,source_commit=$7,scope_sha256=$8,expires_at=$9,updated_at=$10
		WHERE policy_id=$1 AND contract_id=$2`, st.policy.ID, contract.ID, st.owner, out.Generation, out.Fence, out.Revision, st.source, st.scope, out.ExpiresAt, now)
	return out, err
}

func (st *nativeWorkloadStoreState) contract(id string) (model.CapacityNativeWorkerMemberPodContract, error) {
	for _, c := range st.authority.binding().StableContracts {
		if c.ID == id && c.ZeroIdle && c.MinReplicas == 0 {
			return c, nil
		}
	}
	return model.CapacityNativeWorkerMemberPodContract{}, ErrCapacityMutationAuthorization
}

func (st *nativeWorkloadStoreState) crypt(id, kind string, raw []byte, sealed *nativeMemberCipher) ([]byte, *nativeMemberCipher, error) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || len(st.key) != 32 || !nativeMemberRevisionUUID(id) {
		return nil, nil, ErrCapacityDisabled
	}
	block, err := aes.NewCipher(st.key)
	if err != nil {
		return nil, nil, errNativeMember
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errNativeMember
	}
	aad := []byte("workload_zero_idle_v1/" + st.policy.ID.String() + "/" + st.source + "/" + st.scope + "/" + kind + "/" + id)
	if sealed != nil {
		if len(sealed.Nonce) != gcm.NonceSize() {
			return nil, nil, errNativeMember
		}
		plain, e := gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, aad)
		return plain, nil, e
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, errNativeMember
	}
	return nil, &nativeMemberCipher{Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, raw, aad)}, nil
}

func (st *nativeWorkloadStoreState) request(ctx context.Context, tx *sql.Tx, id uuid.UUID, lock bool) (nativeWorkloadRequestRecord, nativeWorkloadLease, error) {
	var out nativeWorkloadRequestRecord
	var lease nativeWorkloadLease
	var raw []byte
	q := `SELECT record,controller_generation,controller_fencing_token,expires_at FROM public.capacity_native_worker_workload_requests WHERE id=$1 AND policy_id=$2`
	if lock {
		q += " FOR UPDATE"
	}
	var err error
	if tx == nil {
		err = st.db.QueryRowContext(ctx, q, id, st.policy.ID).Scan(&raw, &lease.Generation, &lease.Fence, &lease.ExpiresAt)
	} else {
		err = tx.QueryRowContext(ctx, q, id, st.policy.ID).Scan(&raw, &lease.Generation, &lease.Fence, &lease.ExpiresAt)
	}
	if err != nil || capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil || out.Context.RequestID != id.String() ||
		capacity.NativeWorkerWorkloadObserveContextValid(out.Context, time.Now().UTC(), false) != nil {
		return out, lease, ErrCapacityMutationAuthorization
	}
	return out, lease, nil
}

// Begin creates a real durable observation UUID before any remote request.
// The request has a new fixed lifetime; it cannot renew an older cut/permit.
func (s *CapacityNativeWorkerWorkloadEvictionStore) Begin(ctx context.Context, contractID string) (model.CapacityNativeWorkerWorkloadObserveContext, error) {
	var zero model.CapacityNativeWorkerWorkloadObserveContext
	st, err := s.usable(true)
	if err != nil {
		return zero, err
	}
	contract, err := st.contract(contractID)
	if err != nil {
		return zero, err
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	if err := st.policyCatalogTx(ctx, tx); err != nil {
		return zero, err
	}
	lease, err := st.ownerTx(ctx, tx, contract, true)
	if err != nil {
		return zero, err
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return zero, err
	}
	now = now.UTC()
	pool := st.spec.NativeWorkerPoolBinding
	c := model.CapacityNativeWorkerWorkloadObserveContext{Schema: model.CapacityNativeWorkerWorkloadObserveContextSchema,
		RequestID: uuid.NewString(), CoreSourceCommit: st.source, Observer: st.reader, PolicyID: st.policy.ID.String(), PolicyChecksum: st.policy.Checksum,
		RealmNamespace: pool.RegistryRef.Namespace, RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch,
		ContractID: contract.ID, Namespace: contract.Namespace, DeploymentName: contract.DeploymentName, DeploymentUID: contract.DeploymentUID,
		ApprovalBindingSHA256: nativeMemberRevisionSHA(st.authority.binding()), NotAfter: nativeMemberMin(now.Add(30*time.Second), lease.ExpiresAt)}
	if capacity.NativeWorkerWorkloadObserveContextValid(c, now, true) != nil {
		return zero, ErrCapacityMutationAuthorization
	}
	r := nativeWorkloadRequestRecord{Context: c, State: "preparing", Revision: 1}
	contextRaw, err := json.Marshal(c)
	if err != nil {
		return zero, err
	}
	recordRaw, err := json.Marshal(r)
	if err != nil {
		return zero, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_workload_requests
		(id,policy_id,namespace,contract_id,controller_generation,controller_fencing_token,state,revision,context,record,expires_at,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,'preparing',1,$7,$8,$9,$10,$10)`,
		c.RequestID, st.policy.ID, contract.Namespace, contract.ID, lease.Generation, lease.Fence, string(contextRaw), string(recordRaw), c.NotAfter, now)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err // Never repeat an ambiguous Begin with its old UUID.
	}
	return c, nil
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) ReadRequest(ctx context.Context, in model.CapacityNativeWorkerWorkloadObserveSelectors, caller NativeWorkerWorkloadEvictionCaller) (model.CapacityNativeWorkerWorkloadObserveRead, error) {
	var zero model.CapacityNativeWorkerWorkloadObserveRead
	st, err := s.usable(false)
	if err != nil || caller.Role != NativeMemberReaderRole || caller.Endpoint != st.reader ||
		in.BindingName != st.reader.BindingName || !nativeMemberRevisionUUID(in.RequestID) {
		return zero, ErrCapacityMutationAuthorization
	}
	r, _, err := st.request(ctx, nil, uuid.MustParse(in.RequestID), false)
	if err != nil {
		return zero, err
	}
	return model.CapacityNativeWorkerWorkloadObserveRead{Schema: model.CapacityNativeWorkerWorkloadObserveReadSchema,
		BindingName: in.BindingName, Context: r.Context, State: r.State, Redeemable: false, MutationPermitted: false,
		AuthorityProtocol: model.CapacityNativeWorkerVerifiedWorkloadProtocol}, nil
}

func (st *nativeWorkloadStoreState) writeRequestTx(ctx context.Context, tx *sql.Tx, r nativeWorkloadRequestRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE public.capacity_native_worker_workload_requests
		SET state=$3,revision=$4,record=$5,updated_at=clock_timestamp() WHERE id=$1 AND policy_id=$2 AND revision=$4-1`,
		r.Context.RequestID, st.policy.ID, r.State, r.Revision, string(raw))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return ErrCapacityConflict
	}
	return nil
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) Seal() {
	if s != nil && s.state != nil && s.state.nativeWorkloadStoreLife != nil {
		s.state.mu.Lock()
		s.state.sealed = true
		s.state.mu.Unlock()
	}
}

func nativeWorkloadTokenHash(token string) (string, bool) {
	hash, ok := nativeReadinessTokenSHA(token)
	return strings.TrimPrefix(hash, "sha256:"), ok
}
