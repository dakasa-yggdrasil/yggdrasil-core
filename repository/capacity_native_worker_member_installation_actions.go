package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	manifestengine "github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	_ "github.com/lib/pq"
)

// Exact Source SQL and Core barrier ABI; implementations below this block remain WIP.
var nativeMemberInstallationSnapshotSQL = []struct{ ID, SQL string }{
	{"policy-lock", `SELECT to_jsonb(m) FROM public.manifests m WHERE m.id=$1 AND m.kind='capacity_policy' FOR UPDATE`},
	{"attempts", `SELECT to_jsonb(a) FROM public.capacity_native_worker_attempts a WHERE a.policy_id=$1 ORDER BY a.id`},
	{"commands", `SELECT to_jsonb(c) FROM public.capacity_native_worker_command_contexts c JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id WHERE a.policy_id=$1 ORDER BY c.attempt_id`},
	{"dispatches", `SELECT to_jsonb(d) FROM public.capacity_native_worker_execution_dispatches d WHERE d.policy_id=$1 ORDER BY d.target_id,d.operation`},
	{"events", `SELECT to_jsonb(e) FROM public.capacity_native_worker_events e JOIN public.capacity_native_worker_attempts a ON a.id=e.attempt_id WHERE a.policy_id=$1 ORDER BY e.attempt_id,e.revision`},
	{"originals", `SELECT to_jsonb(o) FROM public.capacity_native_worker_original_returns o JOIN public.capacity_native_worker_attempts a ON a.id=o.attempt_id WHERE a.policy_id=$1 ORDER BY o.attempt_id`},
	{"intents", `SELECT to_jsonb(i) FROM public.capacity_intents i WHERE i.intent->>'policy_id'=$1::text OR EXISTS(SELECT 1 FROM public.manifests m WHERE m.id=$1 AND m.kind='capacity_policy' AND i.namespace=m.namespace) OR EXISTS(SELECT 1 FROM public.capacity_native_worker_attempts a WHERE a.policy_id=$1 AND (i.namespace,i.environment,i.domain,i.dimension)=(a.namespace,a.environment,a.domain,a.dimension)) ORDER BY i.namespace,i.environment,i.domain,i.dimension`},
	{"phase-permits", `SELECT to_jsonb(p) FROM public.capacity_native_worker_phase_permits p JOIN public.capacity_native_worker_attempts a ON a.id=p.attempt_id WHERE p.policy_id=$1 OR a.policy_id=$1 ORDER BY p.id`},
	{"phase-permit-events", `SELECT to_jsonb(e) FROM public.capacity_native_worker_phase_permit_events e JOIN public.capacity_native_worker_phase_permits p ON p.id=e.permit_id JOIN public.capacity_native_worker_attempts a ON a.id=p.attempt_id WHERE p.policy_id=$1 OR a.policy_id=$1 ORDER BY e.permit_id,e.revision`},
}

type nativeMemberInstallerOwnerScope struct {
	DescriptorSHA256 string `json:"descriptor_sha256"`
	RealmUID         string `json:"realm_uid"`
	PoolUID          string `json:"pool_uid"`
	Owner            string `json:"owner"`
	Epoch            int64  `json:"epoch"`
	CohortID         string `json:"cohort_id"`
	PolicyID         string `json:"policy_id"`
	PolicyChecksum   string `json:"policy_checksum"`
	CoreSourceCommit string `json:"core_source_commit"`
}

// The envelope signs a manifest, not opaque assertions or a Complete bit.
// Original payloads remain separately immutable and private. A signed header
// without every actual native original below is never a usable closure.
type nativeMemberInstallerOwnerClosureIndex struct {
	Schema                 string                            `json:"schema"`
	Scope                  nativeMemberInstallerOwnerScope   `json:"scope"`
	SystemSourceCommit     string                            `json:"system_source_commit"`
	Sequence               int64                             `json:"sequence"`
	PreviousSnapshotSHA256 string                            `json:"previous_snapshot_sha256"`
	ObservedAt             time.Time                         `json:"observed_at"`
	ValidUntil             time.Time                         `json:"valid_until"`
	Originals              []nativeMemberCustodyManifestItem `json:"originals"`
}

// A Core action captures its actual authenticated command response and the
// complete same-transaction SQL snapshot. Command transport/identity is itself
// an immutable original referenced here, never a caller's success flag.
type nativeMemberInstallationBarrierOriginal struct {
	Schema                     string                                      `json:"schema"`
	Scope                      nativeMemberInstallerOwnerScope             `json:"scope"`
	CommandID                  string                                      `json:"command_id"`
	CommandTransportOriginalID string                                      `json:"command_transport_original_id"`
	Operation                  string                                      `json:"operation"`
	StartedAt                  time.Time                                   `json:"started_at"`
	SnapshotAt                 time.Time                                   `json:"snapshot_at"`
	CompletedAt                time.Time                                   `json:"completed_at"`
	DatabaseSystemIdentifier   string                                      `json:"database_system_identifier"`
	DatabaseName               string                                      `json:"database_name"`
	TransactionIsolation       string                                      `json:"transaction_isolation"`
	Statements                 []nativeMemberInstallationStatementOriginal `json:"statements"`
	PolicyBefore               json.RawMessage                             `json:"policy_before"`
	PolicyAfter                json.RawMessage                             `json:"policy_after"`
	IntentRows                 []json.RawMessage                           `json:"intent_rows"`
	AttemptRows                []json.RawMessage                           `json:"attempt_rows"`
	CommandRows                []json.RawMessage                           `json:"command_rows"`
	DispatchRows               []json.RawMessage                           `json:"dispatch_rows"`
	EventRows                  []json.RawMessage                           `json:"event_rows"`
	OriginalReturnRows         []json.RawMessage                           `json:"original_return_rows"`
	PhasePermitRows            []json.RawMessage                           `json:"phase_permit_rows"`
	PhasePermitEventRows       []json.RawMessage                           `json:"phase_permit_event_rows"`
	MemberHistory              nativeMemberInstallationMemberHistory       `json:"member_history"`
}
type nativeMemberInstallationStatementOriginal struct {
	ID           string   `json:"id"`
	SQLSHA256    string   `json:"sql_sha256"`
	Arguments    []string `json:"arguments"`
	RowsAffected int64    `json:"rows_affected"`
}

const (
	NativeWorkerMemberInstallationClose                = "core_policy_close"
	NativeWorkerMemberInstallationRead                 = "core_policy_read"
	NativeWorkerMemberInstallationRepin                = "core_policy_repin"
	NativeWorkerMemberInstallationCommandIDEnvironment = "DAKASA_NATIVE_INSTALLATION_COMMAND_ID"
	NativeWorkerMemberInstallationConfigSHAEnvironment = "DAKASA_NATIVE_INSTALLATION_CONFIG_SHA256"
	nativeMemberInstallationMaxOutput                  = 128 << 10
)

type nativeMemberInstallationConfig struct {
	Schema                   string `json:"schema"`
	PolicyID                 string `json:"policy_id"`
	CohortID                 string `json:"cohort_id"`
	DescriptorFile           string `json:"descriptor_file"`
	ExpectedCoreSourceCommit string `json:"expected_core_source_commit"`
	DatabaseURLFile          string `json:"database_url_file"`
	DatabaseURLSHA256        string `json:"database_url_sha256"`
	MemberBindingsFile       string `json:"member_bindings_file"`
}

// REPIN has its own closed protected-file schema. Startup member v1 files
// remain unchanged; no image provenance is inferred by relabeling old pins.
type nativeMemberInstallationRepinBindings struct {
	Schema            string                                      `json:"schema"`
	MemberBindings    nativeMemberPrivateConfig                   `json:"member_bindings"`
	ReadinessProducer *model.CapacityNativeWorkerReadinessBinding `json:"readiness_producer"`
}

func (nativeMemberInstallationRepinBindings) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallationRepinBindings) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberInstallationDecodeRepinBindings(raw []byte, cfg nativeMemberInstallationConfig, d nativeMemberInstallerDescriptor) (nativeMemberInstallationRepinBindings, error) {
	var c nativeMemberInstallationRepinBindings
	if capacity.DecodeNativeProbeResourceJSON(raw, &c) != nil || c.Schema != "native_worker_member_repin_bindings_v1" || c.ReadinessProducer == nil {
		return nativeMemberInstallationRepinBindings{}, errNativeMember
	}
	m, r := c.MemberBindings, c.ReadinessProducer
	if m.Schema != "native_worker_member_bindings_v1" || m.PolicyID != cfg.PolicyID || m.CoreSourceCommit != d.CoreSourceCommit || m.Authority.SystemSourceCommit != d.SystemSourceCommit || !nativeMemberAuthorityValid(m.Authority) || r.ProbeSourceCommit != d.CoreSourceCommit || r.CoreWorkerSourceCommit != d.CoreSourceCommit {
		return nativeMemberInstallationRepinBindings{}, errNativeMember
	}
	return c, nil
}

type nativeMemberInstallationOriginalState struct {
	mu     *sync.RWMutex
	closed *atomic.Bool
	raw    []byte
}
type NativeWorkerMemberInstallationOriginal struct {
	state *nativeMemberInstallationOriginalState
}

func (nativeMemberInstallationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallationConfig) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberInstallationBarrierOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallationBarrierOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (NativeWorkerMemberInstallationOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerMemberInstallationOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberInstallationOriginalState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallationOriginalState) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (v NativeWorkerMemberInstallationOriginal) Close() {
	if v.state == nil || v.state.mu == nil {
		return
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	if v.state.closed != nil && !v.state.closed.Swap(true) {
		clear(v.state.raw)
		v.state.raw = nil
	}
}
func (v NativeWorkerMemberInstallationOriginal) WritePrivateJSON(w io.Writer) error {
	if v.state == nil || v.state.mu == nil {
		return errNativeMember
	}
	v.state.mu.RLock()
	defer v.state.mu.RUnlock()
	if v.state.closed == nil || v.state.closed.Load() || w == nil || len(v.state.raw) == 0 || len(v.state.raw)+1 > nativeMemberInstallationMaxOutput {
		return errNativeMember
	}
	n, e := w.Write(v.state.raw)
	if e != nil || n != len(v.state.raw) {
		return errNativeMember
	}
	n, e = w.Write([]byte{'\n'})
	if e != nil || n != 1 {
		return errNativeMember
	}
	return nil
}

func nativeMemberInstallationLoad(path, expectedSHA string) (nativeMemberInstallationConfig, nativeMemberInstallerDescriptor, error) {
	var cfg nativeMemberInstallationConfig
	var d nativeMemberInstallerDescriptor
	if !nativeMemberInstallerPath(path) || !nativeMemberCustodySHA(expectedSHA) {
		return cfg, d, errNativeMember
	}
	raw, e := nativeReadinessReadFile(path, 64<<10, true)
	defer clear(raw)
	type configWire nativeMemberInstallationConfig
	var c configWire
	if e != nil || nativeMemberRawSHA(raw) != expectedSHA || nativeMemberInstallerOriginalJSON(raw, &c) != nil {
		return cfg, d, errNativeMember
	}
	cfg = nativeMemberInstallationConfig(c)
	actual := capacity.CurrentGuestCoreSource()
	if cfg.Schema != "native_placement_core_installation_config_v1" || !nativeMemberRevisionUUID(cfg.PolicyID) || !nativeMemberInstallerID(cfg.CohortID) || !nativeMemberInstallerPath(cfg.DescriptorFile) || !nativeMemberInstallerPath(cfg.DatabaseURLFile) || !nativeMemberCustodySHA(cfg.DatabaseURLSHA256) || !nativeMemberInstallerPath(cfg.MemberBindingsFile) || !nativeMemberCurrentSource(actual) || cfg.ExpectedCoreSourceCommit != actual {
		return nativeMemberInstallationConfig{}, d, errNativeMember
	}
	descriptor, e := nativeReadinessReadFile(cfg.DescriptorFile, nativeMemberCustodyMaxDescriptorBytes, true)
	defer clear(descriptor)
	if e != nil || !json.Valid(descriptor) || nativeMemberInstallerDescriptorShape(descriptor, reflect.TypeOf(d)) != nil || capacity.DecodeNativeProbeResourceJSON(descriptor, &d) != nil || d.Schema != nativeMemberInstallerDescriptorSchema || d.CoreSourceCommit != actual || !nativeMemberCurrentSource(d.SystemSourceCommit) || !nativeMemberCurrentSource(d.KubernetesSourceCommit) || !nativeMemberRevisionUUID(d.RealmUID) || !nativeMemberRevisionUUID(d.PoolUID) || d.Owner == "" || d.Epoch < 1 {
		return nativeMemberInstallationConfig{}, nativeMemberInstallerDescriptor{}, errNativeMember
	}
	d.sha256 = nativeMemberRawSHA(descriptor)
	return cfg, d, nil
}

// Scope comes from the actual protected descriptor plus the current DB row.
// No own descriptor/checksum/whole-scope pin is embedded recursively in config.
func nativeMemberInstallationScope(cfg nativeMemberInstallationConfig, d nativeMemberInstallerDescriptor, policy model.Manifest, p model.CapacityPolicySpec) (nativeMemberInstallerOwnerScope, error) {
	pool := p.NativeWorkerPoolBinding
	if policy.ID.String() != cfg.PolicyID || policy.Kind != "capacity_policy" || !nativeMemberCustodySHA(policy.Checksum) || pool == nil || p.NativeWorkerLifecycleBinding == nil || pool.RealmUID != d.RealmUID || pool.PoolUID != d.PoolUID || pool.Owner != d.Owner || pool.ExpectedPoolEpoch != d.Epoch || p.Owner != d.Owner {
		return nativeMemberInstallerOwnerScope{}, errNativeMember
	}
	return nativeMemberInstallerOwnerScope{DescriptorSHA256: d.sha256, RealmUID: d.RealmUID, PoolUID: d.PoolUID, Owner: d.Owner, Epoch: d.Epoch, CohortID: cfg.CohortID, PolicyID: cfg.PolicyID, PolicyChecksum: policy.Checksum, CoreSourceCommit: d.CoreSourceCommit}, nil
}

func nativeMemberInstallationPolicy(raw []byte) (model.Manifest, model.CapacityPolicySpec, error) {
	var row struct {
		ID          string            `json:"id"`
		APIVersion  string            `json:"api_version"`
		Kind        string            `json:"kind"`
		Namespace   string            `json:"namespace"`
		Name        string            `json:"name"`
		Version     int               `json:"version"`
		Active      bool              `json:"active"`
		Description string            `json:"description"`
		Labels      map[string]string `json:"labels"`
		Checksum    string            `json:"checksum"`
		Spec        json.RawMessage   `json:"spec"`
	}
	if len(raw) > nativeMemberInstallationMaxOutput || json.Unmarshal(raw, &row) != nil || !nativeMemberRevisionUUID(row.ID) {
		return model.Manifest{}, model.CapacityPolicySpec{}, errNativeMember
	}
	id, e := nativeMemberUUID(row.ID)
	policy := model.Manifest{ID: id, APIVersion: row.APIVersion, Kind: row.Kind, Version: row.Version, Checksum: row.Checksum, Spec: row.Spec, Metadata: model.ManifestMetadata{Name: row.Name, Namespace: row.Namespace, Description: row.Description, Labels: row.Labels, Active: row.Active}}
	p, pe := parseCapacityPolicy(policy)
	if e != nil || pe != nil || capacity.ValidatePolicy(p) != nil {
		return model.Manifest{}, model.CapacityPolicySpec{}, errNativeMember
	}
	return policy, p, nil
}

func nativeMemberInstallationCommandID(id string) bool {
	return strings.HasPrefix(id, "owner-command-") && nativeMemberCustodySHA(strings.TrimPrefix(id, "owner-command-"))
}

// Standalone administrative DB path. It never constructs Workers, an SDK,
// CurrentAuthority or an HTTP client, so System's fresh READ cannot recurse.
func NativeWorkerMemberInstallationAction(ctx context.Context, path, operation, commandID, configSHA string) (NativeWorkerMemberInstallationOriginal, error) {
	var zero NativeWorkerMemberInstallationOriginal
	if ctx == nil || ctx.Err() != nil || !nativeMemberInstallationCommandID(commandID) || !nativeMemberCustodySHA(configSHA) || operation != NativeWorkerMemberInstallationRead && operation != NativeWorkerMemberInstallationClose && operation != NativeWorkerMemberInstallationRepin {
		return zero, errNativeMember
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now().UTC()
	cfg, d, e := nativeMemberInstallationLoad(path, configSHA)
	if e != nil {
		return zero, errNativeMember
	}
	credential, e := nativeReadinessReadFile(cfg.DatabaseURLFile, 64<<10, true)
	defer clear(credential)
	if e != nil || nativeMemberRawSHA(credential) != cfg.DatabaseURLSHA256 {
		return zero, errNativeMember
	}
	dsn := string(bytes.TrimSpace(credential))
	u, e := url.Parse(dsn)
	if e != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Host == "" || u.Path == "" || strings.ContainsAny(dsn, "\x00\r\n") || bounded.Err() != nil {
		return zero, errNativeMember
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		return zero, errNativeMember
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	closed := false
	defer func() {
		if !closed {
			_ = db.Close()
		}
	}()
	var before json.RawMessage
	if operation != NativeWorkerMemberInstallationRead {
		before, e = nativeMemberInstallationChange(bounded, db, cfg, d, operation)
		if e != nil {
			return zero, errNativeMember
		}
	}
	// CLOSE has committed by this point. A later oversize/unknown/error must
	// remain HOLD and cannot roll back the already closed admission gate.
	original, e := nativeMemberInstallationSnapshot(bounded, db, cfg, d, operation, commandID, started, before)
	if e != nil {
		return zero, errNativeMember
	}
	if e = db.Close(); e != nil {
		return zero, errNativeMember
	}
	closed = true
	if bounded.Err() != nil {
		return zero, errNativeMember
	}
	original.CompletedAt = time.Now().UTC()
	type wire nativeMemberInstallationBarrierOriginal
	raw, e := json.Marshal(wire(original))
	if e != nil || len(raw)+1 > nativeMemberInstallationMaxOutput || len(raw) == 0 {
		clear(raw)
		return zero, errNativeMember
	}
	return NativeWorkerMemberInstallationOriginal{state: &nativeMemberInstallationOriginalState{mu: &sync.RWMutex{}, closed: &atomic.Bool{}, raw: raw}}, nil
}

// Error text/formatting stay generic. Only same-package CI diagnostics may
// inspect the Source-constant stage and validated SQLSTATE, never DB details,
// statements, private configuration, raw original bodies or wrapped causes.
type nativeMemberInstallationStageError struct {
	stage    string
	sqlState string
}

func (nativeMemberInstallationStageError) Error() string { return errNativeMember.Error() }
func (nativeMemberInstallationStageError) Unwrap() error { return errNativeMember }
func (nativeMemberInstallationStageError) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallationStageError) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func nativeMemberInstallationFailure(stage string, cause error) error {
	state := ""
	var coded interface{ SQLState() string }
	if errors.As(cause, &coded) {
		value := coded.SQLState()
		if len(value) == 5 {
			valid := true
			for _, c := range value {
				valid = valid && (c >= '0' && c <= '9' || c >= 'A' && c <= 'Z')
			}
			if valid {
				state = value
			}
		}
	}
	return &nativeMemberInstallationStageError{stage: stage, sqlState: state}
}

func nativeMemberInstallationChange(ctx context.Context, db *sql.DB, cfg nativeMemberInstallationConfig, d nativeMemberInstallerDescriptor, operation string) (json.RawMessage, error) {
	// New binding refs are loaded before any DB lock. They are protected local
	// configuration, not a free workflow/HTTP replacement policy document.
	var repin nativeMemberInstallationRepinBindings
	var member nativeMemberPrivateConfig
	if operation == NativeWorkerMemberInstallationRepin {
		raw, e := nativeReadinessReadFile(cfg.MemberBindingsFile, 2<<20, true)
		if e != nil {
			return nil, errNativeMember
		}
		repin, e = nativeMemberInstallationDecodeRepinBindings(raw, cfg, d)
		clear(raw)
		if e != nil {
			return nil, errNativeMember
		}
		member = repin.MemberBindings
	}
	tx, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return nil, errNativeMember
	}
	defer tx.Rollback()
	var before []byte
	query := nativeMemberInstallationSnapshotSQL[0].SQL
	if operation == NativeWorkerMemberInstallationRepin {
		// Publication takes logical/scope advisory locks before row locks.
		// An unlocked preimage is rechecked after that normal guard; holding
		// this row first would invert its order against CreateManifestVersion.
		query = `SELECT to_jsonb(m) FROM public.manifests m WHERE m.id=$1 AND m.kind='capacity_policy'`
	}
	if tx.QueryRowContext(ctx, query, cfg.PolicyID).Scan(&before) != nil {
		return nil, errNativeMember
	}
	policy, p, e := nativeMemberInstallationPolicy(before)
	if e != nil {
		return nil, errNativeMember
	}
	if _, e = nativeMemberInstallationScope(cfg, d, policy, p); e != nil {
		return nil, e
	}
	if operation == NativeWorkerMemberInstallationClose {
		result, e := tx.ExecContext(ctx, `UPDATE public.manifests SET active=false WHERE id=$1 AND kind='capacity_policy' AND checksum=$2`, policy.ID, policy.Checksum)
		if e != nil {
			return nil, errNativeMember
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return nil, errNativeMember
		}
	} else {
		if policy.Metadata.Active || member.PolicyChecksum != policy.Checksum {
			return nil, errNativeMember
		}
		var specFields, lifeFields map[string]json.RawMessage
		if capacity.DecodeNativeProbeResourceJSON(policy.Spec, &specFields) != nil || capacity.DecodeNativeProbeResourceJSON(specFields["native_worker_lifecycle_binding"], &lifeFields) != nil || specFields == nil || lifeFields == nil {
			return nil, errNativeMember
		}
		lifeFields["source_commit"], e = json.Marshal(d.CoreSourceCommit)
		if e != nil {
			return nil, errNativeMember
		}
		lifeFields["members"], e = json.Marshal(member.Binding)
		if e != nil {
			return nil, errNativeMember
		}
		lifeFields["readiness_producer"], e = json.Marshal(repin.ReadinessProducer)
		if e != nil {
			return nil, errNativeMember
		}
		specFields["native_worker_lifecycle_binding"], e = json.Marshal(lifeFields)
		if e != nil {
			return nil, errNativeMember
		}
		newSpec, e := json.Marshal(specFields)
		if e != nil {
			return nil, errNativeMember
		}
		privateSpec := json.RawMessage(newSpec)
		if e := guardCapacityPolicyPublicationTx(ctx, tx, policy.Metadata.Namespace, policy.Metadata.Name, &privateSpec, false, policy.ID); e != nil {
			return nil, nativeMemberInstallationFailure("repin_publication_guard", e)
		}
		var locked []byte
		if e := tx.QueryRowContext(ctx, nativeMemberInstallationSnapshotSQL[0].SQL, cfg.PolicyID).Scan(&locked); e != nil {
			return nil, nativeMemberInstallationFailure("repin_policy_recheck_query", e)
		}
		if !bytes.Equal(before, locked) {
			return nil, nativeMemberInstallationFailure("repin_policy_recheck_changed", nil)
		}
		// REPIN pins the intended ACTIVE document using the exact spec bytes
		// PostgreSQL will store. Checksum preserves RawMessage key order, while
		// the jsonb cast may change it. This is local to REPIN; ordinary manifest
		// publication and existing checksums retain their original contract.
		var storedSpec []byte
		if e := tx.QueryRowContext(ctx, `SELECT $1::jsonb`, []byte(privateSpec)).Scan(&storedSpec); e != nil {
			return nil, nativeMemberInstallationFailure("repin_spec_jsonb", e)
		}
		privateSpec = json.RawMessage(storedSpec)
		next := policy
		next.Spec = privateSpec
		newPolicy, e := parseCapacityPolicy(next)
		if e != nil {
			return nil, nativeMemberInstallationFailure("repin_policy_parse", e)
		}
		if e := capacity.ValidatePolicy(newPolicy); e != nil {
			return nil, nativeMemberInstallationFailure("repin_policy_validate", e)
		}
		if newPolicy.NativeWorkerLifecycleBinding == nil || newPolicy.NativeWorkerLifecycleBinding.Members == nil || !reflect.DeepEqual(*newPolicy.NativeWorkerLifecycleBinding.Members, member.Binding) || !reflect.DeepEqual(newPolicy.NativeWorkerLifecycleBinding.ReadinessProducer, repin.ReadinessProducer) {
			return nil, nativeMemberInstallationFailure("repin_member_binding_exact", nil)
		}
		// Pin the NEW active document we intend to open only after five facts.
		// The separate administrative admission gate remains false in this CAS.
		// Reopen must update active on this SAME ID/spec/checksum, not publish a
		// new Manifest version/ID and silently invalidate the installation Scope.
		intendedActive := true
		checksum, e := manifestengine.Checksum(model.ManifestDocument{APIVersion: policy.APIVersion, Kind: policy.Kind, Metadata: model.ManifestMetadataInput{Name: policy.Metadata.Name, Namespace: policy.Metadata.Namespace, Description: policy.Metadata.Description, Labels: policy.Metadata.Labels, Active: &intendedActive}, Spec: privateSpec})
		if e != nil || !nativeMemberCustodySHA(checksum) {
			return nil, nativeMemberInstallationFailure("repin_intended_checksum", e)
		}
		result, e := tx.ExecContext(ctx, `UPDATE public.manifests SET spec=$3::jsonb,checksum=$4,active=false WHERE id=$1 AND kind='capacity_policy' AND checksum=$2 AND active=false`, policy.ID, policy.Checksum, []byte(privateSpec), checksum)
		if e != nil {
			return nil, nativeMemberInstallationFailure("repin_cas_update", e)
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return nil, nativeMemberInstallationFailure("repin_cas_count", e)
		}
	}
	if ctx.Err() != nil {
		return nil, nativeMemberInstallationFailure("installation_context", ctx.Err())
	}
	if e := tx.Commit(); e != nil {
		return nil, nativeMemberInstallationFailure("installation_commit", e)
	}
	return before, nil
}

func nativeMemberInstallationSnapshot(ctx context.Context, db *sql.DB, cfg nativeMemberInstallationConfig, d nativeMemberInstallerDescriptor, operation, commandID string, started time.Time, before json.RawMessage) (nativeMemberInstallationBarrierOriginal, error) {
	var zero nativeMemberInstallationBarrierOriginal
	tx, e := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if e != nil {
		return zero, errNativeMember
	}
	defer tx.Rollback()
	var policyRaw []byte
	if tx.QueryRowContext(ctx, nativeMemberInstallationSnapshotSQL[0].SQL, cfg.PolicyID).Scan(&policyRaw) != nil {
		return zero, errNativeMember
	}
	// READ COMMITTED data queries start AFTER the existing policy row lock has
	// been acquired. An RR snapshot taken before waiting could omit a grant
	// committed by the previous lock holder. Fresh effects use the same fence;
	// receiving may only retain/settle old originals and never mint new rights.
	policy, p, e := nativeMemberInstallationPolicy(policyRaw)
	if e != nil {
		return zero, errNativeMember
	}
	scope, e := nativeMemberInstallationScope(cfg, d, policy, p)
	if e != nil || operation == NativeWorkerMemberInstallationRead && p.NativeWorkerLifecycleBinding.SourceCommit != d.CoreSourceCommit {
		return zero, errNativeMember
	}
	o := nativeMemberInstallationBarrierOriginal{Schema: "native_placement_core_barrier_original_v1", Scope: scope, CommandID: commandID, CommandTransportOriginalID: commandID, Operation: operation, StartedAt: started, Statements: []nativeMemberInstallationStatementOriginal{}, PolicyBefore: before, PolicyAfter: json.RawMessage(policyRaw), IntentRows: []json.RawMessage{}, AttemptRows: []json.RawMessage{}, CommandRows: []json.RawMessage{}, DispatchRows: []json.RawMessage{}, EventRows: []json.RawMessage{}, OriginalReturnRows: []json.RawMessage{}, PhasePermitRows: []json.RawMessage{}, PhasePermitEventRows: []json.RawMessage{}}
	if len(o.PolicyBefore) == 0 {
		o.PolicyBefore = append(json.RawMessage(nil), policyRaw...)
	}
	if tx.QueryRowContext(ctx, `SELECT system_identifier::text,current_database(),clock_timestamp(),current_setting('transaction_isolation') FROM pg_control_system()`).Scan(&o.DatabaseSystemIdentifier, &o.DatabaseName, &o.SnapshotAt, &o.TransactionIsolation) != nil || o.TransactionIsolation != "read committed" {
		return zero, errNativeMember
	}
	o.SnapshotAt = o.SnapshotAt.UTC()
	budget := len(o.PolicyBefore) + len(o.PolicyAfter)
	for _, statement := range nativeMemberInstallationSnapshotSQL {
		count := int64(1)
		if statement.ID != "policy-lock" {
			var target *[]json.RawMessage
			switch statement.ID {
			case "attempts":
				target = &o.AttemptRows
			case "commands":
				target = &o.CommandRows
			case "dispatches":
				target = &o.DispatchRows
			case "events":
				target = &o.EventRows
			case "originals":
				target = &o.OriginalReturnRows
			case "intents":
				target = &o.IntentRows
			case "phase-permits":
				target = &o.PhasePermitRows
			case "phase-permit-events":
				target = &o.PhasePermitEventRows
			default:
				return zero, errNativeMember
			}
			rows, e := tx.QueryContext(ctx, statement.SQL, cfg.PolicyID)
			if e != nil {
				return zero, errNativeMember
			}
			count = 0
			for rows.Next() {
				var raw []byte
				if rows.Scan(&raw) != nil || !json.Valid(raw) {
					_ = rows.Close()
					return zero, errNativeMember
				}
				budget += len(raw)
				if budget > nativeMemberInstallationMaxOutput {
					_ = rows.Close()
					return zero, errNativeMember
				}
				*target = append(*target, append(json.RawMessage(nil), raw...))
				count++
			}
			readErr, closeErr := rows.Err(), rows.Close()
			if readErr != nil || closeErr != nil || ctx.Err() != nil {
				return zero, errNativeMember
			}
		}
		o.Statements = append(o.Statements, nativeMemberInstallationStatementOriginal{ID: statement.ID, SQLSHA256: nativeMemberRawSHA([]byte(statement.SQL)), Arguments: []string{cfg.PolicyID}, RowsAffected: count})
	}
	o.MemberHistory, e = nativeMemberInstallationHistory(ctx, tx, cfg.PolicyID)
	if e != nil {
		return zero, errNativeMember
	}
	o.Statements = append(o.Statements, nativeMemberInstallationStatementOriginal{ID: "member-history", SQLSHA256: nativeMemberRawSHA([]byte(nativeMemberInstallationMemberHistorySQL)), Arguments: []string{cfg.PolicyID}, RowsAffected: 1})
	if ctx.Err() != nil || tx.Commit() != nil {
		return zero, errNativeMember
	}
	// No status/empty count is manufactured when any complete query exceeds
	// this bounded stdout format. The prior CLOSE remains committed on error.
	return o, nil
}
