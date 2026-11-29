package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	"k8s.io/apimachinery/pkg/util/validation"
)

type NativeWorkerWorkloadAuthorityFiles struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

func (NativeWorkerWorkloadAuthorityFiles) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerWorkloadAuthorityFiles) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (v NativeWorkerWorkloadAuthorityFiles) MarshalPrivateJSON() ([]byte, error) {
	type wire NativeWorkerWorkloadAuthorityFiles
	return json.Marshal(wire(v))
}

// The owner scope is supplied by the existing protected composition, never
// embedded in this file's own hash. Reader scope is the separate SDK file pin.
type nativeWorkloadAuthorityConfig struct {
	Schema                string                                   `json:"schema"`
	CoreSourceCommit      string                                   `json:"core_source_commit"`
	SystemSourceCommit    string                                   `json:"system_source_commit"`
	Reader                model.CapacityNativeWorkerMemberEndpoint `json:"reader"`
	DescriptorFile        string                                   `json:"descriptor_file"`
	DescriptorSHA256      string                                   `json:"descriptor_sha256"`
	ApprovalBindingFile   string                                   `json:"approval_binding_file"`
	ApprovalBindingSHA256 string                                   `json:"approval_binding_sha256"`
}
type nativeWorkloadAuthorityConfigWire nativeWorkloadAuthorityConfig

func (nativeWorkloadAuthorityConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeWorkloadAuthorityConfig) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func NewNativeWorkerWorkloadAuthorityFromProtectedFile(ctx context.Context, db *sql.DB, policy model.Manifest, reader model.CapacityNativeWorkerMemberEndpoint, scope string, files NativeWorkerWorkloadAuthorityFiles) (*NativeWorkerWorkloadAuthority, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || policy.ID == uuid.Nil || !nativeMemberRevisionHash(policy.Checksum) || !nativeMemberRevisionHash(scope) || !nativeMemberInstallerPath(files.File) || !nativeMemberRevisionHash(files.SHA256) {
		return nil, errNativeMember
	}
	raw, err := nativeReadinessReadFile(files.File, 64<<10, true)
	if err != nil {
		return nil, errNativeMember
	}
	defer clear(raw)
	var wire nativeWorkloadAuthorityConfigWire
	if nativeMemberRawSHA(raw) != files.SHA256 || !utf8.Valid(raw) || capacity.DecodeNativeProbeResourceJSON(raw, &wire) != nil {
		return nil, errNativeMember
	}
	encoded, err := json.Marshal(wire)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
		return nil, errNativeMember
	}
	cfg := nativeWorkloadAuthorityConfig(wire)
	p, err := parseCapacityPolicy(policy)
	if err != nil || capacity.ValidatePolicy(p) != nil || p.NativeWorkerPoolBinding == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil || cfg.Schema != "native_worker_workload_authority_config_v1" || cfg.CoreSourceCommit != capacity.CurrentGuestCoreSource() || cfg.CoreSourceCommit != p.NativeWorkerLifecycleBinding.SourceCommit || !nativeMemberInstallerCommit(cfg.SystemSourceCommit) || cfg.Reader != reader || reader.Capability != "observe_native_worker_pod_placement" || len(validation.IsDNS1123Label(reader.BindingName)) != 0 || !nativeMemberInstallerCommit(reader.SourceCommit) || !nativeMemberRevisionHash(reader.ScopeSHA256) {
		return nil, errNativeMember
	}
	m := p.NativeWorkerLifecycleBinding.Members
	if reader.Adapter != m.Reader.Adapter || reader.SourceCommit != m.Reader.SourceCommit || reader.ScopeSHA256 != m.Reader.ScopeSHA256 || reader.BindingName == m.Reader.Name {
		return nil, errNativeMember
	}
	d, err := nativeWorkloadAuthorityDescriptor(cfg, p)
	if err != nil {
		return nil, err
	}
	contracts, err := nativeMemberInstallerContractsLoad(d)
	if err != nil {
		return nil, err
	}
	binding, err := nativeMemberInstallerLoadRevisionBinding(cfg.ApprovalBindingFile, cfg.ApprovalBindingSHA256)
	if err != nil || !reflect.DeepEqual(binding, contracts.workload.ApprovalBinding) {
		return nil, errNativeMember
	}
	h, err := newNativeMemberInstallerHTTP(d)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		h.close()
		return nil, errNativeMember
	}
	policy.Spec = append(json.RawMessage(nil), policy.Spec...)
	root, cancel := context.WithCancel(context.Background())
	idle := make(chan struct{})
	close(idle)
	s := &nativeWorkloadAuthorityLife{db: db, policy: policy, reader: reader, scope: scope, realmNamespace: p.NativeWorkerPoolBinding.RegistryRef.Namespace, descriptor: d, contracts: contracts, approval: binding, http: h, root: root, cancel: cancel, idle: idle}
	return &NativeWorkerWorkloadAuthority{state: &nativeWorkloadAuthorityState{life: s}}, nil
}

func nativeWorkloadAuthorityDescriptor(cfg nativeWorkloadAuthorityConfig, p model.CapacityPolicySpec) (nativeMemberInstallerDescriptor, error) {
	var out nativeMemberInstallerDescriptor
	if !nativeMemberInstallerPath(cfg.DescriptorFile) || !nativeMemberRevisionHash(cfg.DescriptorSHA256) || p.NativeWorkerPoolBinding == nil {
		return out, errNativeMember
	}
	raw, err := nativeReadinessReadFile(cfg.DescriptorFile, nativeMemberCustodyMaxDescriptorBytes, false)
	if err != nil {
		return out, errNativeMember
	}
	defer clear(raw)
	if nativeMemberRawSHA(raw) != cfg.DescriptorSHA256 || !utf8.Valid(raw) || !json.Valid(raw) {
		return out, errNativeMember
	}
	fields, err := nativeMemberCustodyFields(raw, 17)
	if err != nil || len(fields) != 17 || nativeMemberInstallerDescriptorShape(raw, reflect.TypeOf(out)) != nil || capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	pool := p.NativeWorkerPoolBinding
	if out.Schema != nativeMemberInstallerDescriptorSchema || out.CoreSourceCommit != cfg.CoreSourceCommit || out.SystemSourceCommit != cfg.SystemSourceCommit || out.KubernetesSourceCommit != cfg.Reader.SourceCommit || !nativeMemberInstallerCommit(out.CoreSourceCommit) || !nativeMemberInstallerCommit(out.SystemSourceCommit) || !nativeMemberInstallerCommit(out.KubernetesSourceCommit) || out.RealmUID != pool.RealmUID || out.PoolUID != pool.PoolUID || !nativeMemberRevisionUUID(out.RealmUID) || !nativeMemberRevisionUUID(out.PoolUID) || out.Owner != pool.Owner || out.Owner == "" || out.Epoch != pool.ExpectedPoolEpoch || out.Epoch < 1 || !nativeMemberRevisionHash(out.GuardScopeSHA256) || out.MaxOriginalAgeSeconds < 1 || out.MaxOriginalAgeSeconds > 30 {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	if _, err := nativeMemberCustodyRawURL(out.CustodyPublicKey, 32); err != nil {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	t := out.Transport
	u, err := url.Parse(t.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.String() != t.Origin || t.ServerURI != nativeMemberInstallerSystemURI || !nativeMemberInstallerPath(t.CAFile) || !nativeMemberRevisionHash(t.CASHA256) || !nativeMemberRevisionHash(t.ServerCertificateSHA256) || !nativeMemberInstallerCredentialShape(t.KubernetesClient, nativeMemberInstallerKubernetesURI) || !nativeMemberInstallerCredentialShape(t.CoreClient, nativeMemberInstallerCoreURI) || strings.Contains(t.ServerName, "%") || net.ParseIP(t.ServerName) == nil && len(validation.IsDNS1123Subdomain(t.ServerName)) != 0 {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	out.sha256 = cfg.DescriptorSHA256
	return out, nil
}

// Pure replay checks for the Store's authenticated AEAD payload. This neither
// creates a handle nor resolves a newer catalog/cut or changes any deadline.
func (a *NativeWorkerWorkloadAuthority) snapshotValid(v nativeWorkloadVerifiedSnapshot, c model.CapacityNativeWorkerWorkloadObserveContext) bool {
	if a == nil || a.state == nil || a.state.life == nil {
		return false
	}
	s := a.state.life
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && nativeWorkloadSnapshotValid(s, v, c)
}
