package repository

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"path/filepath"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

type NativeWorkerWorkloadFiles struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type nativeWorkloadPrivateConfig struct {
	Schema           string                                   `json:"schema"`
	CoreSourceCommit string                                   `json:"core_source_commit"`
	PolicyID         string                                   `json:"policy_id"`
	PolicyChecksum   string                                   `json:"policy_checksum"`
	OwnerScopeSHA256 string                                   `json:"owner_scope_sha256"`
	Reader           model.CapacityNativeWorkerMemberEndpoint `json:"reader"`
	Writer           model.CapacityNativeWorkerMemberEndpoint `json:"writer"`
	JournalKeyFile   string                                   `json:"journal_key_file"`
	JournalKeySHA256 string                                   `json:"journal_key_sha256"`
	ReaderRPC        NativeWorkerReadinessRPCFiles            `json:"reader_rpc"`
	WriterRPC        NativeWorkerReadinessRPCFiles            `json:"writer_rpc"`
	Authority        NativeWorkerWorkloadAuthorityFiles       `json:"authority"`
}

func (nativeWorkloadPrivateConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private workerless workload configuration]")
}
func (nativeWorkloadPrivateConfig) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (NativeWorkerWorkloadFiles) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[protected workerless workload references]")
}

// No Worker/Phase/Provider handle is accepted or fabricated by this loader.
// OwnerScope is the existing Member owner scope, distinct from this file's pin
// and both SDK scopes, so selected revision history has one actual identity.
func nativeWorkloadLoadConfig(policy model.Manifest, ownerScope string, files NativeWorkerWorkloadFiles) (nativeWorkloadPrivateConfig, []byte, error) {
	var c nativeWorkloadPrivateConfig
	if !filepath.IsAbs(files.File) || filepath.Clean(files.File) != files.File || !nativeMemberRevisionHash(files.SHA256) || !nativeMemberRevisionHash(ownerScope) {
		return c, nil, errNativeMember
	}
	raw, err := nativeReadinessReadFile(files.File, 2<<20, true)
	defer clear(raw)
	if err != nil || nativeMemberRawSHA(raw) != files.SHA256 || capacity.DecodeNativeProbeResourceJSON(raw, &c) != nil {
		return c, nil, errNativeMember
	}
	p, err := parseCapacityPolicy(policy)
	if err != nil || capacity.ValidatePolicy(p) != nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil || c.Schema != "native_worker_workload_bindings_v1" || c.CoreSourceCommit != capacity.CurrentGuestCoreSource() || c.CoreSourceCommit != p.NativeWorkerLifecycleBinding.SourceCommit || c.PolicyID != policy.ID.String() || c.PolicyChecksum != policy.Checksum || c.OwnerScopeSHA256 != ownerScope || !capacity.NativeWorkerWorkloadEndpointsValid(c.Reader, c.Writer) || !nativeMemberRevisionHash(c.JournalKeySHA256) {
		return c, nil, errNativeMember
	}
	m := p.NativeWorkerLifecycleBinding.Members
	if c.Reader.Adapter != m.Reader.Adapter || c.Reader.SourceCommit != m.Reader.SourceCommit || c.Reader.ScopeSHA256 != m.Reader.ScopeSHA256 || c.Writer.Adapter != m.Writer.Adapter || c.Writer.SourceCommit != m.Writer.SourceCommit || c.Writer.ScopeSHA256 != m.Writer.ScopeSHA256 || c.Reader.BindingName == m.Reader.Name || c.Writer.BindingName == m.Writer.Name || c.ReaderRPC.Profile != c.Reader.BindingName || c.WriterRPC.Profile != c.Writer.BindingName {
		return c, nil, errNativeMember
	}
	if c.ReaderRPC.BaseURL == "" || c.WriterRPC.BaseURL == "" || c.ReaderRPC.BaseURL == c.WriterRPC.BaseURL || c.ReaderRPC.ClientCertificateFile == c.WriterRPC.ClientCertificateFile || c.ReaderRPC.ClientKeyFile == c.WriterRPC.ClientKeyFile {
		return c, nil, errNativeMember
	}
	key, err := nativeReadinessReadFile(c.JournalKeyFile, 32, true)
	if err != nil || len(key) != 32 || nativeMemberRawSHA(key) != c.JournalKeySHA256 {
		clear(key)
		return c, nil, errNativeMember
	}
	return c, key, nil
}

func NativeWorkerWorkloadRPCConfiguration(policy model.Manifest, ownerScope string, files NativeWorkerWorkloadFiles) (capacity.NativeWorkerRPCConfig, capacity.NativeWorkerRPCConfig, error) {
	var zero capacity.NativeWorkerRPCConfig
	c, key, err := nativeWorkloadLoadConfig(policy, ownerScope, files)
	clear(key)
	if err != nil {
		return zero, zero, err
	}
	b := func(e model.CapacityNativeWorkerMemberEndpoint) model.CapacityNativeWorkerProbeResourceBinding {
		return model.CapacityNativeWorkerProbeResourceBinding{Name: e.BindingName, Adapter: e.Adapter, SourceCommit: e.SourceCommit, ScopeSHA256: e.ScopeSHA256}
	}
	return memberRPCConfig(c.WriterRPC, b(c.Writer), c.Writer.Capability), memberRPCConfig(c.ReaderRPC, b(c.Reader), c.Reader.Capability), nil
}

func NewCapacityNativeWorkerWorkloadEvictionStoreFromProtectedFile(ctx context.Context, db *sql.DB, policy model.Manifest, ownerScope string, files NativeWorkerWorkloadFiles, ports NativeWorkerWorkloadSDKPorts, enabled bool) (*CapacityNativeWorkerWorkloadEvictionStore, *NativeWorkerWorkloadAuthority, error) {
	c, key, err := nativeWorkloadLoadConfig(policy, ownerScope, files)
	defer clear(key)
	if err != nil {
		return nil, nil, err
	}
	authority, err := NewNativeWorkerWorkloadAuthorityFromProtectedFile(ctx, db, policy, c.Reader, ownerScope, c.Authority)
	if err != nil {
		return nil, nil, err
	}
	store, err := NewCapacityNativeWorkerWorkloadEvictionStore(NativeWorkerWorkloadEvictionConfig{DB: db, Policy: policy, Reader: c.Reader, Writer: c.Writer, Authority: authority, Ports: ports, Key: key, ScopeSHA: ownerScope, Enabled: enabled})
	if err != nil {
		_ = authority.Close()
		return nil, nil, err
	}
	return store, authority, nil
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) CallbackCaller(role string) (NativeWorkerWorkloadEvictionCaller, error) {
	st, err := s.usable(false)
	if err != nil {
		return NativeWorkerWorkloadEvictionCaller{}, err
	}
	switch role {
	case NativeMemberReaderRole:
		return NativeWorkerWorkloadEvictionCaller{Role: role, Endpoint: st.reader}, nil
	case NativeMemberWriterRole:
		return NativeWorkerWorkloadEvictionCaller{Role: role, Endpoint: st.writer}, nil
	}
	return NativeWorkerWorkloadEvictionCaller{}, ErrCapacityMutationAuthorization
}
