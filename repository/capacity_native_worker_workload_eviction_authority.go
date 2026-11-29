package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sync"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

const nativeWorkloadSnapshotSchema = "native_worker_verified_workload_snapshot_v1"
const nativeWorkloadSnapshotMaxBytes = 1 << 20
const nativeWorkloadAuthorityMaxPods = 512

// This private wire is data for the Store's context-bound AEAD. Decoding it
// never constructs a VerifiedWorkloadCut or refreshes its original clocks.
type nativeWorkloadVerifiedSnapshot struct {
	Schema             string                                            `json:"schema"`
	ContextSHA256      string                                            `json:"context_sha256"`
	DescriptorSHA256   string                                            `json:"descriptor_sha256"`
	ProjectionSHA256   string                                            `json:"projection_sha256"`
	SourceCommit       string                                            `json:"source_commit"`
	SystemSourceCommit string                                            `json:"system_source_commit"`
	ScopeSHA256        string                                            `json:"scope_sha256"`
	ReaderScopeSHA256  string                                            `json:"reader_scope_sha256"`
	BindingSHA256      string                                            `json:"binding_sha256"`
	ObservedAt         time.Time                                         `json:"observed_at"`
	ValidUntil         time.Time                                         `json:"valid_until"`
	DownProof          model.CapacityNativeWorkerWorkloadDownProof       `json:"down_proof"`
	Candidates         []model.CapacityNativeWorkerMemberPod             `json:"candidates"`
	CandidateRevisions map[string]model.CapacityNativeWorkerRevisionSeal `json:"candidate_revisions"`
	Revision           model.CapacityNativeWorkerRevisionSeal            `json:"revision"`
	OriginalApproval   model.CapacityNativeWorkerSignedRevisionCatalog   `json:"original_approval"`
	WorkloadApprovals  []model.CapacityNativeWorkerSignedRevisionCatalog `json:"workload_approvals"`
	Roster             model.CapacityNativeWorkerWorkloadRoster          `json:"roster"`
	AllPodUIDs         []string                                          `json:"all_pod_uids"`
	CustodyReference   string                                            `json:"custody_reference"`
}
type nativeWorkloadVerifiedSnapshotWire nativeWorkloadVerifiedSnapshot

func (nativeWorkloadVerifiedSnapshot) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeWorkloadVerifiedSnapshot) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func nativeWorkloadSnapshotClone(v nativeWorkloadVerifiedSnapshot) (nativeWorkloadVerifiedSnapshot, error) {
	raw, err := json.Marshal(nativeWorkloadVerifiedSnapshotWire(v))
	if err != nil || len(raw) > nativeWorkloadSnapshotMaxBytes {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	defer clear(raw)
	var out nativeWorkloadVerifiedSnapshotWire
	if capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	return nativeWorkloadVerifiedSnapshot(out), nil
}

// The outer state pointers are immutable: diagnostic value formatting cannot
// copy a lock or race with a mutable token, close flag or snapshot payload.
type NativeWorkerWorkloadAuthority struct{ state *nativeWorkloadAuthorityState }
type nativeWorkloadAuthorityState struct{ life *nativeWorkloadAuthorityLife }
type nativeWorkloadAuthorityLife struct {
	mu             sync.RWMutex
	closed         bool
	active         int
	idle           chan struct{}
	root           context.Context
	cancel         context.CancelFunc
	finish         sync.Once
	db             *sql.DB
	policy         model.Manifest
	reader         model.CapacityNativeWorkerMemberEndpoint
	scope          string
	realmNamespace string
	descriptor     nativeMemberInstallerDescriptor
	contracts      nativeMemberInstallerContracts
	approval       model.CapacityNativeWorkerRevisionBinding
	http           *nativeMemberInstallerHTTP
}

func (NativeWorkerWorkloadAuthority) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerWorkloadAuthority) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeWorkloadAuthorityState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeWorkloadAuthorityState) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (*nativeWorkloadAuthorityLife) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (*nativeWorkloadAuthorityLife) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func (a *NativeWorkerWorkloadAuthority) usable() bool {
	if a == nil || a.state == nil || a.state.life == nil {
		return false
	}
	s := a.state.life
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.db != nil && s.http != nil && s.http.closed != nil && !s.http.closed.Load()
}
func (a *NativeWorkerWorkloadAuthority) bound(db *sql.DB, p model.Manifest, reader model.CapacityNativeWorkerMemberEndpoint, scope string) bool {
	if a == nil || a.state == nil || a.state.life == nil {
		return false
	}
	s := a.state.life
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.db == db && s.policy.ID == p.ID && s.policy.Version == p.Version && s.policy.Checksum == p.Checksum && s.policy.Metadata.Namespace == p.Metadata.Namespace && bytes.Equal(s.policy.Spec, p.Spec) && s.reader == reader && s.scope == scope
}
func (a *NativeWorkerWorkloadAuthority) binding() model.CapacityNativeWorkerRevisionBinding {
	if a == nil || a.state == nil || a.state.life == nil {
		return model.CapacityNativeWorkerRevisionBinding{}
	}
	s := a.state.life
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return model.CapacityNativeWorkerRevisionBinding{}
	}
	raw, err := json.Marshal(s.approval)
	if err != nil {
		return model.CapacityNativeWorkerRevisionBinding{}
	}
	var out model.CapacityNativeWorkerRevisionBinding
	if capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil {
		return model.CapacityNativeWorkerRevisionBinding{}
	}
	return out
}
func (a *NativeWorkerWorkloadAuthority) enter(parent context.Context) (*nativeWorkloadAuthorityLife, context.Context, func(), error) {
	if a == nil || a.state == nil || a.state.life == nil || parent == nil || parent.Err() != nil {
		return nil, nil, nil, errNativeMember
	}
	s := a.state.life
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, nil, nil, errNativeMember
	}
	if s.active == 0 {
		s.idle = make(chan struct{})
	}
	s.active++
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	stop := context.AfterFunc(s.root, cancel)
	return s, ctx, func() {
		stop()
		cancel()
		s.mu.Lock()
		s.active--
		if s.active == 0 {
			close(s.idle)
		}
		s.mu.Unlock()
	}, nil
}
func (a *NativeWorkerWorkloadAuthority) Close() error {
	if a == nil || a.state == nil || a.state.life == nil {
		return nil
	}
	s := a.state.life
	s.mu.Lock()
	s.closed = true
	s.cancel()
	idle := s.idle
	s.mu.Unlock()
	<-idle
	s.finish.Do(func() { s.http.close() })
	return nil
}

type VerifiedWorkloadCut struct{ state *nativeWorkloadCutState }
type nativeWorkloadCutState struct{ value *nativeWorkloadCutValue }
type nativeWorkloadCutValue struct {
	mu       sync.RWMutex
	closed   bool
	owner    *nativeWorkloadAuthorityState
	snapshot nativeWorkloadVerifiedSnapshot
}

func (VerifiedWorkloadCut) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (VerifiedWorkloadCut) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeWorkloadCutState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeWorkloadCutState) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (*nativeWorkloadCutValue) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (*nativeWorkloadCutValue) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (c *VerifiedWorkloadCut) snapshot() (nativeWorkloadVerifiedSnapshot, error) {
	if c == nil || c.state == nil || c.state.value == nil {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	v := c.state.value
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed || v.owner == nil || v.owner.life == nil {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	s := v.owner.life
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	return nativeWorkloadSnapshotClone(v.snapshot)
}
func (a *NativeWorkerWorkloadAuthority) cutSnapshot(c *VerifiedWorkloadCut) (nativeWorkloadVerifiedSnapshot, error) {
	if a == nil || a.state == nil || c == nil || c.state == nil || c.state.value == nil {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	v := c.state.value
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed || v.owner != a.state || a.state.life == nil {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	s := a.state.life
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || v.snapshot.SourceCommit != s.descriptor.CoreSourceCommit || v.snapshot.ScopeSHA256 != s.scope || v.snapshot.ReaderScopeSHA256 != s.reader.ScopeSHA256 || v.snapshot.BindingSHA256 != nativeMemberRevisionSHA(s.approval) {
		return nativeWorkloadVerifiedSnapshot{}, errNativeMember
	}
	return nativeWorkloadSnapshotClone(v.snapshot)
}
func (c *VerifiedWorkloadCut) Close() error {
	if c == nil || c.state == nil || c.state.value == nil {
		return nil
	}
	v := c.state.value
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	v.owner = nil
	v.snapshot = nativeWorkloadVerifiedSnapshot{}
	return nil
}

// The only authority construction path performs an authenticated immutable
// custody GET, physical14 checks, every retained semantic original, and the
// selected monotonic catalog acceptance outside any Store effect transaction.
func (a *NativeWorkerWorkloadAuthority) VerifyWorkload(parent context.Context, c model.CapacityNativeWorkerWorkloadObserveContext, o model.CapacityNativeWorkerWorkloadObservation) (*VerifiedWorkloadCut, error) {
	s, ctx, leave, err := a.enter(parent)
	if err != nil {
		return nil, err
	}
	defer leave()
	if err := nativeWorkloadAuthorityContext(s, c, o); err != nil {
		return nil, err
	}
	response, err := s.http.custodyContextSHA(ctx, capacity.NativeWorkerWorkloadObserveContextSHA(c), c.Epoch, c.Observer.ScopeSHA256, o.ProjectionSHA256)
	if err != nil {
		return nil, errNativeMember
	}
	defer response.custody.Close()
	snapshot, catalog, err := nativeWorkloadAuthorityVerifyCut(ctx, response, s, c, o)
	if err != nil || ctx.Err() != nil || !a.usable() {
		return nil, errNativeMember
	}
	if NativeWorkerMemberAcceptRevisionCatalog(ctx, s.db, s.policy, s.scope, s.approval, catalog) != nil || ctx.Err() != nil || !snapshot.ValidUntil.After(time.Now().UTC()) || !a.usable() {
		return nil, errNativeMember
	}
	owned, err := nativeWorkloadSnapshotClone(snapshot)
	if err != nil {
		return nil, err
	}
	return &VerifiedWorkloadCut{state: &nativeWorkloadCutState{value: &nativeWorkloadCutValue{owner: a.state, snapshot: owned}}}, nil
}

func nativeWorkloadAuthorityContext(s *nativeWorkloadAuthorityLife, c model.CapacityNativeWorkerWorkloadObserveContext, o model.CapacityNativeWorkerWorkloadObservation) error {
	if s == nil || capacity.NativeWorkerWorkloadObserveContextValid(c, time.Now().UTC(), true) != nil || c.CoreSourceCommit != s.descriptor.CoreSourceCommit || c.PolicyID != s.policy.ID.String() || c.PolicyChecksum != s.policy.Checksum || c.Observer != s.reader || c.RealmNamespace != s.realmNamespace || c.RealmUID != s.descriptor.RealmUID || c.PoolUID != s.descriptor.PoolUID || c.Owner != s.descriptor.Owner || c.Epoch != s.descriptor.Epoch || c.ApprovalBindingSHA256 != nativeMemberRevisionSHA(s.approval) {
		return errNativeMember
	}
	var target *model.CapacityNativeWorkerMemberPodContract
	for i := range s.approval.StableContracts {
		v := &s.approval.StableContracts[i]
		if v.ID == c.ContractID {
			target = v
		}
	}
	if target == nil || !target.ZeroIdle || target.MinReplicas != 0 || target.Namespace != c.Namespace || target.DeploymentName != c.DeploymentName || target.DeploymentUID != c.DeploymentUID {
		return errNativeMember
	}
	if o.Schema != model.CapacityNativeWorkerWorkloadObservationSchema || o.BindingName != s.reader.BindingName || o.RequestID != c.RequestID || o.SourceCommit != s.reader.SourceCommit || o.ScopeSHA256 != s.reader.ScopeSHA256 || o.Adapter != s.reader.Adapter || o.ContextSHA256 != capacity.NativeWorkerWorkloadObserveContextSHA(c) || o.DescriptorSHA256 != s.descriptor.sha256 || !nativeMemberCustodySHA(o.ProjectionSHA256) || !nativeMemberRevisionUTC(o.ValidUntil) || o.ValidUntil.After(c.NotAfter) {
		return errNativeMember
	}
	projection := nativeMemberFenceProjection{Objects: o.Projection.Objects, Enforcement: o.Projection.Enforcement, LegacyControllers: o.Projection.LegacyControllers, ObservedAt: o.Projection.ObservedAt}
	if nativeMemberProjectionSHA(projection) != o.ProjectionSHA256 || len(o.Projection.Objects) != 1 || o.Projection.Enforcement == nil || len(o.Projection.Enforcement) != 0 || o.Projection.LegacyControllers == nil || len(o.Projection.LegacyControllers) != 0 {
		return errNativeMember
	}
	return nil
}

func nativeWorkloadSnapshotSameObservation(v nativeWorkloadVerifiedSnapshot, c model.CapacityNativeWorkerWorkloadObserveContext, o model.CapacityNativeWorkerWorkloadObservation) bool {
	return v.ContextSHA256 == capacity.NativeWorkerWorkloadObserveContextSHA(c) && v.DescriptorSHA256 == o.DescriptorSHA256 && v.ProjectionSHA256 == o.ProjectionSHA256 && v.ObservedAt.Equal(o.Projection.ObservedAt) && v.ValidUntil.Equal(o.ValidUntil) && reflect.DeepEqual(o.Projection.Enforcement, []model.CapacityNativeWorkerFenceEnforcement{}) && reflect.DeepEqual(o.Projection.LegacyControllers, []model.CapacityNativeWorkerLegacyController{})
}
