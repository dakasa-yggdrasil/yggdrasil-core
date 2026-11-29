package capacity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// These are closed data/identity checks, not authority constructors. Only the
// independently verified workload factory and final Store CAS may issue rights.
func nativeWorkloadEndpoint(v model.CapacityNativeWorkerMemberEndpoint, capability string) bool {
	return marketAdapterValid(v.Adapter) && marketDNSLabel.MatchString(v.BindingName) &&
		marketCommit.MatchString(v.SourceCommit) && nativeWorkloadRosterHash(v.ScopeSHA256) && v.Capability == capability
}

func NativeWorkerWorkloadEndpointsValid(reader, writer model.CapacityNativeWorkerMemberEndpoint) bool {
	return nativeWorkloadEndpoint(reader, "observe_native_worker_pod_placement") &&
		nativeWorkloadEndpoint(writer, "destroy_native_worker_pod_placement") &&
		reader.Adapter.ManifestID != writer.Adapter.ManifestID && reader.BindingName != writer.BindingName &&
		reader.ScopeSHA256 != writer.ScopeSHA256
}

func NativeWorkerWorkloadObserveContextValid(c model.CapacityNativeWorkerWorkloadObserveContext, now time.Time, current bool) error {
	if c.Schema != model.CapacityNativeWorkerWorkloadObserveContextSchema || !nativeMemberUUID(c.RequestID) ||
		!marketCommit.MatchString(c.CoreSourceCommit) || !nativeWorkloadEndpoint(c.Observer, "observe_native_worker_pod_placement") ||
		!nativeMemberUUID(c.PolicyID) || !nativeWorkloadRosterHash(c.PolicyChecksum) ||
		!marketDNSLabel.MatchString(c.RealmNamespace) || !nativeMemberUUID(c.RealmUID) || !nativeMemberUUID(c.PoolUID) ||
		!nativeWorkloadRosterText(c.Owner) || c.Epoch < 1 || !nativeWorkloadRosterText(c.ContractID) ||
		!marketDNSLabel.MatchString(c.Namespace) || !marketDNSLabel.MatchString(c.DeploymentName) ||
		len(c.DeploymentName) < 4 || c.DeploymentName[:3] != "nw-" || !nativeMemberUUID(c.DeploymentUID) ||
		!nativeWorkloadRosterHash(c.ApprovalBindingSHA256) || c.NotAfter.IsZero() || c.NotAfter.Location() != time.UTC {
		return ErrNativeWorkerMember
	}
	if current && (now.IsZero() || now.Location() != time.UTC || !c.NotAfter.After(now)) {
		return ErrNativeWorkerMember
	}
	return nil
}

func NativeWorkerWorkloadEvictionContextValid(c model.CapacityNativeWorkerWorkloadEvictionContext, now time.Time, current bool) error {
	p, seal := c.WorkloadDownProof, c.WorkloadRevision
	if c.Schema != model.CapacityNativeWorkerWorkloadEvictionContextSchema ||
		c.PermitOrigin != model.CapacityNativeWorkerWorkloadZeroIdleOrigin ||
		!nativeMemberUUID(c.PermitID) || !nativeMemberUUID(c.RequestID) || !marketCommit.MatchString(c.CoreSourceCommit) ||
		!nativeWorkloadEndpoint(c.Actor, "destroy_native_worker_pod_placement") ||
		!nativeWorkloadEndpoint(c.Observer, "observe_native_worker_pod_placement") ||
		!nativeMemberUUID(c.PolicyID) || !nativeWorkloadRosterHash(c.PolicyChecksum) ||
		!marketDNSLabel.MatchString(c.RealmNamespace) || !nativeMemberUUID(c.RealmUID) || !nativeMemberUUID(c.PoolUID) ||
		!nativeWorkloadRosterText(c.Owner) || c.Epoch < 1 || c.ControllerGeneration < 1 || c.ControllerFencingToken < 1 ||
		!marketDNSLabel.MatchString(c.Pod.Namespace) || !marketDNSLabel.MatchString(c.Pod.Name) ||
		len(c.Pod.Name) < 4 || c.Pod.Name[:3] != "nw-" || !nativeMemberUUID(c.Pod.UID) || !nativeWorkloadRosterText(c.Pod.ResourceVersion) ||
		seal.Schema != model.CapacityNativeWorkerRevisionSealSchema || !nativeWorkloadRosterText(seal.CatalogID) ||
		!nativeWorkloadRosterHash(seal.SnapshotSHA256) || seal.Sequence < 1 || !nativeWorkloadRosterHash(seal.RevisionSHA256) ||
		p.Schema != model.CapacityNativeWorkerWorkloadDownProofSchema || p.Namespace != c.Pod.Namespace ||
		!nativeWorkloadRosterText(p.ContractID) || !marketDNSLabel.MatchString(p.DeploymentName) ||
		len(p.DeploymentName) < 4 || p.DeploymentName[:3] != "nw-" || !nativeMemberUUID(p.DeploymentUID) ||
		!nativeWorkloadRosterText(p.ResourceVersion) || p.Generation < 1 || p.ObservedGeneration < p.Generation ||
		p.DesiredReplicas != 0 || !nativeWorkloadRosterHash(p.ActiveRevisionSHA256) || !nativeWorkloadRosterHash(p.RosterSHA256) ||
		p.ObservedAt.IsZero() || p.ObservedAt.Location() != time.UTC || c.NotAfter.IsZero() || c.NotAfter.Location() != time.UTC ||
		!c.NotAfter.After(p.ObservedAt) || c.NotAfter.After(p.ObservedAt.Add(30*time.Second)) {
		return ErrNativeWorkerMember
	}
	if current && (now.IsZero() || now.Location() != time.UTC || p.ObservedAt.After(now) || !c.NotAfter.After(now)) {
		return ErrNativeWorkerMember
	}
	return nil
}

func NativeWorkerWorkloadObserveContextSHA(c model.CapacityNativeWorkerWorkloadObserveContext) string {
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return nativePrivateSHA(raw)
}

func NativeWorkerWorkloadEvictionContextSHA(c model.CapacityNativeWorkerWorkloadEvictionContext) string {
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return nativePrivateSHA(raw)
}

// A real request UUID is not a permit/Creator/Attempt alias. The protected
// binding class chooses which two-selector codec applies before any client.
func DecodeNativeWorkerWorkloadObserveSelectors(raw []byte) (model.CapacityNativeWorkerWorkloadObserveSelectors, error) {
	var out model.CapacityNativeWorkerWorkloadObserveSelectors
	if !nativeWorkloadSelectors(raw, map[string]bool{"binding_name": true, "request_id": true}, &out) ||
		!marketDNSLabel.MatchString(out.BindingName) || !nativeMemberUUID(out.RequestID) {
		return out, fmt.Errorf("closed workload observation selectors required")
	}
	return out, nil
}

func DecodeNativeWorkerWorkloadEvictionSelectors(raw []byte) (model.CapacityNativeWorkerWorkloadEvictionSelectors, error) {
	var out model.CapacityNativeWorkerWorkloadEvictionSelectors
	if !nativeWorkloadSelectors(raw, map[string]bool{"binding_name": true, "permit_id": true}, &out) ||
		!marketDNSLabel.MatchString(out.BindingName) || !nativeMemberUUID(out.PermitID) {
		return out, fmt.Errorf("closed workload eviction selectors required")
	}
	return out, nil
}

func nativeWorkloadSelectors(raw []byte, allowed map[string]bool, out any) bool {
	if len(raw) == 0 || len(raw) > model.CapacityNativeWorkerMemberMaxSelectorBytes || !utf8.Valid(raw) {
		return false
	}
	fields, err := NativeCanonicalObject(raw, allowed)
	if err != nil || len(fields) != len(allowed) || DecodeNativeProbeResourceJSON(raw, out) != nil {
		return false
	}
	for key := range allowed {
		v, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	// Fixed selector DTOs are emitted in this literal order. Reject escaped
	// field/value aliases without broadening the legacy codec's interpretation.
	canonical, err := json.Marshal(out)
	var compact bytes.Buffer
	return err == nil && json.Compact(&compact, raw) == nil && bytes.Equal(canonical, compact.Bytes())
}
