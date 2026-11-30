package capacity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// The origin switch is exact and destroy-only. It does not load credentials,
// select a target, redeem a permit or fall back to Abort on a malformed opt-in.
// The legacy two-field encoding remains accepted unchanged when absent.
func DecodeNativeWorkerDestroySelectors(operation string, raw []byte) (model.CapacityNativeWorkerDestroySelectors, error) {
	var out model.CapacityNativeWorkerDestroySelectors
	if operation != "destroy_native_worker" || len(raw) == 0 || len(raw) > model.CapacityNativeWorkerMemberMaxSelectorBytes || !utf8.Valid(raw) {
		return out, fmt.Errorf("closed Native destroy selector required")
	}
	fields, e := NativeCanonicalObject(raw, map[string]bool{"binding_name": true, "permit_id": true, "permit_origin": true})
	if e != nil || len(fields) < 2 || len(fields) > 3 || DecodeNativeProbeResourceJSON(raw, &out) != nil || !marketDNSLabel.MatchString(out.BindingName) || !nativeMemberUUID(out.PermitID) {
		return out, fmt.Errorf("closed Native destroy selector required")
	}
	for _, key := range []string{"binding_name", "permit_id"} {
		value, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return out, fmt.Errorf("closed Native destroy selector required")
		}
	}
	if value, present := fields["permit_origin"]; present && (bytes.Equal(bytes.TrimSpace(value), []byte("null")) || out.PermitOrigin != model.CapacityNativeWorkerAdmittedRetirementOrigin) {
		return out, fmt.Errorf("unknown Native destroy origin")
	}
	return out, nil
}

func nativeWorkloadRosterText(s string) bool {
	return s != "" && len(s) <= 256 && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}
func nativeWorkloadRosterHash(s string) bool {
	return ValidDigest(s) && s != strings.Repeat("0", 64)
}

// The canonical hash is SHA256(json.Marshal(typed roster)) after sorting only
// an owned Pod slice. UID/RV, empty Pending NodeName, phase and deletion state
// remain exact. This helper cannot prove that an API list was complete: its
// callers must supply the independently verified, closed workload cut.
func NativeWorkerWorkloadRosterSHA(v model.CapacityNativeWorkerWorkloadRoster) (string, error) {
	if v.Schema != model.CapacityNativeWorkerWorkloadRosterSchema || !marketDNSLabel.MatchString(v.Namespace) || !nativeWorkloadRosterText(v.ContractID) || !nativeMemberUUID(v.DeploymentUID) || !nativeWorkloadRosterHash(v.ActiveRevisionSHA256) || v.Pods == nil || len(v.Pods) > 512 {
		return "", fmt.Errorf("closed Native workload roster required")
	}
	v.Pods = append([]model.CapacityNativeWorkerWorkloadRosterPod{}, v.Pods...)
	sort.Slice(v.Pods, func(i, j int) bool {
		a, b := v.Pods[i], v.Pods[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.UID < b.UID
	})
	seenUID, seenName := map[string]bool{}, map[string]bool{}
	for _, p := range v.Pods {
		if p.Namespace != v.Namespace || !marketDNSLabel.MatchString(p.Name) || !strings.HasPrefix(p.Name, "nw-") || !nativeMemberUUID(p.UID) || !nativeWorkloadRosterText(p.ResourceVersion) || p.NodeName != "" && !marketDNSLabel.MatchString(p.NodeName) || p.Phase != "" && p.Phase != "Pending" && p.Phase != "Running" && p.Phase != "Succeeded" && p.Phase != "Failed" && p.Phase != "Unknown" || !nativeMemberUUID(p.ReplicaSetUID) || p.ContractID != v.ContractID || !nativeWorkloadRosterHash(p.RevisionSHA256) || seenUID[p.UID] || seenName[p.Name] {
			return "", fmt.Errorf("closed Native workload roster required")
		}
		seenUID[p.UID], seenName[p.Name] = true, true
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	return nativePrivateSHA(raw), nil
}

// No wall clock or grant is created here. Both original timestamps and the
// caller's immutable deadline are checked without renewal. A future final
// grant must also rejoin the current DP/roster, PDB/storage and demand/floor.
func NativeWorkerWorkloadDownProofValid(p model.CapacityNativeWorkerWorkloadDownProof, roster model.CapacityNativeWorkerWorkloadRoster, now, notAfter time.Time) bool {
	hash, e := NativeWorkerWorkloadRosterSHA(roster)
	return e == nil && p.Schema == model.CapacityNativeWorkerWorkloadDownProofSchema && p.Namespace == roster.Namespace && p.ContractID == roster.ContractID && marketDNSLabel.MatchString(p.DeploymentName) && strings.HasPrefix(p.DeploymentName, "nw-") && p.DeploymentUID == roster.DeploymentUID && nativeWorkloadRosterText(p.ResourceVersion) && p.Generation > 0 && p.ObservedGeneration >= p.Generation && p.DesiredReplicas == 0 && p.ActiveRevisionSHA256 == roster.ActiveRevisionSHA256 && p.RosterSHA256 == hash && !p.ObservedAt.IsZero() && p.ObservedAt.Location() == time.UTC && now.Location() == time.UTC && !now.IsZero() && !p.ObservedAt.After(now) && !notAfter.IsZero() && notAfter.Location() == time.UTC && notAfter.After(now) && !notAfter.After(p.ObservedAt.Add(model.CapacityNativeWorkerMemberMaxPermitSeconds*time.Second))
}

// This is a read-only projection of the COMPLETE observed pool. Non-useful
// registered workers remain in the original; this function alone does not
// qualify a retirement. The claimed-parent validator below must join each
// non-useful Node to an independently observed cordon of that same dispatch.
func NativeWorkerAdmittedRetirementPoolSnapshot(p model.CapacityPolicySpec, observation *model.CapacityNativeWorkerPoolObservation, now time.Time) (model.CapacitySnapshot, error) {
	if p.NativeWorkerPoolBinding == nil {
		return model.CapacitySnapshot{}, fmt.Errorf("native worker pool binding required")
	}
	b := *p.NativeWorkerPoolBinding
	summary, err := SummarizeNativeWorkerPoolReadOnly(b, observation, b.ExpectedPoolEpoch, now)
	if err != nil {
		return model.CapacitySnapshot{}, err
	}
	if !knownProfile(p, observation.CurrentProfile) {
		return model.CapacitySnapshot{}, fmt.Errorf("registry current profile unavailable")
	}
	return model.CapacitySnapshot{TargetIdentity: p.TargetIdentity, ResourceUID: b.RegistryRef.UID, ResourceVersion: observation.CollectionResourceVersion, WorkloadUID: b.PoolUID, WorkloadResourceVersion: observation.OwnerResourceVersion, Owner: p.Owner, Profile: observation.CurrentProfile, Units: summary.ReadyUnits, ObservedAt: observation.ObservedAt}, nil
}

// Continuation of an ALREADY claimed down decision. An owned cordon changes
// the useful pool fingerprint; it must not fabricate capacity or rearm the
// original DownSince clock. All demand ranges must still cover the full hold
// interval, with no signal above DownBelow. Current useful capacity remains
// independently derived and must cover the immutable original target/floor.
func NativeWorkerAdmittedRetirementDemandValid(p model.CapacityPolicySpec, original model.CapacityIntent, current model.CapacityAssessment, now time.Time, ownObservedCordons ...string) bool {
	return NativeWorkerAdmittedRetirementDemandValidWithAbsences(p, original, current, now, ownObservedCordons, nil)
}

// Only the owning Store may supply these complete entries after joining its
// actual observed delete child and closed provider custody to the same shrink.
// They are comparison evidence, not a new Node/provider authority or deadline.
func NativeWorkerAdmittedRetirementDemandValidWithAbsences(p model.CapacityPolicySpec, original model.CapacityIntent, current model.CapacityAssessment, now time.Time, ownObservedCordons []string, ownObservedAbsences []model.CapacityNativeWorkerRegistryEntry) bool {
	if original.Phase != "draining" || original.RecoveryOnly || !original.Decision.ExecutionPermitted || !IsNativeWorkerRetirementOnly(p, original.Assessment, original.Decision) || original.Decision.Clock.DownSince.IsZero() || original.Decision.Clock.DownSince.After(now.Add(-time.Duration(p.DownHoldSeconds)*time.Second)) || validateAssessmentObservedPool(p, current, now, true) != nil || current.Snapshot.Profile != original.Decision.Profile || current.Snapshot.TargetIdentity != original.Assessment.Snapshot.TargetIdentity || current.Snapshot.Owner != original.Assessment.Snapshot.Owner || current.Snapshot.ResourceUID != original.Assessment.Snapshot.ResourceUID || current.Snapshot.WorkloadUID != original.Assessment.Snapshot.WorkloadUID || current.Snapshot.Units < original.Decision.Units || len(current.Evidence) != len(p.Signals) {
		return false
	}
	derived, e := NativeWorkerAdmittedRetirementPoolSnapshot(p, current.NativeWorkerPool, now)
	if e != nil || derived != current.Snapshot {
		return false
	}
	owned := map[string]bool{}
	for _, uid := range ownObservedCordons {
		if !nativeMemberUUID(uid) || owned[uid] {
			return false
		}
		owned[uid] = true
	}
	for _, n := range current.NativeWorkerPool.Nodes {
		if n.Ready && n.SchedulingAdmitted && !n.Deleting && !n.Unschedulable {
			continue
		}
		// No other unhealthy/cordoned/quarantined worker is silently omitted.
		// Even our target retains its actual admission/registry identity.
		b := p.NativeWorkerPoolBinding
		if !owned[n.NodeUID] || !n.Unschedulable || n.SchedulingAdmitted || !nativeWorkloadRosterHash(n.AdmissionReceiptSHA256) || n.AdmissionRegistryUID != b.RegistryRef.UID || n.AdmissionRegistryResourceVersion != current.NativeWorkerPool.OwnerResourceVersion {
			return false
		}
	}
	absent := map[string]model.CapacityNativeWorkerRegistryEntry{}
	for _, entry := range ownObservedAbsences {
		if _, duplicate := absent[entry.NodeUID]; duplicate {
			return false
		}
		absent[entry.NodeUID] = entry
	}
	if len(absent) != len(current.NativeWorkerPool.AbsentRegistrations) {
		return false
	}
	for _, entry := range current.NativeWorkerPool.AbsentRegistrations {
		if entry.Admission.State != "admitted" || absent[entry.NodeUID] != entry {
			return false
		}
	}
	seen := map[string]bool{}
	for _, rule := range p.Signals {
		found := false
		for _, e := range current.Evidence {
			if e.Name != rule.Name {
				continue
			}
			if seen[e.Name] || e.RangeMax == nil || *e.RangeMax > rule.DownBelow || e.WindowStart.After(now.Add(-time.Duration(p.DownHoldSeconds)*time.Second)) {
				return false
			}
			seen[e.Name] = true
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}
