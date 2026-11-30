package capacity

import (
	"math"
	"sort"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// This is a readonly typed projection, not an allocation snapshot or authority.
// The Store must join every member to its retained parent/Attempt history.
type NativeWorkerProfileTransitionPool struct {
	CurrentProfile  string
	Nodes           []model.CapacityNativeWorkerNode
	Absent          []model.CapacityNativeWorkerRegistryEntry
	Unregistered    []model.CapacityNativeWorkerUnregisteredProfileNode
	RegistrySHA256  string
	PoolEvidenceSHA string
	ObservedAt      time.Time
	ValidUntil      time.Time
}

func NativeWorkerProfileTransitionPoolView(p model.CapacityPolicySpec, o *model.CapacityNativeWorkerPoolObservation, now time.Time) (NativeWorkerProfileTransitionPool, error) {
	var out NativeWorkerProfileTransitionPool
	if ValidateNativeWorkerProfileTransitionBinding(p) != nil || p.NativeWorkerLifecycleBinding == nil ||
		p.NativeWorkerLifecycleBinding.ProfileTransition == nil || p.NativeWorkerPoolBinding == nil || o == nil || o.ProfileInventory == nil {
		return out, errNativeProfileTransition
	}
	b := *p.NativeWorkerPoolBinding
	r := p.NativeWorkerLifecycleBinding.ProfileTransition.Reader
	// Only expected producer identity changes in this local binding value.
	// Original observations and their profile/current-registry facts are intact.
	b.Adapter, b.SourceCommit = r.Adapter, r.SourceCommit
	inv := o.ProfileInventory
	maxAge := min(r.MaxAgeSeconds, p.NativeWorkerLifecycleBinding.MaxReadAgeSeconds)
	if o.Schema != "native_worker_pool_v1" || o.Adapter != b.Adapter || o.SourceCommit != b.SourceCommit ||
		o.RealmUID != b.RealmUID || o.PoolUID != b.PoolUID || o.Owner != b.Owner || o.OwnerEpoch != b.ExpectedPoolEpoch ||
		o.RegistryRef != b.RegistryRef || o.OwnerResourceUID != b.RegistryRef.UID ||
		o.OwnerResourceVersion == "" || o.CollectionResourceVersion == "" || !o.Complete ||
		!ValidDigest(o.EvidenceSHA256) || !fresh(o.ObservedAt, now, maxAge) || o.Nodes == nil ||
		inv.Schema != model.CapacityNativeWorkerProfileInventorySchema || !ValidDigest(inv.RegistryAnnotationSHA256) ||
		inv.UnregisteredNodes == nil || len(o.Nodes)+len(o.AbsentRegistrations)+len(inv.UnregisteredNodes) > 100000 {
		return out, errNativeProfileTransition
	}
	profiles := map[string]model.CapacityNativeWorkerProfileBinding{}
	for _, profile := range b.Profiles {
		if _, exists := profiles[profile.Profile]; exists {
			return out, errNativeProfileTransition
		}
		profiles[profile.Profile] = profile
	}
	if _, ok := profiles[o.CurrentProfile]; !ok {
		return out, errNativeProfileTransition
	}
	protectedUID, protectedProvider := map[string]bool{}, map[string]bool{}
	for _, n := range b.ProtectedNodes {
		protectedUID[n.NodeUID], protectedProvider[n.ProviderID] = true, true
	}
	uids, providers := map[string]bool{}, map[string]bool{}
	claim := func(uid, provider string) bool {
		if !nativeProfileTransitionUUID(uid) || uids[uid] || protectedUID[uid] ||
			provider != "" && (providers[provider] || protectedProvider[provider]) {
			return false
		}
		uids[uid] = true
		if provider != "" {
			providers[provider] = true
		}
		return true
	}
	for _, n := range o.Nodes {
		profile, ok := profiles[n.Profile]
		if !ok || !claim(n.NodeUID, n.ProviderID) || !validNativeProviderID(profile.ProviderIDPrefix, n.ProviderID) ||
			n.Provider != profile.Provider || n.NodeResourceVersion == "" || n.PoolUID != b.PoolUID ||
			n.RegistrationEpoch != b.ExpectedPoolEpoch || !n.CurrentRegistration ||
			n.PhysicalSpecSHA256 != profile.PhysicalSpecSHA256 || n.RegistrationBindingSHA256 != profile.RegistrationBindingSHA ||
			!nativeProfileTransitionUUID(n.CapacityPolicyID) || n.IntentGeneration < 1 || n.FencingToken < 1 ||
			!ValidDigest(n.RegistrationReceiptSHA256) || n.AllocatableMilliCPU < profile.MinAllocatableMilliCPU ||
			n.AllocatableMemoryBytes < profile.MinAllocatableMemory ||
			n.Ready && !fresh(n.ReadyObservedAt, now, maxAge) ||
			n.SchedulingAdmitted && (!ValidDigest(n.AdmissionReceiptSHA256) || n.AdmissionRegistryUID != b.RegistryRef.UID || n.AdmissionRegistryResourceVersion == "") {
			return out, errNativeProfileTransition
		}
	}
	for _, n := range o.AbsentRegistrations {
		profile, ok := profiles[n.Profile]
		if !ok || !claim(n.NodeUID, n.ProviderID) || !validNativeProviderID(profile.ProviderIDPrefix, n.ProviderID) ||
			n.PhysicalSpecSHA256 != profile.PhysicalSpecSHA256 || n.RegistrationBindingSHA256 != profile.RegistrationBindingSHA ||
			!nativeProfileTransitionUUID(n.CapacityPolicyID) || n.IntentGeneration < 1 || n.FencingToken < 1 || !ValidDigest(n.CreationProofSHA256) {
			return out, errNativeProfileTransition
		}
		a := n.Admission
		if a.State == "quarantined" {
			if a.ReceiptSHA256 != "" || a.NetworkBindingSHA256 != "" || a.WarmupEvidenceSHA256 != "" || a.PhysicalQualificationSHA256 != "" {
				return out, errNativeProfileTransition
			}
		} else if a.State != "admitted" || !ValidDigest(a.ReceiptSHA256) || !ValidDigest(a.NetworkBindingSHA256) ||
			!ValidDigest(a.WarmupEvidenceSHA256) || !ValidDigest(a.PhysicalQualificationSHA256) {
			return out, errNativeProfileTransition
		}
	}
	previous := ""
	for _, n := range inv.UnregisteredNodes {
		if n.Name == "" || n.UID <= previous || !claim(n.UID, n.ProviderID) {
			return out, errNativeProfileTransition
		}
		previous = n.UID
	}
	out = NativeWorkerProfileTransitionPool{
		CurrentProfile: o.CurrentProfile, Nodes: append([]model.CapacityNativeWorkerNode{}, o.Nodes...),
		Absent:         append([]model.CapacityNativeWorkerRegistryEntry{}, o.AbsentRegistrations...),
		Unregistered:   append([]model.CapacityNativeWorkerUnregisteredProfileNode{}, inv.UnregisteredNodes...),
		RegistrySHA256: inv.RegistryAnnotationSHA256, PoolEvidenceSHA: o.EvidenceSHA256,
		ObservedAt: o.ObservedAt, ValidUntil: o.ObservedAt.Add(time.Duration(maxAge) * time.Second),
	}
	for _, n := range out.Nodes {
		if n.Ready {
			until := n.ReadyObservedAt.Add(time.Duration(maxAge) * time.Second)
			if until.Before(out.ValidUntil) {
				out.ValidUntil = until
			}
		}
	}
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].NodeUID < out.Nodes[j].NodeUID })
	sort.Slice(out.Absent, func(i, j int) bool { return out.Absent[i].NodeUID < out.Absent[j].NodeUID })
	return out, nil
}

// Replacement count is conservative in BOTH the original worker-count target
// and independently observed old resource vector. It does not claim equal work
// per heterogeneous Node, DAU or throughput. All resulting overlap units must
// still be reserved and priced by the durable Store, never silently capped.
func NativeWorkerProfileReplacementUnits(old []model.CapacityNativeWorkerProfileTransitionMember, target int, replacement model.CapacityNativeWorkerProfileBinding) (int, error) {
	if target < 1 || replacement.MinAllocatableMilliCPU < 1 || replacement.MinAllocatableMemory < 1 {
		return 0, errNativeProfileTransition
	}
	var cpu, memory int64
	for _, n := range old {
		if n.AllocatableMilliCPU < 1 || n.AllocatableMemoryBytes < 1 || cpu > math.MaxInt64-n.AllocatableMilliCPU || memory > math.MaxInt64-n.AllocatableMemoryBytes {
			return 0, errNativeProfileTransition
		}
		cpu += n.AllocatableMilliCPU
		memory += n.AllocatableMemoryBytes
	}
	return nativeProfileReplacementResources(cpu, memory, target, replacement)
}

func nativeProfileReplacementResources(cpu, memory int64, target int, replacement model.CapacityNativeWorkerProfileBinding) (int, error) {
	if cpu < 0 || memory < 0 || target < 1 || replacement.MinAllocatableMilliCPU < 1 || replacement.MinAllocatableMemory < 1 {
		return 0, errNativeProfileTransition
	}
	ceil := func(value, unit int64) int64 {
		n := value / unit
		if value%unit != 0 {
			n++
		}
		return n
	}
	units := max(int64(target), ceil(cpu, replacement.MinAllocatableMilliCPU), ceil(memory, replacement.MinAllocatableMemory))
	if units > 100000 {
		return 0, errNativeProfileTransition
	}
	return int(units), nil
}
