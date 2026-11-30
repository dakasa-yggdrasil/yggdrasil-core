package capacity

import (
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// The planner target remains a demand/count decision. Physical replacement
// units additionally preserve the CURRENT independently observed CPU/memory
// vector. This is no throughput/DAU equivalence or mixed-pool authority.
// Non-opt-in and same-profile decisions keep their original exact units.
func NativeWorkerProfileTransitionPlanningUnits(p model.CapacityPolicySpec, a model.CapacityAssessment, profile string, target int, now time.Time) (int, error) {
	if p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil || profile == a.Snapshot.Profile {
		return target, nil
	}
	if ValidateNativeWorkerProfileTransitionBinding(p) != nil || p.NativeWorkerPoolBinding == nil || target < 1 {
		return 0, errNativeProfileTransition
	}
	derived, err := NativeWorkerPoolSnapshot(p, a.NativeWorkerPool, now)
	if err != nil || derived != a.Snapshot {
		return 0, errNativeProfileTransition
	}
	summary, err := SummarizeNativeWorkerPool(*p.NativeWorkerPoolBinding, a.NativeWorkerPool, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, now)
	if err != nil {
		return 0, err
	}
	for _, destination := range p.NativeWorkerPoolBinding.Profiles {
		if destination.Profile == profile {
			return nativeProfileReplacementResources(summary.AllocatableMilliCPU, summary.AllocatableMemoryBytes, target, destination)
		}
	}
	return 0, errNativeProfileTransition
}

func selectNativeProfileMarket(p model.CapacityPolicySpec, profiles []MarketProfile, a model.CapacityAssessment, units int, now time.Time, repair bool) (model.CapacityProfile, bool) {
	var selected model.CapacityProfile
	var selectedCost int64
	found := false
	for _, candidate := range profiles {
		v := candidate.Profile
		if !repair && v.MinUnits > units || !ProfilePlanningCurrent(p, v, now.Add(time.Duration(v.ReadinessSeconds)*time.Second)) {
			continue
		}
		physical, err := NativeWorkerProfileTransitionPlanningUnits(p, a, v.Name, max(units, v.MinUnits), now)
		if err != nil || physical > v.MaxUnits {
			continue
		}
		cost, err := MarketCost(candidate, physical)
		if err != nil || p.MarketBinding.BudgetMode == "bounded_total" && cost > p.MarketBinding.BudgetMicros {
			continue
		}
		if !found || cost < selectedCost || cost == selectedCost && v.Name < selected.Name {
			selected, selectedCost, found = v, cost, true
		}
	}
	return selected, found
}
