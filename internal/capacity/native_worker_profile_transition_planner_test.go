package capacity

import (
	"testing"
	"time"
)

func TestNativeProfileTransitionPlannerPricesPhysicalResourcesBeforeClaim(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p, a, ledger := plannerMarketFixture(now, 4)
	profiles, err := EffectiveProfiles(p, a.Market, ledger, now)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, ok := selectMarketProfile(p, profiles, 4, now, false)
	if !ok || ordinary.Name != "aws" {
		t.Fatal("ordinary same-unit price/tie prerequisite", ordinary.Name)
	}
	contract, _, _ := nativeProfileContractFixture()
	p.NativeWorkerLifecycleBinding = contract.NativeWorkerLifecycleBinding
	units, err := NativeWorkerProfileTransitionPlanningUnits(p, a, "aws", 4, now)
	if err != nil || units != 8 {
		t.Fatal("four actual2CPU/2Gi Nodes must not become four minimum1CPU/1Gi replacements", units, err)
	}
	selected, ok := selectNativeProfileMarket(p, profiles, a, 4, now, false)
	if !ok || selected.Name != "hcloud" {
		t.Fatal("physical replacement cost was ignored", selected.Name)
	}
	// A genuinely cheaper complete offer can win even after all8 physical
	// replacements and quota dimensions are priced. Target demand remains4.
	for i := range a.Market.Profiles {
		if a.Market.Profiles[i].Profile == "aws" {
			a.Market.Profiles[i].Costs[0].PriceQuantity = 4
			a.Market.Profiles[i].Costs[0].LowerBoundMicros = 15
		}
	}
	profiles, err = EffectiveProfiles(p, a.Market, ledger, now)
	if err != nil {
		t.Fatal(err)
	}
	selected, ok = selectNativeProfileMarket(p, profiles, a, 4, now, false)
	if !ok || selected.Name != "aws" {
		t.Fatal("qualified cheaper full physical group was not selected", selected.Name)
	}
	for _, candidate := range profiles {
		if candidate.Profile.Name != selected.Name {
			continue
		}
		reservation, err := MarketReservationFor(candidate, units, now)
		if err != nil || reservation.Units != 8 || len(reservation.Quotas) != 2 {
			t.Fatal("actual physical group was not fully reserved", err)
		}
		for _, q := range reservation.Quotas {
			if q.Amount != 8 {
				t.Fatal("quota reserved only abstract target units", q.Amount)
			}
		}
	}
	p.NativeWorkerLifecycleBinding = nil
	if oldUnits, err := NativeWorkerProfileTransitionPlanningUnits(p, a, "aws", 4, now); err != nil || oldUnits != 4 {
		t.Fatal("absent opt-in changed ordinary planning", oldUnits, err)
	}
}

func TestNativeProfileTransitionPlanningCannotReplaceUnknownCurrentResources(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, fault := range []string{"missing", "partial", "mixed", "not-useful", "overflow"} {
		t.Run(fault, func(t *testing.T) {
			p, a, _ := plannerMarketFixture(now, 4)
			contract, _, _ := nativeProfileContractFixture()
			p.NativeWorkerLifecycleBinding = contract.NativeWorkerLifecycleBinding
			switch fault {
			case "missing":
				a.NativeWorkerPool = nil
			case "partial":
				a.NativeWorkerPool.Complete = false
			case "mixed":
				a.NativeWorkerPool.Nodes[0].Profile = "aws"
			case "not-useful":
				a.NativeWorkerPool.Nodes[0].Ready = false
			case "overflow":
				a.NativeWorkerPool.Nodes[0].AllocatableMilliCPU = int64(^uint64(0) >> 1)
			}
			if _, err := NativeWorkerProfileTransitionPlanningUnits(p, a, "aws", 4, now); err == nil {
				t.Fatal("unknown current resource vector authorized cheaper profile", fault)
			}
		})
	}
}
