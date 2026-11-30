package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// The global market lock is held by the caller. Active profile parents reserve
// their entire actual replacement group, including heterogeneous extra units.
// UNKNOWN never releases a charge. The ordinary intent reservation is removed
// only after its immutable prepare identity has been matched below.
func appendNativeProfileReservationsTx(ctx context.Context, tx *sql.Tx, ledger *capacity.MarketLedgerObservation, p model.CapacityPolicySpec) (map[string]nativeProfileTransitionIdentity, error) {
	out := map[string]nativeProfileTransitionIdentity{}
	var present bool
	if err := tx.QueryRowContext(ctx, "SELECT to_regclass('public.capacity_native_worker_profile_transitions') IS NOT NULL").Scan(&present); err != nil {
		return nil, err
	}
	if !present {
		return out, nil // Legacy schema has no126 rights; not an owner observation.
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,policy_id,namespace,generation,fencing_token,
 CASE WHEN octet_length(identity::text)<=8388608 THEN identity END
 FROM public.capacity_native_worker_profile_transitions WHERE state NOT IN('observed','cancelled') ORDER BY id LIMIT 100001`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		var i nativeProfileTransitionIdentity
		var id, policy, namespace string
		var generation, fence int64
		var raw []byte
		if count > 100000 || rows.Scan(&id, &policy, &namespace, &generation, &fence, &raw) != nil ||
			json.Unmarshal(raw, &i) != nil || i.Schema != "native_worker_profile_transition_identity_v1" || i.ID.String() != id ||
			i.PolicyID.String() != policy || i.Namespace != namespace || i.OriginalPrepare.IntentGeneration != generation || i.OriginalPrepare.IntentFencingToken != fence ||
			!nativeMemberRevisionHash(i.OriginalPrepare.DecisionSHA256) || !nativeMemberRevisionHash(i.OriginalReservationSHA256) || i.ReplacementUnits < i.TargetUnits ||
			i.Reservation.Units != i.ReplacementUnits || i.Reservation.Profile != i.ToProfile {
			return nil, ErrCapacityConflict
		}
		key := fmt.Sprintf("%s/%d", policy, generation)
		if _, exists := out[key]; exists {
			return nil, ErrCapacityConflict
		}
		if err = appendMarketReservation(ledger, p, &i.Reservation); err != nil {
			return nil, err
		}
		out[key] = i
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func nativeProfileReservationReplaces(parent nativeProfileTransitionIdentity, intent model.CapacityIntent) bool {
	return parent.PolicyID == intent.PolicyID && parent.PolicyChecksum == intent.PolicyChecksum && parent.Namespace == intent.Namespace &&
		parent.OriginalPrepare.IntentGeneration == intent.Generation && parent.OriginalPrepare.IntentFencingToken == intent.FencingToken &&
		intent.Decision.Action == "prepare" && intent.Decision.ExecutionPermitted && parent.ToProfile == intent.Decision.Profile &&
		parent.TargetUnits == intent.Decision.Units && nativeMemberDigest(intent.Decision) == parent.OriginalPrepare.DecisionSHA256 &&
		intent.MarketReservation != nil && nativeMemberDigest(intent.MarketReservation) == parent.OriginalReservationSHA256
}

// Reprice the real physical replacement group, not only the planner's abstract
// target count. A profile that was cheaper for one worker may need two workers
// to preserve the incumbent's proven CPU/memory. A changed winner needs a new
// real planner decision; this function never edits the retained original.
func nativeProfileEconomicReplacement(p model.CapacityPolicySpec, d model.CapacityDecision, cohort []model.CapacityNativeWorkerProfileTransitionMember, profiles []capacity.MarketProfile, replacement int) bool {
	if p.MarketBinding == nil || replacement < d.Units || replacement < 1 {
		return false
	}
	bindings := map[string]model.CapacityNativeWorkerProfileBinding{}
	for _, b := range p.NativeWorkerPoolBinding.Profiles {
		bindings[b.Profile] = b
	}
	from := ""
	if len(cohort) != 0 {
		from = cohort[0].Profile
	}
	selected, selectedCost := "", int64(0)
	var old *capacity.MarketProfile
	for i := range profiles {
		candidate := profiles[i]
		units := max(d.Units, len(cohort))
		if candidate.Profile.Name != from {
			var err error
			units, err = capacity.NativeWorkerProfileReplacementUnits(cohort, d.Units, bindings[candidate.Profile.Name])
			if err != nil {
				continue
			}
		} else {
			old = &profiles[i]
		}
		cost, err := capacity.MarketCost(candidate, units)
		if err != nil || p.MarketBinding.BudgetMode == "bounded_total" && cost > p.MarketBinding.BudgetMicros {
			continue
		}
		if selected == "" || cost < selectedCost || cost == selectedCost && candidate.Profile.Name < selected {
			selected, selectedCost = candidate.Profile.Name, cost
		}
	}
	if selected != d.Profile {
		return false
	}
	if d.Reason != "sustained_all_in_savings" {
		return true
	}
	if old == nil || len(cohort) == 0 {
		return false
	}
	lower, err := capacity.MarketLowerCost(*old, len(cohort))
	if err != nil || lower <= selectedCost {
		return false
	}
	savings := lower - selectedCost
	return savings >= p.MarketBinding.MinSavingsMicros &&
		new(big.Int).Mul(big.NewInt(savings), big.NewInt(10000)).Cmp(new(big.Int).Mul(big.NewInt(lower), big.NewInt(int64(p.MarketBinding.MinSavingsBasisPoints)))) >= 0
}
