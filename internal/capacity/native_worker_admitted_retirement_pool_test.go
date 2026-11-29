package capacity

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func nativeAbsentRetirementFixture(t *testing.T) (model.CapacityPolicySpec, model.CapacityIntent, model.CapacityAssessment, model.CapacityNativeWorkerRegistryEntry, time.Time) {
	t.Helper()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	p, a, ledger := plannerMarketFixture(now, 3)
	a, ledger = advancePlannerMarket(p, a, ledger, now, 0)
	first, err := AssessWithMarketLedger(p, a, model.CapacityClockState{}, ledger, now)
	if err != nil {
		t.Fatal(err)
	}
	at := now.Add(2 * time.Second)
	a, ledger = advancePlannerMarket(p, a, ledger, at, 0)
	decision, err := AssessWithMarketLedger(p, a, first.Clock, ledger, at)
	if err != nil || !IsNativeWorkerRetirementOnly(p, a, decision) {
		t.Fatal("real planner prerequisite", err)
	}
	original := model.CapacityIntent{Phase: "draining", Assessment: a, Decision: decision}
	raw, err := json.Marshal(a)
	var current model.CapacityAssessment
	if err != nil || json.Unmarshal(raw, &current) != nil {
		t.Fatal("fixture")
	}
	at = at.Add(time.Second)
	current, _ = advancePlannerMarket(p, current, ledger, at, 0)
	n := current.NativeWorkerPool.Nodes[0]
	entry := model.CapacityNativeWorkerRegistryEntry{NodeUID: n.NodeUID, ProviderID: n.ProviderID, Profile: n.Profile, PhysicalSpecSHA256: n.PhysicalSpecSHA256, RegistrationBindingSHA256: n.RegistrationBindingSHA256, CapacityPolicyID: n.CapacityPolicyID, IntentGeneration: n.IntentGeneration, FencingToken: n.FencingToken, CreationProofSHA256: n.RegistrationReceiptSHA256, Admission: model.CapacityNativeWorkerRegistryAdmission{State: "admitted", ReceiptSHA256: n.AdmissionReceiptSHA256, NetworkBindingSHA256: strings.Repeat("1", 64), WarmupEvidenceSHA256: strings.Repeat("2", 64), PhysicalQualificationSHA256: strings.Repeat("3", 64)}}
	current.NativeWorkerPool.Nodes = current.NativeWorkerPool.Nodes[1:]
	current.NativeWorkerPool.AbsentRegistrations = []model.CapacityNativeWorkerRegistryEntry{entry}
	current.Snapshot, err = NativeWorkerAdmittedRetirementPoolSnapshot(p, current.NativeWorkerPool, at)
	if err != nil || current.Snapshot.Units != decision.Units {
		t.Fatal("actual useful remaining prerequisite", err)
	}
	return p, original, current, entry, at
}

func TestNativeAdmittedPoolAbsenceRetainsRegistrationWithoutCapacityOrOrdinaryGrant(t *testing.T) {
	p, original, current, entry, now := nativeAbsentRetirementFixture(t)
	before, _ := json.Marshal(current.NativeWorkerPool)
	summary, err := SummarizeNativeWorkerPoolReadOnly(*p.NativeWorkerPoolBinding, current.NativeWorkerPool, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, now)
	if err != nil || summary.RegisteredUnits != 3 || summary.ReadyUnits != 2 {
		t.Fatal("registry entry vanished or became capacity", err)
	}
	if _, err = SummarizeNativeWorkerPool(*p.NativeWorkerPoolBinding, current.NativeWorkerPool, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, now); err == nil {
		t.Fatal("ordinary summary accepted absent registration")
	}
	if _, err = NativeWorkerPoolSnapshot(p, current.NativeWorkerPool, now); err == nil {
		t.Fatal("ordinary allocation accepted absent registration")
	}
	if NativeWorkerAdmittedRetirementDemandValid(p, original, current, now, entry.NodeUID) {
		t.Fatal("a cordon alone explained absence")
	}
	if !NativeWorkerAdmittedRetirementDemandValidWithAbsences(p, original, current, now, nil, []model.CapacityNativeWorkerRegistryEntry{entry}) {
		t.Fatal("same-entry absence proof refused")
	}
	for _, field := range []string{"policy", "birth", "provider", "generation", "admission", "warmup", "missing", "duplicate"} {
		t.Run(field, func(t *testing.T) {
			bad := entry
			switch field {
			case "policy":
				bad.CapacityPolicyID = marketTestUUID(999)
			case "birth":
				bad.CreationProofSHA256 = strings.Repeat("9", 64)
			case "provider":
				bad.ProviderID = "hcloud://foreign"
			case "generation":
				bad.IntentGeneration++
			case "admission":
				bad.Admission.State = "quarantined"
			case "warmup":
				bad.Admission.WarmupEvidenceSHA256 = strings.Repeat("9", 64)
			}
			owned := []model.CapacityNativeWorkerRegistryEntry{bad}
			if field == "missing" {
				owned = nil
			}
			if field == "duplicate" {
				owned = append(owned, entry)
			}
			if NativeWorkerAdmittedRetirementDemandValidWithAbsences(p, original, current, now, nil, owned) {
				t.Fatal("foreign/unproven absence qualified continuation")
			}
		})
	}
	after, _ := json.Marshal(current.NativeWorkerPool)
	if !bytes.Equal(before, after) {
		t.Fatal("validation changed original facts")
	}
}

func TestNativeAdmittedPoolAbsenceFingerprintOwnsEntriesAndKeepsAdmissionIdentity(t *testing.T) {
	_, _, current, _, _ := nativeAbsentRetirementFixture(t)
	before, _ := json.Marshal(current.NativeWorkerPool)
	first, err := NativeWorkerPoolSemanticFingerprint(current.NativeWorkerPool)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(current.NativeWorkerPool)
	if !bytes.Equal(before, after) {
		t.Fatal("fingerprinting mutated the original")
	}
	current.NativeWorkerPool.AbsentRegistrations[0].Admission.WarmupEvidenceSHA256 = strings.Repeat("9", 64)
	second, err := NativeWorkerPoolSemanticFingerprint(current.NativeWorkerPool)
	if err != nil || first == second {
		t.Fatal("fingerprint lost full registry identity", err)
	}
}
