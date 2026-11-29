package capacity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func TestNativeWorkerDestroyOriginIsExactDestroyOnlyAndLegacyCompatible(t *testing.T) {
	legacy := `{"binding_name":"native-writer","permit_id":"00000000-0000-4000-8000-000000000001"}`
	modern := strings.TrimSuffix(legacy, "}") + `,"permit_origin":"admitted_retirement_v1"}`
	for _, raw := range []string{legacy, modern} {
		v, e := DecodeNativeWorkerDestroySelectors("destroy_native_worker", []byte(raw))
		if e != nil {
			t.Fatal("exact input rejected", e)
		}
		encoded, e := json.Marshal(v)
		if e != nil || string(encoded) != raw {
			t.Fatal("canonical/legacy bytes changed")
		}
		if _, e = DecodeNativeWorkerDestroySelectors("ensure_native_worker", []byte(raw)); e == nil {
			t.Fatal("ensure accepted destroy selectors")
		}
	}
	for _, raw := range []string{
		strings.Replace(modern, `"admitted_retirement_v1"`, `null`, 1),
		strings.Replace(modern, `"admitted_retirement_v1"`, `""`, 1),
		strings.Replace(modern, `"admitted_retirement_v1"`, `"pre_admission_abort"`, 1),
		strings.Replace(modern, `"permit_origin"`, `"Permit_Origin"`, 1),
		strings.TrimSuffix(modern, "}") + `,"permit_origin":"admitted_retirement_v1"}`,
		strings.TrimSuffix(modern, "}") + `,"resource_id":"caller-target"}`,
		strings.Replace(modern, `"permit_id"`, `"missing_id"`, 1),
		strings.Replace(modern, `"native-writer"`, `null`, 1),
		strings.Replace(modern, `00000000-0000-4000-8000-000000000001`, `00000000-0000-0000-0000-000000000000`, 1),
		modern + `{}`, strings.Repeat(" ", model.CapacityNativeWorkerMemberMaxSelectorBytes) + modern,
	} {
		if _, e := DecodeNativeWorkerDestroySelectors("destroy_native_worker", []byte(raw)); e == nil {
			t.Fatal("foreign/ambiguous origin accepted")
		}
	}
}

func nativeWorkloadRosterFixture() model.CapacityNativeWorkerWorkloadRoster {
	return model.CapacityNativeWorkerWorkloadRoster{Schema: model.CapacityNativeWorkerWorkloadRosterSchema, Namespace: "workloads", ContractID: "console", DeploymentUID: "00000000-0000-4000-8000-000000000001", ActiveRevisionSHA256: strings.Repeat("a", 64), Pods: []model.CapacityNativeWorkerWorkloadRosterPod{
		{Namespace: "workloads", Name: "nw-console-b", UID: "00000000-0000-4000-8000-000000000003", ResourceVersion: "rv/3", NodeName: "nw-other", Phase: "Succeeded", Deleting: true, ReplicaSetUID: "00000000-0000-4000-8000-000000000004", ContractID: "console", RevisionSHA256: strings.Repeat("b", 64)},
		{Namespace: "workloads", Name: "nw-console-a", UID: "00000000-0000-4000-8000-000000000002", ResourceVersion: "rv/2", NodeName: "", Phase: "Pending", Deleting: false, ReplicaSetUID: "00000000-0000-4000-8000-000000000004", ContractID: "console", RevisionSHA256: strings.Repeat("a", 64)},
	}}
}

func TestNativeWorkloadRosterHashesWholeMinimalCutWithoutMutatingOrFiltering(t *testing.T) {
	v := nativeWorkloadRosterFixture()
	before := append([]model.CapacityNativeWorkerWorkloadRosterPod{}, v.Pods...)
	actual, e := NativeWorkerWorkloadRosterSHA(v)
	// Independent literal serialization fixes ordering/field names/empty pending
	// NodeName and terminal+deleting inclusion, rather than hashing our DTO twice.
	literal := `{"schema":"native_worker_workload_roster_v1","namespace":"workloads","contract_id":"console","deployment_uid":"00000000-0000-4000-8000-000000000001","active_revision_sha256":"` + strings.Repeat("a", 64) + `","pods":[{"namespace":"workloads","name":"nw-console-a","uid":"00000000-0000-4000-8000-000000000002","resource_version":"rv/2","node_name":"","phase":"Pending","deleting":false,"replica_set_uid":"00000000-0000-4000-8000-000000000004","contract_id":"console","revision_sha256":"` + strings.Repeat("a", 64) + `"},{"namespace":"workloads","name":"nw-console-b","uid":"00000000-0000-4000-8000-000000000003","resource_version":"rv/3","node_name":"nw-other","phase":"Succeeded","deleting":true,"replica_set_uid":"00000000-0000-4000-8000-000000000004","contract_id":"console","revision_sha256":"` + strings.Repeat("b", 64) + `"}]}`
	expected := sha256.Sum256([]byte(literal))
	if e != nil || actual != hex.EncodeToString(expected[:]) || !reflect.DeepEqual(before, v.Pods) {
		t.Fatal("whole canonical cut differs or input mutated", e)
	}
	v.Pods[0], v.Pods[1] = v.Pods[1], v.Pods[0]
	if other, e := NativeWorkerWorkloadRosterSHA(v); e != nil || other != actual {
		t.Fatal("API list order changed identity")
	}
	for _, fault := range []string{"omitted-pending", "omitted-terminal", "rv", "node", "deleting", "phase", "revision"} {
		t.Run(fault, func(t *testing.T) {
			v := nativeWorkloadRosterFixture()
			switch fault {
			case "omitted-pending":
				v.Pods = v.Pods[:1]
			case "omitted-terminal":
				v.Pods = v.Pods[1:]
			case "rv":
				v.Pods[0].ResourceVersion = "rv/new"
			case "node":
				v.Pods[0].NodeName = "nw-different"
			case "deleting":
				v.Pods[0].Deleting = false
			case "phase":
				v.Pods[0].Phase = "Failed"
			case "revision":
				v.Pods[0].RevisionSHA256 = strings.Repeat("c", 64)
			}
			if other, e := NativeWorkerWorkloadRosterSHA(v); e != nil || other == actual {
				t.Fatal("changed fact omitted from identity", e)
			}
		})
	}
	for _, fault := range []string{"null-pods", "duplicate-name", "duplicate-uid", "foreign-contract", "foreign-namespace", "unknown-rs", "zero-revision", "unsupported-phase"} {
		t.Run(fault, func(t *testing.T) {
			v := nativeWorkloadRosterFixture()
			switch fault {
			case "null-pods":
				v.Pods = nil
			case "duplicate-name":
				v.Pods[0].Name = v.Pods[1].Name
			case "duplicate-uid":
				v.Pods[0].UID = v.Pods[1].UID
			case "foreign-contract":
				v.Pods[0].ContractID = "other"
			case "foreign-namespace":
				v.Pods[0].Namespace = "other"
			case "unknown-rs":
				v.Pods[0].ReplicaSetUID = ""
			case "zero-revision":
				v.Pods[0].RevisionSHA256 = strings.Repeat("0", 64)
			case "unsupported-phase":
				v.Pods[0].Phase = "invented-phase"
			}
			if _, e := NativeWorkerWorkloadRosterSHA(v); e == nil {
				t.Fatal("ambiguous roster accepted")
			}
		})
	}
	zero := nativeWorkloadRosterFixture()
	zero.Pods = []model.CapacityNativeWorkerWorkloadRosterPod{}
	if _, e := NativeWorkerWorkloadRosterSHA(zero); e != nil {
		t.Fatal("independently complete empty roster rejected", e)
	}
	missingStatus := nativeWorkloadRosterFixture()
	missingStatus.Pods[0].Phase = ""
	if hash, e := NativeWorkerWorkloadRosterSHA(missingStatus); e != nil || hash == actual {
		t.Fatal("absent actual phase was discarded or relabeled", e)
	}
}

func TestNativeWorkloadDownProofPreservesOriginalClockAndRejectsRebound(t *testing.T) {
	r := nativeWorkloadRosterFixture()
	hash, e := NativeWorkerWorkloadRosterSHA(r)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	p := model.CapacityNativeWorkerWorkloadDownProof{Schema: model.CapacityNativeWorkerWorkloadDownProofSchema, Namespace: r.Namespace, ContractID: r.ContractID, DeploymentName: "nw-console", DeploymentUID: r.DeploymentUID, ResourceVersion: "dp-rv", Generation: 3, ObservedGeneration: 3, DesiredReplicas: 0, ActiveRevisionSHA256: r.ActiveRevisionSHA256, RosterSHA256: hash, ObservedAt: now.Add(-time.Second)}
	before, _ := json.Marshal(p)
	if !NativeWorkerWorkloadDownProofValid(p, r, now, now.Add(20*time.Second)) {
		t.Fatal("bounded original proof rejected")
	}
	for _, fault := range []string{"rebound", "stale-generation", "future-observation", "expired", "extended", "foreign-roster"} {
		t.Run(fault, func(t *testing.T) {
			v := p
			end := now.Add(20 * time.Second)
			roster := r
			switch fault {
			case "rebound":
				v.DesiredReplicas = 1
			case "stale-generation":
				v.ObservedGeneration = 2
			case "future-observation":
				v.ObservedAt = now.Add(time.Second)
			case "expired":
				end = now
			case "extended":
				end = now.Add(30 * time.Second)
			case "foreign-roster":
				roster.Pods = append([]model.CapacityNativeWorkerWorkloadRosterPod{}, r.Pods[1:]...)
			}
			if NativeWorkerWorkloadDownProofValid(v, roster, now, end) {
				t.Fatal("stale/rebound proof accepted")
			}
		})
	}
	after, _ := json.Marshal(p)
	if !bytes.Equal(before, after) {
		t.Fatal("validation renewed original proof")
	}
}

func TestNativeAdmittedRetirementKeepsClaimedTargetAcrossOwnCordonAndHoldsRebound(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	p, a, ledger := plannerMarketFixture(now, 3)
	a, ledger = advancePlannerMarket(p, a, ledger, now, 0)
	first, e := AssessWithMarketLedger(p, a, model.CapacityClockState{}, ledger, now)
	if e != nil {
		t.Fatal(e)
	}
	at := now.Add(2 * time.Second)
	a, ledger = advancePlannerMarket(p, a, ledger, at, 0)
	decision, e := AssessWithMarketLedger(p, a, first.Clock, ledger, at)
	if e != nil || !IsNativeWorkerRetirementOnly(p, a, decision) {
		t.Fatal("actual planner retirement prerequisite", e)
	}
	original := model.CapacityIntent{Phase: "draining", Assessment: a, Decision: decision}
	originalRaw, e := json.Marshal(original)
	if e != nil {
		t.Fatal(e)
	}
	var current model.CapacityAssessment
	raw, e := json.Marshal(a)
	if e != nil || json.Unmarshal(raw, &current) != nil {
		t.Fatal("owned current fixture", e)
	}
	at = at.Add(time.Second)
	current, ledger = advancePlannerMarket(p, current, ledger, at, 0)
	current.NativeWorkerPool.Nodes[0].SchedulingAdmitted = false
	current.Snapshot, e = NativeWorkerPoolSnapshot(p, current.NativeWorkerPool, at)
	if e != nil || current.Snapshot.Units != decision.Units {
		t.Fatal("actual derived remaining useful capacity prerequisite", e)
	}
	if !NativeWorkerAdmittedRetirementDemandValid(p, original, current, at) {
		t.Fatal("owned cordon reset original demand hold or invented replacement requirement")
	}
	unchanged, _ := json.Marshal(original)
	if !bytes.Equal(originalRaw, unchanged) {
		t.Fatal("continuation changed original claim/clock/target")
	}
	for _, fault := range []string{"rebound", "signal-missing", "source", "short-window", "stale-demand", "stale-pool", "lost-capacity", "fake-units", "epoch", "not-original-drain"} {
		t.Run(fault, func(t *testing.T) {
			raw, _ := json.Marshal(current)
			var bad model.CapacityAssessment
			if json.Unmarshal(raw, &bad) != nil {
				t.Fatal("fixture")
			}
			claim := original
			switch fault {
			case "rebound":
				value := p.Signals[0].UpAbove
				bad.Evidence[0].Value = &value
				bad.Evidence[0].RangeMax = &value
			case "signal-missing":
				bad.Evidence = nil
			case "source":
				bad.Evidence[0].SourceIdentity = "unowned"
			case "short-window":
				bad.Evidence[0].WindowStart = at
			case "stale-demand":
				bad.Evidence[0].SourceSampledAt = at.Add(-time.Hour)
			case "stale-pool":
				bad.NativeWorkerPool.ObservedAt = at.Add(-time.Hour)
			case "lost-capacity":
				bad.NativeWorkerPool.Nodes[1].SchedulingAdmitted = false
				bad.Snapshot, _ = NativeWorkerPoolSnapshot(p, bad.NativeWorkerPool, at)
			case "fake-units":
				bad.Snapshot.Units++
			case "epoch":
				bad.NativeWorkerPool.OwnerEpoch++
			case "not-original-drain":
				claim.Decision.Action = "expand"
			}
			if NativeWorkerAdmittedRetirementDemandValid(p, claim, bad, at) {
				t.Fatal("rebound/unknown/stale capacity authorized retirement continuation")
			}
		})
	}
}
