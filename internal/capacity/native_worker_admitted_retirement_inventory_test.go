package capacity

import (
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func TestNativeAdmittedRetirementInventorySeparatesDeletedNodeFromRetainedAdmission(t *testing.T) {
	f, in, now := nativeAbortInventoryFixture(t)
	f.registered(true)
	f.a.NodeUID = f.o.Candidates[0].NodeUID
	f.a.State = "draining"
	in.Phase = f.o
	in.Phase.Candidates = []model.CapacityNativeWorkerPhaseCandidate{}
	in.Phase.CandidateAbsenceProven = true
	base := model.CapacityNativeWorkerAbortObservation{ProviderOutcome: "not_found", ProviderEvidenceSHA256: marketTestSHA("4")}
	if _, e := NativeWorkerApplyAbortInventory(f.p, f.a, in, base, now); e == nil {
		t.Fatal("legacy pre-admission read erased retained admission")
	}
	o, e := NativeWorkerApplyAdmittedRetirementInventory(f.p, f.a, in, base, now)
	if e != nil || o.NodeState != "none_confirmed" || o.RegistryEntryAbsent || o.NodeUID != "" {
		t.Fatal("real Node absence incorrectly erased admitted registry row", e)
	}
	if NativeWorkerAbortSettled(o) {
		t.Fatal("Node absence alone settled provider/registry/network/billing")
	}
	if in.Phase.Registrations[0].Admission.State != "admitted" {
		t.Fatal("read rewrote retained admission")
	}
	f.a.State = "registered"
	if _, e = NativeWorkerApplyAdmittedRetirementInventory(f.p, f.a, in, base, now); e == nil {
		t.Fatal("never-admitted lifetime borrowed admitted read class")
	}
	f.a.State = "admitted"
	if _, e = NativeWorkerApplyAdmittedRetirementInventory(f.p, f.a, in, base, now); e == nil {
		t.Fatal("unstarted drain reclassified missing admitted Node")
	}
}
