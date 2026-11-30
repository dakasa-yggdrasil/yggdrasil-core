package repository

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
)

func nativeRevisionEnableZeroIdle(t *testing.T, f *nativeRevisionTestFixture) {
	t.Helper()
	f.binding.StableContracts[0].ZeroIdle = true
	f.binding.StableContracts[0].MinReplicas = 0
	f.signed.Catalog.Revisions[0].Identity.PodContract.ZeroIdle = true
	f.signed.Catalog.Revisions[0].Identity.PodContract.MinReplicas = 0
	f.binding.StableContractsSHA256 = nativeMemberRevisionSHA(f.binding.StableContracts)
	f.signed.Catalog.StableContractsSHA256 = f.binding.StableContractsSHA256
	f.signed.Catalog.PreviousSnapshotSHA256 = f.binding.StableContractsSHA256
	var e error
	f.signed.Catalog.Revisions[0].RevisionSHA256, e = NativeWorkerMemberRevisionIdentitySHA(f.signed.Catalog.Revisions[0].Identity)
	if e != nil {
		t.Fatal(e)
	}
	nativeRevisionSign(t, f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
}

func TestNativeMemberApprovedZeroIdleRequiresSignedExplicitOptIn(t *testing.T) {
	legacy := nativeRevisionFixture(t)
	oldHash := legacy.signed.Catalog.Revisions[0].RevisionSHA256
	oldStableHash := legacy.binding.StableContractsSHA256
	if bytes.Contains(legacy.raw, []byte("zero_idle")) {
		t.Fatal("absent opt-in changed legacy signed bytes")
	}
	nativeRevisionVerify(t, legacy)
	for _, test := range []struct {
		name     string
		enabled  bool
		min, max int32
		valid    bool
	}{
		{"legacy", false, 1, 4, true}, {"legacy-zero", false, 0, 4, false},
		{"zero-idle", true, 0, 4, true}, {"zero-idle-min-one", true, 1, 4, false},
		{"zero-idle-negative", true, -1, 4, false}, {"zero-idle-no-capacity", true, 0, 0, false},
		{"zero-idle-max-five", true, 0, 5, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			pc := legacy.binding.StableContracts[0]
			pc.ZeroIdle, pc.MinReplicas, pc.MaxReplicas = test.enabled, test.min, test.max
			if nativeMemberRevisionContractValid(pc, false) != test.valid {
				t.Fatal("opt-in envelope differs")
			}
		})
	}
	nativeRevisionEnableZeroIdle(t, &legacy)
	current := nativeRevisionVerify(t, legacy)
	if current == nil || legacy.binding.StableContractsSHA256 == oldStableHash || legacy.signed.Catalog.Revisions[0].RevisionSHA256 == oldHash {
		t.Fatal("zero-idle declaration was not bound to stable and revision identities")
	}
	// Bind the structurally valid modified catalog as the initial expected head,
	// but deliberately retain its OLD signature. Only the signature may reject.
	legacy.signed.Catalog.Revisions[0].Identity.PodContract.MaxReplicas = 3
	legacy.binding.StableContracts[0].MaxReplicas = 3
	legacy.binding.StableContractsSHA256 = nativeMemberRevisionSHA(legacy.binding.StableContracts)
	legacy.signed.Catalog.StableContractsSHA256 = legacy.binding.StableContractsSHA256
	legacy.signed.Catalog.PreviousSnapshotSHA256 = legacy.binding.StableContractsSHA256
	var e error
	legacy.signed.Catalog.Revisions[0].RevisionSHA256, e = NativeWorkerMemberRevisionIdentitySHA(legacy.signed.Catalog.Revisions[0].Identity)
	if e != nil {
		t.Fatal(e)
	}
	legacy.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(legacy.signed.Catalog)
	legacy.raw, e = legacy.signed.MarshalPrivateJSON()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NativeWorkerMemberVerifyRevisionCatalog(legacy.raw, legacy.binding, legacy.signed.Catalog.RealmUID, legacy.signed.Catalog.PoolUID, legacy.now); e == nil {
		t.Fatal("changed opt-in contract accepted without a new signature")
	}
}

func TestNativeMemberZeroIdleFalsePreservesFullLegacyContractBytes(t *testing.T) {
	f := nativeRevisionFixture(t)
	pc := f.binding.StableContracts[0]
	// Independent pre-opt-in wire declaration, including its exact field order.
	legacy := struct {
		ID               string            `json:"id"`
		Namespace        string            `json:"namespace"`
		DeploymentName   string            `json:"deployment_name"`
		DeploymentUID    string            `json:"deployment_uid"`
		Selector         map[string]string `json:"selector"`
		ServiceAccount   string            `json:"service_account"`
		Container        string            `json:"container"`
		Image            string            `json:"image"`
		Command          string            `json:"command"`
		Environment      []corev1.EnvVar   `json:"environment"`
		MinReplicas      int32             `json:"min_replicas"`
		MaxReplicas      int32             `json:"max_replicas"`
		ProjectionDir    string            `json:"projection_dir"`
		ProjectionVolume string            `json:"projection_volume"`
		AdmissionSecret  string            `json:"admission_secret"`
		AdmissionKey     string            `json:"admission_key"`
	}{pc.ID, pc.Namespace, pc.DeploymentName, pc.DeploymentUID, pc.Selector, pc.ServiceAccount, pc.Container, pc.Image, pc.Command, pc.Environment, pc.MinReplicas, pc.MaxReplicas, pc.ProjectionDir, pc.ProjectionVolume, pc.AdmissionSecret, pc.AdmissionKey}
	raw, e := json.Marshal(pc)
	if e != nil {
		t.Fatal(e)
	}
	old, e := json.Marshal(legacy)
	if e != nil || !bytes.Equal(raw, old) {
		t.Fatal("full old wire changed when opt-in is absent", e)
	}
	// Removing the new optional field from the actual serialized legacy wire is
	// a no-op; it cannot change whole-file/stable/catalog hashes in v1 cohorts.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		t.Fatal("fixture")
	}
	if _, present := fields["zero_idle"]; present {
		t.Fatal("false optional field is present")
	}
	pc.ZeroIdle = false
	again, e := json.Marshal(pc)
	if e != nil || !bytes.Equal(raw, again) || nativeMemberRevisionSHA([]model.CapacityNativeWorkerMemberPodContract{pc}) != f.binding.StableContractsSHA256 {
		t.Fatal("legacy bytes or stable identity changed")
	}
}
