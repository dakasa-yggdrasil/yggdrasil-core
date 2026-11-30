package repository

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestNativeProfileTransitionCASObservationJoinsExactRawLeaseAnnotation(t *testing.T) {
	c := model.CapacityNativeWorkerProfileTransitionContext{Registry: model.CapacityNativePoolRegistryRef{Kind: "Lease", Namespace: "native", Name: "pool", UID: "10000000-0000-4000-8000-000000000001"}, RegistryResourceVersion: "before", RealmUID: "10000000-0000-4000-8000-000000000002", PoolUID: "10000000-0000-4000-8000-000000000003", Owner: "owner", Epoch: 1, FromProfile: "aws", ToProfile: "hcloud"}
	// These original string bytes are intentionally not typed canonical JSON.
	// Hashing an object, quoted string or []byte JSON would bind other bytes.
	annotation := `{ "owner":"owner", "schema":"native_worker_pool_registry_v1", "realm_uid":"10000000-0000-4000-8000-000000000002", "pool_uid":"10000000-0000-4000-8000-000000000003", "epoch":1, "current_profile":"hcloud", "registrations":[] }`
	sum := sha256.Sum256([]byte(annotation))
	pool := model.CapacityNativeWorkerPoolObservation{CurrentProfile: "hcloud", Nodes: []model.CapacityNativeWorkerNode{}, ProfileInventory: &model.CapacityNativeWorkerProfileInventory{RegistryAnnotationSHA256: hex.EncodeToString(sum[:])}}
	holder, epoch := c.Owner, int32(c.Epoch)
	lease := coordinationv1.Lease{TypeMeta: metav1.TypeMeta{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"}, ObjectMeta: metav1.ObjectMeta{Namespace: c.Registry.Namespace, Name: c.Registry.Name, UID: types.UID(c.Registry.UID), ResourceVersion: "after", Annotations: map[string]string{nativeProfileRegistryAnnotation: annotation}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseTransitions: &epoch}}
	body, err := json.Marshal(lease)
	if err != nil {
		t.Fatal(err)
	}
	original := model.CapacityNativeWorkerProfileTransitionReceive{HTTPStatus: 200, OriginalReturn: body, CaptureComplete: true, TransportCompleted: true}
	if !nativeProfilePatchedLease(c, original, pool) {
		t.Fatal("actual Kubernetes wire/raw annotation join rejected")
	}
	var typed nativeProfileRegistry
	if err = json.Unmarshal([]byte(annotation), &typed); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(typed)
	if err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256(canonical)
	if sum == other {
		t.Fatal("fixture did not distinguish exact raw annotation")
	}
	badPool := pool
	copyInventory := *pool.ProfileInventory
	copyInventory.RegistryAnnotationSHA256 = hex.EncodeToString(other[:])
	badPool.ProfileInventory = &copyInventory
	if nativeProfilePatchedLease(c, original, badPool) {
		t.Fatal("normalized annotation hash replaced original string bytes")
	}
	for _, change := range []func(*coordinationv1.Lease){
		func(v *coordinationv1.Lease) { v.UID = types.UID("10000000-0000-4000-8000-000000000004") },
		func(v *coordinationv1.Lease) { v.ResourceVersion = c.RegistryResourceVersion },
		func(v *coordinationv1.Lease) { v.Namespace = "another" },
	} {
		bad := lease.DeepCopy()
		change(bad)
		badBody, e := json.Marshal(bad)
		if e != nil {
			t.Fatal(e)
		}
		wrong := original
		wrong.OriginalReturn = badBody
		if nativeProfilePatchedLease(c, wrong, pool) {
			t.Fatal("foreign/no-change Lease became CAS observation")
		}
	}
	partial := original
	partial.CaptureComplete = false
	if nativeProfilePatchedLease(c, partial, pool) {
		t.Fatal("partial ACK became independently observed CAS")
	}
	oldProfile := pool
	oldProfile.CurrentProfile = c.FromProfile
	if nativeProfilePatchedLease(c, original, oldProfile) {
		t.Fatal("ACK replaced the independent current profile")
	}
}

func TestNativeProfileTransitionNoEffectRequiresNativeAtomicRefusal(t *testing.T) {
	status := metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: "Failure", Reason: metav1.StatusReasonForbidden, Code: 403}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	v := model.CapacityNativeWorkerProfileTransitionReceive{HTTPStatus: 403, OriginalReturn: body, CaptureComplete: true, TransportCompleted: true}
	if !nativeProfileNativeRefusal(v) {
		t.Fatal("complete native admission refusal not recognized")
	}
	for _, change := range []func(*model.CapacityNativeWorkerProfileTransitionReceive){
		func(r *model.CapacityNativeWorkerProfileTransitionReceive) { r.HTTPStatus = 500 },
		func(r *model.CapacityNativeWorkerProfileTransitionReceive) { r.CaptureComplete = false },
		func(r *model.CapacityNativeWorkerProfileTransitionReceive) { r.ErrorClass = "transport" },
		func(r *model.CapacityNativeWorkerProfileTransitionReceive) {
			r.OriginalReturn = []byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":409}`)
		},
	} {
		bad := v
		change(&bad)
		if nativeProfileNativeRefusal(bad) {
			t.Fatal("uncertainty became no-effect custody")
		}
	}
}
