package repository

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func nativeMemberInstallerListFixture(t *testing.T, api, kind string, items ...any) []byte {
	t.Helper()
	values := []json.RawMessage{}
	for _, item := range items {
		raw, e := json.Marshal(item)
		if e != nil {
			t.Fatal(e)
		}
		values = append(values, raw)
	}
	raw, e := json.Marshal(struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Metadata   metav1.ListMeta   `json:"metadata"`
		Items      []json.RawMessage `json:"items"`
	}{api, kind + "List", metav1.ListMeta{ResourceVersion: "actual-fixture-list-rv"}, values})
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func TestNativeMemberInstallerCompleteListsUseParentGVKWithoutChangingRaw(t *testing.T) {
	for _, kind := range []string{"Node", "Pod", "ReplicaSet"} {
		t.Run(kind, func(t *testing.T) {
			api, ns := "v1", "infra"
			if kind == "Node" {
				ns = ""
			}
			if kind == "ReplicaSet" {
				api = "apps/v1"
			}
			item := map[string]any{"metadata": map[string]any{"name": "nw-fixture", "namespace": ns, "uid": uuid.NewString(), "resourceVersion": "opaque-rv"}}
			raw := nativeMemberInstallerListFixture(t, api, kind, item)
			before := bytes.Clone(raw)
			out, e := nativeMemberInstallerCompleteList(raw, api, kind, ns)
			if e != nil || len(out) != 1 || out[0].GetAPIVersion() != api || out[0].GetKind() != kind || !bytes.Equal(before, raw) {
				t.Fatal("actual omitted item TypeMeta was rejected or raw was modified", e)
			}
			for _, fault := range []string{"wrong-parent-api", "wrong-parent-kind", "item-api", "item-kind", "null-item-api", "number-item-kind", "continue", "remaining", "missing-rv", "duplicate-uid", "null-items", "null-item"} {
				t.Run(fault, func(t *testing.T) {
					var body map[string]any
					if json.Unmarshal(before, &body) != nil {
						t.Fatal("fixture")
					}
					items := body["items"].([]any)
					first := items[0].(map[string]any)
					meta := body["metadata"].(map[string]any)
					switch fault {
					case "wrong-parent-api":
						body["apiVersion"] = "foreign/v1"
					case "wrong-parent-kind":
						body["kind"] = "List"
					case "item-api":
						first["apiVersion"] = "foreign/v1"
					case "item-kind":
						first["kind"] = "Secret"
					case "null-item-api":
						first["apiVersion"] = nil
					case "number-item-kind":
						first["kind"] = 1
					case "continue":
						meta["continue"] = "cursor"
					case "remaining":
						meta["remainingItemCount"] = 1
					case "missing-rv":
						delete(meta, "resourceVersion")
					case "duplicate-uid":
						body["items"] = append(items, first)
					case "null-items":
						body["items"] = nil
					case "null-item":
						body["items"] = []any{nil}
					}
					bad, e := json.Marshal(body)
					if e != nil {
						t.Fatal(e)
					}
					if _, e = nativeMemberInstallerCompleteList(bad, api, kind, ns); e == nil {
						t.Fatal("foreign or incomplete List qualified")
					}
				})
			}
		})
	}
}

func nativeMemberInstallerWorkloadFixture(t *testing.T) (nativeRevisionTestFixture, nativeMemberInstallerContracts, appsv1.Deployment, appsv1.ReplicaSet, corev1.Pod) {
	t.Helper()
	f := nativeRevisionFixture(t)
	pc, pod := nativeMemberInstallerPodFixture(t)
	pc.DeploymentUID = f.binding.StableContracts[0].DeploymentUID
	f.signed.Catalog.Revisions[0].Identity.PodContract = pc
	f.signed.Catalog.Revisions[0].Identity.DeploymentUID = pc.DeploymentUID
	stable := pc
	stable.Image = ""
	stable.Environment = append([]corev1.EnvVar{}, pc.Environment...)
	for i := range stable.Environment {
		if stable.Environment[i].Name == "NATIVE_TERMINATION_IMAGE_DIGEST" {
			stable.Environment[i].Value = "__NATIVE_APPROVED_IMAGE_DIGEST__"
		}
	}
	f.binding.StableContracts = []model.CapacityNativeWorkerMemberPodContract{stable}
	f.binding.StableContractsSHA256 = nativeMemberRevisionSHA(f.binding.StableContracts)
	f.signed.Catalog.StableContractsSHA256 = f.binding.StableContractsSHA256
	f.signed.Catalog.PreviousSnapshotSHA256 = f.binding.StableContractsSHA256
	sha, e := NativeWorkerMemberRevisionIdentitySHA(f.signed.Catalog.Revisions[0].Identity)
	if e != nil {
		t.Fatal(e)
	}
	f.signed.Catalog.Revisions[0].RevisionSHA256 = sha
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
	a := f.signed.Catalog.Revisions[0]
	replicas := int32(1)
	controller := true
	template := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: pod.Labels}, Spec: *pod.Spec.DeepCopy()}
	dp := appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: pc.DeploymentName, Namespace: pc.Namespace, UID: types.UID(pc.DeploymentUID), ResourceVersion: "dp-rv", Generation: 1, Annotations: map[string]string{"deployment.kubernetes.io/revision": "1"}}, Spec: appsv1.DeploymentSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: pc.Selector}, Template: template}, Status: appsv1.DeploymentStatus{ObservedGeneration: 1, ReadyReplicas: 1}}
	rs := appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: a.Identity.ReplicaSetName, Namespace: pc.Namespace, UID: types.UID(a.Identity.ReplicaSetUID), ResourceVersion: "rs-rv", Generation: 1, Annotations: map[string]string{"deployment.kubernetes.io/revision": "1"}, OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: dp.Name, UID: dp.UID, Controller: &controller}}}, Spec: appsv1.ReplicaSetSpec{Replicas: &replicas, Selector: &metav1.LabelSelector{MatchLabels: pc.Selector}, Template: template}, Status: appsv1.ReplicaSetStatus{ObservedGeneration: 1}}
	pod.UID = types.UID(uuid.NewString())
	pod.ResourceVersion = "pod-rv"
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: &controller}}
	pod.Spec.NodeName = "nw-bound-target"
	pod.Status.Phase = corev1.PodRunning
	c := nativeMemberInstallerContracts{}
	c.workload.ApprovalBinding = f.binding
	c.canaries.Fixtures = []nativeMemberInstallerCanaryFixture{}
	return f, c, dp, rs, pod
}

func TestNativeMemberInstallerWorkloadRosterRetainsTerminalDeletingAndForeignPods(t *testing.T) {
	f, c, dp, rs, pod := nativeMemberInstallerWorkloadFixture(t)
	verified := nativeRevisionVerify(t, f)
	read := func(dp appsv1.Deployment, rs appsv1.ReplicaSet, pods ...corev1.Pod) (map[string][]model.CapacityNativeWorkerMemberController, time.Time, error) {
		items := make([]any, len(pods))
		for i := range pods {
			items[i] = pods[i]
		}
		return nativeMemberInstallerWorkloadNamespace(dp.Namespace, nativeMemberInstallerListFixture(t, "apps/v1", "Deployment", dp), nativeMemberInstallerListFixture(t, "apps/v1", "ReplicaSet", rs), nativeMemberInstallerListFixture(t, "v1", "Pod", items...), map[string]*NativeWorkerMemberVerifiedRevisionCatalog{f.binding.StableContracts[0].ID: verified}, c, f.now)
	}
	terminal := pod.DeepCopy()
	terminal.Name += "-terminal"
	terminal.UID = types.UID(uuid.NewString())
	terminal.Status.Phase = corev1.PodSucceeded
	deleting := pod.DeepCopy()
	deleting.Name += "-deleting"
	deleting.UID = types.UID(uuid.NewString())
	when := metav1.NewTime(f.now.Add(-time.Second))
	deleting.DeletionTimestamp = &when
	lineage, end, e := read(dp, rs, pod, *terminal, *deleting)
	if e != nil || len(lineage) != 1 || !end.Equal(verified.signed.Catalog.NotAfter) {
		t.Fatal("complete current roster rejected terminal/deleting facts", e)
	}
	for _, fault := range []string{"terminal-foreign-image", "deleting-daemonset", "orphan", "wrong-rs-uid", "stale-deployment-generation", "wrong-active-revision", "wrong-rs-template", "extra-selector-expression"} {
		t.Run(fault, func(t *testing.T) {
			d, r, p := dp.DeepCopy(), rs.DeepCopy(), terminal.DeepCopy()
			switch fault {
			case "terminal-foreign-image":
				p.Spec.Containers[0].Image = "registry.invalid/foreign@sha256:" + strings.Repeat("b", 64)
			case "deleting-daemonset":
				p.OwnerReferences[0].Kind = "DaemonSet"
				p.DeletionTimestamp = &when
			case "orphan":
				p.OwnerReferences = nil
			case "wrong-rs-uid":
				p.OwnerReferences[0].UID = types.UID(uuid.NewString())
			case "stale-deployment-generation":
				d.Generation++
			case "wrong-active-revision":
				d.Annotations["deployment.kubernetes.io/revision"] = "2"
			case "wrong-rs-template":
				r.Spec.Template.Spec.Containers[0].Env = nil
			case "extra-selector-expression":
				r.Spec.Selector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "foreign", Operator: metav1.LabelSelectorOpExists}}
			}
			if _, _, e := read(*d, *r, pod, *p); e == nil {
				t.Fatal("ineligible terminal/deleting/foreign workload disappeared from the same cut")
			}
		})
	}
	if !reflect.DeepEqual(c.workload.ApprovalBinding, f.binding) {
		t.Fatal("matcher changed protected approval binding")
	}
}
