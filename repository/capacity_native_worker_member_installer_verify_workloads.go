package repository

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// Ordinary Kubernetes response fields remain extensible. Completeness is an
// actual list ResourceVersion with no continuation/remaining rows, not a flag.
func nativeMemberInstallerCompleteList(raw []byte, api, kind, namespace string) ([]*unstructured.Unstructured, error) {
	var list struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Metadata   metav1.ListMeta   `json:"metadata"`
		Items      []json.RawMessage `json:"items"`
	}
	if nativeMemberInstallerAPIJSON(raw, &list, false) != nil || list.APIVersion != api || list.Kind != kind+"List" || list.Metadata.ResourceVersion == "" || list.Metadata.Continue != "" || list.Metadata.RemainingItemCount != nil && *list.Metadata.RemainingItemCount != 0 || list.Items == nil {
		return nil, errNativeMember
	}
	return nativeMemberInstallerListObjects(list.Items, api, kind, namespace)
}

// A page is interpreted only under its concrete parent GVK. The continuation
// chain is checked separately; this never creates a replacement raw List.
func nativeMemberInstallerListPage(raw []byte, api, kind, namespace string) ([]*unstructured.Unstructured, metav1.ListMeta, error) {
	zero := metav1.ListMeta{}
	var list map[string]json.RawMessage
	var actualAPI, actualKind string
	var metadata map[string]any
	var values []json.RawMessage
	if nativeMemberInstallerAPIJSON(raw, &list, false) != nil || list == nil || json.Unmarshal(list["apiVersion"], &actualAPI) != nil || actualAPI != api || json.Unmarshal(list["kind"], &actualKind) != nil || actualKind != kind+"List" || nativeMemberInstallerAPIJSON(list["metadata"], &metadata, false) != nil || metadata == nil || json.Unmarshal(list["items"], &values) != nil || values == nil || len(values) > nativeMemberInstallerListPageLimit {
		return nil, zero, errNativeMember
	}
	rv, valid := metadata["resourceVersion"].(string)
	if !valid || rv == "" {
		return nil, zero, errNativeMember
	}
	meta := metav1.ListMeta{ResourceVersion: rv}
	if value, present := metadata["continue"]; present {
		meta.Continue, valid = value.(string)
		if !valid {
			return nil, zero, errNativeMember
		}
	}
	if value, present := metadata["remainingItemCount"]; present {
		n, valid := value.(json.Number)
		if !valid {
			return nil, zero, errNativeMember
		}
		count, e := n.Int64()
		if e != nil || count < 0 {
			return nil, zero, errNativeMember
		}
		meta.RemainingItemCount = &count
	}
	items, e := nativeMemberInstallerListObjects(values, api, kind, namespace)
	if e != nil {
		return nil, zero, e
	}
	return items, meta, nil
}

func nativeMemberInstallerListObjects(items []json.RawMessage, api, kind, namespace string) ([]*unstructured.Unstructured, error) {
	out := make([]*unstructured.Unstructured, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		var value map[string]any
		if nativeMemberInstallerAPIJSON(item, &value, false) != nil || value == nil {
			return nil, errNativeMember
		}
		converted, e := nativeMemberInstallerObjectNumbers(value)
		if e != nil {
			return nil, e
		}
		u := &unstructured.Unstructured{Object: converted.(map[string]any)}
		// Kubernetes list encoders may omit each item's TypeMeta. The validated
		// concrete parent List GVK supplies only missing in-memory values; an
		// explicit null, wrong type or foreign GVK is never normalized. Raw
		// original bytes and their signed manifest remain untouched.
		for key, expected := range map[string]string{"apiVersion": api, "kind": kind} {
			actual, present := u.Object[key]
			if present {
				if text, ok := actual.(string); !ok || text != expected {
					return nil, errNativeMember
				}
			} else {
				u.Object[key] = expected
			}
		}
		if u.GetAPIVersion() != api || u.GetKind() != kind || u.GetNamespace() != namespace || u.GetName() == "" || !nativeMemberRevisionUUID(string(u.GetUID())) || u.GetResourceVersion() == "" || seen[string(u.GetUID())] {
			return nil, errNativeMember
		}
		seen[string(u.GetUID())] = true
		out = append(out, u)
	}
	return out, nil
}

func nativeMemberInstallerOwner(meta metav1.Object, kind, name, uid string) bool {
	refs := meta.GetOwnerReferences()
	return len(refs) == 1 && refs[0].APIVersion == "apps/v1" && refs[0].Kind == kind && refs[0].Name == name && string(refs[0].UID) == uid && refs[0].Controller != nil && *refs[0].Controller
}

func nativeMemberInstallerController(u *unstructured.Unstructured) (model.CapacityNativeWorkerMemberController, error) {
	var zero model.CapacityNativeWorkerMemberController
	if u == nil || u.GetGeneration() < 1 || u.GetResourceVersion() == "" || !nativeMemberRevisionUUID(string(u.GetUID())) {
		return zero, errNativeMember
	}
	observed, found, e := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
	if e != nil || !found || observed < u.GetGeneration() {
		return zero, errNativeMember
	}
	return model.CapacityNativeWorkerMemberController{APIVersion: u.GetAPIVersion(), Kind: u.GetKind(), Namespace: u.GetNamespace(), Name: u.GetName(), UID: string(u.GetUID()), ResourceVersion: u.GetResourceVersion(), Generation: u.GetGeneration(), ObservedGeneration: observed}, nil
}

// Mirrors SDK V3 nativeMemberApprovedMatches: an old drain RS uses its own
// immutable contract, while the Deployment template/annotation use ACTIVE.
func nativeMemberInstallerApprovedMatches(c, active model.CapacityNativeWorkerRevisionApproval, p corev1.Pod, owners []*unstructured.Unstructured) bool {
	id, live := c.Identity, active.Identity
	pc := id.PodContract
	if len(owners) != 2 || owners[0] == nil || owners[1] == nil || owners[0].GetAPIVersion() != "apps/v1" || owners[0].GetKind() != "ReplicaSet" || owners[1].GetAPIVersion() != "apps/v1" || owners[1].GetKind() != "Deployment" || owners[0].GetName() != id.ReplicaSetName || string(owners[0].GetUID()) != id.ReplicaSetUID || owners[0].GetGeneration() != id.ReplicaSetGeneration || string(owners[1].GetUID()) != id.DeploymentUID || owners[1].GetName() != pc.DeploymentName || p.Namespace != pc.Namespace || !nativeMemberInstallerPodContract(pc, p) {
		return false
	}
	if owners[0].GetAnnotations()["deployment.kubernetes.io/revision"] != strconv.FormatInt(id.DeploymentRevision, 10) || owners[1].GetAnnotations()["deployment.kubernetes.io/revision"] != strconv.FormatInt(live.DeploymentRevision, 10) {
		return false
	}
	for i, o := range owners {
		want := pc
		if i == 1 {
			want = live.PodContract
		}
		selector, found, e := unstructured.NestedStringMap(o.Object, "spec", "selector", "matchLabels")
		if e != nil || !found {
			return false
		}
		expressions, _, e := unstructured.NestedSlice(o.Object, "spec", "selector", "matchExpressions")
		if e != nil || len(expressions) != 0 {
			return false
		}
		if i == 1 {
			replicas, found, e := unstructured.NestedInt64(o.Object, "spec", "replicas")
			if e != nil || !found || replicas < int64(want.MinReplicas) || replicas > int64(want.MaxReplicas) || !reflect.DeepEqual(selector, want.Selector) {
				return false
			}
		} else {
			for k, v := range want.Selector {
				if selector[k] != v {
					return false
				}
			}
		}
		template, found, e := unstructured.NestedMap(o.Object, "spec", "template")
		if e != nil || !found {
			return false
		}
		var pod corev1.Pod
		if runtime.DefaultUnstructuredConverter.FromUnstructured(template, &pod) != nil {
			return false
		}
		pod.Namespace = pc.Namespace
		if !nativeMemberInstallerPodContract(want, pod) {
			return false
		}
	}
	return true
}

func nativeMemberInstallerWorkloadNamespace(namespace string, deploymentRaw, replicaSetRaw, podRaw []byte, catalogs map[string]*NativeWorkerMemberVerifiedRevisionCatalog, c nativeMemberInstallerContracts, now time.Time) (map[string][]model.CapacityNativeWorkerMemberController, time.Time, error) {
	zero := func() (map[string][]model.CapacityNativeWorkerMemberController, time.Time, error) {
		return nil, time.Time{}, errNativeMember
	}
	deployments, e := nativeMemberInstallerCompleteList(deploymentRaw, "apps/v1", "Deployment", namespace)
	if e != nil {
		return zero()
	}
	replicaSets, e := nativeMemberInstallerCompleteList(replicaSetRaw, "apps/v1", "ReplicaSet", namespace)
	if e != nil {
		return zero()
	}
	pods, e := nativeMemberInstallerCompleteList(podRaw, "v1", "Pod", namespace)
	if e != nil {
		return zero()
	}
	return nativeMemberInstallerWorkloadNamespaceObjects(namespace, deployments, replicaSets, pods, catalogs, c, now)
}

func nativeMemberInstallerWorkloadNamespaceObjects(namespace string, deployments, replicaSets, pods []*unstructured.Unstructured, catalogs map[string]*NativeWorkerMemberVerifiedRevisionCatalog, c nativeMemberInstallerContracts, now time.Time) (map[string][]model.CapacityNativeWorkerMemberController, time.Time, error) {
	zero := func() (map[string][]model.CapacityNativeWorkerMemberController, time.Time, error) {
		return nil, time.Time{}, errNativeMember
	}
	byDP, byRS := map[string]*unstructured.Unstructured{}, map[string]*unstructured.Unstructured{}
	for _, dp := range deployments {
		byDP[string(dp.GetUID())] = dp
	}
	for _, rs := range replicaSets {
		byRS[string(rs.GetUID())] = rs
	}
	lineage := map[string][]model.CapacityNativeWorkerMemberController{}
	selected, activeByContract := map[string]model.CapacityNativeWorkerRevisionApproval{}, map[string]model.CapacityNativeWorkerRevisionApproval{}
	end := time.Time{}
	for _, contract := range c.workload.ApprovalBinding.StableContracts {
		if contract.Namespace != namespace {
			continue
		}
		verified := catalogs[contract.ID]
		if verified == nil || verified.bindingSHA != nativeMemberRevisionSHA(c.workload.ApprovalBinding) || verified.signed.Catalog.ContractID != contract.ID || now.Before(verified.signed.Catalog.NotBefore) || !now.Before(verified.signed.Catalog.NotAfter) {
			return zero()
		}
		signed := verified.signed.Catalog
		var active model.CapacityNativeWorkerRevisionApproval
		for _, a := range signed.Revisions {
			if a.State == "active" {
				if active.RevisionSHA256 != "" || now.Before(a.NotBefore) || !now.Before(a.NotAfter) {
					return zero()
				}
				active = a
			}
		}
		dp := byDP[contract.DeploymentUID]
		if active.RevisionSHA256 == "" || dp == nil || dp.GetName() != contract.DeploymentName || dp.GetDeletionTimestamp() != nil {
			return zero()
		}
		dpFact, e := nativeMemberInstallerController(dp)
		if e != nil {
			return zero()
		}
		activeByContract[contract.ID] = active
		for _, a := range signed.Revisions {
			rs := byRS[a.Identity.ReplicaSetUID]
			if rs == nil {
				if a.State == "active" {
					return zero()
				}
				continue
			}
			if !nativeMemberInstallerOwner(rs, "Deployment", contract.DeploymentName, contract.DeploymentUID) || selected[a.Identity.ReplicaSetUID].RevisionSHA256 != "" {
				return zero()
			}
			rsFact, e := nativeMemberInstallerController(rs)
			if e != nil {
				return zero()
			}
			template, found, e := unstructured.NestedMap(rs.Object, "spec", "template")
			var templatePod corev1.Pod
			if e != nil || !found || runtime.DefaultUnstructuredConverter.FromUnstructured(template, &templatePod) != nil {
				return zero()
			}
			templatePod.Namespace = namespace
			if !nativeMemberInstallerApprovedMatches(a, active, templatePod, []*unstructured.Unstructured{rs, dp}) {
				return zero()
			}
			selected[a.Identity.ReplicaSetUID] = a
			lineage[a.RevisionSHA256] = []model.CapacityNativeWorkerMemberController{rsFact, dpFact}
		}
		end = nativeMemberMinNonzero(end, signed.NotAfter, active.NotAfter)
	}
	for _, u := range pods {
		if !strings.HasPrefix(u.GetName(), "nw-") {
			continue
		}
		fixture := false
		for _, f := range c.canaries.Fixtures {
			fixture = fixture || f.Kind == "Pod" && f.Namespace == namespace && f.Name == u.GetName() && f.UID == string(u.GetUID())
		}
		if fixture {
			continue
		}
		refs := u.GetOwnerReferences()
		if len(refs) != 1 {
			return zero()
		}
		a := selected[string(refs[0].UID)]
		if a.RevisionSHA256 == "" || !nativeMemberInstallerOwner(u, "ReplicaSet", a.Identity.ReplicaSetName, a.Identity.ReplicaSetUID) || now.Before(a.NotBefore) || !now.Before(a.NotAfter) {
			return zero()
		}
		var p corev1.Pod
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p) != nil || !nativeMemberInstallerApprovedMatches(a, activeByContract[a.Identity.ContractID], p, []*unstructured.Unstructured{byRS[a.Identity.ReplicaSetUID], byDP[a.Identity.DeploymentUID]}) {
			return zero()
		}
		// No phase/deletion filter: terminal, deleting and DS/unknown Native
		// Pods cannot disappear from this same-cut workload qualification.
		end = nativeMemberMinNonzero(end, a.NotAfter)
	}
	if !end.After(now) {
		return zero()
	}
	return lineage, end, nil
}

func nativeMemberMinNonzero(values ...time.Time) time.Time {
	var out time.Time
	for _, v := range values {
		if !v.IsZero() && (out.IsZero() || v.Before(out)) {
			out = v
		}
	}
	return out
}
