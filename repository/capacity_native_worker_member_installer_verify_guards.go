package repository

import (
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Preserve the full scope digest within Kubernetes' 63-character label bound.
func nativeMemberInstallerGuardScopeLabel(scope string) string {
	if !nativeMemberCustodySHA(scope) {
		return ""
	}
	raw, e := hex.DecodeString(scope)
	if e != nil {
		return ""
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
}

func nativeMemberInstallerGuardPaths(c nativeMemberInstallerContracts, scope string) ([]string, error) {
	label := nativeMemberInstallerGuardScopeLabel(scope)
	if label == "" {
		return nil, errNativeMember
	}
	set := map[string]bool{}
	for _, pin := range c.guards.Items {
		path, e := nativeMemberInstallerObjectPath(pin.APIVersion, pin.Kind, pin.Namespace, pin.Name)
		if e != nil {
			return nil, e
		}
		set[strings.TrimSuffix(path, "/"+pin.Name)+"?labelSelector="+url.QueryEscape("dakasa.io/native-placement-guard="+label)] = true
	}
	paths := make([]string, 0, len(set))
	for path := range set {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths, nil
}

func nativeMemberInstallerGuardID(phase, path string) string {
	return "guards-" + phase + "/" + nativeMemberRawSHA([]byte(path))[:20]
}
func nativeMemberInstallerWorkloadID(phase, namespace, kind string) string {
	return "workload/" + nativeMemberRawSHA([]byte(namespace))[:20] + "/" + kind + "/" + phase
}

func nativeMemberInstallerGuardCollection(raw []byte, path string, c nativeMemberInstallerContracts, scope string) (map[string]model.CapacityNativeWorkerFenceObject, map[string]string, error) {
	pins := map[string]nativeMemberInstallerGuardPin{}
	var first nativeMemberInstallerGuardPin
	for _, pin := range c.guards.Items {
		p, e := nativeMemberInstallerObjectPath(pin.APIVersion, pin.Kind, pin.Namespace, pin.Name)
		if e != nil {
			return nil, nil, e
		}
		if strings.TrimSuffix(p, "/"+pin.Name)+"?labelSelector="+url.QueryEscape("dakasa.io/native-placement-guard="+nativeMemberInstallerGuardScopeLabel(scope)) == path {
			pins[pin.UID] = pin
			first = pin
		}
	}
	if len(pins) == 0 {
		return nil, nil, errNativeMember
	}
	items, e := nativeMemberInstallerCompleteList(raw, first.APIVersion, first.Kind, first.Namespace)
	if e != nil || len(items) != len(pins) {
		return nil, nil, errNativeMember
	}
	out := map[string]model.CapacityNativeWorkerFenceObject{}
	parameters := map[string]string{}
	for _, u := range items {
		pin, found := pins[string(u.GetUID())]
		if !found || u.GetLabels()["dakasa.io/native-placement-guard"] != nativeMemberInstallerGuardScopeLabel(scope) {
			return nil, nil, errNativeMember
		}
		body, e := json.Marshal(u.Object)
		if e != nil {
			return nil, nil, errNativeMember
		}
		fact, e := nativeMemberInstallerObjectFact(body, pin)
		if e != nil || out[pin.ID].UID != "" {
			return nil, nil, errNativeMember
		}
		out[pin.ID] = fact
		if pin.Kind == "ConfigMap" && pin.Name == "dakasa-native-placement-parameters" {
			var cm corev1.ConfigMap
			if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &cm) != nil || cm.Immutable == nil || !*cm.Immutable {
				return nil, nil, errNativeMember
			}
			for k, v := range cm.Data {
				parameters[k] = v
			}
		}
	}
	return out, parameters, nil
}

func nativeMemberInstallerOrderedObjects(actual map[string]model.CapacityNativeWorkerFenceObject, requested []model.CapacityNativeWorkerFenceObject) ([]model.CapacityNativeWorkerFenceObject, error) {
	if requested == nil || len(actual) != len(requested) {
		return nil, errNativeMember
	}
	byUID := map[string]model.CapacityNativeWorkerFenceObject{}
	for _, object := range actual {
		if byUID[object.UID].UID != "" {
			return nil, errNativeMember
		}
		byUID[object.UID] = object
	}
	out := make([]model.CapacityNativeWorkerFenceObject, 0, len(requested))
	for _, want := range requested {
		got, ok := byUID[want.UID]
		if !ok || !reflect.DeepEqual(got, want) {
			return nil, errNativeMember
		}
		out = append(out, got)
		delete(byUID, want.UID)
	}
	if len(byUID) != 0 {
		return nil, errNativeMember
	}
	return out, nil
}

func nativeMemberInstallerFixtureCurrent(raw []byte, want nativeMemberInstallerCanaryFixture) error {
	u, e := nativeMemberInstallerAPIObject(raw)
	if e != nil || u.GetAPIVersion() != want.APIVersion || u.GetKind() != want.Kind || u.GetName() != want.Name || u.GetNamespace() != want.Namespace || string(u.GetUID()) != want.UID || u.GetResourceVersion() == "" || u.GetDeletionTimestamp() != nil || len(u.GetOwnerReferences()) != 0 {
		return errNativeMember
	}
	if want.Kind == "Pod" {
		var p corev1.Pod
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &p) != nil || p.Spec.NodeName != "" || p.Status.Phase != corev1.PodPending || p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC {
			return errNativeMember
		}
	}
	return nil
}

func nativeMemberInstallerCanonicalAPI(raw []byte) ([]byte, error) {
	var value any
	if nativeMemberInstallerAPIJSON(raw, &value, false) != nil {
		return nil, errNativeMember
	}
	return json.Marshal(value)
}
