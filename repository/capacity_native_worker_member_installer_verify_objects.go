package repository

import (
	"bytes"
	"encoding/json"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"strings"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Mirrors the frozen kube_member_fence_main377_v1 safe projection. Original
// objects, UID/RV identity, semantic scope and before/after equality are
// independently joined by the custody verifier; this function alone is not proof.
func nativeMemberInstallerPinnedImage(image string) bool {
	parts := strings.Split(image, "@sha256:")
	return len(parts) == 2 && parts[0] != "" && nativeMemberCustodySHA(parts[1])
}

func nativeMemberInstallerObjectProjection(o *unstructured.Unstructured) (any, error) {
	if o == nil {
		return nil, errNativeMember
	}
	switch o.GetAPIVersion() + "/" + o.GetKind() {
	case "scheduling.k8s.io/v1/PriorityClass":
		value, found, e := unstructured.NestedInt64(o.Object, "value")
		if e != nil || !found || value != 0 || o.GetName() != "dakasa-native-placement-workloads" || o.GetNamespace() != "" {
			return nil, errNativeMember
		}
		// The official v1 type uses omitempty for the false bool. Its absence
		// means false, while a non-bool is refused; do not hash a fake field.
		global, _, e := unstructured.NestedBool(o.Object, "globalDefault")
		if e != nil || global {
			return nil, errNativeMember
		}
		policy, found, e := unstructured.NestedString(o.Object, "preemptionPolicy")
		if e != nil || !found || policy != "Never" {
			return nil, errNativeMember
		}
		return map[string]any{"value": value, "globalDefault": global, "preemptionPolicy": policy}, nil
	case "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy", "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicyBinding":
		v, found, e := unstructured.NestedMap(o.Object, "spec")
		if e != nil || !found {
			return nil, errNativeMember
		}
		return v, nil
	case "v1/ConfigMap":
		immutable, found, e := unstructured.NestedBool(o.Object, "immutable")
		if e != nil || !found || !immutable {
			return nil, errNativeMember
		}
		data, found, e := unstructured.NestedStringMap(o.Object, "data")
		if e != nil || !found || len(data) == 0 || len(data) > 32 {
			return nil, errNativeMember
		}
		for k, v := range data {
			if len(k) > 128 || len(v) > 4096 || strings.ContainsAny(v, "\x00\r\n") || strings.Contains(strings.ToLower(k), "secret") || strings.Contains(strings.ToLower(k), "token") {
				return nil, errNativeMember
			}
		}
		return data, nil
	case "rbac.authorization.k8s.io/v1/Role", "rbac.authorization.k8s.io/v1/ClusterRole":
		v, found, e := unstructured.NestedSlice(o.Object, "rules")
		if e != nil || !found {
			return nil, errNativeMember
		}
		return v, nil
	case "rbac.authorization.k8s.io/v1/RoleBinding", "rbac.authorization.k8s.io/v1/ClusterRoleBinding":
		r, found, e := unstructured.NestedMap(o.Object, "roleRef")
		if e != nil || !found {
			return nil, errNativeMember
		}
		s, found, e := unstructured.NestedSlice(o.Object, "subjects")
		if e != nil || !found {
			return nil, errNativeMember
		}
		return map[string]any{"roleRef": r, "subjects": s}, nil
	case "apps/v1/Deployment":
		replicas, found, e := unstructured.NestedInt64(o.Object, "spec", "replicas")
		if e != nil || !found {
			return nil, errNativeMember
		}
		sa, found, e := unstructured.NestedString(o.Object, "spec", "template", "spec", "serviceAccountName")
		if e != nil || !found {
			return nil, errNativeMember
		}
		selector, found, e := unstructured.NestedMap(o.Object, "spec", "selector")
		if e != nil || !found {
			return nil, errNativeMember
		}
		containers, found, e := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
		if e != nil || !found || len(containers) == 0 {
			return nil, errNativeMember
		}
		safe := []any{}
		for _, raw := range containers {
			c, ok := raw.(map[string]any)
			if !ok {
				return nil, errNativeMember
			}
			name, nok := c["name"].(string)
			image, iok := c["image"].(string)
			if !nok || !iok || !nativeMemberInstallerPinnedImage(image) {
				return nil, errNativeMember
			}
			command, args := []any{}, []any{}
			if v, ok := c["command"]; ok {
				command, ok = v.([]any)
				if !ok {
					return nil, errNativeMember
				}
			}
			if v, ok := c["args"]; ok {
				args, ok = v.([]any)
				if !ok {
					return nil, errNativeMember
				}
			}
			for _, v := range append(append([]any{}, command...), args...) {
				s, ok := v.(string)
				if !ok || strings.ContainsAny(s, "\x00\r\n") || strings.Contains(strings.ToLower(s), "token") || strings.Contains(strings.ToLower(s), "password") || strings.Contains(strings.ToLower(s), "secret") {
					return nil, errNativeMember
				}
			}
			safe = append(safe, map[string]any{"name": name, "image": image, "command": command, "args": args})
		}
		return map[string]any{"replicas": replicas, "serviceAccountName": sa, "containers": safe, "selector": selector}, nil
	}
	return nil, errNativeMember
}

// Re-decode with UseNumber before canonical encoding: integer identity remains
// exact even when the provider JSON contains numbers larger than float64.
func nativeMemberInstallerPublicJSON(v any) ([]byte, error) {
	raw, e := json.Marshal(v)
	if e != nil {
		return nil, errNativeMember
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var canonical any
	if d.Decode(&canonical) != nil {
		return nil, errNativeMember
	}
	return json.Marshal(canonical)
}

// Convert integer JSON numbers without the float64 precision loss that would
// change a provider's generation/content digest. Opaque UID/RV remain strings.
func nativeMemberInstallerObjectNumbers(v any) (any, error) {
	switch n := v.(type) {
	case json.Number:
		i, e := n.Int64()
		if e != nil {
			return nil, errNativeMember
		}
		return i, nil
	case map[string]any:
		for k, value := range n {
			converted, e := nativeMemberInstallerObjectNumbers(value)
			if e != nil {
				return nil, e
			}
			n[k] = converted
		}
		return n, nil
	case []any:
		for i, value := range n {
			converted, e := nativeMemberInstallerObjectNumbers(value)
			if e != nil {
				return nil, e
			}
			n[i] = converted
		}
		return n, nil
	}
	return v, nil
}

func nativeMemberInstallerObjectFact(raw []byte, pin nativeMemberInstallerGuardPin) (model.CapacityNativeWorkerFenceObject, error) {
	var zero model.CapacityNativeWorkerFenceObject
	var value map[string]any
	if nativeMemberInstallerAPIJSON(raw, &value, false) != nil || value == nil {
		return zero, errNativeMember
	}
	if _, e := nativeMemberInstallerObjectNumbers(value); e != nil {
		return zero, e
	}
	o := &unstructured.Unstructured{Object: value}
	if o.GetAPIVersion() != pin.APIVersion || o.GetKind() != pin.Kind || o.GetNamespace() != pin.Namespace || o.GetName() != pin.Name || string(o.GetUID()) != pin.UID || !nativeMemberRevisionUUID(pin.UID) || o.GetResourceVersion() == "" || o.GetGeneration() < 0 {
		return zero, errNativeMember
	}
	projection, e := nativeMemberInstallerObjectProjection(o)
	if e != nil {
		return zero, e
	}
	encoded, e := nativeMemberInstallerPublicJSON(projection)
	if e != nil || nativeMemberRawSHA(encoded) != pin.PublicContentSHA256 {
		return zero, errNativeMember
	}
	return model.CapacityNativeWorkerFenceObject{APIVersion: pin.APIVersion, Kind: pin.Kind, Namespace: pin.Namespace, Name: pin.Name, UID: pin.UID, ResourceVersion: o.GetResourceVersion(), Generation: o.GetGeneration(), PublicContentSHA256: pin.PublicContentSHA256}, nil
}
