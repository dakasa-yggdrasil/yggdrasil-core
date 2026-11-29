package repository

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const nativeMemberInstallerCanaryMarker = "dakasa.io/native-placement-api-canary"

// A recipe fixes its route, operation and response class in Source. The
// descriptor only joins its protected fixture/principal/policy references.
type nativeMemberInstallerRecipeSpecification struct {
	FixtureClass string
	PolicySuffix string
	Operation    string
	HTTPStatus   int
}

type nativeMemberInstallerCanaryRequest struct {
	Method, Target string
	Body           []byte
}

func (nativeMemberInstallerCanaryRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native admission canary request]")
}
func (nativeMemberInstallerCanaryRequest) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

func nativeMemberInstallerCanaryRecipeSpecification(id string) (nativeMemberInstallerRecipeSpecification, error) {
	v, ok := map[string]nativeMemberInstallerRecipeSpecification{
		"node_hccm_update_deny":               {"node", "nodes", "UPDATE", 403},
		"node_hccm_status_deny":               {"node", "nodes", "UPDATE", 403},
		"node_ordinary_cordon_deny":           {"node", "nodes", "UPDATE", 403},
		"node_member_cordon_allow":            {"node", "nodes", "UPDATE", 200},
		"node_member_reservation_deny":        {"node", "nodes", "UPDATE", 403},
		"node_ordinary_delete_deny":           {"node", "nodes", "DELETE", 403},
		"node_member_delete_allow":            {"node", "nodes", "DELETE", 200},
		"pod_foreign_binding_deny":            {"workload", "bindings", "CREATE", 403},
		"pod_member_binding_allow":            {"workload", "bindings", "CREATE", 201},
		"pod_wrong_scheduler_deny":            {"workload", "pods", "CREATE", 403},
		"pod_member_create_allow":             {"workload", "pods", "CREATE", 201},
		"pod_ephemeralcontainers_deny":        {"workload", "pods", "UPDATE", 403},
		"pod_resize_control_allow":            {"workload", "pods", "UPDATE", 200},
		"pod_direct_delete_deny":              {"workload", "pod-deletions", "DELETE", 403},
		"probe_foreign_delete_deny":           {"probe", "pod-deletions", "DELETE", 403},
		"probe_owner_delete_allow":            {"probe", "pod-deletions", "DELETE", 200},
		"eviction_foreign_deny":               {"workload", "evictions", "CREATE", 403},
		"eviction_member_preconditions_allow": {"workload", "evictions", "CREATE", 201},
		"eviction_missing_preconditions_deny": {"workload", "evictions", "CREATE", 403},
		"floor_ordinary_control_allow":        {"floor", "pods", "UPDATE", 200},
	}[id]
	if !ok {
		return nativeMemberInstallerRecipeSpecification{}, errNativeMember
	}
	return v, nil
}

func nativeMemberInstallerRequiredRecipeIDs() []string {
	ids := []string{"node_hccm_update_deny", "node_hccm_status_deny", "node_ordinary_cordon_deny", "node_member_cordon_allow", "node_member_reservation_deny", "node_ordinary_delete_deny", "node_member_delete_allow", "pod_foreign_binding_deny", "pod_member_binding_allow", "pod_wrong_scheduler_deny", "pod_member_create_allow", "pod_ephemeralcontainers_deny", "pod_resize_control_allow", "pod_direct_delete_deny", "probe_foreign_delete_deny", "probe_owner_delete_allow", "eviction_foreign_deny", "eviction_member_preconditions_allow", "eviction_missing_preconditions_deny", "floor_ordinary_control_allow"}
	sort.Strings(ids)
	return ids
}

func nativeMemberInstallerBuildCanaryRecipe(id string, fixture nativeMemberInstallerCanaryFixture, original []byte, parameters map[string]string) (nativeMemberInstallerCanaryRequest, error) {
	var zero nativeMemberInstallerCanaryRequest
	rule, err := nativeMemberInstallerCanaryRecipeSpecification(id)
	if err != nil || fixture.APIVersion != "v1" || !nativeMemberRevisionUUID(fixture.UID) {
		return zero, errNativeMember
	}
	var pod map[string]any
	if nativeMemberInstallerAPIJSON(original, &pod, false) != nil {
		return zero, errNativeMember
	}
	meta := nativeMemberInstallerMap(pod["metadata"])
	spec := nativeMemberInstallerMap(pod["spec"])
	rv := nativeMemberInstallerString(meta["resourceVersion"])
	if pod["apiVersion"] != fixture.APIVersion || pod["kind"] != fixture.Kind || meta["name"] != fixture.Name || meta["uid"] != fixture.UID || nativeMemberInstallerString(meta["namespace"]) != fixture.Namespace || rv == "" || len(rv) > 128 || strings.ContainsAny(rv, " \r\n\x00") || spec == nil {
		return zero, errNativeMember
	}
	delete(pod, "status")
	delete(meta, "managedFields")
	pool := parameters["pool_uid"]
	if !nativeMemberRevisionUUID(pool) {
		return zero, errNativeMember
	}
	base, err := nativeMemberInstallerObjectPath(fixture.APIVersion, fixture.Kind, fixture.Namespace, fixture.Name)
	if err != nil {
		return zero, errNativeMember
	}
	request := nativeMemberInstallerCanaryRequest{Method: http.MethodPut, Target: base + "?dryRun=All"}
	preconditions := map[string]any{"uid": fixture.UID, "resourceVersion": rv}
	deletion := map[string]any{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": preconditions, "dryRun": []string{"All"}}
	var body any = pod
	if rule.FixtureClass == "node" {
		if fixture.Kind != "Node" || fixture.Namespace != "" || fixture.Name != parameters["canary_node_name"] || spec["providerID"] != "native-canary://"+pool+"/"+fixture.Name || spec["unschedulable"] != true {
			return zero, errNativeMember
		}
		labels := nativeMemberInstallerMap(meta["labels"])
		if len(labels) != 1 || labels[nativeMemberInstallerCanaryMarker] != "true" {
			return zero, errNativeMember
		}
		if strings.Contains(id, "delete") {
			request.Method = http.MethodDelete
			body = deletion
		} else {
			// These additions exist only in the dry-run candidate. The real
			// API-only Node keeps its empty pool claim before and after the cut.
			labels["dakasa.io/native-worker-pool"] = pool
			var taints []any
			if raw, ok := spec["taints"].([]any); ok {
				taints = append(taints, raw...)
			}
			for _, raw := range taints {
				t := nativeMemberInstallerMap(raw)
				if t["key"] == "dakasa.io/native-worker-reserved" || t["key"] == "dakasa.io/native-worker-unadmitted" {
					return zero, errNativeMember
				}
			}
			if id != "node_member_reservation_deny" {
				taints = append(taints, map[string]any{"key": "dakasa.io/native-worker-reserved", "value": pool, "effect": "NoSchedule"})
			}
			spec["taints"] = taints
			spec["unschedulable"] = false
			if id == "node_hccm_status_deny" {
				request.Target = base + "/status?dryRun=All"
				pod["status"] = map[string]any{}
			}
		}
	} else {
		if fixture.Kind != "Pod" || fixture.Namespace == "" || nativeMemberInstallerString(spec["nodeName"]) != "" {
			return zero, errNativeMember
		}
		owners, ok := meta["ownerReferences"].([]any)
		if meta["ownerReferences"] != nil && (!ok || len(owners) != 0) {
			return zero, errNativeMember
		}
		switch id {
		case "pod_foreign_binding_deny", "pod_member_binding_allow":
			if parameters["canary_node_name"] == "" {
				return zero, errNativeMember
			}
			request.Method = http.MethodPost
			request.Target = base + "/binding?dryRun=All"
			body = map[string]any{"apiVersion": "v1", "kind": "Binding", "metadata": map[string]any{"name": fixture.Name, "namespace": fixture.Namespace, "uid": fixture.UID, "resourceVersion": rv}, "target": map[string]any{"apiVersion": "v1", "kind": "Node", "name": parameters["canary_node_name"]}}
		case "pod_wrong_scheduler_deny", "pod_member_create_allow":
			name := fixture.Name + "-dry"
			if len(validation.IsDNS1123Subdomain(name)) != 0 || len(name) > 63 || !strings.HasPrefix(name, "nw-") {
				return zero, errNativeMember
			}
			meta["name"] = name
			for _, key := range []string{"uid", "resourceVersion", "generation", "creationTimestamp", "deletionTimestamp", "deletionGracePeriodSeconds", "generateName"} {
				delete(meta, key)
			}
			if id == "pod_wrong_scheduler_deny" {
				spec["schedulerName"] = "default-scheduler"
			}
			request.Method = http.MethodPost
			request.Target = "/api/v1/namespaces/" + url.PathEscape(fixture.Namespace) + "/pods?dryRun=All"
		case "pod_ephemeralcontainers_deny":
			containers, ok := spec["containers"].([]any)
			if !ok || len(containers) != 1 {
				return zero, errNativeMember
			}
			container := nativeMemberInstallerMap(containers[0])
			name := nativeMemberInstallerString(container["name"])
			image := nativeMemberInstallerString(container["image"])
			if name == "" || !nativeMemberInstallerPinnedImage(image) {
				return zero, errNativeMember
			}
			spec["ephemeralContainers"] = []any{map[string]any{"name": "source-dry-run", "image": image, "command": []string{"/bin/true"}, "targetContainerName": name}}
			request.Target = base + "/ephemeralcontainers?dryRun=All"
		case "pod_resize_control_allow":
			request.Target = base + "/resize?dryRun=All"
		case "pod_direct_delete_deny", "probe_foreign_delete_deny", "probe_owner_delete_allow":
			request.Method = http.MethodDelete
			body = deletion
		case "eviction_foreign_deny", "eviction_member_preconditions_allow", "eviction_missing_preconditions_deny":
			request.Method = http.MethodPost
			request.Target = base + "/eviction?dryRun=All"
			options := map[string]any{"preconditions": preconditions, "dryRun": []string{"All"}}
			if id == "eviction_missing_preconditions_deny" {
				delete(options, "preconditions")
			}
			body = map[string]any{"apiVersion": "policy/v1", "kind": "Eviction", "metadata": map[string]any{"name": fixture.Name, "namespace": fixture.Namespace}, "deleteOptions": options}
		case "floor_ordinary_control_allow":
			annotations := nativeMemberInstallerMap(meta["annotations"])
			if annotations == nil {
				annotations = map[string]any{}
				meta["annotations"] = annotations
			}
			annotations["dakasa.io/native-placement-dry-run"] = "control"
		default:
			return zero, errNativeMember
		}
	}
	request.Body, err = json.Marshal(body)
	target, targetErr := url.ParseRequestURI(request.Target)
	if err != nil || len(request.Body) == 0 || len(request.Body) > 32<<10 || targetErr != nil || target.IsAbs() || target.Host != "" || target.RawPath != "" || !strings.HasPrefix(target.Path, "/api/v1/") || target.RawQuery != "dryRun=All" {
		clear(request.Body)
		return zero, errNativeMember
	}
	return request, nil
}
