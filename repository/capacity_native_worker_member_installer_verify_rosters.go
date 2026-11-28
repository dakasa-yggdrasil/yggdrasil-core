package repository

import (
	"encoding/json"
	"net/url"
	"sort"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

func nativeMemberInstallerAPIObject(raw []byte) (*unstructured.Unstructured, error) {
	var value map[string]any
	if nativeMemberInstallerAPIJSON(raw, &value, false) != nil || value == nil {
		return nil, errNativeMember
	}
	if _, e := nativeMemberInstallerObjectNumbers(value); e != nil {
		return nil, e
	}
	return &unstructured.Unstructured{Object: value}, nil
}

// Exact core/v1 Endpoints wire fields, including optional typed leaves.
// The upstream top-level and nested Endpoints Go types are deprecated; the
// observed API target and all prior conversion/type checks remain unchanged.
type nativeMemberInstallerEndpointAddress struct {
	IP        string                  `json:"ip"`
	Hostname  string                  `json:"hostname,omitempty"`
	NodeName  *string                 `json:"nodeName,omitempty"`
	TargetRef *corev1.ObjectReference `json:"targetRef,omitempty"`
}

type nativeMemberInstallerEndpointPort struct {
	Name        string          `json:"name,omitempty"`
	Port        int32           `json:"port"`
	Protocol    corev1.Protocol `json:"protocol,omitempty"`
	AppProtocol *string         `json:"appProtocol,omitempty"`
}

type nativeMemberInstallerEndpointSubset struct {
	Addresses         []nativeMemberInstallerEndpointAddress `json:"addresses,omitempty"`
	NotReadyAddresses []nativeMemberInstallerEndpointAddress `json:"notReadyAddresses,omitempty"`
	Ports             []nativeMemberInstallerEndpointPort    `json:"ports,omitempty"`
}

func nativeMemberInstallerSingletonAPIRoster(endpointRaw, nodeRaw []byte, inventory nativeMemberInstallerSingletonInventory, backend nativeMemberInstallerBackendItem) error {
	origin, e := url.Parse(backend.Origin)
	u, e2 := nativeMemberInstallerAPIObject(endpointRaw)
	if e != nil || e2 != nil || u.GetAPIVersion() != "v1" || u.GetKind() != "Endpoints" || u.GetName() != "kubernetes" || u.GetNamespace() != "default" || !nativeMemberRevisionUUID(string(u.GetUID())) || u.GetResourceVersion() == "" || u.GetDeletionTimestamp() != nil {
		return errNativeMember
	}
	// Decode the exact v1 Endpoints wire without depending on its deprecated
	// top-level Go type. EndpointSlice is a different API and custody target.
	var endpoint struct {
		Subsets []nativeMemberInstallerEndpointSubset `json:"subsets"`
	}
	if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &endpoint) != nil || len(endpoint.Subsets) != 1 {
		return errNativeMember
	}
	s := endpoint.Subsets[0]
	if len(s.Addresses) != 1 || s.Addresses[0].IP != origin.Hostname() || len(s.NotReadyAddresses) != 0 || len(s.Ports) != 1 || s.Ports[0].Port != 6443 || s.Ports[0].Protocol != corev1.ProtocolTCP {
		return errNativeMember
	}
	nodes, e := nativeMemberInstallerCompleteList(nodeRaw, "v1", "Node", "")
	if e != nil {
		return e
	}
	servers := 0
	for _, node := range nodes {
		labels := node.GetLabels()
		_, control := labels["node-role.kubernetes.io/control-plane"]
		_, master := labels["node-role.kubernetes.io/master"]
		_, etcd := labels["node-role.kubernetes.io/etcd"]
		if control || master || etcd || string(node.GetUID()) == inventory.ServerNodeUID {
			servers++
			if !control || string(node.GetUID()) != inventory.ServerNodeUID || node.GetName() != inventory.ServerNodeName || node.GetDeletionTimestamp() != nil {
				return errNativeMember
			}
		}
	}
	if servers != 1 {
		return errNativeMember
	}
	return nil
}

func nativeMemberInstallerLegacyRoster(deploymentRaw, replicaSetRaw, podRaw []byte, want nativeMemberInstallerLegacyItem) (model.CapacityNativeWorkerLegacyController, error) {
	var zero model.CapacityNativeWorkerLegacyController
	u, e := nativeMemberInstallerAPIObject(deploymentRaw)
	if e != nil || u.GetAPIVersion() != want.Controller.APIVersion || u.GetKind() != "Deployment" || u.GetName() != want.Controller.Name || u.GetNamespace() != want.Controller.Namespace || string(u.GetUID()) != want.ControllerUID || u.GetDeletionTimestamp() != nil {
		return zero, errNativeMember
	}
	identity, e := nativeMemberInstallerController(u)
	if e != nil {
		return zero, e
	}
	var deployment appsv1.Deployment
	if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &deployment) != nil || deployment.Spec.Replicas == nil || *deployment.Spec.Replicas < 0 || *deployment.Spec.Replicas > 4 || deployment.Status.ReadyReplicas < 0 || deployment.Status.ReadyReplicas > *deployment.Spec.Replicas || len(deployment.Spec.Template.Spec.Containers) != 1 || deployment.Spec.Template.Spec.Containers[0].Image != want.Image || deployment.Spec.Selector == nil || len(deployment.Spec.Selector.MatchLabels) == 0 {
		return zero, errNativeMember
	}
	args := deployment.Spec.Template.Spec.Containers[0].Args
	if args == nil {
		args = []string{}
	}
	encoded, e := json.Marshal(args)
	if e != nil || nativeMemberRawSHA(encoded) != want.PublicArgsSHA256 {
		return zero, errNativeMember
	}
	sets, e := nativeMemberInstallerCompleteList(replicaSetRaw, "apps/v1", "ReplicaSet", want.Controller.Namespace)
	if e != nil {
		return zero, e
	}
	pods, e := nativeMemberInstallerCompleteList(podRaw, "v1", "Pod", want.Controller.Namespace)
	if e != nil {
		return zero, e
	}
	owned := map[string]bool{want.ControllerUID: true}
	for _, rs := range sets {
		if nativeMemberInstallerOwner(rs, "Deployment", want.Controller.Name, want.ControllerUID) {
			owned[string(rs.GetUID())] = true
		}
	}
	out := model.CapacityNativeWorkerLegacyController{Identity: identity, DesiredReplicas: *deployment.Spec.Replicas, ReadyReplicas: deployment.Status.ReadyReplicas, LivePodUIDs: []string{}}
	for _, u := range pods {
		var pod corev1.Pod
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &pod) != nil {
			return zero, errNativeMember
		}
		matched := true
		for k, v := range deployment.Spec.Selector.MatchLabels {
			if pod.Labels[k] != v {
				matched = false
			}
		}
		for _, container := range pod.Spec.Containers {
			matched = matched || container.Image == want.Image
		}
		for _, container := range pod.Spec.InitContainers {
			matched = matched || container.Image == want.Image
		}
		for _, container := range pod.Spec.EphemeralContainers {
			matched = matched || container.Image == want.Image
		}
		for _, ref := range pod.OwnerReferences {
			matched = matched || owned[string(ref.UID)] && ref.Controller != nil && *ref.Controller
		}
		if matched {
			out.LivePodUIDs = append(out.LivePodUIDs, string(pod.UID))
		}
	}
	// This is the ALL Pod roster, despite the legacy wire field's name. A
	// terminal/deleting orphan cannot disappear because its RS has been deleted.
	sort.Strings(out.LivePodUIDs)
	if want.Role == "ca_compute_mutator" && (out.DesiredReplicas != 0 || out.ReadyReplicas != 0 || len(out.LivePodUIDs) != 0) || want.Role == "hccm_cloud_get_only" && (out.DesiredReplicas != 1 || out.ReadyReplicas != 1 || len(out.LivePodUIDs) != 1) {
		return zero, errNativeMember
	}
	if want.Role != "ca_compute_mutator" && want.Role != "hccm_cloud_get_only" {
		return zero, errNativeMember
	}
	return out, nil
}
