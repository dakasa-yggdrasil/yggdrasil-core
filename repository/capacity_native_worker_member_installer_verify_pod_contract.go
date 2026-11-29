package repository

import (
	"reflect"
	"strings"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
)

// Literal independent mirror of the qualified SDK immutable PodContract.
// DownwardAPI identity projection and the admission Secret env reference are
// separate requirements. A matching spec alone is not an owner or grant.
func nativeMemberInstallerPodContract(c model.CapacityNativeWorkerMemberPodContract, p corev1.Pod) bool {
	s := p.Spec
	// Only new Native workloads occupy the reserved name space. Controller
	// templates normally have no name; actual Pods must have one (above).
	if !strings.HasPrefix(c.DeploymentName, "nw-") || p.Name != "" && !strings.HasPrefix(p.Name, "nw-") || s.ServiceAccountName != c.ServiceAccount || s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken || len(s.Containers) != 1 || len(s.InitContainers) != 0 || len(s.EphemeralContainers) != 0 || s.SchedulerName != "dakasa-native" || s.PriorityClassName != "dakasa-native-placement-workloads" || s.PreemptionPolicy == nil || *s.PreemptionPolicy != corev1.PreemptNever || len(s.ResourceClaims) > 0 || s.HostNetwork || s.HostPID || s.HostIPC {
		return false
	}
	for k, v := range c.Selector {
		if p.Labels[k] != v {
			return false
		}
	}
	v := s.Containers[0]
	if len(v.Resources.Claims) > 0 {
		return false
	}
	if v.Name != c.Container || v.Image != c.Image || !strings.Contains(c.Image, "@sha256:") || len(v.Command) != 1 || v.Command[0] != c.Command || len(v.Args) != 0 || len(v.EnvFrom) != 0 || len(v.Env) != len(c.Environment) {
		return false
	}
	expected := map[string]corev1.EnvVar{}
	for _, e := range c.Environment {
		if _, ok := expected[e.Name]; ok {
			return false
		}
		expected[e.Name] = e
	}
	actual := map[string]corev1.EnvVar{}
	for _, e := range v.Env {
		want, ok := expected[e.Name]
		if !ok || !reflect.DeepEqual(want, e) {
			return false
		}
		delete(expected, e.Name)
		actual[e.Name] = e
	}
	if actual["NATIVE_ADMISSION_ENABLED"].Value != "true" || actual["NATIVE_TERMINATION_PROJECTION_DIR"].Value != c.ProjectionDir || actual["NATIVE_TERMINATION_IMAGE_DIGEST"].Value != strings.Split(c.Image, "@")[1] {
		return false
	}
	key := actual["NATIVE_ADMISSION_KEY"]
	if key.Value != "" || key.ValueFrom == nil || key.ValueFrom.SecretKeyRef == nil || key.ValueFrom.SecretKeyRef.Name != c.AdmissionSecret || key.ValueFrom.SecretKeyRef.Key != c.AdmissionKey || key.ValueFrom.SecretKeyRef.Optional != nil && *key.ValueFrom.SecretKeyRef.Optional {
		return false
	}
	for _, name := range []string{"NATIVE_TERMINATION_CHALLENGE", "NATIVE_ADMISSION_PROCESS_NONCE"} {
		if _, exists := actual[name]; exists {
			return false
		}
	}
	if e, ok := actual["NATIVE_TERMINATION_MESSAGE_FILE"]; ok && e.Value != "/dev/termination-log" {
		return false
	}
	mounted := false
	for _, m := range v.VolumeMounts {
		if m.Name == c.ProjectionVolume {
			if mounted || !m.ReadOnly || m.MountPath != c.ProjectionDir || m.SubPath != "" || m.SubPathExpr != "" {
				return false
			}
			mounted = true
		}
	}
	if !mounted {
		return false
	}
	projection := false
	for _, vol := range s.Volumes {
		if vol.Name != c.ProjectionVolume {
			continue
		}
		if projection || vol.DownwardAPI == nil || len(vol.DownwardAPI.Items) != 4 {
			return false
		}
		projection = true
		fields := map[string]string{}
		for _, item := range vol.DownwardAPI.Items {
			if item.FieldRef == nil || item.FieldRef.APIVersion != "" && item.FieldRef.APIVersion != "v1" || fields[item.Path] != "" {
				return false
			}
			fields[item.Path] = item.FieldRef.FieldPath
		}
		if fields["uid"] != "metadata.uid" || fields["namespace"] != "metadata.namespace" || fields["name"] != "metadata.name" || fields["challenge"] != "metadata.annotations['yggdrasil.io/capacity-drain-challenge']" {
			return false
		}
	}
	return projection
}
