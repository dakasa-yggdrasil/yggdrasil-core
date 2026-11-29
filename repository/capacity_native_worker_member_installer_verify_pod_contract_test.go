package repository

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func nativeMemberInstallerPodFixture(t *testing.T) (model.CapacityNativeWorkerMemberPodContract, corev1.Pod) {
	t.Helper()
	f := nativeRevisionFixture(t)
	c := f.signed.Catalog.Revisions[0].Identity.PodContract
	c.Environment = []corev1.EnvVar{{Name: "NATIVE_ADMISSION_ENABLED", Value: "true"}, {Name: "NATIVE_TERMINATION_PROJECTION_DIR", Value: c.ProjectionDir}, {Name: "NATIVE_TERMINATION_IMAGE_DIGEST", Value: strings.Split(c.Image, "@")[1]}, {Name: "NATIVE_ADMISSION_KEY", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: c.AdmissionSecret}, Key: c.AdmissionKey}}}}
	no, never := false, corev1.PreemptNever
	p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "nw-service-fixture-first-pod", Namespace: c.Namespace, Labels: map[string]string{"app": "source-fixture"}}, Spec: corev1.PodSpec{ServiceAccountName: c.ServiceAccount, AutomountServiceAccountToken: &no, SchedulerName: "dakasa-native", PriorityClassName: "dakasa-native-placement-workloads", PreemptionPolicy: &never, Containers: []corev1.Container{{Name: c.Container, Image: c.Image, Command: []string{c.Command}, Env: c.Environment, VolumeMounts: []corev1.VolumeMount{{Name: c.ProjectionVolume, MountPath: c.ProjectionDir, ReadOnly: true}}}}, Volumes: []corev1.Volume{{Name: c.ProjectionVolume, VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{Items: []corev1.DownwardAPIVolumeFile{{Path: "uid", FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.uid"}}, {Path: "namespace", FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.namespace"}}, {Path: "name", FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.name"}}, {Path: "challenge", FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.annotations['yggdrasil.io/capacity-drain-challenge']"}}}}}}}}}
	return c, p
}

func TestNativeMemberInstallerPodContractMirrorsSDKDownwardAPIAndAdmissionReference(t *testing.T) {
	c, p := nativeMemberInstallerPodFixture(t)
	before := p.DeepCopy()
	if !nativeMemberInstallerPodContract(c, p) || !reflect.DeepEqual(before, &p) {
		t.Fatal("actual SDK shape was rejected or its original was rewritten")
	}
	reordered := p.DeepCopy()
	reordered.Spec.Containers[0].Env[0], reordered.Spec.Containers[0].Env[3] = reordered.Spec.Containers[0].Env[3], reordered.Spec.Containers[0].Env[0]
	if !nativeMemberInstallerPodContract(c, *reordered) {
		t.Fatal("exact environment by name was changed into an ordering requirement")
	}
	bound := p.DeepCopy()
	bound.Spec.NodeName = "nw-actual-node"
	if !nativeMemberInstallerPodContract(c, *bound) {
		t.Fatal("immutable spec matcher discarded an already bound Pod")
	}
	for _, fault := range []string{"projected-secret", "automount-unset", "automount-true", "ephemeral", "init", "env-from", "inline-key", "missing-key", "nonce", "image", "scheduler", "priority", "preemption", "pod-claim", "container-claim", "duplicate-mount", "duplicate-volume", "selector", "foreign-pod", "foreign-deployment", "missing-downward-field", "host-network"} {
		t.Run(fault, func(t *testing.T) {
			v, contract := p.DeepCopy(), c
			switch fault {
			case "projected-secret":
				v.Spec.Volumes[0].VolumeSource = corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{Secret: &corev1.SecretProjection{LocalObjectReference: corev1.LocalObjectReference{Name: c.AdmissionSecret}, Items: []corev1.KeyToPath{{Key: c.AdmissionKey, Path: c.AdmissionKey}}}}}}}
			case "automount-unset":
				v.Spec.AutomountServiceAccountToken = nil
			case "automount-true":
				*v.Spec.AutomountServiceAccountToken = true
			case "ephemeral":
				v.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "foreign"}}}
			case "init":
				v.Spec.InitContainers = []corev1.Container{{Name: "foreign"}}
			case "env-from":
				v.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{Prefix: "foreign"}}
			case "inline-key":
				v.Spec.Containers[0].Env[3].ValueFrom = nil
				v.Spec.Containers[0].Env[3].Value = "synthetic-secret-must-not-authorize"
			case "missing-key":
				v.Spec.Containers[0].Env = v.Spec.Containers[0].Env[:3]
			case "nonce":
				v.Spec.Containers[0].Env = append(v.Spec.Containers[0].Env, corev1.EnvVar{Name: "NATIVE_ADMISSION_PROCESS_NONCE", Value: "not-a-grant"})
			case "image":
				v.Spec.Containers[0].Image += "-foreign"
			case "scheduler":
				v.Spec.SchedulerName = "default-scheduler"
			case "priority":
				v.Spec.PriorityClassName = "system-node-critical"
			case "preemption":
				v.Spec.PreemptionPolicy = nil
			case "pod-claim":
				v.Spec.ResourceClaims = []corev1.PodResourceClaim{{Name: "foreign"}}
			case "container-claim":
				v.Spec.Containers[0].Resources.Claims = []corev1.ResourceClaim{{Name: "foreign"}}
			case "duplicate-mount":
				v.Spec.Containers[0].VolumeMounts = append(v.Spec.Containers[0].VolumeMounts, v.Spec.Containers[0].VolumeMounts[0])
			case "duplicate-volume":
				v.Spec.Volumes = append(v.Spec.Volumes, v.Spec.Volumes[0])
			case "selector":
				v.Labels["app"] = "foreign"
			case "foreign-pod":
				v.Name = "floor-service"
			case "foreign-deployment":
				contract.DeploymentName = "floor-service"
			case "missing-downward-field":
				v.Spec.Volumes[0].DownwardAPI.Items = v.Spec.Volumes[0].DownwardAPI.Items[:3]
			case "host-network":
				v.Spec.HostNetwork = true
			}
			if nativeMemberInstallerPodContract(contract, *v) {
				t.Fatal("divergent immutable workload passed the qualified SDK contract")
			}
		})
	}
}
