package repository

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestNativeMemberInstallerLegacyRosterCountsOrphanTerminalDeletingAndHiddenImages(t *testing.T) {
	zero := int32(0)
	image := "registry.invalid/ca@sha256:" + strings.Repeat("a", 64)
	uid := uuid.NewString()
	dp := appsv1.Deployment{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, ObjectMeta: metav1.ObjectMeta{Name: "ca-compute", Namespace: "infra", UID: types.UID(uid), ResourceVersion: "dp-rv", Generation: 1}, Spec: appsv1.DeploymentSpec{Replicas: &zero, Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "actual-ca"}}, Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "ca", Image: image, Args: []string{}}}}}}, Status: appsv1.DeploymentStatus{ObservedGeneration: 1}}
	want := nativeMemberInstallerLegacyItem{Role: "ca_compute_mutator", Controller: nativeMemberInstallerObjectRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: dp.Namespace, Name: dp.Name}, ControllerUID: uid, Image: image, PublicArgsSHA256: nativeMemberRawSHA([]byte(`[]`))}
	raw, e := json.Marshal(dp)
	if e != nil {
		t.Fatal(e)
	}
	sets := nativeMemberInstallerListFixture(t, "apps/v1", "ReplicaSet")
	if got, e := nativeMemberInstallerLegacyRoster(raw, sets, nativeMemberInstallerListFixture(t, "v1", "Pod"), want); e != nil || len(got.LivePodUIDs) != 0 {
		t.Fatal("actual zero roster rejected", e)
	}
	for _, fault := range []string{"orphan-terminal-selector", "deleting-main-image", "init-image", "ephemeral-image", "deleted-rs-owner"} {
		t.Run(fault, func(t *testing.T) {
			p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "retained-ca", Namespace: dp.Namespace, UID: types.UID(uuid.NewString()), ResourceVersion: "pod-rv"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "unrelated", Image: "registry.invalid/other@sha256:" + strings.Repeat("b", 64)}}}, Status: corev1.PodStatus{Phase: corev1.PodFailed}}
			switch fault {
			case "orphan-terminal-selector":
				p.Labels = map[string]string{"app": "actual-ca"}
			case "deleting-main-image":
				when := metav1.NewTime(time.Now().UTC())
				p.DeletionTimestamp = &when
				p.Spec.Containers[0].Image = image
			case "init-image":
				p.Spec.InitContainers = []corev1.Container{{Name: "retained-init", Image: image}}
			case "ephemeral-image":
				p.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "retained-debug", Image: image}}}
			case "deleted-rs-owner":
				yes := true
				p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "deleted-rs", UID: types.UID(uuid.NewString()), Controller: &yes}}
				p.Spec.Containers[0].Image = image
			}
			if _, e := nativeMemberInstallerLegacyRoster(raw, sets, nativeMemberInstallerListFixture(t, "v1", "Pod", p), want); e == nil {
				t.Fatal("retained legacy process was hidden by phase, deletion, absent RS or container class")
			}
		})
	}
}
