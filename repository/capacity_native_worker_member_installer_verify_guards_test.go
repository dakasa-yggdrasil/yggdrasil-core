package repository

import (
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestNativeMemberInstallerGuardCollectionsJoinActualUIDContentAndCallerOrder(t *testing.T) {
	scope := strings.Repeat("a", 64)
	label := nativeMemberInstallerGuardScopeLabel(scope)
	decoded, labelErr := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(label))
	if labelErr != nil || len(label) != 52 || hex.EncodeToString(decoded) != scope || label == nativeMemberInstallerGuardScopeLabel(scope[:63]+"b") || nativeMemberInstallerGuardScopeLabel("invalid") != "" {
		t.Fatal("Kubernetes label truncated or changed the full scope digest")
	}
	pc := map[string]any{"metadata": map[string]any{"name": "dakasa-native-placement-workloads", "uid": uuid.NewString(), "resourceVersion": "opaque-current-rv", "labels": map[string]any{"dakasa.io/native-placement-guard": nativeMemberInstallerGuardScopeLabel(scope)}}, "value": int64(0), "globalDefault": false, "preemptionPolicy": "Never"}
	projection, e := nativeMemberInstallerObjectProjection(&unstructured.Unstructured{Object: map[string]any{"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass", "metadata": pc["metadata"], "value": pc["value"], "globalDefault": pc["globalDefault"], "preemptionPolicy": pc["preemptionPolicy"]}})
	if e != nil {
		t.Fatal(e)
	}
	raw, e := nativeMemberInstallerPublicJSON(projection)
	if e != nil {
		t.Fatal(e)
	}
	pin := nativeMemberInstallerGuardPin{ID: "priority", APIVersion: "scheduling.k8s.io/v1", Kind: "PriorityClass", Name: "dakasa-native-placement-workloads", UID: pc["metadata"].(map[string]any)["uid"].(string), PublicContentSHA256: nativeMemberRawSHA(raw)}
	c := nativeMemberInstallerContracts{}
	c.guards.Items = []nativeMemberInstallerGuardPin{pin}
	paths, e := nativeMemberInstallerGuardPaths(c, scope)
	if e != nil || len(paths) != 1 {
		t.Fatal(e)
	}
	list := nativeMemberInstallerListFixture(t, pin.APIVersion, pin.Kind, pc)
	objects, _, e := nativeMemberInstallerGuardCollection(list, paths[0], c, scope)
	if e != nil || objects[pin.ID].UID != pin.UID || objects[pin.ID].ResourceVersion != "opaque-current-rv" {
		t.Fatal("actual list omitted TypeMeta or opaqueRV was rejected", e)
	}
	first := objects[pin.ID]
	second := first
	second.UID = uuid.NewString()
	second.Name = "second"
	third := first
	third.UID = uuid.NewString()
	third.Name = "third"
	actual := map[string]model.CapacityNativeWorkerFenceObject{"z": first, "a": second, "m": third}
	wanted := []model.CapacityNativeWorkerFenceObject{third, first, second}
	ordered, e := nativeMemberInstallerOrderedObjects(actual, wanted)
	if e != nil || !reflect.DeepEqual(ordered, wanted) {
		t.Fatal("group/map order replaced the caller's signed order")
	}
	for _, fault := range []string{"uid", "rv", "duplicate", "missing", "extra"} {
		t.Run(fault, func(t *testing.T) {
			want := append([]model.CapacityNativeWorkerFenceObject{}, wanted...)
			got := map[string]model.CapacityNativeWorkerFenceObject{}
			for k, v := range actual {
				got[k] = v
			}
			switch fault {
			case "uid":
				want[0].UID = uuid.NewString()
			case "rv":
				want[0].ResourceVersion = "stale-rv"
			case "duplicate":
				want[1] = want[0]
			case "missing":
				want = want[:2]
			case "extra":
				got["extra"] = model.CapacityNativeWorkerFenceObject{UID: uuid.NewString()}
			}
			if _, e := nativeMemberInstallerOrderedObjects(got, want); e == nil {
				t.Fatal("different exact guard set accepted")
			}
		})
	}
	for _, fault := range []string{"content", "uid", "label", "extra", "pagination"} {
		t.Run(fault, func(t *testing.T) {
			var item map[string]any
			b, _ := json.Marshal(pc)
			if json.Unmarshal(b, &item) != nil {
				t.Fatal("fixture")
			}
			var body []byte
			switch fault {
			case "content":
				item["preemptionPolicy"] = "PreemptLowerPriority"
			case "uid":
				item["metadata"].(map[string]any)["uid"] = uuid.NewString()
			case "label":
				item["metadata"].(map[string]any)["labels"] = map[string]any{"dakasa.io/native-placement-guard": strings.Repeat("b", 64)}
			}
			if fault == "extra" {
				body = nativeMemberInstallerListFixture(t, pin.APIVersion, pin.Kind, item, item)
			} else {
				body = nativeMemberInstallerListFixture(t, pin.APIVersion, pin.Kind, item)
			}
			if fault == "pagination" {
				var l map[string]any
				_ = json.Unmarshal(body, &l)
				l["metadata"].(map[string]any)["continue"] = "cursor"
				body, _ = json.Marshal(l)
			}
			if _, _, e := nativeMemberInstallerGuardCollection(body, paths[0], c, scope); e == nil {
				t.Fatal("different content, UID, Source selector or incomplete collection accepted")
			}
		})
	}
}
