package message

import (
	"encoding/json"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func TestNativeProfileTransitionCatalogPinsReadAndCASAsDifferentOperations(t *testing.T) {
	// This is a catalog-predicate fixture, not a full Describe handshake, policy,
	// Store or provider proof. The original resolver still performs those checks.
	raw := []byte(`{"provider":"kubernetes","capabilities":["execute"],"adapter":{"transport":"http_json"},"execution":{"idempotent_actions":["observe_native_worker_pool"]},"action_catalog":[{"name":"observe_native_worker_pool","idempotent":true,"resource_types":["native_worker_pool"]},{"name":"ensure_native_worker_pool","idempotent":false,"resource_types":["native_worker_pool"]}],"resource_types":[{"name":"native_worker_pool","default_actions":["observe_native_worker_pool","ensure_native_worker_pool"]}]}`)
	decode := func() model.IntegrationTypeManifestSpec {
		t.Helper()
		var spec model.IntegrationTypeManifestSpec
		if err := json.Unmarshal(raw, &spec); err != nil {
			t.Fatal(err)
		}
		return spec
	}
	for _, operation := range []string{"observe_native_worker_pool", "ensure_native_worker_pool"} {
		if !nativeProfileTransitionCatalogOperation(decode(), operation) {
			t.Fatal("closed catalog operation refused", operation)
		}
	}
	for _, fault := range []string{"provider", "broker", "no-execute", "reader-not-idempotent", "writer-idempotent", "execution-alias", "wrong-resource", "wrong-category", "duplicate-action", "duplicate-resource", "missing-default", "other-capability"} {
		t.Run(fault, func(t *testing.T) {
			spec := decode()
			operation := "observe_native_worker_pool"
			switch fault {
			case "provider":
				spec.Provider = "other"
			case "broker":
				spec.Adapter.Transport = "amqp_rpc"
			case "no-execute":
				spec.Capabilities = nil
			case "reader-not-idempotent":
				spec.ActionCatalog[0].Idempotent = false
			case "writer-idempotent":
				spec.ActionCatalog[1].Idempotent = true
				operation = "ensure_native_worker_pool"
			case "execution-alias":
				spec.Execution.IdempotentActions = append(spec.Execution.IdempotentActions, "ensure_native_worker_pool")
				operation = "ensure_native_worker_pool"
			case "wrong-resource":
				spec.ActionCatalog[0].ResourceTypes = []string{"native_worker_pool_member"}
			case "wrong-category":
				spec.ActionCatalog[0].Category = "reactor"
			case "duplicate-action":
				spec.ActionCatalog = append(spec.ActionCatalog, spec.ActionCatalog[0])
			case "duplicate-resource":
				spec.ResourceTypes = append(spec.ResourceTypes, spec.ResourceTypes[0])
			case "missing-default":
				spec.ResourceTypes[0].DefaultActions = []string{"ensure_native_worker_pool"}
			case "other-capability":
				operation = "destroy_native_worker_pool_member"
			}
			if nativeProfileTransitionCatalogOperation(spec, operation) {
				t.Fatal("catalog drift crossed the protected role boundary")
			}
		})
	}
}

func TestNativeProfileTransitionAbsentPortsDoNotAdvertiseAnInstalledRuntime(t *testing.T) {
	ports, err := NewNativeWorkerProfileTransitionSDKPorts(nil, nil, model.Manifest{}, nil, nil, nil, "")
	if err == nil || ports.Observe != nil || ports.ObserveOrdinary != nil || ports.Mutate != nil || ports.Assess != nil {
		t.Fatal("absent private composition returned callable ports")
	}
}
