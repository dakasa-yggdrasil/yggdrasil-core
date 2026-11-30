package model

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeMemberPoolAbsentRegistrationJSONPreservesLegacyAndClosesNewField(t *testing.T) {
	legacy := CapacityNativeWorkerPoolObservation{Schema: "native_worker_pool_v1", Nodes: []CapacityNativeWorkerNode{}}
	raw, err := json.Marshal(legacy)
	golden := `{"schema":"native_worker_pool_v1","source_commit":"","adapter":{"manifest_id":"","version":0,"checksum":"","integration_type_id":"","type_checksum":""},"realm_uid":"","pool_uid":"","owner":"","current_profile":"","owner_epoch":0,"registry_ref":{"kind":"","namespace":"","name":"","uid":""},"owner_resource_uid":"","owner_resource_version":"","collection_resource_version":"","evidence_sha256":"","observed_at":"0001-01-01T00:00:00Z","complete":false,"nodes":[]}`
	if err != nil || string(raw) != golden {
		t.Fatal("old pool bytes changed", err)
	}
	entry := CapacityNativeWorkerRegistryEntry{NodeUID: "00000000-0000-4000-8000-000000000001", ProviderID: "hcloud://1", Profile: "hcloud", PhysicalSpecSHA256: strings.Repeat("1", 64), RegistrationBindingSHA256: strings.Repeat("2", 64), CapacityPolicyID: "00000000-0000-4000-8000-000000000002", IntentGeneration: 1, FencingToken: 2, CreationProofSHA256: strings.Repeat("3", 64), Admission: CapacityNativeWorkerRegistryAdmission{State: "admitted", ReceiptSHA256: strings.Repeat("4", 64), NetworkBindingSHA256: strings.Repeat("5", 64), WarmupEvidenceSHA256: strings.Repeat("6", 64), PhysicalQualificationSHA256: strings.Repeat("7", 64)}}
	legacy.AbsentRegistrations = []CapacityNativeWorkerRegistryEntry{entry}
	raw, err = json.Marshal(legacy)
	var decoded CapacityNativeWorkerPoolObservation
	if err != nil || json.Unmarshal(raw, &decoded) != nil || len(decoded.Nodes) != 0 || len(decoded.AbsentRegistrations) != 1 || decoded.AbsentRegistrations[0] != entry {
		t.Fatal("complete real registry entry was not retained", err)
	}
	// This is the actual original-byte boundary called by the HTTP RPC
	// decoder, before generic map hydration can normalize escaped field names.
	rpc := append(append([]byte(`{"ok":true,"data":{"output":`), raw...), []byte(`}}`)...)
	if ValidateCapacityMarketJSONFraming(rpc) != nil {
		t.Fatal("canonical original RPC pool body refused")
	}
	aliasedRPC := bytes.Replace(rpc, []byte(`"absent_registrations"`), []byte(`"\u0061bsent_registrations"`), 1)
	if ValidateCapacityMarketJSONFraming(aliasedRPC) == nil {
		t.Fatal("original RPC alias normalized before typed framing")
	}
	if ValidateCapacityMarketJSONFraming([]byte(`{"ok":true,"data":{"output":{"\u006eodes":[]}}}`)) != nil {
		t.Fatal("new field framing changed legacy key behavior")
	}
	for _, fault := range []string{"null", "empty", "duplicate", "order", "live-uid", "live-provider", "escaped-key", "unknown-admission", "null-admission", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			v := legacy
			v.AbsentRegistrations = append([]CapacityNativeWorkerRegistryEntry{}, legacy.AbsentRegistrations...)
			switch fault {
			case "duplicate":
				v.AbsentRegistrations = append(v.AbsentRegistrations, entry)
			case "order":
				other := entry
				other.NodeUID, other.ProviderID = "00000000-0000-4000-8000-000000000003", "hcloud://3"
				v.AbsentRegistrations = []CapacityNativeWorkerRegistryEntry{other, entry}
			case "live-uid":
				v.Nodes = []CapacityNativeWorkerNode{{NodeUID: entry.NodeUID, ProviderID: "hcloud://different"}}
			case "live-provider":
				v.Nodes = []CapacityNativeWorkerNode{{NodeUID: "00000000-0000-4000-8000-000000000004", ProviderID: entry.ProviderID}}
			}
			bad, e := json.Marshal(v)
			if e != nil {
				t.Fatal(e)
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(bad, &fields) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "null":
				fields["absent_registrations"] = json.RawMessage(`null`)
				bad, _ = json.Marshal(fields)
			case "empty":
				fields["absent_registrations"] = json.RawMessage(`[]`)
				bad, _ = json.Marshal(fields)
			case "escaped-key":
				bad = bytes.Replace(bad, []byte(`"absent_registrations"`), []byte(`"\u0061bsent_registrations"`), 1)
			case "unknown-admission":
				bad = bytes.Replace(bad, []byte(`"state":"admitted"`), []byte(`"unbound":true,"state":"admitted"`), 1)
			case "null-admission":
				bad = bytes.Replace(bad, []byte(`"state":"admitted"`), []byte(`"state":null`), 1)
			case "trailing":
				bad = append(bad, []byte(` false`)...)
			}
			var out CapacityNativeWorkerPoolObservation
			if json.Unmarshal(bad, &out) == nil {
				t.Fatal("unsafe absent-registration framing accepted")
			}
		})
	}
}
