package model

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNativeProfileTransitionReceiveRequiresTenFieldsWithoutContextSizeCap(t *testing.T) {
	v := CapacityNativeWorkerProfileTransitionReceive{Schema: CapacityNativeWorkerProfileTransitionReceiveSchema, PermitID: "10000000-0000-4000-8000-000000000001",
		BindingName: "profile", SettlementToken: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), HTTPStatus: 200,
		OriginalReturn: bytes.Repeat([]byte{'x'}, 96<<10), CaptureComplete: true, TransportCompleted: true, CompletedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	raw, err := v.PrivateJSON()
	if err != nil || len(raw) <= CapacityNativeWorkerMemberMaxContextBytes {
		t.Fatal("large native return prerequisite", err)
	}
	var got CapacityNativeWorkerProfileTransitionReceive
	if err = json.Unmarshal(raw, &got); err != nil || !bytes.Equal(v.OriginalReturn, got.OriginalReturn) {
		t.Fatal("receive inherited Context's 64KiB bound", err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"capture_complete":true,`, "", 1),
		strings.Replace(string(raw), `"capture_complete":true`, `"capture_complete":null`, 1),
		strings.Replace(string(raw), `"transport_completed":true`, `"Transport_Completed":true`, 1),
		strings.Replace(string(raw), `"transport_completed":true`, `"transport_completed":true,"transport_completed":true`, 1),
		strings.Replace(string(raw), `"binding_name"`, `"binding\u005fname"`, 1),
		strings.TrimSuffix(string(raw), "}") + `,"permission_override":true}`,
	} {
		if json.Unmarshal([]byte(bad), &got) == nil {
			t.Fatal("new Receive framing accepted missing/null/alias/duplicate/extra")
		}
	}
	v.OriginalReturn = bytes.Repeat([]byte{'x'}, CapacityNativeWorkerMemberMaxOriginalBytes+1)
	raw, err = v.PrivateJSON()
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &got) == nil {
		t.Fatal("raw native original bound widened")
	}
}

func TestNativeProfileTransitionOmissionKeepsLegacyBytesAndNewInventoryIsClosed(t *testing.T) {
	legacy := CapacityNativeWorkerLifecycleBinding{
		Mode: "native_worker_lifecycle_v1", SourceCommit: strings.Repeat("a", 40),
		MaxReadAgeSeconds: 30, Profiles: []CapacityNativeWorkerExecutionProfile{},
	}
	got, err := json.Marshal(legacy)
	want := "{\"mode\":\"native_worker_lifecycle_v1\",\"source_commit\":\"" + strings.Repeat("a", 40) + "\",\"max_read_age_seconds\":30,\"profiles\":[]}"
	if err != nil || string(got) != want {
		t.Fatal("absent profile opt-in changed legacy wire", err)
	}
	inv := CapacityNativeWorkerProfileInventory{
		Schema: CapacityNativeWorkerProfileInventorySchema, RegistryAnnotationSHA256: strings.Repeat("b", 64),
		UnregisteredNodes: []CapacityNativeWorkerUnregisteredProfileNode{},
	}
	o := CapacityNativeWorkerPoolObservation{Nodes: []CapacityNativeWorkerNode{}, ProfileInventory: &inv}
	raw, err := json.Marshal(o)
	var decoded CapacityNativeWorkerPoolObservation
	if err != nil || json.Unmarshal(raw, &decoded) != nil || decoded.ProfileInventory == nil {
		t.Fatal("closed new inventory unavailable", err)
	}
	for _, fault := range []string{"escaped-key", "null", "wrong-case", "missing-array", "null-array", "unknown-schema"} {
		bad := string(raw)
		switch fault {
		case "escaped-key":
			bad = strings.Replace(bad, "\"profile_inventory\"", "\"\\u0070rofile_inventory\"", 1)
		case "null":
			bad = strings.Replace(bad, string(mustNativeProfileJSON(t, inv)), "null", 1)
		case "wrong-case":
			bad = strings.Replace(bad, "\"profile_inventory\"", "\"Profile_Inventory\"", 1)
		case "missing-array":
			bad = strings.Replace(bad, ",\"unregistered_nodes\":[]", "", 1)
		case "null-array":
			bad = strings.Replace(bad, "\"unregistered_nodes\":[]", "\"unregistered_nodes\":null", 1)
		case "unknown-schema":
			bad = strings.Replace(bad, CapacityNativeWorkerProfileInventorySchema, "unknown", 1)
		}
		if json.Unmarshal([]byte(bad), &decoded) == nil {
			t.Fatal("profile inventory framing accepted", fault)
		}
	}
}

func mustNativeProfileJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNativeProfileTransitionPrivatePermitCopiesShareClosureAndNeverFormatToken(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{17}, 32))
	c := CapacityNativeWorkerProfileTransitionContext{
		Schema:       CapacityNativeWorkerProfileTransitionContextSchema,
		PermitOrigin: CapacityNativeWorkerProfileTransitionOrigin,
		TransitionID: "11111111-1111-4111-8111-111111111111",
		Actor:        CapacityNativeWorkerMemberEndpoint{Capability: "ensure_native_worker_pool"},
		NotAfter:     time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	c.Parent.TransitionID = c.TransitionID
	rawContext := mustNativeProfileJSON(t, c)
	var decodedContext CapacityNativeWorkerProfileTransitionContext
	if err := json.Unmarshal(rawContext, &decodedContext); err != nil {
		t.Fatal("typed UTC context framing refused", err)
	}
	literalTime := mustNativeProfileJSON(t, c.NotAfter)
	escapedTime := bytes.Replace(literalTime, []byte("Z"), []byte(`\u005a`), 1)
	escapedContext := bytes.Replace(rawContext, literalTime, escapedTime, 1)
	if bytes.Equal(rawContext, escapedContext) || json.Unmarshal(escapedContext, &decodedContext) == nil {
		t.Fatal("escaped UTC lexeme accepted by new context codec")
	}
	permit, err := NewCapacityNativeWorkerProfileTransitionPermit(c, token)
	if err != nil {
		t.Fatal(err)
	}
	copied := permit
	for _, v := range []any{permit, &permit, *permit.state, permit.state} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(verb, v), token) || strings.Contains(fmt.Sprintf(verb, v), c.TransitionID) {
				t.Fatal("private profile permit formatted")
			}
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("ordinary JSON exported a private permit")
		}
	}
	var out bytes.Buffer
	if err := copied.WritePrivateJSON(&out); err != nil || !bytes.Contains(out.Bytes(), []byte(token)) {
		t.Fatal("explicit private wire missing", err)
	}
	if err := permit.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := copied.PublicContext(); err == nil || copied.WritePrivateJSON(&bytes.Buffer{}) == nil {
		t.Fatal("copied permit survived shared closure")
	}
}
