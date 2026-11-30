package model

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNativeWorkloadPermitHasOneCopiedPrivateLifetime(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{23}, 32))
	ctx := CapacityNativeWorkerWorkloadEvictionContext{Schema: CapacityNativeWorkerWorkloadEvictionContextSchema, PermitOrigin: CapacityNativeWorkerWorkloadZeroIdleOrigin, PermitID: "private-permit-selector", Actor: CapacityNativeWorkerMemberEndpoint{Capability: "destroy_native_worker_pod_placement"}}
	permit, err := NewCapacityNativeWorkerWorkloadEvictionPermit(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	copy := permit
	if _, err = json.Marshal(permit); err == nil {
		t.Fatal("ordinary JSON disclosed a private carrier")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		got := fmt.Sprintf(format, permit)
		if strings.Contains(got, token) || strings.Contains(got, ctx.PermitID) {
			t.Fatal("diagnostic disclosed private grant")
		}
	}
	var wire bytes.Buffer
	if err = copy.WritePrivateJSON(&wire); err != nil || !bytes.Contains(wire.Bytes(), []byte(token)) {
		t.Fatal("explicit private wire lost original token", err)
	}
	if err = permit.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = copy.PublicContext(); err == nil {
		t.Fatal("copied carrier survived its shared close")
	}
	if err = copy.WritePrivateJSON(&bytes.Buffer{}); err == nil {
		t.Fatal("closed copy serialized token")
	}
	if err = copy.Close(); err != nil {
		t.Fatal("copied Close was not idempotent", err)
	}
}

func TestNativeWorkloadOriginalCannotLeakThroughNormalRepresentations(t *testing.T) {
	secret := "ci-private-workload-original"
	original := CapacityNativeWorkerWorkloadEvictionReceive{Schema: CapacityNativeWorkerWorkloadEvictionReceiveSchema, SettlementToken: secret, OriginalReturn: []byte(secret)}
	if _, err := json.Marshal(original); err == nil {
		t.Fatal("ordinary JSON accepted a private original")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, original), secret) {
			t.Fatal("original diagnostic leaked secret")
		}
	}
	raw, err := original.PrivateJSON()
	if err != nil || !bytes.Contains(raw, []byte(secret)) {
		t.Fatal("explicit original custody did not preserve bytes", err)
	}
	clear(raw)
}
