package model

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNativeAdmittedRetirementPrivateCarrierCopiesShareStickyClose(t *testing.T) {
	c := CapacityNativeWorkerAdmittedRetirementContext{Schema: CapacityNativeWorkerAdmittedRetirementContextSchema, PermitOrigin: CapacityNativeWorkerAdmittedRetirementOrigin, Actor: CapacityNativeWorkerMemberEndpoint{Capability: "destroy_native_worker"}, Node: CapacityNativeWorkerMemberNode{Name: "nw-original"}}
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{73}, 32))
	v, e := NewCapacityNativeWorkerAdmittedRetirementPermit(c, token)
	if e != nil {
		t.Fatal(e)
	}
	copyOf := v
	c.Node.Name = "mutated-input"
	public, e := copyOf.PublicContext()
	if e != nil || public.Node.Name != "nw-original" {
		t.Fatal("private context aliases caller", e)
	}
	public.Node.Name = "mutated-output"
	if again, e := v.PublicContext(); e != nil || again.Node.Name != "nw-original" {
		t.Fatal("private context aliases public copy", e)
	}
	received := CapacityNativeWorkerAdmittedRetirementReceive{Schema: CapacityNativeWorkerAdmittedRetirementReceiveSchema, SettlementToken: token, OriginalReturn: []byte("private-provider-original")}
	wire := capacityNativeWorkerAdmittedRetirementPermitWire{SettlementToken: token}
	for _, carrier := range []any{v, &v, copyOf, v.state, *v.state, wire, &wire, received, &received, struct {
		Private CapacityNativeWorkerAdmittedRetirementPermit
	}{v}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%+d", "%f", "%e", "%g", "%b", "%o", "%U", "%c", "%t"} {
			value := fmt.Sprintf(format, carrier)
			if strings.Contains(value, token) || strings.Contains(value, "private-provider-original") || strings.Contains(value, "nw-original") {
				t.Fatal("supported diagnostic verb exposed private carrier")
			}
		}
		if raw, e := json.Marshal(carrier); e == nil || bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, received.OriginalReturn) {
			t.Fatal("ordinary JSON exposed private carrier")
		}
	}
	var output bytes.Buffer
	if e = v.WritePrivateJSON(&output); e != nil {
		t.Fatal(e)
	}
	var actual struct {
		Schema            string                                        `json:"schema"`
		Context           CapacityNativeWorkerAdmittedRetirementContext `json:"context"`
		State             string                                        `json:"state"`
		MutationPermitted bool                                          `json:"mutation_permitted"`
		SettlementToken   string                                        `json:"settlement_token"`
	}
	if json.Unmarshal(output.Bytes(), &actual) != nil || actual.Schema != CapacityNativeWorkerAdmittedRetirementPermitSchema || actual.Context.PermitOrigin != CapacityNativeWorkerAdmittedRetirementOrigin || actual.State != "redeemed" || !actual.MutationPermitted || actual.SettlementToken != token {
		t.Fatal("explicit private transport lost exact wire")
	}
	if raw, e := received.PrivateJSON(); e != nil || !bytes.Contains(raw, []byte(token)) {
		t.Fatal("explicit original transport unavailable", e)
	}
	if e = copyOf.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = v.PublicContext(); e == nil {
		t.Fatal("copied close did not close original handle")
	}
	if v.WritePrivateJSON(&output) == nil || copyOf.WritePrivateJSON(&output) == nil {
		t.Fatal("closed copy serialized a token")
	}
	if e = v.Close(); e != nil {
		t.Fatal("close was not idempotent", e)
	}
	var zero CapacityNativeWorkerAdmittedRetirementPermit
	if zero.WritePrivateJSON(&output) == nil {
		t.Fatal("zero handle serialized")
	}
	if _, e = NewCapacityNativeWorkerAdmittedRetirementPermit(c, token+"="); e == nil {
		t.Fatal("noncanonical token accepted")
	}
	c.PermitOrigin = "pre_admission_abort"
	if _, e = NewCapacityNativeWorkerAdmittedRetirementPermit(c, token); e == nil {
		t.Fatal("abort context borrowed admitted carrier")
	}
}
