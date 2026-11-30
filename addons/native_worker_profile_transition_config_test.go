package addons

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func nativeProfileConfigFixture() nativeWorkerProfileTransitionConfig {
	rpc := func(role, leaf string) nativeWorkerRPCFiles {
		return nativeWorkerRPCFiles{BaseURL: "https://" + role + ".invalid:8081", HealthURL: "http://" + role + ".invalid:8080/healthz",
			nativeWorkerTLSFiles: nativeWorkerTLSFiles{ServerCAFile: "/ci-only/ca.pem", ServerCASHA256: strings.Repeat("a", 64),
				ServerCertificateSHA256: strings.Repeat(leaf, 64), ClientCertificateFile: "/ci-only/" + role + ".crt", ClientKeyFile: "/ci-only/" + role + ".key"}}
	}
	return nativeWorkerProfileTransitionConfig{Schema: nativeWorkerProfileTransitionRuntimeSchema, CoreSourceCommit: strings.Repeat("b", 40),
		Policy:      nativeWorkerPolicyPin{ID: uuid.New(), Namespace: "ci", Name: "workers", Version: 1, Checksum: strings.Repeat("c", 64)},
		AEADKeyFile: "/ci-only/PRIVATE_AEAD_REFERENCE", AEADKeySHA256: strings.Repeat("d", 64), Reader: rpc("read", "1"), Writer: rpc("write", "2")}
}

func nativeProfileConfigJSON(t *testing.T, c nativeWorkerProfileTransitionConfig) []byte {
	t.Helper()
	// Explicit private encoding only for synthetic on-disk input. The product
	// type deliberately refuses public JSON diagnostics by value or pointer.
	type wire nativeWorkerProfileTransitionConfig
	raw, err := json.Marshal(wire(c))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNativeProfileTransitionPrivateFramingRequiresExactFieldsAndDedicatedFiles(t *testing.T) {
	c := nativeProfileConfigFixture()
	raw := nativeProfileConfigJSON(t, c)
	if got, err := nativeWorkerProfileTransitionConfigFraming(raw, c.CoreSourceCommit); err != nil || got != c {
		t.Fatal("valid private framing refused", err)
	}
	// Framing is not policy validation, runtime installation or a grant.
	if _, err := nativeWorkerProfileTransitionConfigDecode(raw, model.Manifest{}, c.CoreSourceCommit); err == nil {
		t.Fatal("framing-only fixture installed an unvalidated policy")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for field := range top {
		for _, null := range []bool{false, true} {
			t.Run(fmt.Sprintf("required-%s-null-%t", field, null), func(t *testing.T) {
				var fields map[string]json.RawMessage
				_ = json.Unmarshal(raw, &fields)
				delete(fields, field)
				if null {
					fields[field] = json.RawMessage("null")
				}
				changed, _ := json.Marshal(fields)
				if _, err := nativeWorkerProfileTransitionConfigFraming(changed, c.CoreSourceCommit); err == nil {
					t.Fatal("missing or null private field accepted")
				}
			})
		}
	}
	for name, changed := range map[string][]byte{
		"duplicate": []byte(strings.Replace(string(raw), `"schema":`, `"schema":"other","schema":`, 1)),
		"case":      []byte(strings.Replace(string(raw), `"core_source_commit":`, `"Core_Source_Commit":`, 1)),
		"unknown":   append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"scope_sha256":"caller-cycle"}`)...),
		"trailing":  append(append([]byte{}, raw...), []byte(`{}`)...),
		"oversize":  []byte(strings.Repeat(" ", (256<<10)+1)),
		"utf8":      append([]byte(`{"schema":"`), append([]byte{0xff}, []byte(`"}`)...)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := nativeWorkerProfileTransitionConfigFraming(changed, c.CoreSourceCommit); err == nil {
				t.Fatal("unclosed private input accepted")
			}
		})
	}
	for name, change := range map[string]func(*nativeWorkerProfileTransitionConfig){
		"source":           func(v *nativeWorkerProfileTransitionConfig) { v.CoreSourceCommit = strings.Repeat("e", 40) },
		"policy-id":        func(v *nativeWorkerProfileTransitionConfig) { v.Policy.ID = uuid.Nil },
		"policy-version":   func(v *nativeWorkerProfileTransitionConfig) { v.Policy.Version = 0 },
		"key-path":         func(v *nativeWorkerProfileTransitionConfig) { v.AEADKeyFile = "/ci-only/../key" },
		"key-hash":         func(v *nativeWorkerProfileTransitionConfig) { v.AEADKeySHA256 = "" },
		"client-key-alias": func(v *nativeWorkerProfileTransitionConfig) { v.Writer.ClientKeyFile = v.Reader.ClientKeyFile },
		"client-cert-alias": func(v *nativeWorkerProfileTransitionConfig) {
			v.Writer.ClientCertificateFile = v.Reader.ClientCertificateFile
		},
		"server-alias": func(v *nativeWorkerProfileTransitionConfig) {
			v.Writer.ServerCertificateSHA256 = v.Reader.ServerCertificateSHA256
		},
		"endpoint-alias":  func(v *nativeWorkerProfileTransitionConfig) { v.Writer.BaseURL = v.Reader.BaseURL },
		"unencrypted-rpc": func(v *nativeWorkerProfileTransitionConfig) { v.Reader.BaseURL = "http://read.invalid:8081" },
		"caller-query":    func(v *nativeWorkerProfileTransitionConfig) { v.Reader.BaseURL += "?target=other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := c
			change(&changed)
			if _, err := nativeWorkerProfileTransitionConfigFraming(nativeProfileConfigJSON(t, changed), c.CoreSourceCommit); err == nil {
				t.Fatal("rebound or aliased private authority accepted")
			}
		})
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, key, err := nativeWorkerProfileTransitionConfiguration(canceled, model.Manifest{}, nativeWorkerProfileTransitionFiles{File: "/ci-only/never-read", SHA256: strings.Repeat("a", 64)}); err == nil || key != nil {
		t.Fatal("canceled construction attempted to adopt configuration")
	}
}

func TestNativeProfileTransitionOwnerConfigurationAndLifetimeValuesNeverFormatPrivateData(t *testing.T) {
	c := nativeProfileConfigFixture()
	o := nativeWorkerProfileTransitionOwner{life: &nativeWorkerProfileTransitionOwnerLife{}}
	for _, value := range []any{c, &c, o, &o, *o.life, o.life} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d"} {
			formatted := fmt.Sprintf(format, value)
			if strings.Contains(formatted, "PRIVATE_AEAD_REFERENCE") || strings.Contains(formatted, c.AEADKeySHA256) || strings.Contains(formatted, "ci-only") {
				t.Fatal("private diagnostics escaped through value, pointer or format error")
			}
		}
		if raw, err := json.Marshal(value); err == nil || len(raw) != 0 {
			t.Fatal("private value gained public JSON encoding")
		}
	}
}
