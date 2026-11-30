package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNativeMemberInstallerEnrollmentInputsRetainLegacyAndClosedPrivateWire(t *testing.T) {
	legacy := nativeMemberInstallerSingletonInventory{Enrollment: nativeMemberInstallerEnrollmentRefs{Mode: "dedicated_agent_token_v1", ServerTokenFile: "/var/lib/rancher/k3s/server/token", AgentTokenFile: "/etc/rancher/k3s/native-agent-token"}}
	// This is the pre-extension wire: removing the omitted opt-in must not alter
	// the older inventory's field order or bytes, including its null slices.
	type oldEnrollment struct {
		OwnerJournalRoot           string                                    `json:"owner_journal_root"`
		OwnerJournalPublicKey      string                                    `json:"owner_journal_public_key"`
		Mode                       string                                    `json:"mode"`
		ServerTokenFile            string                                    `json:"server_token_file"`
		AgentTokenFile             string                                    `json:"agent_token_file"`
		AgentCredentialConsumerIDs []string                                  `json:"agent_credential_consumer_ids"`
		Agents                     []nativeMemberInstallerAgentEnrollmentRef `json:"agents"`
		OwnerRefresh               nativeMemberInstallerLocalFilePin         `json:"owner_refresh"`
	}
	e := legacy.Enrollment
	before, err := json.Marshal(oldEnrollment{e.OwnerJournalRoot, e.OwnerJournalPublicKey, e.Mode, e.ServerTokenFile, e.AgentTokenFile, e.AgentCredentialConsumerIDs, e.Agents, e.OwnerRefresh})
	if err != nil {
		t.Fatal("legacy wire encoding refused")
	}
	wire := nativeMemberInstallerInventoryInputsWire(legacy)
	after, err := json.Marshal(wire.Enrollment)
	if err != nil || !bytes.Equal(before, after) || nativeMemberInstallerEnrollmentServerInputPath(e) != e.ServerTokenFile {
		t.Fatal("omitted enrollment input block changed legacy bytes or path")
	}
	policy := nativeMemberInstallerEnrollmentExistingInputs{Schema: nativeMemberEnrollmentExistingInputsSchema, ConfigurationBeforeSHA256: strings.Repeat("a", 64), AgentInputBefore: nativeMemberInstallerLocalFilePin{Path: "/etc/rancher/k3s/old-agent", SHA256: strings.Repeat("b", 64)}, ServerInputBefore: nativeMemberInstallerLocalFilePin{Path: "/etc/rancher/k3s/token", SHA256: strings.Repeat("c", 64)}}
	legacy.Enrollment.ExistingInputs = &policy
	if !nativeMemberInstallerEnrollmentInputsValid(legacy.Enrollment) || nativeMemberInstallerEnrollmentServerInputPath(legacy.Enrollment) != policy.ServerInputBefore.Path {
		t.Fatal("distinct protected input opt-in refused")
	}
	raw, err := legacy.marshalPrivateJSON()
	decoded, decodeErr := nativeMemberInstallerDecodeInventoryInputs(raw)
	if err != nil || decodeErr != nil || decoded.Enrollment.ExistingInputs == nil || *decoded.Enrollment.ExistingInputs != policy {
		t.Fatal("nested redactor lost private inventory input fields")
	}
	if !bytes.Contains(raw, []byte(`"existing_inputs":{"schema":"native_placement_enrollment_existing_inputs_v1"`)) {
		t.Fatal("private wire omitted or relabeled opt-in")
	}
	for _, fault := range []string{"null", "missing", "escaped", "unknown"} {
		t.Run(fault, func(t *testing.T) {
			broken := bytes.Clone(raw)
			switch fault {
			case "null":
				exact, _ := json.Marshal(nativeMemberEnrollmentExistingInputsWire(policy))
				broken = bytes.Replace(broken, exact, []byte("null"), 1)
			case "missing":
				broken = bytes.Replace(broken, []byte(`"configuration_before_sha256":"`+policy.ConfigurationBeforeSHA256+`",`), nil, 1)
			case "escaped":
				broken = bytes.Replace(broken, []byte(`"existing_inputs":`), []byte(`"existing_\u0069nputs":`), 1)
			case "unknown":
				broken = bytes.Replace(broken, []byte(`"existing_inputs":{`), []byte(`"existing_inputs":{"unexpected":true,`), 1)
			}
			if bytes.Equal(raw, broken) {
				t.Fatal("CI fault did not change input")
			}
			if _, err := nativeMemberInstallerDecodeInventoryInputs(broken); err == nil {
				t.Fatal("malformed opt-in became legacy or accepted configuration")
			}
		})
	}
	for _, path := range []string{legacy.Enrollment.AgentTokenFile, legacy.Enrollment.ServerTokenFile, "/var/lib/rancher/k3s/server/agent-token"} {
		changed := legacy.Enrollment
		x := policy
		x.AgentInputBefore.Path = path
		changed.ExistingInputs = &x
		if nativeMemberInstallerEnrollmentInputsValid(changed) {
			t.Fatal("input/output path collision accepted")
		}
	}
}

func TestNativeMemberInstallerEnrollmentInputOriginalFramingAndRedaction(t *testing.T) {
	at := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	file := nativeMemberOwnerEnrollmentInputFile{Path: "/etc/rancher/k3s/token", ResolvedPath: "/etc/rancher/k3s/token", Device: 1, Inode: 2, Links: 1, Mode: 0600, Size: 80, SHA256: strings.Repeat("c", 64), CredentialSHA256: strings.Repeat("d", 64), Encoding: "k3s_secure_token_v1", ObservedUser: "server"}
	p := nativeMemberOwnerEnrollmentExistingInputsOriginal{Schema: nativeMemberEnrollmentExistingInputsKind, Step: "server_prepare", StartedAt: at, CompletedAt: at, InputPolicySHA256: strings.Repeat("e", 64), LegacyAgentBefore: &file, LegacyAgentAfter: &file, ServerInputBefore: file, ServerInputAfter: file, ServerOutputBefore: file, ServerOutputAfter: file}
	raw, err := json.Marshal(nativeMemberEnrollmentInputsPrivateWire(p))
	decoded, decodeErr := nativeMemberDecodeEnrollmentInputs(raw)
	if err != nil || decodeErr != nil || decoded.LegacyAgentBefore == nil || *decoded.LegacyAgentBefore != file || decoded.ServerInputBefore != file {
		t.Fatal("explicit private original wire refused")
	}
	// Owned optional values may be changed after decoding without aliasing the
	// private wire's pointers. This does not make an observed filesystem fact.
	decoded.LegacyAgentBefore.Inode++
	if p.LegacyAgentBefore.Inode != 2 {
		t.Fatal("decoded optional retained caller storage")
	}
	for _, fault := range []string{"null-file", "null-optional", "missing-uid", "fraction", "bad-time", "alias", "extra", "reorder"} {
		t.Run(fault, func(t *testing.T) {
			broken := bytes.Clone(raw)
			switch fault {
			case "null-file":
				exact, _ := json.Marshal(nativeMemberEnrollmentInputFileWire(file))
				broken = bytes.Replace(broken, []byte(`"server_input_before":`+string(exact)), []byte(`"server_input_before":null`), 1)
			case "null-optional":
				exact, _ := json.Marshal(nativeMemberEnrollmentInputFileWire(file))
				broken = bytes.Replace(broken, []byte(`"legacy_agent_before":`+string(exact)), []byte(`"legacy_agent_before":null`), 1)
			case "missing-uid":
				broken = bytes.Replace(broken, []byte(`"uid":0,`), nil, 1)
			case "fraction":
				broken = bytes.Replace(broken, []byte(`"inode":2`), []byte(`"inode":2.0`), 1)
			case "bad-time":
				broken = bytes.Replace(broken, []byte(`2026-01-01T00:00:00Z`), []byte(`2026-01-01T00:00:00+00:00`), 1)
			case "alias":
				broken = bytes.Replace(broken, []byte(`"server_input_before":`), []byte(`"server_input_\u0062efore":`), 1)
			case "extra":
				broken = bytes.Replace(broken, []byte(`"step":`), []byte(`"unknown":false,"step":`), 1)
			case "reorder":
				broken = bytes.Replace(broken, []byte(`"device":1,"inode":2`), []byte(`"inode":2,"device":1`), 1)
			}
			if bytes.Equal(broken, raw) {
				t.Fatal("original framing fault did not change bytes")
			}
			if _, err := nativeMemberDecodeEnrollmentInputs(broken); err == nil {
				t.Fatal("noncanonical private original accepted")
			}
		})
	}
	for _, v := range []any{file, &file, p, &p, nativeMemberInstallerEnrollmentExistingInputs{ConfigurationBeforeSHA256: strings.Repeat("c", 64)}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(format, v), strings.Repeat("c", 64)) {
				t.Fatal("diagnostic exposed private hash")
			}
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("ordinary JSON exposed a private enrollment object")
		}
	}
}
