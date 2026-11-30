package repository

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

const nativeMemberEnrollmentExistingInputsSchema = "native_placement_enrollment_existing_inputs_v1"
const nativeMemberEnrollmentExistingInputsKind = "native_placement_enrollment_existing_inputs_original_v1"

// Opt-in preimages are protected by the singleton inventory pin. The server
// input is separate from the fixed generated server output; neither is a new
// agent credential. Omission keeps the original enrollment contract.
type nativeMemberInstallerEnrollmentExistingInputs struct {
	Schema                    string                            `json:"schema"`
	ConfigurationBeforeSHA256 string                            `json:"configuration_before_sha256"`
	AgentInputBefore          nativeMemberInstallerLocalFilePin `json:"agent_input_before"`
	ServerInputBefore         nativeMemberInstallerLocalFilePin `json:"server_input_before"`
}

type nativeMemberOwnerEnrollmentInputFile struct {
	Path                string `json:"path"`
	ResolvedPath        string `json:"resolved_path"`
	Device              uint64 `json:"device"`
	Inode               uint64 `json:"inode"`
	Links               uint64 `json:"links"`
	UID                 uint32 `json:"uid"`
	Mode                uint32 `json:"mode"`
	Size                int64  `json:"size"`
	ModifiedSeconds     int64  `json:"modified_seconds"`
	ModifiedNanoseconds int32  `json:"modified_nanoseconds"`
	ChangedSeconds      int64  `json:"changed_seconds"`
	ChangedNanoseconds  int32  `json:"changed_nanoseconds"`
	SHA256              string `json:"sha256"`
	CredentialSHA256    string `json:"credential_sha256"`
	Encoding            string `json:"encoding"`
	ObservedUser        string `json:"observed_user"`
}

type nativeMemberOwnerEnrollmentExistingInputsOriginal struct {
	Schema                   string                                `json:"schema"`
	Scope                    nativeMemberInstallerOwnerScope       `json:"scope"`
	SystemSourceCommit       string                                `json:"system_source_commit"`
	Step                     string                                `json:"step"`
	HostMachineIDSHA256      string                                `json:"host_machine_id_sha256"`
	StartedAt                time.Time                             `json:"started_at"`
	CompletedAt              time.Time                             `json:"completed_at"`
	InputPolicySHA256        string                                `json:"input_policy_sha256"`
	LegacyAgentBefore        *nativeMemberOwnerEnrollmentInputFile `json:"legacy_agent_before,omitempty"`
	LegacyAgentAfter         *nativeMemberOwnerEnrollmentInputFile `json:"legacy_agent_after,omitempty"`
	ServerInputBefore        nativeMemberOwnerEnrollmentInputFile  `json:"server_input_before"`
	ServerInputAfter         nativeMemberOwnerEnrollmentInputFile  `json:"server_input_after"`
	ServerOutputBefore       nativeMemberOwnerEnrollmentInputFile  `json:"server_output_before"`
	ServerOutputAfter        nativeMemberOwnerEnrollmentInputFile  `json:"server_output_after"`
	ServerInputCASOriginalID string                                `json:"server_input_cas_original_id,omitempty"`
}

type nativeMemberEnrollmentExistingInputsWire nativeMemberInstallerEnrollmentExistingInputs
type nativeMemberEnrollmentInputFileWire nativeMemberOwnerEnrollmentInputFile

// These closed wires have no redacting methods at any nesting level. They are
// used only by private serialization and canonical decoding, never by logs.
type nativeMemberEnrollmentInputsOriginalWire struct {
	Schema                   string                               `json:"schema"`
	Scope                    nativeMemberInstallerOwnerScope      `json:"scope"`
	SystemSourceCommit       string                               `json:"system_source_commit"`
	Step                     string                               `json:"step"`
	HostMachineIDSHA256      string                               `json:"host_machine_id_sha256"`
	StartedAt                time.Time                            `json:"started_at"`
	CompletedAt              time.Time                            `json:"completed_at"`
	InputPolicySHA256        string                               `json:"input_policy_sha256"`
	LegacyAgentBefore        *nativeMemberEnrollmentInputFileWire `json:"legacy_agent_before,omitempty"`
	LegacyAgentAfter         *nativeMemberEnrollmentInputFileWire `json:"legacy_agent_after,omitempty"`
	ServerInputBefore        nativeMemberEnrollmentInputFileWire  `json:"server_input_before"`
	ServerInputAfter         nativeMemberEnrollmentInputFileWire  `json:"server_input_after"`
	ServerOutputBefore       nativeMemberEnrollmentInputFileWire  `json:"server_output_before"`
	ServerOutputAfter        nativeMemberEnrollmentInputFileWire  `json:"server_output_after"`
	ServerInputCASOriginalID string                               `json:"server_input_cas_original_id,omitempty"`
}

type nativeMemberEnrollmentInputsRefsWire struct {
	OwnerJournalRoot           string                                    `json:"owner_journal_root"`
	OwnerJournalPublicKey      string                                    `json:"owner_journal_public_key"`
	Mode                       string                                    `json:"mode"`
	ServerTokenFile            string                                    `json:"server_token_file"`
	AgentTokenFile             string                                    `json:"agent_token_file"`
	AgentCredentialConsumerIDs []string                                  `json:"agent_credential_consumer_ids"`
	Agents                     []nativeMemberInstallerAgentEnrollmentRef `json:"agents"`
	OwnerRefresh               nativeMemberInstallerLocalFilePin         `json:"owner_refresh"`
	ExistingInputs             *nativeMemberEnrollmentExistingInputsWire `json:"existing_inputs,omitempty"`
}

type nativeMemberInventoryInputsWire struct {
	Schema                 string                                    `json:"schema"`
	HostMachineIDSHA256    string                                    `json:"host_machine_id_sha256"`
	ServerNodeName         string                                    `json:"server_node_name"`
	ServerNodeUID          string                                    `json:"server_node_uid"`
	K3sConfigurationFile   string                                    `json:"k3s_configuration_file"`
	K3sConfigurationSHA256 string                                    `json:"k3s_configuration_sha256"`
	ConfigurationDropIns   []nativeMemberInstallerLocalFilePin       `json:"configuration_dropins"`
	UnitFragment           nativeMemberInstallerLocalFilePin         `json:"unit_fragment"`
	UnitDropIns            []nativeMemberInstallerLocalFilePin       `json:"unit_dropins"`
	EnvironmentFiles       []nativeMemberInstallerLocalFilePin       `json:"environment_files"`
	APIOrigins             []string                                  `json:"api_origins"`
	CredentialConsumers    []nativeMemberInstallerCredentialConsumer `json:"credential_consumers"`
	MembershipMode         string                                    `json:"membership_mode"`
	Etcd                   nativeMemberInstallerEtcdPins             `json:"etcd"`
	Enrollment             nativeMemberEnrollmentInputsRefsWire      `json:"enrollment"`
	OwnerSecretReader      *nativeMemberInstallerOwnerSecretReader   `json:"owner_secret_reader,omitempty"`
}

// Explicit wires retain the protected field order without invoking nested
// redactors. They are never returned by an ordinary JSON diagnostic path.
func nativeMemberInstallerInventoryInputsWire(v nativeMemberInstallerSingletonInventory) nativeMemberInventoryInputsWire {
	e := v.Enrollment
	var inputs *nativeMemberEnrollmentExistingInputsWire
	if e.ExistingInputs != nil {
		x := nativeMemberEnrollmentExistingInputsWire(*e.ExistingInputs)
		inputs = &x
	}
	return nativeMemberInventoryInputsWire{v.Schema, v.HostMachineIDSHA256, v.ServerNodeName, v.ServerNodeUID, v.K3sConfigurationFile, v.K3sConfigurationSHA256, v.ConfigurationDropIns, v.UnitFragment, v.UnitDropIns, v.EnvironmentFiles, v.APIOrigins, v.CredentialConsumers, v.MembershipMode, v.Etcd, nativeMemberEnrollmentInputsRefsWire{e.OwnerJournalRoot, e.OwnerJournalPublicKey, e.Mode, e.ServerTokenFile, e.AgentTokenFile, e.AgentCredentialConsumerIDs, e.Agents, e.OwnerRefresh, inputs}, v.OwnerSecretReader}
}

func nativeMemberInstallerDecodeInventoryInputs(raw []byte) (nativeMemberInstallerSingletonInventory, error) {
	var w nativeMemberInventoryInputsWire
	if nativeMemberInstallerContractJSONBound(raw, &w, nativeMemberCustodyMaxOriginalBytes) != nil {
		return nativeMemberInstallerSingletonInventory{}, errNativeMember
	}
	e := w.Enrollment
	var inputs *nativeMemberInstallerEnrollmentExistingInputs
	if e.ExistingInputs != nil {
		x := nativeMemberInstallerEnrollmentExistingInputs(*e.ExistingInputs)
		inputs = &x
	}
	return nativeMemberInstallerSingletonInventory{w.Schema, w.HostMachineIDSHA256, w.ServerNodeName, w.ServerNodeUID, w.K3sConfigurationFile, w.K3sConfigurationSHA256, w.ConfigurationDropIns, w.UnitFragment, w.UnitDropIns, w.EnvironmentFiles, w.APIOrigins, w.CredentialConsumers, w.MembershipMode, w.Etcd, nativeMemberInstallerEnrollmentRefs{e.OwnerJournalRoot, e.OwnerJournalPublicKey, e.Mode, e.ServerTokenFile, e.AgentTokenFile, e.AgentCredentialConsumerIDs, e.Agents, e.OwnerRefresh, inputs}, w.OwnerSecretReader}, nil
}

func (nativeMemberInstallerEnrollmentExistingInputs) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerEnrollmentExistingInputs) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentInputFile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentInputFile) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberOwnerEnrollmentExistingInputsOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberOwnerEnrollmentExistingInputsOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberInstallerEnrollmentInputsValid(e nativeMemberInstallerEnrollmentRefs) bool {
	p := e.ExistingInputs
	if p == nil {
		return true
	}
	if p.Schema != nativeMemberEnrollmentExistingInputsSchema || !nativeMemberCustodySHA(p.ConfigurationBeforeSHA256) || !nativeMemberCustodySHA(p.AgentInputBefore.SHA256) || !nativeMemberCustodySHA(p.ServerInputBefore.SHA256) || e.ServerTokenFile != "/var/lib/rancher/k3s/server/token" {
		return false
	}
	seen := map[string]bool{}
	for _, path := range []string{p.AgentInputBefore.Path, p.ServerInputBefore.Path, e.AgentTokenFile, e.ServerTokenFile, "/var/lib/rancher/k3s/server/agent-token"} {
		if !nativeMemberInstallerPath(path) || seen[path] {
			return false
		}
		seen[path] = true
	}
	return true
}
func nativeMemberInstallerEnrollmentServerInputPath(e nativeMemberInstallerEnrollmentRefs) string {
	if e.ExistingInputs != nil {
		return e.ExistingInputs.ServerInputBefore.Path
	}
	return e.ServerTokenFile
}
func nativeMemberEnrollmentInputsPolicySHA(p nativeMemberInstallerEnrollmentExistingInputs) string {
	raw, e := json.Marshal(nativeMemberEnrollmentExistingInputsWire(p))
	if e != nil {
		return ""
	}
	defer clear(raw)
	return nativeMemberRawSHA(raw)
}
func nativeMemberEnrollmentInputsPrivateWire(p nativeMemberOwnerEnrollmentExistingInputsOriginal) nativeMemberEnrollmentInputsOriginalWire {
	var before, after *nativeMemberEnrollmentInputFileWire
	if p.LegacyAgentBefore != nil {
		x := nativeMemberEnrollmentInputFileWire(*p.LegacyAgentBefore)
		before = &x
	}
	if p.LegacyAgentAfter != nil {
		x := nativeMemberEnrollmentInputFileWire(*p.LegacyAgentAfter)
		after = &x
	}
	return nativeMemberEnrollmentInputsOriginalWire{p.Schema, p.Scope, p.SystemSourceCommit, p.Step, p.HostMachineIDSHA256, p.StartedAt, p.CompletedAt, p.InputPolicySHA256, before, after, nativeMemberEnrollmentInputFileWire(p.ServerInputBefore), nativeMemberEnrollmentInputFileWire(p.ServerInputAfter), nativeMemberEnrollmentInputFileWire(p.ServerOutputBefore), nativeMemberEnrollmentInputFileWire(p.ServerOutputAfter), p.ServerInputCASOriginalID}
}
func nativeMemberDecodeEnrollmentInputs(raw []byte) (nativeMemberOwnerEnrollmentExistingInputsOriginal, error) {
	var w nativeMemberEnrollmentInputsOriginalWire
	if nativeMemberOwnerDecode(raw, &w) != nil || nativeMemberInstallerContractJSONBound(raw, &w, nativeMemberCustodyMaxOriginalBytes) != nil {
		return nativeMemberOwnerEnrollmentExistingInputsOriginal{}, errNativeMember
	}
	var before, after *nativeMemberOwnerEnrollmentInputFile
	if w.LegacyAgentBefore != nil {
		x := nativeMemberOwnerEnrollmentInputFile(*w.LegacyAgentBefore)
		before = &x
	}
	if w.LegacyAgentAfter != nil {
		x := nativeMemberOwnerEnrollmentInputFile(*w.LegacyAgentAfter)
		after = &x
	}
	return nativeMemberOwnerEnrollmentExistingInputsOriginal{w.Schema, w.Scope, w.SystemSourceCommit, w.Step, w.HostMachineIDSHA256, w.StartedAt, w.CompletedAt, w.InputPolicySHA256, before, after, nativeMemberOwnerEnrollmentInputFile(w.ServerInputBefore), nativeMemberOwnerEnrollmentInputFile(w.ServerInputAfter), nativeMemberOwnerEnrollmentInputFile(w.ServerOutputBefore), nativeMemberOwnerEnrollmentInputFile(w.ServerOutputAfter), w.ServerInputCASOriginalID}, nil
}
func nativeMemberEnrollmentInputFileValid(f nativeMemberOwnerEnrollmentInputFile) bool {
	if !nativeMemberInstallerPath(f.Path) || !nativeMemberInstallerPath(f.ResolvedPath) || f.Device == 0 || f.Inode == 0 || f.Links != 1 || f.UID != 0 || f.Mode != 0600 || f.Size < 1 || f.Size > 4096 || f.ModifiedNanoseconds < 0 || f.ModifiedNanoseconds >= 1e9 || f.ChangedNanoseconds < 0 || f.ChangedNanoseconds >= 1e9 || !nativeMemberCustodySHA(f.SHA256) || !nativeMemberCustodySHA(f.CredentialSHA256) {
		return false
	}
	return f.Encoding == "password_v1" && (f.ObservedUser == "unspecified" || f.ObservedUser == "server") || (f.Encoding == "k3s_secure_token_v1" || f.Encoding == "username_password_v1") && (f.ObservedUser == "node" || f.ObservedUser == "server")
}
func nativeMemberEnrollmentInputDistinct(files ...nativeMemberOwnerEnrollmentInputFile) bool {
	for i, a := range files {
		for _, b := range files[:i] {
			if a.Path == b.Path || a.Device == b.Device && a.Inode == b.Inode {
				return false
			}
		}
	}
	return true
}

// K3s startup rewrites the generated token with os.WriteFile. Its identity
// and bytes must be preserved; only that write's four mtime/ctime values may
// differ across A. Each individual FD read still brackets stable metadata.
func nativeMemberEnrollmentPreservedOutput(a, b nativeMemberOwnerEnrollmentInputFile) bool {
	a.ModifiedSeconds, a.ModifiedNanoseconds, a.ChangedSeconds, a.ChangedNanoseconds = 0, 0, 0, 0
	b.ModifiedSeconds, b.ModifiedNanoseconds, b.ChangedSeconds, b.ChangedNanoseconds = 0, 0, 0, 0
	return a == b
}

func nativeMemberEnrollmentServerOutput(f nativeMemberOwnerEnrollmentInputFile, path string) bool {
	return nativeMemberEnrollmentInputFileValid(f) && f.Path == path && f.Encoding == "k3s_secure_token_v1" && f.ObservedUser == "server"
}

// The protected opt-in, never the mere presence of a receipt original, selects
// this interpretation. The ordinary step's pre-command CAS checks stay intact.
func (v *nativeMemberOwnerVerifier) enrollmentInputsStep(s *nativeMemberOwnerStep, id string, before, after nativeMemberOwnerEnrollmentProcessOriginal, command nativeMemberOwnerCommandOriginal, tokenBefore, tokenAfter nativeMemberOwnerTokenReadOriginal) error {
	refs := v.inventory.Enrollment
	if refs.ExistingInputs == nil || s.value.Step == "agent_migrate" {
		return nil
	}
	if !nativeMemberInstallerEnrollmentInputsValid(refs) {
		return errNativeMember
	}
	proofID := id + "-existing-inputs"
	p, e := nativeMemberDecodeEnrollmentInputs(s.raw[proofID])
	a := s.value
	policy := refs.ExistingInputs
	if e != nil || s.kind[proofID] != nativeMemberEnrollmentExistingInputsKind || p.Schema != nativeMemberEnrollmentExistingInputsKind || p.Scope != v.scope || p.SystemSourceCommit != v.descriptor.SystemSourceCommit || p.Step != a.Step || p.HostMachineIDSHA256 != v.inventory.HostMachineIDSHA256 || p.InputPolicySHA256 != nativeMemberEnrollmentInputsPolicySHA(*policy) || p.StartedAt.Before(a.StartedAt) || p.CompletedAt.After(a.CompletedAt) || p.StartedAt.After(command.StartedAt) || p.CompletedAt.Before(command.CompletedAt) {
		return errNativeMember
	}
	if _, e = v.clock(p.StartedAt, p.CompletedAt, true); e != nil {
		return e
	}
	for _, f := range []nativeMemberOwnerEnrollmentInputFile{p.ServerInputBefore, p.ServerInputAfter, p.ServerOutputBefore, p.ServerOutputAfter} {
		if !nativeMemberEnrollmentInputFileValid(f) || f.ObservedUser != "server" {
			return errNativeMember
		}
	}
	if p.ServerInputBefore.Path != policy.ServerInputBefore.Path || p.ServerInputAfter.Path != policy.ServerInputBefore.Path || p.ServerInputBefore.SHA256 != policy.ServerInputBefore.SHA256 || p.ServerInputBefore.ResolvedPath != p.ServerInputAfter.ResolvedPath || !nativeMemberEnrollmentServerOutput(p.ServerOutputBefore, refs.ServerTokenFile) || !nativeMemberEnrollmentServerOutput(p.ServerOutputAfter, refs.ServerTokenFile) || !nativeMemberEnrollmentInputDistinct(p.ServerInputBefore, p.ServerOutputBefore) || !nativeMemberEnrollmentInputDistinct(p.ServerInputAfter, p.ServerOutputAfter) || p.ServerInputBefore.CredentialSHA256 != p.ServerOutputBefore.CredentialSHA256 || tokenBefore.File.Path != refs.ServerTokenFile || tokenBefore.File.SHA256 != p.ServerOutputBefore.SHA256 || tokenBefore.File.CredentialSHA256 != p.ServerOutputBefore.CredentialSHA256 || tokenAfter.File.CredentialSHA256 == p.ServerOutputBefore.CredentialSHA256 || tokenAfter.File.CredentialSHA256 == p.ServerOutputAfter.CredentialSHA256 || before.TokenFile != policy.ServerInputBefore.Path || after.TokenFile != policy.ServerInputBefore.Path {
		return errNativeMember
	}
	var output nativeMemberOwnerTokenReadOriginal
	if !s.decode(id+"-server-token-after", "native_placement_token_file_read_v1", &output) || output.File.Path != refs.ServerTokenFile || output.File.SHA256 != p.ServerOutputAfter.SHA256 || output.File.CredentialSHA256 != p.ServerOutputAfter.CredentialSHA256 {
		return errNativeMember
	}
	switch a.Step {
	case "server_prepare":
		configurationCAS, agentCreation := 0, 0
		for _, casID := range a.FileCASOriginalIDs {
			var cas nativeMemberOwnerEnrollmentFileOriginal
			if !s.decode(casID, "native_placement_enrollment_file_original_v1", &cas) {
				return errNativeMember
			}
			if cas.Path == v.inventory.K3sConfigurationFile {
				if cas.BeforeSHA256 != policy.ConfigurationBeforeSHA256 || cas.AfterSHA256 != v.inventory.K3sConfigurationSHA256 {
					return errNativeMember
				}
				configurationCAS++
			}
			if casID == id+"-agent-input-create" && cas.Path == refs.AgentTokenFile && cas.BeforeSHA256 == "" {
				agentCreation++
			}
		}
		if configurationCAS != 1 || agentCreation != 1 {
			return errNativeMember
		}
		if p.LegacyAgentBefore == nil || p.LegacyAgentAfter == nil || !nativeMemberEnrollmentInputFileValid(*p.LegacyAgentBefore) || !nativeMemberEnrollmentInputFileValid(*p.LegacyAgentAfter) || p.LegacyAgentBefore.Path != policy.AgentInputBefore.Path || p.LegacyAgentBefore.SHA256 != policy.AgentInputBefore.SHA256 || *p.LegacyAgentBefore != *p.LegacyAgentAfter || !nativeMemberEnrollmentInputDistinct(*p.LegacyAgentBefore, p.ServerInputBefore, p.ServerOutputBefore) || p.ServerInputBefore != p.ServerInputAfter || !nativeMemberEnrollmentPreservedOutput(p.ServerOutputBefore, p.ServerOutputAfter) || p.ServerInputCASOriginalID != "" || tokenAfter.File.CredentialSHA256 == p.LegacyAgentBefore.CredentialSHA256 || before.ConfigurationFile != v.inventory.K3sConfigurationFile || after.ConfigurationFile != v.inventory.K3sConfigurationFile || before.ConfigurationSHA256 != policy.ConfigurationBeforeSHA256 || after.ConfigurationSHA256 != v.inventory.K3sConfigurationSHA256 {
			return errNativeMember
		}
	case "server_rotate":
		if p.LegacyAgentBefore != nil || p.LegacyAgentAfter != nil || p.ServerInputCASOriginalID != id+"-server-input-cas" || !nativeMemberEnrollmentServerOutput(p.ServerInputAfter, policy.ServerInputBefore.Path) || p.ServerInputAfter.SHA256 != p.ServerOutputAfter.SHA256 || p.ServerInputAfter.CredentialSHA256 != p.ServerOutputAfter.CredentialSHA256 || p.ServerOutputBefore.CredentialSHA256 == p.ServerOutputAfter.CredentialSHA256 || p.ServerOutputBefore.SHA256 == p.ServerOutputAfter.SHA256 || p.ServerOutputBefore.Device != p.ServerOutputAfter.Device || p.ServerOutputBefore.Inode != p.ServerOutputAfter.Inode || p.ServerInputBefore.Device == p.ServerInputAfter.Device && p.ServerInputBefore.Inode == p.ServerInputAfter.Inode || before.ConfigurationFile != v.inventory.K3sConfigurationFile || after.ConfigurationFile != v.inventory.K3sConfigurationFile || before.ConfigurationSHA256 != v.inventory.K3sConfigurationSHA256 || after.ConfigurationSHA256 != v.inventory.K3sConfigurationSHA256 {
			return errNativeMember
		}
		for _, casID := range a.FileCASOriginalIDs {
			if casID == p.ServerInputCASOriginalID {
				return errNativeMember
			}
		}
		var cas nativeMemberOwnerEnrollmentFileOriginal
		if !s.decode(p.ServerInputCASOriginalID, "native_placement_enrollment_file_original_v1", &cas) || cas.Schema != "native_placement_enrollment_file_original_v1" || cas.Scope != v.scope || cas.SystemSourceCommit != v.descriptor.SystemSourceCommit || cas.Path != policy.ServerInputBefore.Path || cas.UID != 0 || cas.Mode != 0600 || !cas.WriteExposed || !cas.DirectorySynced || cas.BeforeSHA256 != p.ServerInputBefore.SHA256 || cas.AfterSHA256 != p.ServerOutputAfter.SHA256 || cas.StartedAt.Before(command.CompletedAt) || cas.CompletedAt.After(p.CompletedAt) {
			return errNativeMember
		}
		if _, e = v.clock(cas.StartedAt, cas.CompletedAt, true); e != nil {
			return e
		}
	default:
		return errNativeMember
	}
	if s.used == nil {
		s.used = map[string]bool{}
	}
	s.used[proofID] = true
	return nil
}

func (v *nativeMemberOwnerVerifier) enrollmentInputsTransition(a, c *nativeMemberOwnerStep) error {
	if v.inventory.Enrollment.ExistingInputs == nil {
		return nil
	}
	get := func(s *nativeMemberOwnerStep) (nativeMemberOwnerEnrollmentExistingInputsOriginal, error) {
		id := "enrollment-" + s.value.Step + "-" + nativeMemberOwnerScopeSHA(v.scope)[:20] + "-" + nativeMemberRawSHA([]byte(s.value.ConsumerID))[:20] + "-existing-inputs"
		return nativeMemberDecodeEnrollmentInputs(s.raw[id])
	}
	ap, e := get(a)
	if e != nil {
		return e
	}
	cp, e := get(c)
	if e != nil {
		return e
	}
	if ap.ServerInputAfter != cp.ServerInputBefore || ap.ServerOutputAfter != cp.ServerOutputBefore {
		return errNativeMember
	}
	return nil
}

func (v *nativeMemberOwnerVerifier) enrollmentInputsCurrent(output nativeMemberOwnerTokenReadOriginal) error {
	if v.inventory.Enrollment.ExistingInputs == nil {
		return nil
	}
	raw, e := v.get("enrollment-current-token-server-input", "native_placement_token_file_read_v1")
	var input nativeMemberOwnerTokenReadOriginal
	if e != nil || nativeMemberOwnerDecode(raw, &input) != nil || input.Schema != "native_placement_token_file_read_v1" || input.Scope != v.scope || input.SystemSourceCommit != v.descriptor.SystemSourceCommit || input.File.Path != nativeMemberInstallerEnrollmentServerInputPath(v.inventory.Enrollment) || input.File.User != "server" || input.File.Encoding != "k3s_secure_token_v1" || !nativeMemberCustodySHA(input.File.SHA256) || input.File.SHA256 != output.File.SHA256 || input.File.CredentialSHA256 != output.File.CredentialSHA256 || output.File.Encoding != "k3s_secure_token_v1" {
		return errNativeMember
	}
	_, e = v.clock(input.StartedAt, input.CompletedAt, false)
	return e
}
