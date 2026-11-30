package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

type nativeMemberInstallerSingletonInventory struct {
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
	Enrollment             nativeMemberInstallerEnrollmentRefs       `json:"enrollment"`
	OwnerSecretReader      *nativeMemberInstallerOwnerSecretReader   `json:"owner_secret_reader,omitempty"`
}

type nativeMemberInstallerCredentialConsumer struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	APIOrigin string `json:"api_origin"`
}
type nativeMemberInstallerEtcdPins struct {
	Peer              nativeMemberInstallerEtcdTLS `json:"peer"`
	LocalHealthOrigin string                       `json:"local_health_origin"`
}
type nativeMemberInstallerEtcdTLS struct {
	Origin                  string `json:"origin"`
	ServerName              string `json:"server_name"`
	CAFile                  string `json:"ca_file"`
	CASHA256                string `json:"ca_sha256"`
	ServerCertificateSHA256 string `json:"server_certificate_sha256"`
	CertificateFile         string `json:"certificate_file"`
	CertificateSHA256       string `json:"certificate_sha256"`
	KeyFile                 string `json:"key_file"`
}
type nativeMemberInstallerEnrollmentRefs struct {
	OwnerJournalRoot           string                                         `json:"owner_journal_root"`
	OwnerJournalPublicKey      string                                         `json:"owner_journal_public_key"`
	Mode                       string                                         `json:"mode"`
	ServerTokenFile            string                                         `json:"server_token_file"`
	AgentTokenFile             string                                         `json:"agent_token_file"`
	AgentCredentialConsumerIDs []string                                       `json:"agent_credential_consumer_ids"`
	Agents                     []nativeMemberInstallerAgentEnrollmentRef      `json:"agents"`
	OwnerRefresh               nativeMemberInstallerLocalFilePin              `json:"owner_refresh"`
	ExistingInputs             *nativeMemberInstallerEnrollmentExistingInputs `json:"existing_inputs,omitempty"`
}

type nativeMemberInstallerAgentEnrollmentRef struct {
	ID                  string `json:"id"`
	HostMachineIDSHA256 string `json:"host_machine_id_sha256"`
	Unit                string `json:"unit"`
	ExecutableSHA256    string `json:"executable_sha256"`
	ConfigurationFile   string `json:"configuration_file"`
	ConfigurationSHA256 string `json:"configuration_sha256"`
	TokenFile           string `json:"token_file"`
	OldTokenSHA256      string `json:"old_token_sha256"`
	ExpectedTokenSHA256 string `json:"expected_token_sha256"`
	ProofRef            string `json:"proof_ref"`
	ProofPublicKey      string `json:"proof_public_key"`
}

type nativeMemberInstallerOwnerSecretReader struct {
	Origin                  string                               `json:"origin"`
	ServerName              string                               `json:"server_name"`
	CAFile                  string                               `json:"ca_file"`
	CASHA256                string                               `json:"ca_sha256"`
	ServerCertificateSHA256 string                               `json:"server_certificate_sha256"`
	Credential              nativeMemberInstallerAPICredential   `json:"credential"`
	Secrets                 []nativeMemberInstallerSecretReadPin `json:"secrets"`
}
type nativeMemberInstallerSecretReadPin struct {
	ID               string `json:"id"`
	Namespace        string `json:"namespace"`
	Name             string `json:"name"`
	UID              string `json:"uid"`
	DataKey          string `json:"data_key"`
	CredentialRef    string `json:"credential_ref"`
	CredentialSHA256 string `json:"credential_sha256"`
}

func nativeMemberInstallerID(s string) bool {
	if len(s) < 1 || len(s) > 40 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, b := range []byte(s) {
		if b != '-' && (b < 'a' || b > 'z') && (b < '0' || b > '9') {
			return false
		}
	}
	return true
}

func (nativeMemberInstallerSingletonInventory) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerSingletonInventory) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberInstallerEtcdTLS) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerEnrollmentRefs) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerOwnerSecretReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}

// This decodes the exact protected inventory retained in the signed cut. It
// opens no System path and establishes no observed producer, token or roster.
func nativeMemberInstallerVerifyInventory(raw []byte, c nativeMemberInstallerContracts) (nativeMemberInstallerSingletonInventory, error) {
	var zero nativeMemberInstallerSingletonInventory
	v, err := nativeMemberInstallerDecodeInventoryInputs(raw)
	if err != nil || nativeMemberRawSHA(raw) != c.backends.InventorySHA256 {
		return zero, errNativeMember
	}
	if v.Schema != "native_placement_singleton_inventory_v2" || len(c.backends.Items) != 1 || !nativeMemberCustodySHA(v.HostMachineIDSHA256) || len(validation.IsDNS1123Subdomain(v.ServerNodeName)) != 0 || !nativeMemberRevisionUUID(v.ServerNodeUID) || !nativeMemberInstallerPath(v.K3sConfigurationFile) || !nativeMemberCustodySHA(v.K3sConfigurationSHA256) || !nativeMemberInstallerFilePins(v.ConfigurationDropIns) || !nativeMemberInstallerFilePins(v.UnitDropIns) || !nativeMemberInstallerFilePins(v.EnvironmentFiles) || v.UnitFragment.Path != "/etc/systemd/system/k3s.service" || !nativeMemberCustodySHA(v.UnitFragment.SHA256) || v.MembershipMode != "embedded_etcd" || len(v.APIOrigins) != 1 || v.APIOrigins[0] != c.backends.Items[0].Origin || v.CredentialConsumers == nil || len(v.CredentialConsumers) < 1 || len(v.CredentialConsumers) > 64 {
		return zero, errNativeMember
	}
	last := ""
	consumers := map[string]bool{}
	for _, r := range v.CredentialConsumers {
		u, e := url.Parse(r.APIOrigin)
		if !nativeMemberInstallerID(r.ID) || r.ID <= last || !nativeMemberCustodyASCII(r.Role) || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.RawPath != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != r.APIOrigin || u.Port() != "443" && u.Port() != "6443" {
			return zero, errNativeMember
		}
		consumers[r.ID], last = true, r.ID
	}
	p := v.Etcd.Peer
	if p.Origin != "https://127.0.0.1:2380" || p.ServerName != "127.0.0.1" || !nativeMemberInstallerPath(p.CAFile) || !nativeMemberCustodySHA(p.CASHA256) || !nativeMemberCustodySHA(p.ServerCertificateSHA256) || !nativeMemberInstallerPath(p.CertificateFile) || !nativeMemberCustodySHA(p.CertificateSHA256) || !nativeMemberInstallerPath(p.KeyFile) || p.KeyFile == p.CertificateFile || p.CAFile == c.backends.Items[0].CAFile || v.Etcd.LocalHealthOrigin != "http://127.0.0.1:2381" {
		return zero, errNativeMember
	}
	e := v.Enrollment
	if !nativeMemberInstallerEnrollmentInputsValid(e) || e.OwnerJournalRoot != c.legacy.OwnerJournalRoot || e.OwnerJournalPublicKey != c.legacy.OwnerJournalPublicKey || e.Mode != "dedicated_agent_token_v1" || !nativeMemberInstallerPath(e.ServerTokenFile) || !nativeMemberInstallerPath(e.AgentTokenFile) || e.ServerTokenFile == e.AgentTokenFile || !nativeMemberInstallerOrdered(e.AgentCredentialConsumerIDs, true) || e.Agents == nil || len(e.Agents) != len(e.AgentCredentialConsumerIDs) || !nativeMemberInstallerPath(e.OwnerRefresh.Path) || !nativeMemberCustodySHA(e.OwnerRefresh.SHA256) {
		return zero, errNativeMember
	}
	proofKeys := map[string]bool{e.OwnerJournalPublicKey: true}
	for i, id := range e.AgentCredentialConsumerIDs {
		a := e.Agents[i]
		key, err := nativeMemberCustodyRawURL(a.ProofPublicKey, 32)
		if !consumers[id] || a.ID != id || !nativeMemberCustodySHA(a.HostMachineIDSHA256) || a.Unit != "k3s-agent.service" || !nativeMemberCustodySHA(a.ExecutableSHA256) || !nativeMemberInstallerPath(a.ConfigurationFile) || !nativeMemberCustodySHA(a.ConfigurationSHA256) || !nativeMemberInstallerPath(a.TokenFile) || !nativeMemberCustodySHA(a.OldTokenSHA256) || !nativeMemberCustodySHA(a.ExpectedTokenSHA256) || !nativeMemberCustodyASCII(a.ProofRef) || err != nil || bytes.Equal(key, make([]byte, 32)) || proofKeys[a.ProofPublicKey] {
			return zero, errNativeMember
		}
		proofKeys[a.ProofPublicKey] = true
	}
	// An absent owner-only profile remains framing only. The owner semantic
	// verifier must reject a cut that needs independent Secret originals.
	if p := v.OwnerSecretReader; p != nil {
		b := c.backends.Items[0]
		r := p.Credential
		if p.Origin != b.Origin || p.ServerName != b.ServerName || p.CAFile != b.CAFile || p.CASHA256 != b.CASHA256 || p.ServerCertificateSHA256 != b.ServerCertificateSHA256 || !nativeMemberInstallerID(r.ID) || r.ID == "observer" || !nativeMemberCustodyASCII(r.Principal) || !nativeMemberInstallerOrdered(r.Groups, true) || !nativeMemberInstallerPath(r.CertificateFile) || !nativeMemberCustodySHA(r.CertificateSHA256) || !nativeMemberInstallerPath(r.KeyFile) || r.KeyFile == r.CertificateFile || p.Secrets == nil || len(p.Secrets) < 1 || len(p.Secrets) > 64 {
			return zero, errNativeMember
		}
		for _, old := range b.Credentials {
			if old.ID == r.ID || old.Principal == r.Principal || old.CertificateSHA256 == r.CertificateSHA256 {
				return zero, errNativeMember
			}
		}
		last, paths := "", map[string]bool{}
		for _, s := range p.Secrets {
			path := s.Namespace + "/" + s.Name
			if !nativeMemberInstallerID(s.ID) || s.ID <= last || len(validation.IsDNS1123Label(s.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(s.Name)) != 0 || !nativeMemberRevisionUUID(s.UID) || s.DataKey == "" || strings.ContainsAny(s.DataKey, "\x00\r\n/") || s.CredentialRef == "" || strings.TrimSpace(s.CredentialRef) != s.CredentialRef || strings.ContainsAny(s.CredentialRef, "\x00\r\n") || !nativeMemberCustodySHA(s.CredentialSHA256) || paths[path] {
				return zero, errNativeMember
			}
			last, paths[path] = s.ID, true
		}
	}
	return v, nil
}

func nativeMemberInstallerCoveragePins(v nativeMemberInstallerSingletonInventory) nativeMemberInstallerCoverageExpected {
	return nativeMemberInstallerCoverageExpected{MachineSHA256: v.HostMachineIDSHA256, ConfigurationFile: nativeMemberInstallerLocalFilePin{Path: v.K3sConfigurationFile, SHA256: v.K3sConfigurationSHA256}, ConfigurationDropIns: v.ConfigurationDropIns, UnitFragment: v.UnitFragment, UnitDropIns: v.UnitDropIns, EnvironmentFiles: v.EnvironmentFiles, ServerTokenFile: nativeMemberInstallerEnrollmentServerInputPath(v.Enrollment), AgentTokenFile: v.Enrollment.AgentTokenFile}
}

// Explicit private serialization is used only for semantic comparisons/tests;
// ordinary JSON cannot release the protected references.
func (v nativeMemberInstallerSingletonInventory) marshalPrivateJSON() ([]byte, error) {
	return json.Marshal(nativeMemberInstallerInventoryInputsWire(v))
}
