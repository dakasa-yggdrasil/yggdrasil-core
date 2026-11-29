package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"k8s.io/apimachinery/pkg/util/validation"
)

// These are protected descriptor contracts, not observations. Private wire
// records are interpreted into this unexported holder, never into authority.
type nativeMemberInstallerContracts struct {
	backends nativeMemberInstallerBackendContract
	guards   nativeMemberInstallerGuardContract
	canaries nativeMemberInstallerCanaryContract
	legacy   nativeMemberInstallerLegacyContract
	workload nativeMemberInstallerWorkloadContract
}

func (nativeMemberInstallerContracts) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerContracts) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

type nativeMemberInstallerBackendContract struct {
	Schema           string                             `json:"schema"`
	Mode             string                             `json:"mode"`
	InventoryFile    string                             `json:"inventory_file"`
	InventorySHA256  string                             `json:"inventory_sha256"`
	Items            []nativeMemberInstallerBackendItem `json:"items"`
	OriginalEncoding string                             `json:"original_encoding"`
}
type nativeMemberInstallerBackendItem struct {
	ID                      string                               `json:"id"`
	Unit                    string                               `json:"unit"`
	ExecutablePath          string                               `json:"executable_path"`
	ExecutableSHA256        string                               `json:"executable_sha256"`
	ExecutableBytes         int64                                `json:"executable_bytes"`
	Origin                  string                               `json:"origin"`
	ServerName              string                               `json:"server_name"`
	CAFile                  string                               `json:"ca_file"`
	CASHA256                string                               `json:"ca_sha256"`
	ServerCertificateSHA256 string                               `json:"server_certificate_sha256"`
	Credentials             []nativeMemberInstallerAPICredential `json:"credentials"`
}
type nativeMemberInstallerAPICredential struct {
	ID                string   `json:"id"`
	Principal         string   `json:"principal"`
	Groups            []string `json:"groups"`
	CertificateFile   string   `json:"certificate_file"`
	CertificateSHA256 string   `json:"certificate_sha256"`
	KeyFile           string   `json:"key_file"`
}
type nativeMemberInstallerGuardContract struct {
	Schema              string                          `json:"schema"`
	ProjectionAlgorithm string                          `json:"projection_algorithm"`
	Items               []nativeMemberInstallerGuardPin `json:"items"`
}
type nativeMemberInstallerGuardPin struct {
	ID                  string `json:"id"`
	APIVersion          string `json:"api_version"`
	Kind                string `json:"kind"`
	Namespace           string `json:"namespace"`
	Name                string `json:"name"`
	UID                 string `json:"uid"`
	PublicContentSHA256 string `json:"public_content_sha256"`
}
type nativeMemberInstallerCanaryContract struct {
	Schema   string                               `json:"schema"`
	Suite    string                               `json:"suite"`
	Fixtures []nativeMemberInstallerCanaryFixture `json:"fixtures"`
	Cases    []nativeMemberInstallerCanaryCase    `json:"cases"`
}
type nativeMemberInstallerCanaryFixture struct {
	ID         string `json:"id"`
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}
type nativeMemberInstallerCanaryCase struct {
	ID                 string `json:"id"`
	RecipeID           string `json:"recipe_id"`
	FixtureID          string `json:"fixture_id"`
	CredentialID       string `json:"credential_id"`
	PolicyObjectID     string `json:"policy_object_id"`
	ParameterObjectID  string `json:"parameter_object_id"`
	ExpectedHTTPStatus int    `json:"expected_http_status"`
	ExpectedReason     string `json:"expected_reason"`
}
type nativeMemberInstallerObjectRef struct {
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
}
type nativeMemberInstallerLegacyContract struct {
	Schema                    string                            `json:"schema"`
	ExposureScope             string                            `json:"exposure_scope"`
	OwnerJournalRoot          string                            `json:"owner_journal_root"`
	OwnerJournalPublicKey     string                            `json:"owner_journal_public_key"`
	CredentialInventoryFile   string                            `json:"credential_inventory_file"`
	CredentialInventorySHA256 string                            `json:"credential_inventory_sha256"`
	Items                     []nativeMemberInstallerLegacyItem `json:"items"`
}
type nativeMemberInstallerLegacyItem struct {
	ID                    string                         `json:"id"`
	Role                  string                         `json:"role"`
	Controller            nativeMemberInstallerObjectRef `json:"controller"`
	ControllerUID         string                         `json:"controller_uid"`
	Image                 string                         `json:"image"`
	SourceCommit          string                         `json:"source_commit"`
	PublicArgsSHA256      string                         `json:"public_args_sha256"`
	CredentialConsumerIDs []string                       `json:"credential_consumer_ids"`
	Mode                  string                         `json:"mode"`
}
type nativeMemberInstallerWorkloadContract struct {
	Schema                string                                    `json:"schema"`
	Mode                  string                                    `json:"mode"`
	CatalogRoot           string                                    `json:"catalog_root"`
	ApprovalBindingFile   string                                    `json:"approval_binding_file"`
	ApprovalBindingSHA256 string                                    `json:"approval_binding_sha256"`
	ApprovalBinding       model.CapacityNativeWorkerRevisionBinding `json:"-"`
}

// Exact typed field names and canonical contract bytes match the independently
// implemented producer. This does not open a referenced file or qualify a fact.
func nativeMemberInstallerContractJSON(raw []byte, out any) error {
	return nativeMemberInstallerContractJSONBound(raw, out, nativeMemberCustodyMaxDescriptorBytes)
}

func nativeMemberInstallerContractJSONBound(raw []byte, out any, limit int) error {
	if len(raw) == 0 || len(raw) > limit || capacity.DecodeNativeProbeResourceJSON(raw, out) != nil {
		return errNativeMember
	}
	encoded, e := json.Marshal(out)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
		return errNativeMember
	}
	return nil
}

func nativeMemberInstallerOrdered(v []string, empty bool) bool {
	if v == nil || len(v) > 64 || !empty && len(v) == 0 {
		return false
	}
	last := ""
	for _, s := range v {
		if !nativeMemberCustodyASCII(s) || s <= last {
			return false
		}
		last = s
	}
	return true
}

func nativeMemberInstallerContractsLoad(d nativeMemberInstallerDescriptor) (nativeMemberInstallerContracts, error) {
	var c nativeMemberInstallerContracts
	for _, v := range []struct {
		raw []byte
		out any
	}{{d.Backends, &c.backends}, {d.GuardObjects, &c.guards}, {d.Canaries, &c.canaries}, {d.LegacyControllers, &c.legacy}, {d.WorkloadRevisions, &c.workload}} {
		if nativeMemberInstallerContractJSON(v.raw, v.out) != nil {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
	}
	if c.backends.Schema != "native_placement_backends_v2" || c.backends.Mode != "singleton_local_k3s_v1" || !nativeMemberInstallerEncodingValid(c.backends.OriginalEncoding) || !nativeMemberInstallerPath(c.backends.InventoryFile) || !nativeMemberCustodySHA(c.backends.InventorySHA256) || len(c.backends.Items) != 1 {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	b := c.backends.Items[0]
	u, e := url.Parse(b.Origin)
	if !nativeMemberInstallerID(b.ID) || b.Unit != "k3s.service" || b.ExecutablePath != "/usr/local/bin/k3s" || !nativeMemberCustodySHA(b.ExecutableSHA256) || b.ExecutableBytes < 1 || b.ExecutableBytes > 256<<20 || e != nil || u.Scheme != "https" || u.Hostname() == "" || net.ParseIP(u.Hostname()) == nil || u.Port() != "6443" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != b.Origin || strings.Contains(b.ServerName, "%") || net.ParseIP(b.ServerName) == nil && len(validation.IsDNS1123Subdomain(b.ServerName)) != 0 || !nativeMemberInstallerPath(b.CAFile) || !nativeMemberCustodySHA(b.CASHA256) || !nativeMemberCustodySHA(b.ServerCertificateSHA256) || b.Credentials == nil || len(b.Credentials) < 3 || len(b.Credentials) > 16 {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	credentials := map[string]nativeMemberInstallerAPICredential{}
	principals := map[string]bool{}
	last := ""
	for _, r := range b.Credentials {
		if !nativeMemberInstallerID(r.ID) || r.ID <= last || !nativeMemberCustodyASCII(r.Principal) || principals[r.Principal] || !nativeMemberInstallerOrdered(r.Groups, true) || !nativeMemberInstallerPath(r.CertificateFile) || !nativeMemberCustodySHA(r.CertificateSHA256) || !nativeMemberInstallerPath(r.KeyFile) || r.CertificateFile == r.KeyFile {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		credentials[r.ID], last = r, r.ID
		principals[r.Principal] = true
	}
	if c.guards.Schema != "native_placement_guard_objects_v1" || c.guards.ProjectionAlgorithm != "kube_member_fence_main377_v1" || c.guards.Items == nil || len(c.guards.Items) < 13 || len(c.guards.Items) > 24 {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	pins := map[string]nativeMemberInstallerGuardPin{}
	identities := map[string]bool{}
	last = ""
	for _, p := range c.guards.Items {
		key := p.APIVersion + "/" + p.Kind + "/" + p.Namespace + "/" + p.Name
		if !nativeMemberInstallerID(p.ID) || p.ID <= last || p.APIVersion == "" || p.Kind == "" || p.Name == "" || !nativeMemberRevisionUUID(p.UID) || !nativeMemberCustodySHA(p.PublicContentSHA256) || identities[key] {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		if _, e := nativeMemberInstallerObjectPath(p.APIVersion, p.Kind, p.Namespace, p.Name); e != nil {
			return nativeMemberInstallerContracts{}, e
		}
		switch p.APIVersion + "/" + p.Kind {
		case "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy", "admissionregistration.k8s.io/v1/ValidatingAdmissionPolicyBinding", "v1/ConfigMap", "rbac.authorization.k8s.io/v1/Role", "rbac.authorization.k8s.io/v1/ClusterRole", "rbac.authorization.k8s.io/v1/RoleBinding", "rbac.authorization.k8s.io/v1/ClusterRoleBinding", "apps/v1/Deployment", "scheduling.k8s.io/v1/PriorityClass":
		default:
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		pins[p.ID], identities[key], last = p, true, p.ID
	}
	if c.canaries.Schema != "native_placement_canaries_v1" || c.canaries.Suite != "guard_matrix_v1" || c.canaries.Fixtures == nil || c.canaries.Cases == nil || len(c.canaries.Fixtures) < 4 || len(c.canaries.Fixtures) > 8 || len(c.canaries.Cases) < 16 || len(c.canaries.Cases) > 32 {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	fixtures := map[string]bool{}
	last = ""
	for _, f := range c.canaries.Fixtures {
		if !nativeMemberInstallerID(f.ID) || f.ID <= last || f.APIVersion == "" || f.Kind == "" || f.Name == "" || !nativeMemberRevisionUUID(f.UID) {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		fixtures[f.ID], last = true, f.ID
	}
	last = ""
	for _, row := range c.canaries.Cases {
		policy, present := pins[row.PolicyObjectID]
		if !nativeMemberInstallerID(row.ID) || row.ID <= last || !fixtures[row.FixtureID] || credentials[row.CredentialID].ID == "" || !present || policy.Kind != "ValidatingAdmissionPolicy" || row.ExpectedHTTPStatus < 200 || row.ExpectedHTTPStatus > 499 {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		if row.ExpectedHTTPStatus == 403 {
			if row.ExpectedReason != "native-placement-guard/"+d.GuardScopeSHA256 {
				return nativeMemberInstallerContracts{}, errNativeMember
			}
		} else if row.ExpectedHTTPStatus != 200 && row.ExpectedHTTPStatus != 201 || row.ExpectedReason != "" {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		if row.ParameterObjectID == "" || pins[row.ParameterObjectID].Kind != "ConfigMap" {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		last = row.ID
	}
	if c.legacy.Schema != "native_placement_legacy_v1" || c.legacy.ExposureScope != "new_native_cohort" || !nativeMemberInstallerPath(c.legacy.OwnerJournalRoot) || !nativeMemberInstallerPath(c.legacy.CredentialInventoryFile) || !nativeMemberCustodySHA(c.legacy.CredentialInventorySHA256) || c.legacy.Items == nil || len(c.legacy.Items) != 2 {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	if _, e := nativeMemberCustodyRawURL(c.legacy.OwnerJournalPublicKey, 32); e != nil {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	roles := map[string]bool{}
	last = ""
	for _, r := range c.legacy.Items {
		if !nativeMemberInstallerID(r.ID) || r.ID <= last || roles[r.Role] || r.Controller.APIVersion != "apps/v1" || r.Controller.Kind != "Deployment" || r.Controller.Namespace == "" || r.Controller.Name == "" || !nativeMemberRevisionUUID(r.ControllerUID) || !nativeMemberInstallerPinnedImage(r.Image) || !nativeMemberInstallerCommit(r.SourceCommit) || !nativeMemberCustodySHA(r.PublicArgsSHA256) || !nativeMemberInstallerOrdered(r.CredentialConsumerIDs, false) {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		if r.Role == "ca_compute_mutator" && r.Mode != "stopped_before_first_native_birth" || r.Role == "hccm_cloud_get_only" && r.Mode != "pinned_get_only_api_fenced" || r.Role != "ca_compute_mutator" && r.Role != "hccm_cloud_get_only" {
			return nativeMemberInstallerContracts{}, errNativeMember
		}
		roles[r.Role], last = true, r.ID
	}
	if !roles["ca_compute_mutator"] || !roles["hccm_cloud_get_only"] || c.workload.Schema != "native_placement_workload_revisions_v2" || c.workload.Mode != model.CapacityNativeWorkerRevisionMode || !nativeMemberInstallerPath(c.workload.CatalogRoot) || !nativeMemberInstallerPath(c.workload.ApprovalBindingFile) || !nativeMemberCustodySHA(c.workload.ApprovalBindingSHA256) {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	// The descriptor remains bounded at 64KiB. Its closed v2 contract pins a
	// separate protected stable-template file, opened only outside consumer Tx.
	binding, e := nativeMemberInstallerLoadRevisionBinding(c.workload.ApprovalBindingFile, c.workload.ApprovalBindingSHA256)
	if e != nil {
		return nativeMemberInstallerContracts{}, e
	}
	c.workload.ApprovalBinding = binding
	if nativeMemberInstallerContractReferences(c) != nil {
		return nativeMemberInstallerContracts{}, errNativeMember
	}
	return c, nil
}

func nativeMemberInstallerLoadRevisionBinding(path, sha string) (model.CapacityNativeWorkerRevisionBinding, error) {
	var zero model.CapacityNativeWorkerRevisionBinding
	if !nativeMemberInstallerPath(path) || !nativeMemberCustodySHA(sha) {
		return zero, errNativeMember
	}
	raw, e := nativeReadinessReadFile(path, 2<<20, true)
	defer clear(raw)
	if e != nil || nativeMemberRawSHA(raw) != sha || capacity.DecodeNativeProbeResourceJSON(raw, &zero) != nil || !NativeWorkerMemberRevisionBindingValid(zero) {
		return model.CapacityNativeWorkerRevisionBinding{}, errNativeMember
	}
	encoded, e := json.Marshal(zero)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
		return model.CapacityNativeWorkerRevisionBinding{}, errNativeMember
	}
	return zero, nil
}

func nativeMemberInstallerContractReferences(c nativeMemberInstallerContracts) error {
	byID, byName := map[string]nativeMemberInstallerGuardPin{}, map[string]nativeMemberInstallerGuardPin{}
	for _, p := range c.guards.Items {
		byID[p.ID] = p
		key := p.Kind + "/" + p.Name
		if _, present := byName[key]; present && (p.Kind == "ConfigMap" || p.Kind == "ValidatingAdmissionPolicy" || p.Kind == "ValidatingAdmissionPolicyBinding" || p.Kind == "PriorityClass") {
			return errNativeMember
		}
		byName[key] = p
	}
	parameters, ok := byName["ConfigMap/dakasa-native-placement-parameters"]
	scheduler, schedulerOK := byName["ConfigMap/dakasa-native-placement-scheduler"]
	class, classOK := byName["PriorityClass/dakasa-native-placement-workloads"]
	if !ok || !schedulerOK || !classOK || parameters.Namespace == "" || scheduler.Namespace != parameters.Namespace || class.Namespace != "" {
		return errNativeMember
	}
	for _, suffix := range []string{"nodes", "pods", "bindings", "pod-deletions", "evictions"} {
		for _, kind := range []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
			p, ok := byName[kind+"/dakasa-native-placement-"+suffix]
			if !ok || p.Namespace != "" || p.APIVersion != "admissionregistration.k8s.io/v1" {
				return errNativeMember
			}
		}
	}
	observer := false
	for _, credential := range c.backends.Items[0].Credentials {
		observer = observer || credential.ID == "observer"
	}
	if !observer {
		return errNativeMember
	}
	fixtures := map[string]nativeMemberInstallerCanaryFixture{}
	for _, f := range c.canaries.Fixtures {
		if f.APIVersion != "v1" || f.Kind != "Node" && f.Kind != "Pod" {
			return errNativeMember
		}
		if _, e := nativeMemberInstallerObjectPath(f.APIVersion, f.Kind, f.Namespace, f.Name); e != nil {
			return e
		}
		fixtures[f.ID] = f
	}
	seen := map[string]bool{}
	for _, row := range c.canaries.Cases {
		rule, e := nativeMemberInstallerCanaryRecipeSpecification(row.RecipeID)
		if e != nil || seen[row.RecipeID] || row.CredentialID == "observer" || byID[row.PolicyObjectID].Name != "dakasa-native-placement-"+rule.PolicySuffix || byID[row.ParameterObjectID] != parameters || row.ExpectedHTTPStatus != rule.HTTPStatus || !nativeMemberInstallerFixtureClass(fixtures[row.FixtureID], rule.FixtureClass) {
			return errNativeMember
		}
		seen[row.RecipeID] = true
	}
	for _, id := range nativeMemberInstallerRequiredRecipeIDs() {
		if !seen[id] {
			return errNativeMember
		}
	}
	if len(seen) != len(nativeMemberInstallerRequiredRecipeIDs()) {
		return errNativeMember
	}
	return nil
}

func nativeMemberInstallerFixtureClass(f nativeMemberInstallerCanaryFixture, class string) bool {
	if f.Kind == "Node" {
		name := strings.TrimPrefix(f.Name, "nw-fence-canary-")
		return class == "node" && f.Namespace == "" && strings.HasPrefix(f.Name, "nw-fence-canary-") && len(name) == 20 && strings.Trim(name, "0123456789abcdef") == "" && name != strings.Repeat("0", 20)
	}
	if f.Kind != "Pod" || f.Namespace == "" {
		return false
	}
	switch class {
	case "workload":
		return strings.HasPrefix(f.Name, "nw-") && !strings.HasPrefix(f.Name, "nw-fence-canary-")
	case "probe":
		return len(f.Name) == 27 && strings.HasPrefix(f.Name, "nwp-") && strings.Trim(f.Name[4:24], "0123456789abcdef") == "" && f.Name[4:24] != strings.Repeat("0", 20) && (f.Name[24:] == "-cp" || f.Name[24:] == "-fp")
	case "floor":
		return !strings.HasPrefix(f.Name, "nw-") && !strings.HasPrefix(f.Name, "nwp-")
	}
	return false
}
