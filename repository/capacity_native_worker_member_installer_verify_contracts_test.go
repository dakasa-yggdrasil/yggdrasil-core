//go:build linux

package repository

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
)

func TestNativeMemberInstallerWorkloadBindingFileKeepsDescriptor64KiBAndExactStableTemplates(t *testing.T) {
	f := nativeRevisionFixture(t)
	b := f.binding
	b.StableContracts = []model.CapacityNativeWorkerMemberPodContract{}
	b.InitialHeads = []model.CapacityNativeWorkerRevisionHead{}
	for i := range 64 {
		c := f.binding.StableContracts[0]
		c.ID, c.DeploymentName, c.DeploymentUID = fmt.Sprintf("service-%02d", i), fmt.Sprintf("nw-service-%02d", i), uuid.NewString()
		c.Environment = []corev1.EnvVar{}
		for j := range 32 {
			c.Environment = append(c.Environment, corev1.EnvVar{Name: fmt.Sprintf("PUBLIC_SETTING_%02d", j), Value: strings.Repeat("public-fixture-value-", 8)})
		}
		b.StableContracts = append(b.StableContracts, c)
		b.InitialHeads = append(b.InitialHeads, model.CapacityNativeWorkerRevisionHead{ContractID: c.ID, Sequence: 1, SnapshotSHA256: f.binding.InitialHeads[0].SnapshotSHA256})
	}
	b.StableContractsSHA256 = nativeMemberRevisionSHA(b.StableContracts)
	if !NativeWorkerMemberRevisionBindingValid(b) {
		t.Fatal("synthetic stable-template file is not valid framing")
	}
	raw, e := json.Marshal(b)
	if e != nil || len(raw) <= 64<<10 || len(raw) >= 2<<20 {
		t.Fatal("fixture does not cross the unchanged descriptor bound", e)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "approval-binding.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	got, e := nativeMemberInstallerLoadRevisionBinding(path, nativeMemberRawSHA(raw))
	if e != nil || !reflect.DeepEqual(got, b) {
		t.Fatal("protected binding file lost exact template pins", e)
	}
	contract := nativeMemberInstallerWorkloadContract{Schema: "native_placement_workload_revisions_v2", Mode: model.CapacityNativeWorkerRevisionMode, CatalogRoot: "/ci/catalogs", ApprovalBindingFile: path, ApprovalBindingSHA256: nativeMemberRawSHA(raw), ApprovalBinding: got}
	wire, e := json.Marshal(contract)
	if e != nil || len(wire) >= 1024 || bytes.Contains(wire, []byte("stable_contracts")) || bytes.Contains(wire, []byte("approval_binding\":")) || nativeMemberCustodyMaxDescriptorBytes != 64<<10 {
		t.Fatal("versioned reference expanded the descriptor or leaked its internal BindingValue", e)
	}
	var decoded nativeMemberInstallerWorkloadContract
	if nativeMemberInstallerContractJSON(wire, &decoded) != nil || decoded.Schema != contract.Schema || len(decoded.ApprovalBinding.StableContracts) != 0 {
		t.Fatal("closed five-field workload contract has an alternate wire")
	}
	for _, fault := range []string{"pin", "trailing", "duplicate", "alias", "null-templates", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			body := append([]byte(nil), raw...)
			sha := nativeMemberRawSHA(body)
			switch fault {
			case "pin":
				sha = strings.Repeat("e", 64)
			case "trailing":
				body = append(body, []byte(" {}")...)
			case "duplicate":
				body = bytes.Replace(body, []byte(`"mode":"approved_revisions_v1"`), []byte(`"mode":"approved_revisions_v1","mode":"approved_revisions_v1"`), 1)
			case "alias":
				body = bytes.Replace(body, []byte(`"catalog_id"`), []byte(`"Catalog_ID"`), 1)
			case "null-templates":
				changed := b
				changed.StableContracts = nil
				body, e = json.Marshal(changed)
				if e != nil {
					t.Fatal(e)
				}
			case "oversize":
				body = bytes.Repeat([]byte(" "), (2<<20)+1)
			}
			if fault != "pin" {
				sha = nativeMemberRawSHA(body)
			}
			if e := os.WriteFile(path, body, 0600); e != nil {
				t.Fatal(e)
			}
			if result, e := nativeMemberInstallerLoadRevisionBinding(path, sha); e == nil || len(result.StableContracts) != 0 {
				t.Fatal("invalid protected file entered the binding value")
			}
		})
	}
}

func TestNativeMemberInstallerExternalInventoryUsesExisting256KiBLeafBound(t *testing.T) {
	sha := strings.Repeat("a", 64)
	origin := "https://127.0.0.1:6443"
	c := nativeMemberInstallerContracts{}
	c.backends.Items = []nativeMemberInstallerBackendItem{{Origin: origin, CAFile: "/ci/api-ca.crt"}}
	c.legacy.OwnerJournalRoot = "/ci/private-journal"
	c.legacy.OwnerJournalPublicKey = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	v := nativeMemberInstallerSingletonInventory{Schema: "native_placement_singleton_inventory_v2", HostMachineIDSHA256: sha, ServerNodeName: "ci-server", ServerNodeUID: uuid.NewString(), K3sConfigurationFile: "/etc/rancher/k3s/config.yaml", K3sConfigurationSHA256: sha, UnitFragment: nativeMemberInstallerLocalFilePin{Path: "/etc/systemd/system/k3s.service", SHA256: sha}, ConfigurationDropIns: []nativeMemberInstallerLocalFilePin{}, UnitDropIns: []nativeMemberInstallerLocalFilePin{}, EnvironmentFiles: []nativeMemberInstallerLocalFilePin{}, APIOrigins: []string{origin}, CredentialConsumers: []nativeMemberInstallerCredentialConsumer{{ID: "reader", Role: "read_only", APIOrigin: origin}}, MembershipMode: "embedded_etcd", Etcd: nativeMemberInstallerEtcdPins{Peer: nativeMemberInstallerEtcdTLS{Origin: "https://127.0.0.1:2380", ServerName: "127.0.0.1", CAFile: "/ci/peer-ca.crt", CASHA256: sha, ServerCertificateSHA256: sha, CertificateFile: "/ci/peer.crt", CertificateSHA256: sha, KeyFile: "/ci/peer.key"}, LocalHealthOrigin: "http://127.0.0.1:2381"}, Enrollment: nativeMemberInstallerEnrollmentRefs{OwnerJournalRoot: c.legacy.OwnerJournalRoot, OwnerJournalPublicKey: c.legacy.OwnerJournalPublicKey, Mode: "dedicated_agent_token_v1", ServerTokenFile: "/ci/server-token", AgentTokenFile: "/ci/agent-token", AgentCredentialConsumerIDs: []string{}, Agents: []nativeMemberInstallerAgentEnrollmentRef{}, OwnerRefresh: nativeMemberInstallerLocalFilePin{Path: "/ci/owner-refresh.json", SHA256: sha}}}
	// Source-framing vectors only: these files/processes do not exist and
	// this empty enrollment never constitutes observed installation coverage.
	for i := range 32 {
		suffix := strings.Repeat("segment/", 100) + fmt.Sprintf("%02d.conf", i)
		v.ConfigurationDropIns = append(v.ConfigurationDropIns, nativeMemberInstallerLocalFilePin{Path: "/ci/config/" + suffix, SHA256: sha})
		v.UnitDropIns = append(v.UnitDropIns, nativeMemberInstallerLocalFilePin{Path: "/ci/unit/" + suffix, SHA256: sha})
		v.EnvironmentFiles = append(v.EnvironmentFiles, nativeMemberInstallerLocalFilePin{Path: "/ci/environment/" + suffix, SHA256: sha})
	}
	raw, e := v.marshalPrivateJSON()
	if e != nil || len(raw) <= 64<<10 || len(raw) >= 256<<10 {
		t.Fatal("inventory vector does not exercise external-only bound", e)
	}
	c.backends.InventorySHA256 = nativeMemberRawSHA(raw)
	got, e := nativeMemberInstallerVerifyInventory(raw, c)
	if e != nil || !reflect.DeepEqual(got, v) {
		t.Fatal("Source-sized external inventory rejected", e)
	}
	if nativeMemberInstallerContractJSON(raw, &struct{}{}) == nil || nativeMemberCustodyMaxDescriptorBytes != 64<<10 || nativeMemberCustodyMaxOriginalBytes != 256<<10 {
		t.Fatal("inventory parity expanded descriptor or physical leaf limits")
	}
	oversize := append(bytes.Clone(raw), bytes.Repeat([]byte{' '}, (256<<10)+1-len(raw))...)
	c.backends.InventorySHA256 = nativeMemberRawSHA(oversize)
	if value, e := nativeMemberInstallerVerifyInventory(oversize, c); e == nil || value.Schema != "" {
		t.Fatal("oversized external inventory was accepted or partially returned")
	}
}
