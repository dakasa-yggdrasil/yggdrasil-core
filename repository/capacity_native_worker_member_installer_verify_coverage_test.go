package repository

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Synthetic Source-parser vectors only. These inputs do not qualify an actual
// process, filesystem, singleton control plane or an installed authority.
func TestNativeMemberInstallerCoverageRequiresAllInputsAndStableProcessBrackets(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	want := nativeMemberInstallerCoverageExpected{MachineSHA256: strings.Repeat("1", 64), ConfigurationFile: nativeMemberInstallerLocalFilePin{Path: "/etc/rancher/k3s/config.yaml", SHA256: strings.Repeat("2", 64)}, ConfigurationDropIns: []nativeMemberInstallerLocalFilePin{{Path: "/etc/rancher/k3s/config.yaml.d/10-native.yaml", SHA256: strings.Repeat("3", 64)}}, UnitFragment: nativeMemberInstallerLocalFilePin{Path: "/etc/systemd/system/k3s.service", SHA256: strings.Repeat("4", 64)}, UnitDropIns: []nativeMemberInstallerLocalFilePin{}, EnvironmentFiles: []nativeMemberInstallerLocalFilePin{}, ServerTokenFile: "/etc/rancher/k3s/server-token", AgentTokenFile: "/etc/rancher/k3s/agent-token"}
	host := nativeMemberInstallerHostOriginal{BackendID: "backend-ci", PID: 42, StartedAt: now.Add(-4 * time.Second), CompletedAt: now.Add(-3 * time.Second)}
	o := nativeMemberInstallerCoverageOriginal{Schema: nativeMemberInstallerCoverageKind, BackendID: host.BackendID, ContextSHA256: strings.Repeat("5", 64), HostAssociationSHA256: strings.Repeat("6", 64), StartedAt: now.Add(-2 * time.Second), CompletedAt: now.Add(-time.Second), HostMachineIDSHA256: want.MachineSHA256, UnitFragment: want.UnitFragment, UnitDropIns: want.UnitDropIns, ConfigurationFiles: append([]nativeMemberInstallerLocalFilePin{want.ConfigurationFile}, want.ConfigurationDropIns...), EnvironmentFiles: want.EnvironmentFiles, LoadedExecStartSHA256: strings.Repeat("7", 64), ProcessEnvironmentSHA: strings.Repeat("8", 64), Effective: nativeMemberInstallerK3sSettings{ClusterInit: true, DataDir: "/var/lib/rancher/k3s", TokenFile: want.ServerTokenFile, AgentTokenFile: want.AgentTokenFile, ConfigurationFile: want.ConfigurationFile.Path}, ServerPIDs: []int{host.PID}, EtcdMemberDirectory: "/var/lib/rancher/k3s/server/db/etcd/member", SQLitePath: "/var/lib/rancher/k3s/server/db/state.db"}
	o.EtcdMemberName = "server-ci-1234abcd"
	o.LoadedServiceStartedAt = now.Add(-time.Hour)
	for i, pin := range []nativeMemberInstallerLocalFilePin{want.ConfigurationFile, want.ConfigurationDropIns[0], want.UnitFragment} {
		o.LoadedInputFiles = append(o.LoadedInputFiles, nativeMemberInstallerLoadedInputFile{Path: pin.Path, SHA256: pin.SHA256, Device: 1, Inode: uint64(i + 1), Size: 16, ModifiedAt: now.Add(-2 * time.Hour), ChangedAt: now.Add(-2 * time.Hour)})
	}
	encode := func(t *testing.T, value nativeMemberInstallerCoverageOriginal) []byte {
		t.Helper()
		type wire nativeMemberInstallerCoverageOriginal
		raw, e := json.Marshal(wire(value))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	raw := encode(t, o)
	got, end, e := nativeMemberInstallerVerifyCoverage(raw, host.BackendID, o.ContextSHA256, o.HostAssociationSHA256, host, want, now, 30*time.Second)
	if e != nil || !reflect.DeepEqual(got, o) || !end.Equal(o.StartedAt.Add(30*time.Second)) {
		t.Fatal("complete pinned coverage lost an input or original lifetime", e)
	}
	if !nativeMemberInstallerLoadedInputsPrecedeService(o) {
		t.Fatal("strict metadata fallback rejected preceding inputs")
	}
	sameSecond := o
	sameSecond.LoadedInputFiles = append([]nativeMemberInstallerLoadedInputFile{}, o.LoadedInputFiles...)
	sameSecond.LoadedInputFiles[0].ChangedAt = o.LoadedServiceStartedAt
	if _, _, e := nativeMemberInstallerVerifyCoverage(encode(t, sameSecond), host.BackendID, o.ContextSHA256, o.HostAssociationSHA256, host, want, now, 30*time.Second); e != nil || nativeMemberInstallerLoadedInputsPrecedeService(sameSecond) {
		t.Fatal("framing either asserted loaded metadata or precluded the independent historical A/C path")
	}
	after := o
	after.HostAssociationSHA256 = strings.Repeat("9", 64)
	after.StartedAt, after.CompletedAt = now, now
	if !nativeMemberInstallerSameCoverage(o, after) {
		t.Fatal("same inputs were coupled to bracket-specific raw SHA or time")
	}
	after.ProcessEnvironmentSHA = strings.Repeat("a", 64)
	if nativeMemberInstallerSameCoverage(o, after) {
		t.Fatal("process environment drift disappeared between brackets")
	}
	after = o
	after.EtcdMemberName = "server-ci-foreign"
	if nativeMemberInstallerSameCoverage(o, after) {
		t.Fatal("actual persisted Etcd member name drift disappeared")
	}
	for _, fault := range []string{"context", "host", "machine", "config-missing", "extra-environment", "unit", "loaded-argv", "environment", "extra-server", "cluster-init", "joined-server", "datastore", "disabled-etcd", "disabled-api", "reset", "data-dir", "agent-token", "inline-token", "sqlite", "future", "old", "long-capture", "host-after-capture", "null-array", "loaded-missing", "loaded-foreign-pin", "loaded-zero-inode", "loaded-start-after-capture"} {
		t.Run(fault, func(t *testing.T) {
			v, h := o, host
			v.LoadedInputFiles = append([]nativeMemberInstallerLoadedInputFile{}, o.LoadedInputFiles...)
			switch fault {
			case "context":
				v.ContextSHA256 = strings.Repeat("a", 64)
			case "host":
				v.HostAssociationSHA256 = strings.Repeat("a", 64)
			case "machine":
				v.HostMachineIDSHA256 = strings.Repeat("a", 64)
			case "config-missing":
				v.ConfigurationFiles = v.ConfigurationFiles[:1]
			case "extra-environment":
				v.EnvironmentFiles = []nativeMemberInstallerLocalFilePin{{Path: "/etc/default/foreign", SHA256: strings.Repeat("a", 64)}}
			case "unit":
				v.UnitFragment.SHA256 = strings.Repeat("a", 64)
			case "loaded-argv":
				v.LoadedExecStartSHA256 = strings.Repeat("0", 64)
			case "environment":
				v.ProcessEnvironmentSHA = ""
			case "extra-server":
				v.ServerPIDs = []int{host.PID, 43}
			case "cluster-init":
				v.Effective.ClusterInit = false
			case "joined-server":
				v.Effective.Server = "https://foreign.invalid:6443"
			case "datastore":
				v.Effective.DatastoreEndpoint = true
			case "disabled-etcd":
				v.Effective.DisableEtcd = true
			case "disabled-api":
				v.Effective.DisableAPIServer = true
			case "reset":
				v.Effective.ClusterReset = true
			case "data-dir":
				v.Effective.DataDir = "/foreign"
			case "agent-token":
				v.Effective.AgentTokenFile = want.ServerTokenFile
			case "inline-token":
				v.Effective.TokenFile = "/foreign/token"
			case "sqlite":
				v.SQLitePresent = true
			case "future":
				v.CompletedAt = now.Add(time.Second)
			case "old":
				v.StartedAt = now.Add(-30 * time.Second)
			case "long-capture":
				v.StartedAt = now.Add(-7 * time.Second)
			case "host-after-capture":
				h.CompletedAt = now
			case "null-array":
				v.UnitDropIns = nil
			case "loaded-missing":
				v.LoadedInputFiles = v.LoadedInputFiles[:2]
			case "loaded-foreign-pin":
				v.LoadedInputFiles[0].SHA256 = strings.Repeat("a", 64)
			case "loaded-zero-inode":
				v.LoadedInputFiles[0].Inode = 0
			case "loaded-start-after-capture":
				v.LoadedServiceStartedAt = now
			}
			if _, _, e := nativeMemberInstallerVerifyCoverage(encode(t, v), host.BackendID, o.ContextSHA256, o.HostAssociationSHA256, h, want, now, 30*time.Second); e == nil {
				t.Fatal("incomplete or foreign singleton coverage qualified")
			}
		})
	}
	lastHost := host
	lastHost.StartedAt, lastHost.CompletedAt = now, now
	if !nativeMemberInstallerSameHost(host, lastHost) {
		t.Fatal("same host identity depended on bracket times")
	}
	lastHost.StartTicks++
	if nativeMemberInstallerSameHost(host, lastHost) {
		t.Fatal("PID reuse/restart was treated as stable process identity")
	}
}
