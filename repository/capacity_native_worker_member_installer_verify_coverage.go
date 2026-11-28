package repository

import (
	"fmt"
	"io"
	"reflect"
	"time"
)

const nativeMemberInstallerCoverageKind = "native_placement_singleton_coverage_v2"

type nativeMemberInstallerLocalFilePin struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type nativeMemberInstallerK3sSettings struct {
	ClusterInit       bool   `json:"cluster_init"`
	Server            string `json:"server"`
	DatastoreEndpoint bool   `json:"datastore_endpoint_present"`
	DisableEtcd       bool   `json:"disable_etcd"`
	DisableAPIServer  bool   `json:"disable_apiserver"`
	ClusterReset      bool   `json:"cluster_reset"`
	DataDir           string `json:"data_dir"`
	TokenFile         string `json:"token_file"`
	AgentTokenFile    string `json:"agent_token_file"`
	ConfigurationFile string `json:"configuration_file"`
}

type nativeMemberInstallerCoverageOriginal struct {
	Schema                 string                                 `json:"schema"`
	BackendID              string                                 `json:"backend_id"`
	ContextSHA256          string                                 `json:"context_sha256"`
	HostAssociationSHA256  string                                 `json:"host_association_sha256"`
	StartedAt              time.Time                              `json:"started_at"`
	CompletedAt            time.Time                              `json:"completed_at"`
	HostMachineIDSHA256    string                                 `json:"host_machine_id_sha256"`
	UnitFragment           nativeMemberInstallerLocalFilePin      `json:"unit_fragment"`
	UnitDropIns            []nativeMemberInstallerLocalFilePin    `json:"unit_dropins"`
	ConfigurationFiles     []nativeMemberInstallerLocalFilePin    `json:"configuration_files"`
	EnvironmentFiles       []nativeMemberInstallerLocalFilePin    `json:"environment_files"`
	LoadedExecStartSHA256  string                                 `json:"loaded_exec_start_sha256"`
	ProcessEnvironmentSHA  string                                 `json:"process_environment_sha256"`
	Effective              nativeMemberInstallerK3sSettings       `json:"effective"`
	ServerPIDs             []int                                  `json:"server_pids"`
	EtcdMemberDirectory    string                                 `json:"etcd_member_directory"`
	SQLitePath             string                                 `json:"sqlite_path"`
	SQLitePresent          bool                                   `json:"sqlite_present"`
	LoadedServiceStartedAt time.Time                              `json:"loaded_service_started_at"`
	LoadedInputFiles       []nativeMemberInstallerLoadedInputFile `json:"loaded_input_files"`
	EtcdMemberName         string                                 `json:"etcd_member_name"`
}

type nativeMemberInstallerLoadedInputFile struct {
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	Device     uint64    `json:"device"`
	Inode      uint64    `json:"inode"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	ChangedAt  time.Time `json:"changed_at"`
}

func (nativeMemberInstallerLoadedInputFile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}

// Constructed from the protected, SHA-pinned singleton inventory. These are
// expected inputs; the coverage original must independently contain each one.
type nativeMemberInstallerCoverageExpected struct {
	MachineSHA256                   string
	ConfigurationFile               nativeMemberInstallerLocalFilePin
	ConfigurationDropIns            []nativeMemberInstallerLocalFilePin
	UnitFragment                    nativeMemberInstallerLocalFilePin
	UnitDropIns, EnvironmentFiles   []nativeMemberInstallerLocalFilePin
	ServerTokenFile, AgentTokenFile string
}

func (nativeMemberInstallerCoverageOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerCoverageOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberInstallerCoverageExpected) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerCoverageExpected) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberInstallerFilePins(pins []nativeMemberInstallerLocalFilePin) bool {
	if pins == nil || len(pins) > 32 {
		return false
	}
	last := ""
	for _, pin := range pins {
		if !nativeMemberInstallerPath(pin.Path) || !nativeMemberCustodySHA(pin.SHA256) || pin.Path <= last {
			return false
		}
		last = pin.Path
	}
	return true
}

func nativeMemberInstallerVerifyCoverage(raw []byte, backend, contextSHA, hostSHA string, host nativeMemberInstallerHostOriginal, want nativeMemberInstallerCoverageExpected, now time.Time, age time.Duration) (nativeMemberInstallerCoverageOriginal, time.Time, error) {
	var zero nativeMemberInstallerCoverageOriginal
	type wire nativeMemberInstallerCoverageOriginal
	var v wire
	if nativeMemberInstallerOriginalJSON(raw, &v) != nil {
		return zero, time.Time{}, errNativeMember
	}
	o := nativeMemberInstallerCoverageOriginal(v)
	end, e := nativeMemberInstallerInterval(o.StartedAt, o.CompletedAt, now, age)
	files := append([]nativeMemberInstallerLocalFilePin{want.ConfigurationFile}, want.ConfigurationDropIns...)
	if e != nil || o.Schema != nativeMemberInstallerCoverageKind || o.BackendID != backend || host.BackendID != backend || !nativeMemberCustodyASCII(backend) || o.ContextSHA256 != contextSHA || !nativeMemberCustodySHA(contextSHA) || o.HostAssociationSHA256 != hostSHA || !nativeMemberCustodySHA(hostSHA) || host.CompletedAt.After(o.StartedAt) || host.CompletedAt.IsZero() || o.HostMachineIDSHA256 != want.MachineSHA256 || !nativeMemberCustodySHA(want.MachineSHA256) || want.UnitFragment.Path != "/etc/systemd/system/k3s.service" || !nativeMemberCustodySHA(want.UnitFragment.SHA256) || !nativeMemberInstallerPath(want.ConfigurationFile.Path) || !nativeMemberCustodySHA(want.ConfigurationFile.SHA256) || !nativeMemberInstallerFilePins(want.ConfigurationDropIns) || !nativeMemberInstallerFilePins(want.UnitDropIns) || !nativeMemberInstallerFilePins(want.EnvironmentFiles) || !reflect.DeepEqual(o.UnitFragment, want.UnitFragment) || !reflect.DeepEqual(o.UnitDropIns, want.UnitDropIns) || !reflect.DeepEqual(o.ConfigurationFiles, files) || !reflect.DeepEqual(o.EnvironmentFiles, want.EnvironmentFiles) || !nativeMemberCustodySHA(o.LoadedExecStartSHA256) || !nativeMemberCustodySHA(o.ProcessEnvironmentSHA) || host.PID < 1 || !reflect.DeepEqual(o.ServerPIDs, []int{host.PID}) || o.EtcdMemberDirectory != "/var/lib/rancher/k3s/server/db/etcd/member" || o.SQLitePath != "/var/lib/rancher/k3s/server/db/state.db" || o.SQLitePresent || !nativeMemberCustodyASCII(o.EtcdMemberName) {
		return zero, time.Time{}, errNativeMember
	}
	s := o.Effective
	if !s.ClusterInit || s.Server != "" || s.DatastoreEndpoint || s.DisableEtcd || s.DisableAPIServer || s.ClusterReset || s.DataDir != "/var/lib/rancher/k3s" || s.ConfigurationFile != want.ConfigurationFile.Path || !nativeMemberInstallerPath(want.ServerTokenFile) || !nativeMemberInstallerPath(want.AgentTokenFile) || want.ServerTokenFile == want.AgentTokenFile || s.AgentTokenFile != want.AgentTokenFile || s.TokenFile != "" && s.TokenFile != want.ServerTokenFile {
		return zero, time.Time{}, errNativeMember
	}
	// Qualify the exact native metadata set. Choosing historical A/C proof or
	// the stricter loaded-time fallback belongs to the mandatory owner verifier;
	// shape/current hashes alone never establish that a process loaded a file.
	pins := append([]nativeMemberInstallerLocalFilePin{want.UnitFragment}, files...)
	pins = append(pins, want.UnitDropIns...)
	pins = append(pins, want.EnvironmentFiles...)
	byPath := map[string]string{}
	for _, pin := range pins {
		if byPath[pin.Path] != "" {
			return zero, time.Time{}, errNativeMember
		}
		byPath[pin.Path] = pin.SHA256
	}
	if !nativeMemberRevisionUTC(o.LoadedServiceStartedAt) || o.LoadedServiceStartedAt.Nanosecond() != 0 || !o.LoadedServiceStartedAt.Before(host.StartedAt) || len(o.LoadedInputFiles) != len(byPath) {
		return zero, time.Time{}, errNativeMember
	}
	last := ""
	for _, file := range o.LoadedInputFiles {
		if file.Path <= last || byPath[file.Path] == "" || file.SHA256 != byPath[file.Path] || file.Inode == 0 || file.Size < 1 || file.Size > 64<<10 || !nativeMemberRevisionUTC(file.ModifiedAt) || !nativeMemberRevisionUTC(file.ChangedAt) {
			return zero, time.Time{}, errNativeMember
		}
		last = file.Path
		delete(byPath, file.Path)
	}
	if len(byPath) != 0 {
		return zero, time.Time{}, errNativeMember
	}
	return o, end, nil
}

func nativeMemberInstallerLoadedInputsPrecedeService(o nativeMemberInstallerCoverageOriginal) bool {
	if !nativeMemberRevisionUTC(o.LoadedServiceStartedAt) || len(o.LoadedInputFiles) == 0 {
		return false
	}
	for _, file := range o.LoadedInputFiles {
		if !file.ModifiedAt.Before(o.LoadedServiceStartedAt) || !file.ChangedAt.Before(o.LoadedServiceStartedAt) {
			return false
		}
	}
	return true
}

// The brackets may have different raw-original SHA/times. Every underlying
// process/input/namespace fact must still match; a same PID alone is inadequate.
func nativeMemberInstallerSameCoverage(a, b nativeMemberInstallerCoverageOriginal) bool {
	a.HostAssociationSHA256, b.HostAssociationSHA256 = "", ""
	a.StartedAt, a.CompletedAt, b.StartedAt, b.CompletedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	return reflect.DeepEqual(a, b)
}

func nativeMemberInstallerSameHost(a, b nativeMemberInstallerHostOriginal) bool {
	a.StartedAt, a.CompletedAt, b.StartedAt, b.CompletedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	return reflect.DeepEqual(a, b)
}
