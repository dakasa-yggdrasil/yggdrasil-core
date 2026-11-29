package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	nativeMemberInstallerDescriptorSchema = "native_placement_installer_descriptor_v1"
	nativeMemberInstallerSystemURI        = "spiffe://dakasa/native-placement/system"
	nativeMemberInstallerKubernetesURI    = "spiffe://dakasa/native-placement/kubernetes/fence"
	nativeMemberInstallerCoreURI          = "spiffe://dakasa/native-placement/core/custody"
)

// Ordered private descriptor. The last five objects are pinned opaque
// contracts, not facts or a substitute for future System/Core semantic parsers.
type nativeMemberInstallerDescriptor struct {
	Schema                 string                         `json:"schema"`
	SystemSourceCommit     string                         `json:"system_source_commit"`
	CoreSourceCommit       string                         `json:"core_source_commit"`
	KubernetesSourceCommit string                         `json:"kubernetes_source_commit"`
	RealmUID               string                         `json:"realm_uid"`
	PoolUID                string                         `json:"pool_uid"`
	Owner                  string                         `json:"owner"`
	Epoch                  int64                          `json:"epoch"`
	GuardScopeSHA256       string                         `json:"guard_scope_sha256"`
	MaxOriginalAgeSeconds  int64                          `json:"max_original_age_seconds"`
	CustodyPublicKey       string                         `json:"custody_public_key"`
	Transport              nativeMemberInstallerTransport `json:"transport"`
	Backends               json.RawMessage                `json:"backends"`
	GuardObjects           json.RawMessage                `json:"guard_objects"`
	Canaries               json.RawMessage                `json:"canaries"`
	LegacyControllers      json.RawMessage                `json:"legacy_controllers"`
	WorkloadRevisions      json.RawMessage                `json:"workload_revisions"`
	sha256                 string
}

type nativeMemberInstallerTransport struct {
	Origin                  string                          `json:"origin"`
	ServerName              string                          `json:"server_name"`
	ServerURI               string                          `json:"server_uri"`
	CAFile                  string                          `json:"ca_file"`
	CASHA256                string                          `json:"ca_sha256"`
	ServerCertificateSHA256 string                          `json:"server_certificate_sha256"`
	KubernetesClient        nativeMemberInstallerCredential `json:"kubernetes_client"`
	CoreClient              nativeMemberInstallerCredential `json:"core_client"`
}

type nativeMemberInstallerCredential struct {
	CertificateFile   string `json:"certificate_file"`
	CertificateSHA256 string `json:"certificate_sha256"`
	KeyFile           string `json:"key_file"`
	URI               string `json:"uri"`
}

func (nativeMemberInstallerDescriptor) String() string {
	return "[private Native installer descriptor]"
}
func (v nativeMemberInstallerDescriptor) GoString() string { return v.String() }
func (nativeMemberInstallerDescriptor) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberInstallerTransport) String() string     { return "[private Native installer transport]" }
func (v nativeMemberInstallerTransport) GoString() string { return v.String() }
func (nativeMemberInstallerTransport) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}
func (nativeMemberInstallerCredential) String() string {
	return "[private Native installer credential reference]"
}
func (v nativeMemberInstallerCredential) GoString() string { return v.String() }
func (nativeMemberInstallerCredential) MarshalJSON() ([]byte, error) {
	return nativeMemberCustodyRedacted()
}

func (v nativeMemberInstallerDescriptor) MarshalPrivateJSON() ([]byte, error) {
	type credential nativeMemberInstallerCredential
	t := struct {
		Origin                  string     `json:"origin"`
		ServerName              string     `json:"server_name"`
		ServerURI               string     `json:"server_uri"`
		CAFile                  string     `json:"ca_file"`
		CASHA256                string     `json:"ca_sha256"`
		ServerCertificateSHA256 string     `json:"server_certificate_sha256"`
		KubernetesClient        credential `json:"kubernetes_client"`
		CoreClient              credential `json:"core_client"`
	}{v.Transport.Origin, v.Transport.ServerName, v.Transport.ServerURI, v.Transport.CAFile, v.Transport.CASHA256, v.Transport.ServerCertificateSHA256, credential(v.Transport.KubernetesClient), credential(v.Transport.CoreClient)}
	transport, e := json.Marshal(t)
	if e != nil {
		return nil, errNativeMember
	}
	w := struct {
		Schema                 string          `json:"schema"`
		SystemSourceCommit     string          `json:"system_source_commit"`
		CoreSourceCommit       string          `json:"core_source_commit"`
		KubernetesSourceCommit string          `json:"kubernetes_source_commit"`
		RealmUID               string          `json:"realm_uid"`
		PoolUID                string          `json:"pool_uid"`
		Owner                  string          `json:"owner"`
		Epoch                  int64           `json:"epoch"`
		GuardScopeSHA256       string          `json:"guard_scope_sha256"`
		MaxOriginalAgeSeconds  int64           `json:"max_original_age_seconds"`
		CustodyPublicKey       string          `json:"custody_public_key"`
		Transport              json.RawMessage `json:"transport"`
		Backends               json.RawMessage `json:"backends"`
		GuardObjects           json.RawMessage `json:"guard_objects"`
		Canaries               json.RawMessage `json:"canaries"`
		LegacyControllers      json.RawMessage `json:"legacy_controllers"`
		WorkloadRevisions      json.RawMessage `json:"workload_revisions"`
	}{v.Schema, v.SystemSourceCommit, v.CoreSourceCommit, v.KubernetesSourceCommit, v.RealmUID, v.PoolUID, v.Owner, v.Epoch, v.GuardScopeSHA256, v.MaxOriginalAgeSeconds, v.CustodyPublicKey, transport, v.Backends, v.GuardObjects, v.Canaries, v.LegacyControllers, v.WorkloadRevisions}
	return json.Marshal(w)
}

func nativeMemberInstallerPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && !strings.ContainsAny(path, "\x00\r\n")
}

func nativeMemberInstallerCommit(s string) bool {
	return nativeMemberCurrentSource(s) && s != strings.Repeat("0", 40)
}

func nativeMemberInstallerCredentialShape(c nativeMemberInstallerCredential, uri string) bool {
	return c.URI == uri && nativeMemberInstallerPath(c.CertificateFile) && nativeMemberInstallerPath(c.KeyFile) && nativeMemberCustodySHA(c.CertificateSHA256)
}

// Exact literal field names are required throughout the typed descriptor.
// Raw contract objects remain opaque, including their future semantic keys.
func nativeMemberInstallerDescriptorShape(raw []byte, t reflect.Type) error {
	raw = bytes.TrimSpace(raw)
	if t == reflect.TypeOf(json.RawMessage{}) {
		if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
			return errNativeMember
		}
		return nil
	}
	if bytes.Equal(raw, []byte("null")) {
		return errNativeMember
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	count := 0
	for i := 0; i < t.NumField(); i++ {
		if t.Field(i).IsExported() {
			count++
		}
	}
	f, e := nativeMemberCustodyFields(raw, count)
	if e != nil || len(f) != count {
		return errNativeMember
	}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		value, ok := f[name]
		if !ok || nativeMemberInstallerDescriptorShape(value, field.Type) != nil {
			return errNativeMember
		}
	}
	return nil
}

// This entry receives only the protected external reference and a previously
// authenticated member configuration. It never opens Kubernetes client files.
func nativeMemberInstallerLoad(files NativeWorkerMemberInstallerFiles, member nativeMemberPrivateConfig, p model.CapacityPolicySpec) (nativeMemberInstallerDescriptor, error) {
	var out nativeMemberInstallerDescriptor
	if !nativeMemberInstallerPath(files.File) || !nativeMemberCustodySHA(files.SHA256) || p.NativeWorkerPoolBinding == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil {
		return out, errNativeMember
	}
	raw, e := nativeReadinessReadFile(files.File, nativeMemberCustodyMaxDescriptorBytes, false)
	defer clear(raw)
	if e != nil || nativeMemberRawSHA(raw) != files.SHA256 || !utf8.Valid(raw) || !json.Valid(raw) {
		return out, errNativeMember
	}
	f, e := nativeMemberCustodyFields(raw, 17)
	if e != nil || len(f) != 17 || nativeMemberInstallerDescriptorShape(raw, reflect.TypeOf(out)) != nil || capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	pool := p.NativeWorkerPoolBinding
	if out.Schema != nativeMemberInstallerDescriptorSchema || !nativeMemberInstallerCommit(out.SystemSourceCommit) || out.SystemSourceCommit != member.Authority.SystemSourceCommit || !nativeMemberInstallerCommit(out.CoreSourceCommit) || out.CoreSourceCommit != member.CoreSourceCommit || out.CoreSourceCommit != p.NativeWorkerLifecycleBinding.SourceCommit || !nativeMemberInstallerCommit(out.KubernetesSourceCommit) || out.KubernetesSourceCommit != member.Binding.AllocatorFenceReader.SourceCommit || !nativeMemberRevisionUUID(out.RealmUID) || out.RealmUID != pool.RealmUID || !nativeMemberRevisionUUID(out.PoolUID) || out.PoolUID != pool.PoolUID || out.Owner == "" || out.Owner != pool.Owner || out.Epoch < 1 || out.Epoch != pool.ExpectedPoolEpoch || !nativeMemberCustodySHA(out.GuardScopeSHA256) || out.MaxOriginalAgeSeconds < 1 || out.MaxOriginalAgeSeconds > 30 {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	if _, e := nativeMemberCustodyRawURL(out.CustodyPublicKey, 32); e != nil {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	t := out.Transport
	u, e := url.Parse(t.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.String() != t.Origin || t.ServerURI != nativeMemberInstallerSystemURI || !nativeMemberInstallerPath(t.CAFile) || !nativeMemberCustodySHA(t.CASHA256) || !nativeMemberCustodySHA(t.ServerCertificateSHA256) || !nativeMemberInstallerCredentialShape(t.KubernetesClient, nativeMemberInstallerKubernetesURI) || !nativeMemberInstallerCredentialShape(t.CoreClient, nativeMemberInstallerCoreURI) {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	if strings.Contains(t.ServerName, "%") || net.ParseIP(t.ServerName) == nil && len(validation.IsDNS1123Subdomain(t.ServerName)) != 0 {
		return nativeMemberInstallerDescriptor{}, errNativeMember
	}
	out.sha256 = files.SHA256
	return out, nil
}

func (nativeMemberInstallerDescriptor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}

func (nativeMemberInstallerTransport) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}

func (nativeMemberInstallerCredential) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
