package addons

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

const nativeWorkerProfileTransitionRuntimeSchema = "native_worker_profile_transition_runtime_v1"

// The optional main installation carries only a protected reference. Its whole
// file hash is the Store scope; the referenced file never embeds its own hash.
type nativeWorkerProfileTransitionFiles struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type nativeWorkerProfileTransitionConfig struct {
	Schema           string                `json:"schema"`
	CoreSourceCommit string                `json:"core_source_commit"`
	Policy           nativeWorkerPolicyPin `json:"policy"`
	AEADKeyFile      string                `json:"aead_key_file"`
	AEADKeySHA256    string                `json:"aead_key_sha256"`
	Reader           nativeWorkerRPCFiles  `json:"reader"`
	Writer           nativeWorkerRPCFiles  `json:"writer"`
}

func (nativeWorkerProfileTransitionConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile transition configuration]")
}
func (nativeWorkerProfileTransitionConfig) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

func nativeProfileRPCFilesValid(f nativeWorkerRPCFiles) bool {
	base, baseErr := url.Parse(f.BaseURL)
	health, healthErr := url.Parse(f.HealthURL)
	return baseErr == nil && healthErr == nil && base.Scheme == "https" && base.Host != "" && base.Path == "" &&
		base.User == nil && base.RawQuery == "" && base.Fragment == "" && base.RawPath == "" && base.String() == f.BaseURL &&
		(health.Scheme == "http" || health.Scheme == "https") && health.Host != "" && health.User == nil &&
		health.RawQuery == "" && health.Fragment == "" && health.RawPath == "" && health.String() == f.HealthURL &&
		nativeWorkerPrivatePath(f.ServerCAFile) && nativeRuntimeSHA.MatchString(f.ServerCASHA256) &&
		nativeRuntimeSHA.MatchString(f.ServerCertificateSHA256) && nativeWorkerPrivatePath(f.ClientCertificateFile) &&
		nativeWorkerPrivatePath(f.ClientKeyFile)
}

// Framing has its own pure boundary. A successfully framed file is not a
// validated policy or an installed factory; both owning constructors check it.
func nativeWorkerProfileTransitionConfigFraming(raw []byte, source string) (nativeWorkerProfileTransitionConfig, error) {
	var c nativeWorkerProfileTransitionConfig
	// The private wire avoids the diagnostic MarshalJSON method. Framing still
	// goes through the existing duplicate/case/unknown-field closed decoder.
	type wire nativeWorkerProfileTransitionConfig
	var decoded wire
	if len(raw) == 0 || len(raw) > 256<<10 || !utf8.Valid(raw) || capacity.DecodeNativeCapacity(json.RawMessage(raw), &decoded) != nil {
		return c, errNativeWorkerInstallation
	}
	c = nativeWorkerProfileTransitionConfig(decoded)
	if c.Schema != nativeWorkerProfileTransitionRuntimeSchema || !nativeRuntimeSource.MatchString(source) || c.CoreSourceCommit != source ||
		c.Policy.ID == uuid.Nil || !nativeRuntimeName.MatchString(c.Policy.Namespace) || !nativeRuntimeName.MatchString(c.Policy.Name) ||
		c.Policy.Version < 1 || !nativeRuntimeSHA.MatchString(c.Policy.Checksum) || !nativeWorkerPrivatePath(c.AEADKeyFile) ||
		!nativeRuntimeSHA.MatchString(c.AEADKeySHA256) || !nativeProfileRPCFilesValid(c.Reader) || !nativeProfileRPCFilesValid(c.Writer) ||
		c.Reader.ClientCertificateFile == c.Writer.ClientCertificateFile || c.Reader.ClientKeyFile == c.Writer.ClientKeyFile ||
		c.Reader.BaseURL == c.Writer.BaseURL || c.Reader.ServerCertificateSHA256 == c.Writer.ServerCertificateSHA256 {
		return nativeWorkerProfileTransitionConfig{}, errNativeWorkerInstallation
	}
	return c, nil
}

func nativeWorkerProfileTransitionConfigDecode(raw []byte, policy model.Manifest, source string) (nativeWorkerProfileTransitionConfig, error) {
	c, err := nativeWorkerProfileTransitionConfigFraming(raw, source)
	if err != nil {
		return nativeWorkerProfileTransitionConfig{}, errNativeWorkerInstallation
	}
	p, err := manifest.ParseCapacityPolicySpec(policy.Spec)
	if err != nil || capacity.ValidatePolicy(p) != nil || capacity.ValidateNativeWorkerProfileTransitionBinding(p) != nil ||
		p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil ||
		p.NativeWorkerLifecycleBinding.SourceCommit != source || !nativeWorkerPolicyMatches(c.Policy, policy) {
		return nativeWorkerProfileTransitionConfig{}, errNativeWorkerInstallation
	}
	return c, nil
}

// All reads use the existing Linux no-follow/private-mode/owned-inode reader,
// whose successful return includes read/stat/Close. No key bytes leave RAM.
func nativeWorkerProfileTransitionConfiguration(ctx context.Context, policy model.Manifest, files nativeWorkerProfileTransitionFiles) (nativeWorkerProfileTransitionConfig, []byte, error) {
	var zero nativeWorkerProfileTransitionConfig
	if ctx == nil || ctx.Err() != nil || !nativeWorkerPrivatePath(files.File) || !nativeRuntimeSHA.MatchString(files.SHA256) {
		return zero, nil, errNativeWorkerInstallation
	}
	raw, err := nativeWorkerReadRuntimeFile(files.File)
	if err != nil {
		return zero, nil, errNativeWorkerInstallation
	}
	defer clear(raw)
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != files.SHA256 {
		return zero, nil, errNativeWorkerInstallation
	}
	c, err := nativeWorkerProfileTransitionConfigDecode(raw, policy, capacity.CurrentGuestCoreSource())
	if err != nil || ctx.Err() != nil {
		return zero, nil, errNativeWorkerInstallation
	}
	key, err := nativeWorkerProfileTransitionReadKey(ctx, c)
	if err != nil {
		return zero, nil, errNativeWorkerInstallation
	}
	return c, key, nil
}

// The caller only uses a configuration after its pinned whole file and public
// policy have qualified. This helper owns the actual file read/Close and bytes.
func nativeWorkerProfileTransitionReadKey(ctx context.Context, c nativeWorkerProfileTransitionConfig) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errNativeWorkerInstallation
	}
	key, err := nativeWorkerReadRuntimeFile(c.AEADKeyFile)
	if err != nil {
		return nil, errNativeWorkerInstallation
	}
	digest := sha256.Sum256(key)
	if len(key) != 32 || hex.EncodeToString(digest[:]) != c.AEADKeySHA256 || ctx.Err() != nil {
		clear(key)
		return nil, errNativeWorkerInstallation
	}
	return key, nil
}
