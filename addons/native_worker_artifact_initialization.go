package addons

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
)

const NativeArtifactInitializationConfigSHAEnvironment = "YGGDRASIL_NATIVE_ARTIFACT_INITIALIZE_CONFIG_SHA256"
const nativeArtifactInitializationSchema = "native_worker_artifact_initialization_v1"

type nativeArtifactOwnerFilePin struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

func (nativeArtifactOwnerFilePin) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact owner file pin]")
}
func (nativeArtifactOwnerFilePin) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

type nativeArtifactInitializationConfig struct {
	Schema            string                     `json:"schema"`
	CoreSourceCommit  string                     `json:"core_source_commit"`
	DatabaseURL       nativeArtifactOwnerFilePin `json:"database_url"`
	Scope             nativeWorkerArtifactScope  `json:"scope"`
	Consumer          nativeWorkerArtifactSecret `json:"consumer"`
	IssuerCredentials nativeArtifactOwnerFilePin `json:"issuer_credentials"`
	IssuerExpiresAt   *time.Time                 `json:"issuer_expires_at,omitempty"`
}

func (nativeArtifactInitializationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact owner initialization configuration]")
}
func (nativeArtifactInitializationConfig) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

type nativeArtifactInitializationPlan struct {
	config                       nativeArtifactInitializationConfig
	path, configSHA, databaseURL string
	issuer                       repository.NativeArtifactCredentialMaterial
}

func (nativeArtifactInitializationPlan) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact owner initialization plan]")
}
func (nativeArtifactInitializationPlan) MarshalJSON() ([]byte, error) {
	return nil, errNativeWorkerInstallation
}

func nativeArtifactOwnerFile(pin nativeArtifactOwnerFilePin) ([]byte, error) {
	if !nativeWorkerPrivatePath(pin.File) || !nativeRuntimeSHA.MatchString(pin.SHA256) {
		return nil, errNativeWorkerInstallation
	}
	raw, e := nativeWorkerReadRuntimeFile(pin.File)
	if e != nil {
		clear(raw)
		return nil, errNativeWorkerInstallation
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != pin.SHA256 {
		clear(raw)
		return nil, errNativeWorkerInstallation
	}
	return raw, nil
}

func nativeArtifactInitializationDecode(raw []byte, source string) (nativeArtifactInitializationConfig, error) {
	var c nativeArtifactInitializationConfig
	if len(raw) == 0 || len(raw) > 256<<10 || !nativeRuntimeSource.MatchString(source) || capacity.DecodeNativeCapacity(json.RawMessage(raw), &c) != nil {
		return c, errNativeWorkerInstallation
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil {
		return c, errNativeWorkerInstallation
	}
	names := []string{"schema", "core_source_commit", "database_url", "scope", "consumer", "issuer_credentials"}
	if _, present := members["issuer_expires_at"]; present {
		names = append(names, "issuer_expires_at")
		if c.IssuerExpiresAt == nil || c.IssuerExpiresAt.IsZero() || c.IssuerExpiresAt.Location() != time.UTC {
			return c, errNativeWorkerInstallation
		}
		canonical, _ := json.Marshal(c.IssuerExpiresAt.UTC())
		if !bytes.Equal(bytes.TrimSpace(members["issuer_expires_at"]), canonical) {
			return c, errNativeWorkerInstallation
		}
	}
	fields, e := nativeArtifactConfigFields(raw, names)
	if e != nil || c.Schema != nativeArtifactInitializationSchema || c.CoreSourceCommit != source || c.Scope.CoreSourceCommit != source || c.Consumer.Renewal == nil || c.Consumer.Renewal.IssuerRef.Version != 1 {
		return c, errNativeWorkerInstallation
	}
	for name, nested := range map[string][]string{
		"database_url":       {"file", "sha256"},
		"issuer_credentials": {"file", "sha256"},
		"scope":              {"schema", "core_source_commit", "policy_id", "profile", "bucket", "key", "version_id", "bucket_owner", "region", "action"},
		"consumer":           {"id", "namespace", "name", "scope_sha256", "renewal"},
	} {
		if _, e = nativeArtifactConfigFields(fields[name], nested); e != nil {
			return c, errNativeWorkerInstallation
		}
	}
	consumer, _ := nativeArtifactConfigFields(fields["consumer"], []string{"id", "namespace", "name", "scope_sha256", "renewal"})
	renewal, e := nativeArtifactConfigFields(consumer["renewal"], []string{"schema", "account", "region", "role_arn", "external_id", "pool_uid", "issuer_arn", "issuer_ref"})
	if e != nil {
		return c, errNativeWorkerInstallation
	}
	if _, e = nativeArtifactConfigFields(renewal["issuer_ref"], []string{"id", "namespace", "name", "version", "scope_sha256"}); e != nil {
		return c, errNativeWorkerInstallation
	}
	if !nativeWorkerPrivatePath(c.DatabaseURL.File) || !nativeRuntimeSHA.MatchString(c.DatabaseURL.SHA256) || !nativeWorkerPrivatePath(c.IssuerCredentials.File) || !nativeRuntimeSHA.MatchString(c.IssuerCredentials.SHA256) || c.DatabaseURL.File == c.IssuerCredentials.File || c.Consumer.ScopeSHA256 != nativeArtifactScopeSHA(c.Scope) {
		return c, errNativeWorkerInstallation
	}
	return c, nil
}

func nativeArtifactInitializationLoad(path, configSHA, source string) (nativeArtifactInitializationPlan, error) {
	var zero nativeArtifactInitializationPlan
	raw, e := nativeArtifactOwnerFile(nativeArtifactOwnerFilePin{path, configSHA})
	if e != nil {
		return zero, e
	}
	defer clear(raw)
	c, e := nativeArtifactInitializationDecode(raw, source)
	if e != nil || path == c.DatabaseURL.File || path == c.IssuerCredentials.File {
		return zero, errNativeWorkerInstallation
	}
	database, e := nativeArtifactOwnerFile(c.DatabaseURL)
	if e != nil {
		return zero, e
	}
	defer clear(database)
	dsn := string(bytes.TrimSpace(database))
	u, e := url.Parse(dsn)
	if e != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" || u.Host == "" || u.Path == "" || strings.ContainsAny(dsn, "\x00\r\n") {
		return zero, errNativeWorkerInstallation
	}
	material, e := nativeArtifactOwnerFile(c.IssuerCredentials)
	if e != nil {
		return zero, e
	}
	defer clear(material)
	if _, e = nativeArtifactConfigFields(material, []string{"access_key_id", "secret_access_key"}); e != nil {
		return zero, errNativeWorkerInstallation
	}
	var issuer struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if capacity.DecodeNativeCapacity(json.RawMessage(material), &issuer) != nil || !nativeArtifactCredentialText(issuer.AccessKeyID, 256) || !nativeArtifactCredentialText(issuer.SecretAccessKey, 4096) {
		return zero, errNativeWorkerInstallation
	}
	return nativeArtifactInitializationPlan{config: c, path: path, configSHA: configSHA, databaseURL: dsn, issuer: repository.NativeArtifactCredentialMaterial{AccessKeyID: issuer.AccessKeyID, SecretAccessKey: issuer.SecretAccessKey}}, nil
}

// Only initialization performs this additional identity read. Periodic renewal
// retains its reviewed one-AssumeRole seam and immutable issuer version/data.
func (r *nativeArtifactRenewer) initializationIdentity(ctx context.Context, issuer repository.NativeArtifactCredentialMaterial) error {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := r.config
	client := sts.NewFromConfig(aws.Config{Region: c.Region, Credentials: credentials.NewStaticCredentialsProvider(issuer.AccessKeyID, issuer.SecretAccessKey, ""), HTTPClient: r.client, Retryer: func() aws.Retryer { return aws.NopRetryer{} }}, func(o *sts.Options) { o.BaseEndpoint = aws.String("https://sts." + c.Region + ".amazonaws.com") })
	identity, e := client.GetCallerIdentity(call, &sts.GetCallerIdentityInput{})
	if e != nil || call.Err() != nil || identity == nil || aws.ToString(identity.Account) != c.Account || aws.ToString(identity.Arn) != c.IssuerARN {
		return errNativeWorkerInstallation
	}
	return nil
}

func nativeArtifactInitialize(ctx context.Context, db *sql.DB, plan nativeArtifactInitializationPlan, renewer *nativeArtifactRenewer) (repository.NativeArtifactInitializationReceipt, error) {
	var zero repository.NativeArtifactInitializationReceipt
	c := plan.config
	if ctx == nil || ctx.Err() != nil || db == nil || renewer == nil || c.Consumer.Renewal == nil || renewer.config != *c.Consumer.Renewal || c.IssuerExpiresAt != nil && !c.IssuerExpiresAt.After(time.Now().UTC()) {
		return zero, errNativeWorkerInstallation
	}
	consumer := repository.NativeArtifactSecretReference{ID: c.Consumer.ID, Namespace: c.Consumer.Namespace, Name: c.Consumer.Name}
	i := c.Consumer.Renewal.IssuerRef
	issuer := repository.NativeArtifactSecretReference{ID: i.ID, Namespace: i.Namespace, Name: i.Name}
	if repository.NativeArtifactInitializationAbsent(ctx, db, consumer, issuer) != nil || renewer.initializationIdentity(ctx, plan.issuer) != nil {
		return zero, errNativeWorkerInstallation
	}
	next, e := renewer.issueSTS(ctx, plan.issuer)
	if e != nil {
		return zero, errNativeWorkerInstallation
	}
	// Re-read and close all three pinned private inputs after WAN. A changed
	// config/issuer/DB file never turns a previous response into enrollment.
	if _, e = nativeArtifactInitializationLoad(plan.path, plan.configSHA, c.CoreSourceCommit); e != nil || ctx.Err() != nil {
		return zero, errNativeWorkerInstallation
	}
	return repository.CreateNativeArtifactCredentialPair(ctx, db, repository.NativeArtifactInitializationRequest{Consumer: consumer, Issuer: issuer, ConsumerScopeSHA: c.Consumer.ScopeSHA256, IssuerScopeSHA: i.ScopeSHA256, CoreSourceCommit: c.CoreSourceCommit, ConsumerMetadata: renewer.consumerMeta, IssuerMetadata: renewer.issuerMeta, IssuerMaterial: plan.issuer, Temporary: next, IssuerExpiresAt: c.IssuerExpiresAt})
}

// A privileged, explicitly invoked local command only. It constructs no HTTP
// server, Worker, SDK, Native runtime owner or execution authority factory.
func InitializeNativeArtifactCredentials(ctx context.Context, path, configSHA string) (repository.NativeArtifactInitializationReceipt, error) {
	var zero repository.NativeArtifactInitializationReceipt
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 {
		return zero, errNativeWorkerInstallation
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	plan, e := nativeArtifactInitializationLoad(path, configSHA, capacity.CurrentGuestCoreSource())
	if e != nil {
		return zero, errNativeWorkerInstallation
	}
	db, e := sql.Open("postgres", plan.databaseURL)
	if e != nil {
		return zero, errNativeWorkerInstallation
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	defer db.Close()
	c := plan.config
	// This is only the existing credential provider's configuration validator,
	// not installation of a Native runtime. It does not retrieve credentials.
	provider, e := newNativeWorkerArtifactProvider(db, c.Consumer, c.Scope, c.Consumer.Renewal.PoolUID)
	if e != nil || provider.renewal == nil {
		return zero, errNativeWorkerInstallation
	}
	defer provider.Close()
	receipt, e := nativeArtifactInitialize(bounded, db, plan, provider.renewal)
	if e != nil || provider.Close() != nil || db.Close() != nil {
		return zero, errNativeWorkerInstallation
	}
	return receipt, nil
}
