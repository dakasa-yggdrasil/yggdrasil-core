package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"time"

	"github.com/google/uuid"
)

// This owner-only operation is deliberately not Upsert or Rotate. Either both
// exact identities are new, or neither row nor its success audit is committed.
type NativeArtifactInitializationRequest struct {
	Consumer, Issuer                 NativeArtifactSecretReference
	ConsumerScopeSHA, IssuerScopeSHA string
	CoreSourceCommit                 string
	ConsumerMetadata, IssuerMetadata json.RawMessage
	IssuerMaterial, Temporary        NativeArtifactCredentialMaterial
	IssuerExpiresAt                  *time.Time
}

func (NativeArtifactInitializationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact initialization]")
}
func (NativeArtifactInitializationRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrNativeArtifactCredentials
}

// No configuration/file digest, secret value or value-derived digest belongs
// in this receipt. These hashes identify public artifact/issuer scopes only.
type NativeArtifactInitializationReceipt struct {
	Schema           string     `json:"schema"`
	CoreSourceCommit string     `json:"core_source_commit"`
	ConsumerID       string     `json:"consumer_id"`
	ConsumerVersion  int        `json:"consumer_version"`
	ConsumerScopeSHA string     `json:"consumer_scope_sha256"`
	ExpiresAt        time.Time  `json:"expires_at"`
	IssuerID         string     `json:"issuer_id"`
	IssuerVersion    int        `json:"issuer_version"`
	IssuerScopeSHA   string     `json:"issuer_scope_sha256"`
	IssuerExpiresAt  *time.Time `json:"issuer_expires_at,omitempty"`
}

var nativeArtifactInitialName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)*$`)
var nativeArtifactInitialSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)
var nativeArtifactInitialSource = regexp.MustCompile(`^[0-9a-f]{40}$`)

func nativeArtifactInitialRefs(consumer, issuer NativeArtifactSecretReference) bool {
	return consumer.ID != issuer.ID && consumer.ID != uuid.Nil && issuer.ID != uuid.Nil &&
		(consumer.Namespace != issuer.Namespace || consumer.Name != issuer.Name) &&
		len(consumer.Namespace) <= 256 && len(consumer.Name) <= 256 && len(issuer.Namespace) <= 256 && len(issuer.Name) <= 256 &&
		nativeArtifactInitialName.MatchString(consumer.Namespace) && nativeArtifactInitialName.MatchString(consumer.Name) && nativeArtifactInitialName.MatchString(issuer.Namespace) && nativeArtifactInitialName.MatchString(issuer.Name)
}

// This is a preflight only, never proof that a later insertion will succeed.
// Unique constraints remain the atomic authority against absence races.
func NativeArtifactInitializationAbsent(ctx context.Context, db *sql.DB, consumer, issuer NativeArtifactSecretReference) error {
	if ctx == nil || ctx.Err() != nil || db == nil || !nativeArtifactInitialRefs(consumer, issuer) {
		return ErrNativeArtifactCredentials
	}
	var count int64
	if db.QueryRowContext(ctx, `SELECT count(*) FROM public.managed_secrets WHERE id IN($1,$2) OR (namespace,name) IN(($3,$4),($5,$6))`, consumer.ID, issuer.ID, consumer.Namespace, consumer.Name, issuer.Namespace, issuer.Name).Scan(&count) != nil || count != 0 || ctx.Err() != nil {
		return ErrNativeArtifactCredentials
	}
	return nil
}

func nativeArtifactInitialMetadata(raw json.RawMessage, role, scopeSHA string) bool {
	var object map[string]json.RawMessage
	if len(raw) == 0 || len(raw) > 16384 || json.Unmarshal(raw, &object) != nil || len(object) != 2 {
		return false
	}
	var digest string
	var scope struct {
		Schema string `json:"schema"`
	}
	return json.Unmarshal(object["scope_sha256"], &digest) == nil && digest == scopeSHA && json.Unmarshal(object[role], &scope) == nil && scope.Schema == "native_worker_"+role+"_v1"
}

func CreateNativeArtifactCredentialPair(ctx context.Context, db *sql.DB, request NativeArtifactInitializationRequest) (NativeArtifactInitializationReceipt, error) {
	var zero NativeArtifactInitializationReceipt
	if ctx == nil || ctx.Err() != nil || db == nil || !nativeArtifactInitialRefs(request.Consumer, request.Issuer) ||
		!nativeArtifactInitialSHA.MatchString(request.ConsumerScopeSHA) || !nativeArtifactInitialSHA.MatchString(request.IssuerScopeSHA) || !nativeArtifactInitialSource.MatchString(request.CoreSourceCommit) ||
		!nativeArtifactInitialMetadata(request.ConsumerMetadata, "artifact_reader", request.ConsumerScopeSHA) || !nativeArtifactInitialMetadata(request.IssuerMetadata, "artifact_issuer", request.IssuerScopeSHA) ||
		!nativeArtifactSecretText(request.IssuerMaterial.AccessKeyID, 256) || !nativeArtifactSecretText(request.IssuerMaterial.SecretAccessKey, 4096) || request.IssuerMaterial.SessionToken != "" ||
		!nativeArtifactSecretText(request.Temporary.AccessKeyID, 256) || !nativeArtifactSecretText(request.Temporary.SecretAccessKey, 4096) || !nativeArtifactSecretText(request.Temporary.SessionToken, 65536) || request.Temporary.ExpiresAt.Location() != time.UTC ||
		request.IssuerExpiresAt != nil && (request.IssuerExpiresAt.IsZero() || request.IssuerExpiresAt.Location() != time.UTC) {
		return zero, ErrNativeArtifactCredentials
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return zero, ErrNativeArtifactCredentials
	}
	defer tx.Rollback()
	var now time.Time
	validClock := func() bool {
		return tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now) == nil && ctx.Err() == nil &&
			(request.IssuerExpiresAt == nil || request.IssuerExpiresAt.After(now)) && request.Temporary.ExpiresAt.After(now.Add(120*time.Second)) && !request.Temporary.ExpiresAt.After(now.Add(900*time.Second))
	}
	if !validClock() {
		return zero, ErrNativeArtifactCredentials
	}
	type insertion struct {
		ref      NativeArtifactSecretReference
		data     map[string]string
		metadata json.RawMessage
		expires  *time.Time
	}
	rows := []insertion{
		{request.Issuer, map[string]string{"access_key_id": request.IssuerMaterial.AccessKeyID, "secret_access_key": request.IssuerMaterial.SecretAccessKey}, request.IssuerMetadata, request.IssuerExpiresAt},
		{request.Consumer, map[string]string{"access_key_id": request.Temporary.AccessKeyID, "secret_access_key": request.Temporary.SecretAccessKey, "session_token": request.Temporary.SessionToken}, request.ConsumerMetadata, &request.Temporary.ExpiresAt},
	}
	// Identical creation races take the same unique-index locks in the same order.
	sort.Slice(rows, func(i, j int) bool { return rows[i].ref.ID.String() < rows[j].ref.ID.String() })
	for _, row := range rows {
		data, encodeErr := json.Marshal(row.data)
		if encodeErr != nil {
			return zero, ErrNativeArtifactCredentials
		}
		result, insertErr := tx.ExecContext(ctx, `INSERT INTO public.managed_secrets(id,namespace,name,status,version,data,metadata,rotation,expires_at) VALUES($1,$2,$3,'active',1,$4::jsonb,$5::jsonb,'{}'::jsonb,$6)`, row.ref.ID, row.ref.Namespace, row.ref.Name, string(data), string(row.metadata), row.expires)
		clear(data)
		if insertErr != nil || ctx.Err() != nil {
			return zero, ErrNativeArtifactCredentials
		}
		count, countErr := result.RowsAffected()
		if countErr != nil || count != 1 {
			return zero, ErrNativeArtifactCredentials
		}
	}
	receipt := NativeArtifactInitializationReceipt{Schema: "native_worker_artifact_initialization_receipt_v1", CoreSourceCommit: request.CoreSourceCommit, ConsumerID: request.Consumer.ID.String(), ConsumerVersion: 1, ConsumerScopeSHA: request.ConsumerScopeSHA, ExpiresAt: request.Temporary.ExpiresAt, IssuerID: request.Issuer.ID.String(), IssuerVersion: 1, IssuerScopeSHA: request.IssuerScopeSHA, IssuerExpiresAt: request.IssuerExpiresAt}
	audit, e := json.Marshal(receipt)
	if e != nil {
		return zero, ErrNativeArtifactCredentials
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO public.audit_events(actor,action,resource_kind,resource_id,outcome,metadata) VALUES('owner:native-artifact-initialize','native_worker.artifact_credentials.initialized','managed_secret',$1,'success',$2::jsonb)`, request.Consumer.ID.String(), string(audit)); e != nil || !validClock() || tx.Commit() != nil {
		return zero, ErrNativeArtifactCredentials
	}
	return receipt, nil
}
