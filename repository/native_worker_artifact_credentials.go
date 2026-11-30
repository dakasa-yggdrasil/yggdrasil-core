package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

var ErrNativeArtifactCredentials = errors.New("protected Native artifact credential renewal unavailable")

type NativeArtifactSecretReference struct {
	ID              uuid.UUID
	Namespace, Name string
}

// Only this repository can construct the original pair. No credential material
// or value-derived masks are emitted by value/pointer formatting or JSON.
type NativeArtifactSecretPair struct{ state *nativeArtifactSecretPair }
type nativeArtifactSecretPair struct {
	db                       *sql.DB
	consumer, issuer         model.ManagedSecret
	consumerMeta, issuerMeta json.RawMessage
}
type NativeArtifactCredentialMaterial struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	ExpiresAt                                  time.Time
	Version                                    int
}

func (NativeArtifactSecretPair) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact credential pair]")
}
func (NativeArtifactSecretPair) MarshalJSON() ([]byte, error) {
	return nil, ErrNativeArtifactCredentials
}
func (nativeArtifactSecretPair) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact credential snapshot]")
}
func (nativeArtifactSecretPair) MarshalJSON() ([]byte, error) {
	return nil, ErrNativeArtifactCredentials
}
func (NativeArtifactCredentialMaterial) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private artifact credential material]")
}
func (NativeArtifactCredentialMaterial) MarshalJSON() ([]byte, error) {
	return nil, ErrNativeArtifactCredentials
}

func nativeArtifactJSONEqual(a any, b json.RawMessage) bool {
	var expected any
	if len(b) == 0 || len(b) > 16384 || json.Unmarshal(b, &expected) != nil {
		return false
	}
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(expected)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}
func nativeArtifactSecretText(s string, max int) bool {
	return len(s) > 0 && len(s) <= max && !strings.ContainsAny(s, "\x00\r\n\t ")
}
func nativeArtifactSecretRef(s model.ManagedSecret, r NativeArtifactSecretReference) bool {
	return r.ID != uuid.Nil && r.Namespace != "" && r.Name != "" && s.ID == r.ID && s.Namespace == r.Namespace && s.Name == r.Name && s.Status == "active" && s.Version > 0
}
func nativeArtifactSecretData(s model.ManagedSecret, issuer bool, metadata json.RawMessage, now time.Time) bool {
	if !nativeArtifactJSONEqual(s.Metadata, metadata) || len(s.Metadata) != 2 || !nativeArtifactSecretText(s.Data["access_key_id"], 256) || !nativeArtifactSecretText(s.Data["secret_access_key"], 4096) {
		return false
	}
	if issuer {
		return len(s.Data) == 2 && (s.ExpiresAt == nil || s.ExpiresAt.After(now))
	}
	return len(s.Data) == 3 && nativeArtifactSecretText(s.Data["session_token"], 65536) && s.ExpiresAt != nil && !s.ExpiresAt.IsZero()
}

// Read is deliberately outside the later transaction. It confers no right to
// update: both original rows are rechecked under deterministic row locks after
// the WAN response. An active expired consumer can renew; an issuer cannot.
func ReadNativeArtifactSecretPair(ctx context.Context, db *sql.DB, consumer, issuer NativeArtifactSecretReference, issuerVersion int, consumerMeta, issuerMeta json.RawMessage) (NativeArtifactSecretPair, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || consumer.ID == issuer.ID || issuerVersion < 1 {
		return NativeArtifactSecretPair{}, ErrNativeArtifactCredentials
	}
	c, e := GetManagedSecret(ctx, db, model.GetManagedSecretRequest{Namespace: consumer.Namespace, Name: consumer.Name})
	if e != nil {
		return NativeArtifactSecretPair{}, ErrNativeArtifactCredentials
	}
	i, e := GetManagedSecret(ctx, db, model.GetManagedSecretRequest{Namespace: issuer.Namespace, Name: issuer.Name})
	now := time.Now().UTC()
	if e != nil || ctx.Err() != nil || !nativeArtifactSecretRef(c, consumer) || !nativeArtifactSecretRef(i, issuer) || i.Version != issuerVersion || !nativeArtifactSecretData(c, false, consumerMeta, now) || !nativeArtifactSecretData(i, true, issuerMeta, now) {
		return NativeArtifactSecretPair{}, ErrNativeArtifactCredentials
	}
	return NativeArtifactSecretPair{&nativeArtifactSecretPair{db: db, consumer: c, issuer: i, consumerMeta: append(json.RawMessage{}, consumerMeta...), issuerMeta: append(json.RawMessage{}, issuerMeta...)}}, nil
}
func (p NativeArtifactSecretPair) Materials() (NativeArtifactCredentialMaterial, NativeArtifactCredentialMaterial, error) {
	if p.state == nil {
		return NativeArtifactCredentialMaterial{}, NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	c, i := p.state.consumer, p.state.issuer
	out := NativeArtifactCredentialMaterial{AccessKeyID: c.Data["access_key_id"], SecretAccessKey: c.Data["secret_access_key"], SessionToken: c.Data["session_token"], ExpiresAt: c.ExpiresAt.UTC(), Version: c.Version}
	return out, NativeArtifactCredentialMaterial{AccessKeyID: i.Data["access_key_id"], SecretAccessKey: i.Data["secret_access_key"], Version: i.Version}, nil
}

const nativeArtifactSecretSelect = `SELECT id,namespace,name,status,version,data,metadata,rotation,last_rotated_at,expires_at,created_at,updated_at FROM public.managed_secrets WHERE id IN($1,$2) ORDER BY id FOR UPDATE`

// Replace never calls the generic Rotate operation (which reactivates rows).
// The original issuer, including its version/material/provenance, must remain
// exact. A losing consumer CAS can return only the already-winning fresh row;
// it never makes another STS request or overwrites an operator change.
func ReplaceNativeArtifactCredentials(ctx context.Context, p NativeArtifactSecretPair, next NativeArtifactCredentialMaterial) (NativeArtifactCredentialMaterial, error) {
	if ctx == nil || ctx.Err() != nil || p.state == nil || p.state.db == nil || !nativeArtifactSecretText(next.AccessKeyID, 256) || !nativeArtifactSecretText(next.SecretAccessKey, 4096) || !nativeArtifactSecretText(next.SessionToken, 65536) || next.ExpiresAt.IsZero() || next.ExpiresAt.Location() != time.UTC {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	s := p.state
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, nativeArtifactSecretSelect, s.consumer.ID, s.issuer.ID)
	if e != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	var currentConsumer, currentIssuer model.ManagedSecret
	count := 0
	for rows.Next() {
		v, scanErr := scanManagedSecret(rows)
		if scanErr != nil {
			_ = rows.Close()
			return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
		}
		count++
		if v.ID == s.consumer.ID {
			currentConsumer = v
		} else if v.ID == s.issuer.ID {
			currentIssuer = v
		} else {
			_ = rows.Close()
			return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
		}
	}
	re := rows.Err()
	ce := rows.Close()
	var now time.Time
	if re != nil || ce != nil || count != 2 || tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now) != nil || ctx.Err() != nil || !reflect.DeepEqual(currentIssuer, s.issuer) || !nativeArtifactSecretData(currentIssuer, true, s.issuerMeta, now.UTC()) {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	if !reflect.DeepEqual(currentConsumer, s.consumer) {
		if currentConsumer.ID != s.consumer.ID || currentConsumer.Namespace != s.consumer.Namespace || currentConsumer.Name != s.consumer.Name || currentConsumer.Status != "active" || currentConsumer.Version <= s.consumer.Version || !currentConsumer.CreatedAt.Equal(s.consumer.CreatedAt) || !reflect.DeepEqual(currentConsumer.Rotation, s.consumer.Rotation) || !nativeArtifactSecretData(currentConsumer, false, s.consumerMeta, now.UTC()) || !currentConsumer.ExpiresAt.After(now.Add(120*time.Second)) || currentConsumer.ExpiresAt.After(now.Add(900*time.Second)) {
			return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
		}
		return NativeArtifactCredentialMaterial{AccessKeyID: currentConsumer.Data["access_key_id"], SecretAccessKey: currentConsumer.Data["secret_access_key"], SessionToken: currentConsumer.Data["session_token"], ExpiresAt: currentConsumer.ExpiresAt.UTC(), Version: currentConsumer.Version}, nil
	}
	if currentConsumer.Status != "active" || !nativeArtifactSecretData(currentConsumer, false, s.consumerMeta, now.UTC()) || !next.ExpiresAt.After(now.Add(120*time.Second)) || next.ExpiresAt.After(now.Add(900*time.Second)) {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	data, e := json.Marshal(map[string]string{"access_key_id": next.AccessKeyID, "secret_access_key": next.SecretAccessKey, "session_token": next.SessionToken})
	if e != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	defer clear(data)
	result, e := tx.ExecContext(ctx, `UPDATE public.managed_secrets SET data=$2::jsonb,expires_at=$3,version=version+1,last_rotated_at=clock_timestamp(),updated_at=clock_timestamp() WHERE id=$1 AND status='active' AND version=$4`, s.consumer.ID, string(data), next.ExpiresAt, s.consumer.Version)
	if e != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	n, e := result.RowsAffected()
	if e != nil || n != 1 || ctx.Err() != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	audit, e := json.Marshal(map[string]any{"version_before": s.consumer.Version, "version_after": s.consumer.Version + 1, "expires_at": next.ExpiresAt, "issuer_id": s.issuer.ID, "issuer_version": s.issuer.Version})
	if e != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO public.audit_events(actor,action,resource_kind,resource_id,outcome,metadata) VALUES('service:native-artifact-renewal','native_worker.artifact_credentials.renewed','managed_secret',$1,'success',$2::jsonb)`, s.consumer.ID.String(), string(audit)); e != nil || ctx.Err() != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	// Recheck actual DB time after every SQL operation and before COMMIT. A
	// blocked audit/lock can never turn an expiring response into fresh material
	// or consume an issuer whose authority expired while the audit was blocked.
	if tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now) != nil || (currentIssuer.ExpiresAt != nil && !currentIssuer.ExpiresAt.After(now)) || !next.ExpiresAt.After(now.Add(120*time.Second)) || ctx.Err() != nil || tx.Commit() != nil {
		return NativeArtifactCredentialMaterial{}, ErrNativeArtifactCredentials
	}
	next.Version = s.consumer.Version + 1
	return next, nil
}
