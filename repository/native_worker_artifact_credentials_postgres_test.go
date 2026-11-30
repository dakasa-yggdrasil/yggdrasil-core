package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type nativeArtifactPG struct {
	db               *sql.DB
	consumer, issuer model.ManagedSecret
	pair             NativeArtifactSecretPair
	meta, issuerMeta json.RawMessage
}

func nativeArtifactPGFixture(t *testing.T) nativeArtifactPG {
	t.Helper()
	dsn := os.Getenv("DB_URL")
	if dsn == "" {
		if os.Getenv("REQUIRE_CAPACITY_POSTGRES") == "true" {
			t.Fatal("DB_URL required")
		}
		t.Skip("PostgreSQL integration runs only in CI")
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(8)
	ns := "artifact-ci-" + uuid.NewString()
	expires := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	consumer, e := UpsertManagedSecret(t.Context(), db, model.UpsertManagedSecretRequest{Namespace: ns, Name: "consumer", Status: "active", Data: map[string]string{"access_key_id": "CI_OLD_ACCESS", "secret_access_key": "CI_OLD_PRIVATE", "session_token": "CI_OLD_SESSION"}, Metadata: map[string]any{"artifact_reader": map[string]any{"schema": "ci-exact-consumer"}, "scope_sha256": strings.Repeat("1", 64)}, ExpiresAt: &expires})
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := UpsertManagedSecret(t.Context(), db, model.UpsertManagedSecretRequest{Namespace: ns, Name: "issuer", Status: "active", Data: map[string]string{"access_key_id": "CI_ISSUER_ACCESS", "secret_access_key": "CI_ISSUER_PRIVATE"}, Metadata: map[string]any{"artifact_issuer": map[string]any{"schema": "ci-exact-issuer"}, "scope_sha256": strings.Repeat("2", 64)}})
	if e != nil {
		t.Fatal(e)
	}
	f := nativeArtifactPG{db: db, consumer: consumer, issuer: issuer}
	f.meta, _ = json.Marshal(consumer.Metadata)
	f.issuerMeta, _ = json.Marshal(issuer.Metadata)
	f.pair, e = ReadNativeArtifactSecretPair(t.Context(), db, NativeArtifactSecretReference{consumer.ID, ns, consumer.Name}, NativeArtifactSecretReference{issuer.ID, ns, issuer.Name}, issuer.Version, f.meta, f.issuerMeta)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, e := db.ExecContext(ctx, "DELETE FROM public.audit_events WHERE resource_id=$1", consumer.ID.String()); e != nil {
			t.Error(e)
		}
		if _, e := db.ExecContext(ctx, "DELETE FROM public.managed_secrets WHERE namespace=$1", ns); e != nil {
			t.Error(e)
		}
		_ = db.Close()
	})
	return f
}
func nativeArtifactPGNext() NativeArtifactCredentialMaterial {
	return NativeArtifactCredentialMaterial{AccessKeyID: "CI_NEW_ACCESS", SecretAccessKey: "CI_NEW_PRIVATE", SessionToken: "CI_NEW_SESSION", ExpiresAt: time.Now().UTC().Add(8 * time.Minute).Truncate(time.Microsecond)}
}
func (f nativeArtifactPG) current(t *testing.T) model.ManagedSecret {
	t.Helper()
	v, e := GetManagedSecret(t.Context(), f.db, model.GetManagedSecretRequest{Namespace: f.consumer.Namespace, Name: f.consumer.Name})
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func TestNativeArtifactCredentialsPostgresCASNeverRevivesOrHidesIssuerChanges(t *testing.T) {
	for _, name := range []string{"expired-active", "disabled", "revoked", "consumer-scope", "issuer-disabled", "issuer-revoked", "issuer-scope", "issuer-version", "missing-session-token", "future-expiry"} {
		t.Run(name, func(t *testing.T) {
			f := nativeArtifactPGFixture(t)
			next := nativeArtifactPGNext()
			switch name {
			case "disabled":
				if _, e := DisableManagedSecret(t.Context(), f.db, model.DisableManagedSecretRequest{Namespace: f.consumer.Namespace, Name: f.consumer.Name}); e != nil {
					t.Fatal(e)
				}
			case "revoked":
				if _, e := RevokeManagedSecret(t.Context(), f.db, model.RevokeManagedSecretRequest{Namespace: f.consumer.Namespace, Name: f.consumer.Name}); e != nil {
					t.Fatal(e)
				}
			case "issuer-disabled":
				if _, e := DisableManagedSecret(t.Context(), f.db, model.DisableManagedSecretRequest{Namespace: f.issuer.Namespace, Name: f.issuer.Name}); e != nil {
					t.Fatal(e)
				}
			case "issuer-revoked":
				if _, e := RevokeManagedSecret(t.Context(), f.db, model.RevokeManagedSecretRequest{Namespace: f.issuer.Namespace, Name: f.issuer.Name}); e != nil {
					t.Fatal(e)
				}
			case "consumer-scope", "issuer-scope", "issuer-version":
				v := f.consumer
				if name != "consumer-scope" {
					v = f.issuer
				}
				if name == "issuer-version" {
					v.Data["secret_access_key"] = "CI_ISSUER_CHANGED"
				} else {
					v.Metadata["scope_sha256"] = strings.Repeat("f", 64)
				}
				if _, e := UpsertManagedSecret(t.Context(), f.db, model.UpsertManagedSecretRequest{Namespace: v.Namespace, Name: v.Name, Status: v.Status, Data: v.Data, Metadata: v.Metadata, Rotation: v.Rotation, ExpiresAt: v.ExpiresAt}); e != nil {
					t.Fatal(e)
				}
			case "missing-session-token":
				next.SessionToken = ""
			case "future-expiry":
				next.ExpiresAt = time.Now().UTC().Add(time.Hour)
			}
			before := f.current(t)
			got, e := ReplaceNativeArtifactCredentials(t.Context(), f.pair, next)
			after := f.current(t)
			if name == "expired-active" {
				if e != nil || got.Version != f.consumer.Version+1 || after.ID != f.consumer.ID || after.Version != got.Version || after.Status != "active" || !nativeArtifactJSONEqual(after.Metadata, f.meta) || after.Data["session_token"] != next.SessionToken || !after.ExpiresAt.Equal(next.ExpiresAt) {
					t.Fatal("expired active exact row did not rotate")
				}
				var n int
				if e := f.db.QueryRowContext(t.Context(), "SELECT count(*) FROM public.audit_events WHERE resource_id=$1 AND action='native_worker.artifact_credentials.renewed'", after.ID.String()).Scan(&n); e != nil || n != 1 {
					t.Fatal("atomic metadata-only audit absent", e)
				}
			} else if e == nil || after.Version != before.Version || after.Status != before.Status || !nativeArtifactJSONEqual(after.Data, mustNativeArtifactJSON(t, before.Data)) {
				t.Fatal("refused race changed original row")
			}
			for _, v := range []any{f.pair, *f.pair.state, f.pair.state, got, &got} {
				for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
					if strings.Contains(fmt.Sprintf(format, v), "CI_ISSUER_PRIVATE") || strings.Contains(fmt.Sprintf(format, v), "CI_NEW_PRIVATE") {
						t.Fatal("private formatting leaked")
					}
				}
			}
		})
	}
}
func mustNativeArtifactJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestNativeArtifactCredentialsPostgresLosingCASKeepsWinningFreshVersion(t *testing.T) {
	f := nativeArtifactPGFixture(t)
	first := nativeArtifactPGNext()
	winner, e := ReplaceNativeArtifactCredentials(t.Context(), f.pair, first)
	if e != nil {
		t.Fatal(e)
	}
	second := nativeArtifactPGNext()
	second.SecretAccessKey = "CI_DISCARDED_PRIVATE"
	second.SessionToken = "CI_DISCARDED_SESSION"
	lost, e := ReplaceNativeArtifactCredentials(t.Context(), f.pair, second)
	if e != nil || lost != winner {
		t.Fatal("loser overwrote or failed to rejoin winning exact row")
	}
	current := f.current(t)
	if current.Version != f.consumer.Version+1 || current.Data["session_token"] != first.SessionToken {
		t.Fatal("consumer identity/version changed twice")
	}
	// Changing the fixed issuer after another writer wins is still a refusal;
	// a fresh consumer cannot hide that provenance change.
	if _, e := DisableManagedSecret(t.Context(), f.db, model.DisableManagedSecretRequest{Namespace: f.issuer.Namespace, Name: f.issuer.Name}); e != nil {
		t.Fatal(e)
	}
	if _, e := ReplaceNativeArtifactCredentials(t.Context(), f.pair, second); e == nil {
		t.Fatal("winning consumer hid changed issuer")
	}
}

func nativeArtifactPGWaitLock(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		var waiting bool
		if e := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query=$1)", query).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting {
			return
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("SQL child never reached actual lock")
		case <-timer.C:
		}
	}
}
func TestNativeArtifactCredentialsPostgresCancellationAndLateClockRollback(t *testing.T) {
	for _, name := range []string{"cancel-row-lock", "late-audit-clock", "issuer-expires-during-audit"} {
		t.Run(name, func(t *testing.T) {
			f := nativeArtifactPGFixture(t)
			if name == "issuer-expires-during-audit" {
				// The original pair must include the real finite issuer expiry.
				// The audit barrier below proves that the first locked check passed.
				var issuerExpiry time.Time
				if e := f.db.QueryRowContext(t.Context(), "UPDATE public.managed_secrets SET expires_at=clock_timestamp()+interval '5 seconds' WHERE id=$1 RETURNING expires_at", f.issuer.ID).Scan(&issuerExpiry); e != nil {
					t.Fatal(e)
				}
				var e error
				f.pair, e = ReadNativeArtifactSecretPair(t.Context(), f.db, NativeArtifactSecretReference{f.consumer.ID, f.consumer.Namespace, f.consumer.Name}, NativeArtifactSecretReference{f.issuer.ID, f.issuer.Namespace, f.issuer.Name}, f.issuer.Version, f.meta, f.issuerMeta)
				if e != nil {
					t.Fatal(e)
				}
				f.issuer.ExpiresAt = &issuerExpiry
			}
			blocker, e := f.db.BeginTx(t.Context(), nil)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(t.Context())
			if name == "issuer-expires-during-audit" {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), 10*time.Second)
			}
			done := make(chan error, 1)
			joined := false
			t.Cleanup(func() {
				cancel()
				_ = blocker.Rollback()
				if !joined {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("SQL child did not join")
					}
				}
			})
			next := nativeArtifactPGNext()
			waitingQuery := nativeArtifactSecretSelect
			if name == "cancel-row-lock" {
				if _, e = blocker.ExecContext(t.Context(), "SELECT id FROM public.managed_secrets WHERE id=$1 FOR UPDATE", f.consumer.ID); e != nil {
					t.Fatal(e)
				}
			} else {
				if _, e = blocker.ExecContext(t.Context(), "LOCK TABLE public.audit_events IN ACCESS EXCLUSIVE MODE"); e != nil {
					t.Fatal(e)
				}
				var now time.Time
				if e = f.db.QueryRowContext(t.Context(), "SELECT clock_timestamp()").Scan(&now); e != nil {
					t.Fatal(e)
				}
				if name == "late-audit-clock" {
					next.ExpiresAt = now.UTC().Add(122 * time.Second).Truncate(time.Microsecond)
				}
				waitingQuery = `INSERT INTO public.audit_events(actor,action,resource_kind,resource_id,outcome,metadata) VALUES('service:native-artifact-renewal','native_worker.artifact_credentials.renewed','managed_secret',$1,'success',$2::jsonb)`
			}
			go func() { _, e := ReplaceNativeArtifactCredentials(ctx, f.pair, next); done <- e }()
			nativeArtifactPGWaitLock(t, f.db, waitingQuery)
			if name == "cancel-row-lock" {
				cancel()
			} else {
				clockWait := 5 * time.Second
				if name == "issuer-expires-during-audit" {
					clockWait = 8 * time.Second
				}
				wait, stop := context.WithTimeout(ctx, clockWait)
				defer stop()
				for {
					var now time.Time
					if e = f.db.QueryRowContext(wait, "SELECT clock_timestamp()").Scan(&now); e != nil {
						t.Fatal(e)
					}
					if name == "issuer-expires-during-audit" {
						if !next.ExpiresAt.After(now.Add(120 * time.Second)) {
							t.Fatal("new credentials lost freshness before issuer-expiry control")
						}
						if !f.issuer.ExpiresAt.After(now) {
							break
						}
					} else if !next.ExpiresAt.After(now.Add(120 * time.Second)) {
						break
					}
					timer := time.NewTimer(10 * time.Millisecond)
					select {
					case <-wait.Done():
						timer.Stop()
						t.Fatal("clock barrier never crossed")
					case <-timer.C:
					}
				}
			}
			_ = blocker.Rollback()
			select {
			case e = <-done:
				joined = true
			case <-time.After(5 * time.Second):
				cancel()
				t.Fatal("SQL child did not join")
			}
			if e == nil {
				t.Fatal("cancelled/late original committed")
			}
			after := f.current(t)
			if after.Version != f.consumer.Version || after.Status != "active" || after.Data["session_token"] != "CI_OLD_SESSION" {
				t.Fatal("failed transaction changed credentials")
			}
			var n int
			if e = f.db.QueryRowContext(t.Context(), "SELECT count(*) FROM public.audit_events WHERE resource_id=$1", after.ID.String()).Scan(&n); e != nil || n != 0 {
				t.Fatal("rollback retained false audit", e)
			}
		})
	}
}
