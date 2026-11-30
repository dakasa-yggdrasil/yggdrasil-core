package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func nativeArtifactInitialPG(t *testing.T) (*sql.DB, NativeArtifactInitializationRequest) {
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
		t.Fatal("disposable DB unavailable")
	}
	db.SetMaxOpenConns(8)
	ns := "artifact-owner-ci-" + uuid.NewString()
	request := NativeArtifactInitializationRequest{Consumer: NativeArtifactSecretReference{uuid.New(), ns, "consumer"}, Issuer: NativeArtifactSecretReference{uuid.New(), ns, "issuer"}, ConsumerScopeSHA: "1111111111111111111111111111111111111111111111111111111111111111", IssuerScopeSHA: "2222222222222222222222222222222222222222222222222222222222222222", CoreSourceCommit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", IssuerMaterial: NativeArtifactCredentialMaterial{AccessKeyID: "CI_OWNER_ISSUER_ACCESS", SecretAccessKey: "CI_OWNER_ISSUER_PRIVATE"}, Temporary: NativeArtifactCredentialMaterial{AccessKeyID: "CI_OWNER_TEMP_ACCESS", SecretAccessKey: "CI_OWNER_TEMP_PRIVATE", SessionToken: "CI_OWNER_TEMP_SESSION", ExpiresAt: time.Now().UTC().Add(8 * time.Minute).Truncate(time.Microsecond)}}
	request.ConsumerMetadata, _ = json.Marshal(map[string]any{"artifact_reader": map[string]any{"schema": "native_worker_artifact_reader_v1"}, "scope_sha256": request.ConsumerScopeSHA})
	request.IssuerMetadata, _ = json.Marshal(map[string]any{"artifact_issuer": map[string]any{"schema": "native_worker_artifact_issuer_v1"}, "scope_sha256": request.IssuerScopeSHA})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, e := db.ExecContext(ctx, "DELETE FROM public.audit_events WHERE resource_id=$1", request.Consumer.ID.String()); e != nil {
			t.Error("cleanup audit unavailable")
		}
		if _, e := db.ExecContext(ctx, "DELETE FROM public.managed_secrets WHERE namespace=$1", ns); e != nil {
			t.Error("cleanup secrets unavailable")
		}
		_ = db.Close()
	})
	return db, request
}

func nativeArtifactInitialCount(t *testing.T, db *sql.DB, request NativeArtifactInitializationRequest) (int, int) {
	t.Helper()
	var rows, audits int
	if db.QueryRowContext(t.Context(), "SELECT count(*) FROM public.managed_secrets WHERE namespace=$1", request.Consumer.Namespace).Scan(&rows) != nil || db.QueryRowContext(t.Context(), "SELECT count(*) FROM public.audit_events WHERE resource_id=$1 AND action='native_worker.artifact_credentials.initialized'", request.Consumer.ID.String()).Scan(&audits) != nil {
		t.Fatal("actual initialization census unavailable")
	}
	return rows, audits
}

func nativeArtifactInitialWaitPID(t *testing.T, db *sql.DB, pid int, query string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		var locked bool
		if db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND query=$2 AND wait_event_type='Lock')", pid, query).Scan(&locked) != nil {
			t.Fatal("actual child lock observation unavailable")
		}
		if locked {
			return
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("exact child never reached audit barrier")
		case <-timer.C:
		}
	}
}

func TestNativeArtifactInitializationPostgresAnyExistingIdentityRefusesBothCreates(t *testing.T) {
	for _, role := range []string{"consumer", "issuer"} {
		for _, collision := range []string{"id", "namespace-name"} {
			for _, status := range []string{"active", "disabled", "revoked"} {
				t.Run(role+"/"+collision+"/"+status, func(t *testing.T) {
					db, request := nativeArtifactInitialPG(t)
					ref := request.Consumer
					if role == "issuer" {
						ref = request.Issuer
					}
					name := ref.Name
					if collision == "id" {
						name += "-different-name"
					}
					existing, e := UpsertManagedSecret(t.Context(), db, model.UpsertManagedSecretRequest{Namespace: ref.Namespace, Name: name, Status: status, Data: map[string]string{"operator_original": "CI_ORIGINAL_PRIVATE"}})
					if e != nil {
						t.Fatal("independent existing identity fixture unavailable")
					}
					if collision == "id" {
						if role == "issuer" {
							request.Issuer.ID = existing.ID
						} else {
							request.Consumer.ID = existing.ID
						}
					}
					if NativeArtifactInitializationAbsent(t.Context(), db, request.Consumer, request.Issuer) == nil {
						t.Fatal("preflight hid existing identity in any status")
					}
					if _, e = CreateNativeArtifactCredentialPair(t.Context(), db, request); e == nil {
						t.Fatal("create-only adopted an existing identity")
					}
					rows, audits := nativeArtifactInitialCount(t, db, request)
					after, e := GetManagedSecret(t.Context(), db, model.GetManagedSecretRequest{Namespace: existing.Namespace, Name: existing.Name})
					if rows != 1 || audits != 0 || e != nil || after.ID != existing.ID || after.Version != existing.Version || after.Status != status || after.Data["operator_original"] != "CI_ORIGINAL_PRIVATE" {
						t.Fatal("failed creation changed existing identity or left one new row/audit")
					}
				})
			}
		}
	}
}

func TestNativeArtifactInitializationPostgresConcurrentCreatesHaveOneAtomicWinner(t *testing.T) {
	db, request := nativeArtifactInitialPG(t)
	if NativeArtifactInitializationAbsent(t.Context(), db, request.Consumer, request.Issuer) != nil {
		t.Fatal("empty fixture not absent")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := make(chan struct{})
	done := make(chan error, 2)
	joined := 0
	t.Cleanup(func() {
		cancel()
		for joined < 2 {
			select {
			case <-done:
				joined++
			case <-time.After(5 * time.Second):
				t.Error("concurrent create child did not join")
				return
			}
		}
	})
	for n := 0; n < 2; n++ {
		go func() { <-start; _, e := CreateNativeArtifactCredentialPair(ctx, db, request); done <- e }()
	}
	close(start)
	winners := 0
	for joined < 2 {
		select {
		case e := <-done:
			joined++
			if e == nil {
				winners++
			}
		case <-ctx.Done():
			t.Fatal("concurrent create did not finish")
		}
	}
	rows, audits := nativeArtifactInitialCount(t, db, request)
	if winners != 1 || rows != 2 || audits != 1 {
		t.Fatal("initialization did not have exactly one all-or-nothing winner")
	}
	pair, e := ReadNativeArtifactSecretPair(t.Context(), db, request.Consumer, request.Issuer, 1, request.ConsumerMetadata, request.IssuerMetadata)
	if e != nil {
		t.Fatal("initialized pair cannot be consumed by ordinary renewal")
	}
	consumer, issuer, e := pair.Materials()
	if e != nil || consumer.Version != 1 || issuer.Version != 1 || consumer.SessionToken != request.Temporary.SessionToken || issuer.SecretAccessKey != request.IssuerMaterial.SecretAccessKey {
		t.Fatal("winning version1 pair was not exact")
	}
}

func TestNativeArtifactInitializationPostgresFinalClockAndCancellationRollbackBothRows(t *testing.T) {
	for _, fault := range []string{"cancel-audit", "issuer-expires-audit", "temporary-loses-freshness-audit"} {
		t.Run(fault, func(t *testing.T) {
			db, request := nativeArtifactInitialPG(t)
			// A dedicated one-connection pool binds the barrier to this exact
			// child. Another package's audit waiter cannot satisfy this proof.
			childDB, e := sql.Open("postgres", os.Getenv("DB_URL"))
			if e != nil {
				t.Fatal("dedicated child DB unavailable")
			}
			childDB.SetMaxOpenConns(1)
			childDB.SetMaxIdleConns(1)
			t.Cleanup(func() { _ = childDB.Close() })
			var pid int
			if childDB.QueryRowContext(t.Context(), "SELECT pg_backend_pid()").Scan(&pid) != nil {
				t.Fatal("child PID unavailable")
			}
			blocker, e := db.BeginTx(t.Context(), nil)
			if e != nil {
				t.Fatal("audit barrier unavailable")
			}
			if _, e = blocker.ExecContext(t.Context(), "LOCK TABLE public.audit_events IN ACCESS EXCLUSIVE MODE"); e != nil {
				_ = blocker.Rollback()
				t.Fatal("audit barrier unavailable")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			done := make(chan error, 1)
			joined := false
			t.Cleanup(func() {
				cancel()
				_ = blocker.Rollback()
				if !joined {
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("blocked initialization child did not join")
					}
				}
			})
			var now time.Time
			if db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now) != nil {
				t.Fatal("actual initial clock unavailable")
			}
			if fault == "issuer-expires-audit" {
				expiry := now.UTC().Add(2 * time.Second).Truncate(time.Microsecond)
				request.IssuerExpiresAt = &expiry
			}
			if fault == "temporary-loses-freshness-audit" {
				request.Temporary.ExpiresAt = now.UTC().Add(122 * time.Second).Truncate(time.Microsecond)
			}
			go func() { _, e := CreateNativeArtifactCredentialPair(ctx, childDB, request); done <- e }()
			query := `INSERT INTO public.audit_events(actor,action,resource_kind,resource_id,outcome,metadata) VALUES('owner:native-artifact-initialize','native_worker.artifact_credentials.initialized','managed_secret',$1,'success',$2::jsonb)`
			nativeArtifactInitialWaitPID(t, db, pid, query)
			if fault == "cancel-audit" {
				cancel()
			} else {
				wait, stop := context.WithTimeout(ctx, 5*time.Second)
				defer stop()
				for {
					if db.QueryRowContext(wait, "SELECT clock_timestamp()").Scan(&now) != nil {
						t.Fatal("actual final clock unavailable")
					}
					if fault == "issuer-expires-audit" {
						if !request.Temporary.ExpiresAt.After(now.Add(120 * time.Second)) {
							t.Fatal("wrong clock predicate aged in issuer control")
						}
						if !request.IssuerExpiresAt.After(now) {
							break
						}
					} else if !request.Temporary.ExpiresAt.After(now.Add(120 * time.Second)) {
						break
					}
					timer := time.NewTimer(10 * time.Millisecond)
					select {
					case <-wait.Done():
						timer.Stop()
						t.Fatal("real clock barrier did not cross")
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
				t.Fatal("initialization child did not join")
			}
			rows, audits := nativeArtifactInitialCount(t, db, request)
			if e == nil || rows != 0 || audits != 0 {
				t.Fatal("cancelled/late initialization committed one row or success audit")
			}
		})
	}
}
