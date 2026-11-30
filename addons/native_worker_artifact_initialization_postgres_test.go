//go:build linux

package addons

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	"github.com/google/uuid"
)

// The actual issuer identity + AssumeRole TLS responses precede the actual
// repository transaction, then the normal provider reads its exact two rows.
// No Native runtime or authority factory is constructed by this fixture.
func TestNativeArtifactInitializationPostgresTLSCreatesExactPairAndNeverAdoptsExisting(t *testing.T) {
	for _, fault := range []string{"create", "wrong-issuer", "wrong-role", "existing-disabled", "existing-revoked", "expired-issuer", "issuer-file-after-sts", "competing-create-after-sts", "cancel-after-sts"} {
		t.Run(fault, func(t *testing.T) {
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
			ns := "artifact-init-addon-" + uuid.NewString()
			plan := nativeArtifactInitializationTestPlan(t, dsn, ns)
			if fault == "expired-issuer" {
				raw, e := os.ReadFile(plan.path)
				var fields map[string]json.RawMessage
				if e != nil || json.Unmarshal(raw, &fields) != nil {
					t.Fatal("private input fixture unavailable")
				}
				fields["issuer_expires_at"], _ = json.Marshal(time.Now().UTC().Add(-time.Minute))
				raw, e = json.Marshal(fields)
				if e != nil || os.WriteFile(plan.path, raw, 0600) != nil {
					t.Fatal("finite issuer fixture unavailable")
				}
				h := sha256.Sum256(raw)
				plan, e = nativeArtifactInitializationLoad(plan.path, hex.EncodeToString(h[:]), plan.config.CoreSourceCommit)
				if e != nil {
					t.Fatal("closed finite issuer input unavailable")
				}
			}
			c := plan.config
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, e := db.ExecContext(ctx, "DELETE FROM public.audit_events WHERE resource_id=$1", c.Consumer.ID.String()); e != nil {
					t.Error("cleanup audit unavailable")
				}
				if _, e := db.ExecContext(ctx, "DELETE FROM public.managed_secrets WHERE namespace=$1", ns); e != nil {
					t.Error("cleanup secrets unavailable")
				}
				_ = db.Close()
			})
			t.Setenv(nativeWorkerRuntimeFileEnv, "")
			provider, e := newNativeWorkerArtifactProvider(db, c.Consumer, c.Scope, c.Consumer.Renewal.PoolUID)
			if e != nil {
				t.Fatal("normal protected provider configuration refused")
			}
			t.Cleanup(func() { _ = provider.Close() })
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			seed := func(status string) {
				_, e := repository.UpsertManagedSecret(ctx, db, model.UpsertManagedSecretRequest{Namespace: ns, Name: c.Consumer.Name, Status: status, Data: map[string]string{"operator_original": "CI_OPERATOR_PRIVATE"}})
				if e != nil {
					t.Error("independent existing identity fixture unavailable")
				}
			}
			if fault == "existing-disabled" {
				seed("disabled")
			}
			if fault == "existing-revoked" {
				seed("revoked")
			}
			hook := func() {
				switch fault {
				case "issuer-file-after-sts":
					if os.WriteFile(c.IssuerCredentials.File, []byte(`{"access_key_id":"replacement","secret_access_key":"replacement"}`), 0600) != nil {
						t.Error("private file replacement fixture unavailable")
					}
				case "competing-create-after-sts":
					seed("disabled")
				case "cancel-after-sts":
					cancel()
				}
			}
			client, identities, assumes := nativeArtifactInitializationTLS(t, *c.Consumer.Renewal, fault, hook)
			provider.renewal.client = client
			receipt, e := nativeArtifactInitialize(ctx, db, plan, provider.renewal)
			if fault == "create" {
				if e != nil || receipt.ConsumerID != c.Consumer.ID.String() || receipt.IssuerID != c.Consumer.Renewal.IssuerRef.ID.String() || receipt.ConsumerVersion != 1 || receipt.IssuerVersion != 1 || receipt.CoreSourceCommit != c.CoreSourceCommit || receipt.ConsumerScopeSHA != c.Consumer.ScopeSHA256 || receipt.IssuerScopeSHA != c.Consumer.Renewal.IssuerRef.ScopeSHA256 {
					t.Fatal("initial exact public receipt unavailable")
				}
				material, e := provider.Retrieve(t.Context())
				if e != nil || material.AccessKeyID != "CI_INIT_TEMP_ACCESS" || material.SecretAccessKey != "CI_INIT_TEMP_PRIVATE" || material.SessionToken != "CI_INIT_TEMP_SESSION" || !material.CanExpire || !material.Expires.Equal(receipt.ExpiresAt) || identities.Load() != 1 || assumes.Load() != 1 {
					t.Fatal("normal artifact provider did not consume exact initialized pair without new STS")
				}
			} else if e == nil {
				t.Fatal("unsafe initialization adopted existing/private drift or wrong identity")
			}
			var count, audit int
			if db.QueryRowContext(t.Context(), "SELECT count(*) FROM public.managed_secrets WHERE namespace=$1", ns).Scan(&count) != nil || db.QueryRowContext(t.Context(), "SELECT count(*) FROM public.audit_events WHERE resource_id=$1 AND action='native_worker.artifact_credentials.initialized'", c.Consumer.ID.String()).Scan(&audit) != nil {
				t.Fatal("actual row/audit census unavailable")
			}
			expected := 0
			if fault == "create" {
				expected = 2
			}
			if fault == "existing-disabled" || fault == "existing-revoked" || fault == "competing-create-after-sts" {
				expected = 1
			}
			if count != expected || (fault == "create") != (audit == 1) || (fault != "create" && audit != 0) {
				t.Fatal("initialization was not all-or-nothing")
			}
			if fault == "existing-disabled" || fault == "existing-revoked" || fault == "expired-issuer" {
				if identities.Load() != 0 || assumes.Load() != 0 {
					t.Fatal("preexisting identity reached STS")
				}
			} else if fault == "wrong-issuer" {
				if identities.Load() != 1 || assumes.Load() != 0 {
					t.Fatal("wrong actual issuer reached AssumeRole")
				}
			} else if identities.Load() != 1 || assumes.Load() != 1 {
				t.Fatal("fixed STS request count changed")
			}
			if expected == 1 {
				prior, e := repository.GetManagedSecret(t.Context(), db, model.GetManagedSecretRequest{Namespace: ns, Name: c.Consumer.Name})
				wantStatus := "disabled"
				if fault == "existing-revoked" {
					wantStatus = "revoked"
				}
				if e != nil || prior.Status != wantStatus || prior.Version != 1 || prior.Data["operator_original"] != "CI_OPERATOR_PRIVATE" {
					t.Fatal("existing secret was changed or reactivated")
				}
			}
		})
	}
}
