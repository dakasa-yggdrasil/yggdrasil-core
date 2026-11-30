package addons

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	"github.com/google/uuid"
)

// Actual loopback STS TLS plus the production provider and repository CAS on
// disposable PG16/17. No real issuer, AWS/provider call or Native worker exists.
func TestNativeArtifactRenewalPostgresProviderUsesOneActualTLSResponseAndPinnedCAS(t *testing.T) {
	for _, fault := range []string{"refresh", "consumer-disabled-after-sts", "issuer-source-after-sts", "consumer-winning-after-sts", "cancel-after-sts"} {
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
				t.Fatal(e)
			}
			db.SetMaxOpenConns(8)
			c, ref, scope := nativeArtifactRenewalTestDeclaration()
			// Existing artifact scope has its independently frozen account binding.
			// The new issuer/role/account values still come from this private config.
			scope.BucketOwner = "153828470928"
			c.Account = scope.BucketOwner
			c.RoleARN = strings.Replace(c.RoleARN, "111122223333", c.Account, 1)
			c.IssuerARN = strings.Replace(c.IssuerARN, "111122223333", c.Account, 1)
			issuerMeta, digest, e := nativeArtifactIssuerMetadata(c, scope)
			if e != nil {
				t.Fatal(e)
			}
			c.IssuerRef.ScopeSHA256 = digest
			ns := "artifact-addon-ci-" + uuid.NewString()
			var im map[string]any
			if json.Unmarshal(issuerMeta, &im) != nil {
				t.Fatal("issuer metadata")
			}
			issuer, e := repository.UpsertManagedSecret(t.Context(), db, model.UpsertManagedSecretRequest{Namespace: ns, Name: "issuer", Status: "active", Data: map[string]string{"access_key_id": "CI_ISSUER_ACCESS", "secret_access_key": "CI_ISSUER_PRIVATE"}, Metadata: im})
			if e != nil {
				t.Fatal(e)
			}
			c.IssuerRef.ID, c.IssuerRef.Namespace, c.IssuerRef.Name, c.IssuerRef.Version = issuer.ID, issuer.Namespace, issuer.Name, issuer.Version
			ref.ScopeSHA256 = nativeArtifactScopeSHA(scope)
			var cm map[string]any
			if json.Unmarshal(nativeArtifactConsumerMetadata(scope, ref.ScopeSHA256), &cm) != nil {
				t.Fatal("consumer metadata")
			}
			oldExpiry := time.Now().UTC().Add(-time.Minute)
			consumer, e := repository.UpsertManagedSecret(t.Context(), db, model.UpsertManagedSecretRequest{Namespace: ns, Name: "consumer", Status: "active", Data: map[string]string{"access_key_id": "CI_OLD_ACCESS", "secret_access_key": "CI_OLD_PRIVATE", "session_token": "CI_OLD_SESSION"}, Metadata: cm, ExpiresAt: &oldExpiry})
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
			ref.ID, ref.Namespace, ref.Name, ref.Renewal = consumer.ID, consumer.Namespace, consumer.Name, &c
			provider, e := newNativeWorkerArtifactProvider(db, ref, scope, c.PoolUID)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { _ = provider.Close() })
			client, count := nativeArtifactTestSTS(t, c, "valid", nil)
			provider.renewal.client = client
			originalIssue := provider.renewal.issue
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			provider.renewal.issue = func(call context.Context, material repository.NativeArtifactCredentialMaterial) (repository.NativeArtifactCredentialMaterial, error) {
				next, e := originalIssue(call, material)
				if e != nil {
					return next, e
				}
				switch fault {
				case "consumer-disabled-after-sts":
					_, e = repository.DisableManagedSecret(call, db, model.DisableManagedSecretRequest{Namespace: ns, Name: "consumer"})
				case "issuer-source-after-sts":
					changed := map[string]any{"artifact_issuer": im["artifact_issuer"], "scope_sha256": strings.Repeat("f", 64)}
					_, e = repository.UpsertManagedSecret(call, db, model.UpsertManagedSecretRequest{Namespace: ns, Name: "issuer", Status: "active", Data: issuer.Data, Metadata: changed})
				case "consumer-winning-after-sts":
					exp := time.Now().UTC().Add(8 * time.Minute)
					_, e = repository.UpsertManagedSecret(call, db, model.UpsertManagedSecretRequest{Namespace: ns, Name: "consumer", Status: "active", Data: map[string]string{"access_key_id": "CI_WIN_ACCESS", "secret_access_key": "CI_WIN_PRIVATE", "session_token": "CI_WIN_SESSION"}, Metadata: cm, ExpiresAt: &exp})
				case "cancel-after-sts":
					cancel()
				}
				return next, e
			}
			got, e := provider.Retrieve(ctx)
			if count.Load() != 1 {
				t.Fatal("provider did not use exactly one STS request")
			}
			current, readErr := repository.GetManagedSecret(t.Context(), db, model.GetManagedSecretRequest{Namespace: ns, Name: "consumer"})
			if readErr != nil {
				t.Fatal(readErr)
			}
			if fault == "refresh" || fault == "consumer-winning-after-sts" {
				want := "CI_SESSION_PRIVATE"
				if fault == "consumer-winning-after-sts" {
					want = "CI_WIN_SESSION"
				}
				if e != nil || got.SessionToken != want || current.ID != consumer.ID || current.Version != consumer.Version+1 || len(current.Data) != 3 || len(current.Metadata) != 2 || !current.ExpiresAt.After(time.Now().UTC()) {
					t.Fatal("actual TLS renewal/winner not joined")
				}
				if _, e = provider.Retrieve(t.Context()); e != nil || count.Load() != 1 {
					t.Fatal("fresh credential triggered another STS")
				}
			} else if e == nil || current.Version != consumer.Version || current.Data["session_token"] != "CI_OLD_SESSION" {
				t.Fatal("refused source/cancel/revocation updated credentials")
			}
		})
	}
}
