package repository

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Real disposable PostgreSQL and actual Claim/Reserve FKs, but deliberately
// synthetic private row/cipher/dispatch declarations. These are SQL integrity
// adversaries, never a successfully constructed runtime or an SDK send grant.
type nativeProfileDDL struct {
	d                                 nativeMemberDDLTestData
	id                                uuid.UUID
	claim, original, identity, record map[string]any
}

func nativeProfileDDLFixture(t *testing.T) nativeProfileDDL {
	t.Helper()
	d := nativeMemberDDLFixture(t)
	a := d.attempts[0]
	claim := map[string]any{
		"controller_generation": int64(1), "controller_fencing_token": int64(1),
		"lease_owner": uuid.NewString(), "lease_executor_id": uuid.NewString(), "lease_expires_at": d.now.Add(10 * time.Minute).Format(time.RFC3339Nano),
		"workflow_id": uuid.NewString(), "workflow_checksum": strings.Repeat("1", 64), "dispatch_job_id": uuid.NewString(), "dispatch_run_id": uuid.NewString(),
		"dispatch_fencing_token": int64(1), "dispatch_envelope_sha256": strings.Repeat("2", 64),
	}
	original := nativeAdmittedDDLCopy(t, claim)
	delete(original, "controller_generation")
	delete(original, "controller_fencing_token")
	original["intent_generation"], original["intent_fencing_token"], original["decision_sha256"] = a.Generation, a.FencingToken, strings.Repeat("3", 64)
	id := uuid.New()
	actor := model.CapacityNativeWorkerMemberEndpoint{Adapter: a.Execution.Adapter, BindingName: "ci-profile-writer", SourceCommit: strings.Repeat("4", 40), ScopeSHA256: strings.Repeat("5", 64), Capability: "ensure_native_worker_pool"}
	reservation := a.Reservation
	reservation.Profile, reservation.Units = "ci-other-profile", 1
	identity := map[string]any{"schema": "native_worker_profile_transition_identity_v1", "id": id.String(), "policy_id": a.PolicyID.String(), "namespace": a.Namespace,
		"policy_checksum": a.PolicyChecksum, "source_commit": a.SourceCommit, "owner_scope_sha256": strings.Repeat("6", 64), "realm_uid": d.realm, "pool_uid": a.PoolUID, "epoch": a.PoolEpoch,
		"owner": "ci-owner", "registry": a.Registry, "reader": map[string]any{"synthetic_readonly_declaration": true}, "writer": actor,
		"from_profile": a.Profile, "to_profile": "ci-other-profile", "target_units": 1, "replacement_units": 1, "original_prepare": original,
		"reservation": reservation, "original_reservation_sha256": nativeMemberDigest(reservation),
		"original_cohort": []any{}, "original_cohort_sha256": strings.Repeat("7", 64), "original_assessment_sha256": strings.Repeat("8", 64)}
	record := map[string]any{"identity": identity, "state": "preparing", "revision": 1, "controller_claim": claim, "original": nativeMemberDDLCipher(t, "synthetic-original-not-a-grant")}
	_, err := d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_owners
 (policy_id,namespace,owner_id,lease_owner,lease_executor_id,source_commit,scope_sha256,generation,fencing_token,revision,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,1,1,1,$8)`, a.PolicyID, a.Namespace, uuid.New(), claim["lease_owner"], claim["lease_executor_id"], a.SourceCommit, identity["owner_scope_sha256"], claim["lease_expires_at"])
	if err != nil {
		t.Fatal("SQL owner fixture", err)
	}
	return nativeProfileDDL{d: d, id: id, claim: claim, original: original, identity: identity, record: record}
}

func (f nativeProfileDDL) insertParent(t *testing.T) error {
	t.Helper()
	a := f.d.attempts[0]
	_, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_transitions
 (id,policy_id,namespace,source_commit,owner_scope_sha256,generation,fencing_token,state,revision,identity,record)
 VALUES($1,$2,$3,$4,$5,$6,$7,'preparing',1,$8,$9)`, f.id, a.PolicyID, a.Namespace, a.SourceCommit, f.identity["owner_scope_sha256"], a.Generation, a.FencingToken, nativeMemberDDLJSON(t, f.identity), nativeMemberDDLJSON(t, f.record))
	return err
}

func (f nativeProfileDDL) permit(t *testing.T, end time.Time) (uuid.UUID, map[string]any, map[string]any) {
	t.Helper()
	a, id := f.d.attempts[0], uuid.New()
	c := map[string]any{"schema": model.CapacityNativeWorkerProfileTransitionContextSchema, "permit_origin": model.CapacityNativeWorkerProfileTransitionOrigin,
		"transition_id": f.id.String(), "permit_id": id.String(), "core_source_commit": a.SourceCommit, "actor": f.identity["writer"],
		"policy_id": a.PolicyID.String(), "policy_checksum": a.PolicyChecksum, "realm_namespace": a.Namespace, "realm_uid": f.d.realm, "pool_uid": a.PoolUID, "owner": "ci-owner", "epoch": a.PoolEpoch,
		"from_profile": a.Profile, "to_profile": "ci-other-profile", "registry": a.Registry, "registry_resource_version": "ci-rv",
		"registry_sha256": strings.Repeat("9", 64), "phase": "empty", "pool_evidence_sha256": strings.Repeat("a", 64), "not_after": end.UTC().Format(time.RFC3339Nano),
		"parent": map[string]any{"schema": model.CapacityNativeWorkerProfileTransitionParentSchema, "transition_id": f.id.String(), "original_prepare": f.original, "controller_claim": f.claim}}
	r := map[string]any{"context": c, "state": "issued", "revision": 1, "pool": nativeMemberDDLCipher(t, "synthetic-current-pool-not-an-observation")}
	return id, c, r
}

func (f nativeProfileDDL) insertPermit(t *testing.T, id uuid.UUID, c, r map[string]any) error {
	t.Helper()
	a := f.d.attempts[0]
	_, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_permits
 (id,transition_id,policy_id,namespace,state,revision,context,record) VALUES($1,$2,$3,$4,'issued',1,$5,$6)`,
		id, f.id, a.PolicyID, a.Namespace, nativeMemberDDLJSON(t, c), nativeMemberDDLJSON(t, r))
	return err
}

func TestNativeProfileTransitionPostgresClaimCannotHideMissingLeaseAndLateCustodyRemainsReceivable(t *testing.T) {
	f := nativeProfileDDLFixture(t)
	for _, name := range []string{"missing", "null", "offset", "string-generation", "unknown-field"} {
		t.Run(name, func(t *testing.T) {
			bad := nativeAdmittedDDLCopy(t, f.claim)
			switch name {
			case "missing":
				delete(bad, "lease_expires_at")
			case "null":
				bad["lease_expires_at"] = nil
			case "offset":
				bad["lease_expires_at"] = f.d.now.Add(time.Minute).Format("2006-01-02T15:04:05-07:00")
			case "string-generation":
				bad["controller_generation"] = "1"
			case "unknown-field":
				bad["grant_by_boolean"] = true
			}
			candidate := f
			candidate.record = nativeAdmittedDDLCopy(t, f.record)
			candidate.record["controller_claim"] = bad
			nativeMemberDDLCode(t, candidate.insertParent(t), "P0001")
		})
	}
	if err := f.insertParent(t); err != nil {
		t.Fatal("exact synthetic parent", err)
	}
	for _, name := range []string{"missing", "null"} {
		t.Run("child-"+name, func(t *testing.T) {
			id, c, r := f.permit(t, f.d.now.Add(time.Minute))
			bad := nativeAdmittedDDLCopy(t, f.claim)
			if name == "missing" {
				delete(bad, "lease_expires_at")
			} else {
				bad["lease_expires_at"] = nil
			}
			c["parent"].(map[string]any)["controller_claim"] = bad
			nativeMemberDDLCode(t, f.insertPermit(t, id, c, r), "P0001")
		})
	}
	var now time.Time
	if err := f.d.db.QueryRowContext(t.Context(), "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	end := now.UTC().Add(2 * time.Second)
	id, c, r := f.permit(t, end)
	if err := f.insertPermit(t, id, c, r); err != nil {
		t.Fatal("exact synthetic child", err)
	}
	// Renew only the SAME controller claim. The already issued child's exact
	// captured claim/deadline remains unchanged in JSONB and cannot grow with it.
	renewed := nativeAdmittedDDLCopy(t, f.claim)
	renewed["lease_expires_at"] = f.d.now.Add(11 * time.Minute).Format(time.RFC3339Nano)
	parentRecord := nativeAdmittedDDLCopy(t, f.record)
	parentRecord["controller_claim"], parentRecord["revision"] = renewed, 2
	if _, err := f.d.db.ExecContext(t.Context(), "UPDATE public.capacity_native_worker_profile_owners SET expires_at=$3,revision=revision+1 WHERE policy_id=$1 AND namespace=$2", f.d.attempts[0].PolicyID, f.d.attempts[0].Namespace, renewed["lease_expires_at"]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.db.ExecContext(t.Context(), "UPDATE public.capacity_native_worker_profile_transitions SET record=$2,revision=2 WHERE id=$1", f.id, nativeMemberDDLJSON(t, parentRecord)); err != nil {
		t.Fatal(err)
	}
	r["state"], r["revision"], r["settlement_token_sha256"], r["redeemed_at"] = "redeemed", 2, strings.Repeat("b", 64), now.UTC().Format(time.RFC3339Nano)
	if _, err := f.d.db.ExecContext(t.Context(), "UPDATE public.capacity_native_worker_profile_permits SET state='redeemed',revision=2,record=$2 WHERE id=$1", id, nativeMemberDDLJSON(t, r)); err != nil {
		t.Fatal("SQL-only redemption declaration", err)
	}
	if _, err := f.d.db.ExecContext(t.Context(), "UPDATE public.capacity_native_worker_profile_owners SET expires_at=clock_timestamp()-interval '1 second',revision=revision+1 WHERE policy_id=$1 AND namespace=$2", f.d.attempts[0].PolicyID, f.d.attempts[0].Namespace); err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		if err := f.d.db.QueryRowContext(wait, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal(err)
		}
		if now.After(end) {
			break
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-wait.Done():
			timer.Stop()
			t.Fatal(wait.Err())
		case <-timer.C:
		}
	}
	r["state"], r["revision"], r["original"] = "unknown", 3, nativeMemberDDLCipher(t, "synthetic-late-original-no-authority")
	if _, err := f.d.db.ExecContext(t.Context(), "UPDATE public.capacity_native_worker_profile_permits SET state='unknown',revision=3,record=$2 WHERE id=$1", id, nativeMemberDDLJSON(t, r)); err != nil {
		t.Fatal("late custody after ACTUAL database expiry must remain receivable", err)
	}
	var same bool
	if err := f.d.db.QueryRowContext(t.Context(), "SELECT context=$2::jsonb AND state='unknown' FROM public.capacity_native_worker_profile_permits WHERE id=$1", id, nativeMemberDDLJSON(t, c)).Scan(&same); err != nil || !same {
		t.Fatal("late custody changed immutable context", err)
	}
	bad := nativeAdmittedDDLCopy(t, r)
	bad["state"], bad["revision"] = "issued", 4
	_, err := f.d.db.ExecContext(t.Context(), "UPDATE public.capacity_native_worker_profile_permits SET state='issued',revision=4,record=$2 WHERE id=$1", id, nativeMemberDDLJSON(t, bad))
	nativeMemberDDLCode(t, err, "P0001")
}
