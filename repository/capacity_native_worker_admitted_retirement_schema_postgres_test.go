package repository

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

// SQL adversaries on real Claim/Reserve FKs. These synthetic rows exercise
// migration124 only; none is a runtime grant, admitted Node or provider fact.
type nativeAdmittedDDL struct {
	d        nativeMemberDDLTestData
	a        model.CapacityNativeWorkerAttempt
	plan     uuid.UUID
	node     uuid.UUID
	identity map[string]any
	parent   map[string]any
}

func nativeAdmittedDDLFixture(t *testing.T, d nativeMemberDDLTestData, index int) nativeAdmittedDDL {
	t.Helper()
	a, plan, node := d.attempts[index], uuid.New(), uuid.New()
	parent := map[string]any{
		"schema":            "native_worker_admitted_retirement_parent_v1",
		"intent_generation": int64(7), "intent_fencing_token": int64(19),
		"lease_owner": "ci-shrink-owner", "lease_executor_id": "ci-shrink-executor",
		"lease_expires_at": d.now.Add(time.Minute).Format(time.RFC3339Nano),
		"workflow_id":      uuid.NewString(), "workflow_checksum": strings.Repeat("1", 64),
		"dispatch_job_id": uuid.NewString(), "dispatch_run_id": uuid.NewString(),
		"dispatch_fencing_token": int64(23), "dispatch_envelope_sha256": strings.Repeat("2", 64),
		"decision_sha256": strings.Repeat("3", 64),
	}
	identity := map[string]any{
		"schema": "native_worker_member_plan_v1", "plan_id": plan.String(),
		"attempt_id": a.ID.String(), "policy_id": a.PolicyID.String(), "subject_uid": node.String(),
		"generation": parent["intent_generation"], "fence": parent["intent_fencing_token"],
		"executor_id": parent["lease_executor_id"], "workflow_id": parent["workflow_id"],
		"parent_kind": "admitted_retirement_v1", "admitted_parent": parent,
	}
	return nativeAdmittedDDL{d, a, plan, node, identity, parent}
}

func (f nativeAdmittedDDL) insert(t *testing.T) error {
	t.Helper()
	r := map[string]any{"identity": f.identity, "state": "active", "revision": 1}
	_, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_member_plans
		(id,attempt_id,policy_id,namespace,kind,mode,subject_uid,state,revision,identity,record,created_at,updated_at)
		VALUES($1,$2,$3,$4,'retirement','admitted',$5,'active',1,$6,$7,$8,$8)`,
		f.plan, f.a.ID, f.a.PolicyID, f.a.Namespace, f.node, nativeMemberDDLJSON(t, f.identity), nativeMemberDDLJSON(t, r), f.d.now)
	return err
}

func (f nativeAdmittedDDL) child() nativeMemberDDLPermitRow {
	row := nativeMemberDDLPermit(f.d, f.a, f.plan, "provider_destroy", "destroy_native_worker", f.node, f.node, "issued")
	c := row.context
	c["mode"] = "admitted"
	c["realm_namespace"], c["owner"], c["profile"] = f.a.Namespace, "ci-owner", "ci-profile"
	c["physical"] = map[string]any{"provider": "hetzner", "provider_id": "ci-synthetic"}
	c["registry"] = map[string]any{"namespace": f.a.Namespace, "name": "ci-registry", "uid": uuid.NewString()}
	c["registry_resource_version"] = "opaque-rv"
	for _, key := range []string{"registry_sha256", "admission_receipt_sha256", "drain_evidence_sha256"} {
		c[key] = strings.Repeat("4", 64)
	}
	c["not_after"] = f.d.now.Add(20 * time.Second).Format(time.RFC3339Nano)
	pc := map[string]any{"schema": "native_worker_admitted_retirement_context_v1", "permit_origin": "admitted_retirement_v1",
		"parent": f.parent, "zero_pod_roster_sha256": strings.Repeat("5", 64), "capacity_evidence_sha256": strings.Repeat("6", 64)}
	for _, key := range []string{"plan_id", "permit_id", "attempt_id", "core_source_commit", "actor",
		"policy_id", "policy_checksum", "realm_namespace", "realm_uid", "pool_uid", "owner", "epoch", "profile",
		"birth_sha256", "physical", "node", "registry", "registry_resource_version", "registry_sha256",
		"admission_receipt_sha256", "drain_evidence_sha256", "not_after"} {
		pc[key] = c[key]
	}
	row.record["provider_context"] = pc
	row.record["retirement_evidence"] = map[string]any{
		"assessment":               map[string]any{"synthetic_sql_carrier": true},
		"original_decision_sha256": f.parent["decision_sha256"],
		"workload_snapshot_sha256": strings.Repeat("7", 64),
	}
	return row
}

func nativeAdmittedDDLCopy(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(nativeMemberDDLJSON(t, v)), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNativeAdmittedRetirementPostgresParentIsExactAndRetained(t *testing.T) {
	d := nativeMemberDDLFixture(t)
	for _, name := range []string{"missing", "null", "borrowed-generation", "borrowed-fence", "borrowed-executor", "unknown-field"} {
		t.Run(name, func(t *testing.T) {
			f := nativeAdmittedDDLFixture(t, d, 0)
			switch name {
			case "missing":
				delete(f.identity, "admitted_parent")
			case "null":
				f.identity["admitted_parent"] = nil
			case "borrowed-generation":
				f.parent["intent_generation"] = int64(8)
			case "borrowed-fence":
				f.parent["intent_fencing_token"] = int64(20)
			case "borrowed-executor":
				f.parent["lease_executor_id"] = "another-executor"
			case "unknown-field":
				f.parent["untrusted_right"] = true
			}
			nativeMemberDDLCode(t, f.insert(t), "P0001")
		})
	}
	f := nativeAdmittedDDLFixture(t, d, 0)
	if err := f.insert(t); err != nil {
		t.Fatal("exact synthetic shrink parent refused", err)
	}
	_, err := d.db.ExecContext(t.Context(), `DELETE FROM public.capacity_native_worker_member_plans WHERE id=$1`, f.plan)
	nativeMemberDDLCode(t, err, "P0001")
}

func TestNativeAdmittedRetirementPostgresProviderOriginAndParentAreSeparate(t *testing.T) {
	d := nativeMemberDDLFixture(t)
	f := nativeAdmittedDDLFixture(t, d, 0)
	if err := f.insert(t); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"missing", "abort-origin", "other-plan", "other-parent", "after-lease", "missing-evidence", "borrowed-decision", "unknown-field"} {
		t.Run(name, func(t *testing.T) {
			row := f.child()
			pc := nativeAdmittedDDLCopy(t, row.record["provider_context"].(map[string]any))
			row.record["provider_context"] = pc
			switch name {
			case "missing":
				delete(row.record, "provider_context")
			case "abort-origin":
				pc["schema"], pc["permit_origin"] = "native_worker_abort_permit_v1", "pre_admission_abort"
			case "other-plan":
				pc["plan_id"] = uuid.NewString()
			case "other-parent":
				pc["parent"].(map[string]any)["dispatch_job_id"] = uuid.NewString()
			case "after-lease":
				until := d.now.Add(2 * time.Minute).Format(time.RFC3339Nano)
				pc["not_after"], row.context["not_after"] = until, until
			case "missing-evidence":
				delete(row.record, "retirement_evidence")
			case "borrowed-decision":
				row.record["retirement_evidence"].(map[string]any)["original_decision_sha256"] = strings.Repeat("8", 64)
			case "unknown-field":
				pc["untrusted_right"] = true
			}
			nativeMemberDDLCode(t, nativeMemberDDLInsert(t.Context(), d.db, row), "P0001")
		})
	}
	row := f.child()
	if err := nativeMemberDDLInsert(t.Context(), d.db, row); err != nil {
		t.Fatal("distinct exact admitted provider context refused", err)
	}
	evidence := nativeAdmittedDDLCopy(t, row.record["retirement_evidence"].(map[string]any))
	evidence["workload_snapshot_sha256"] = strings.Repeat("8", 64)
	nativeMemberDDLCode(t, nativeMemberDDLUpdate(t.Context(), d.db, row.id, "issued", map[string]any{"retirement_evidence": evidence, "dispatch_started_at": d.now.Format(time.RFC3339Nano)}), "P0001")
	pc := nativeAdmittedDDLCopy(t, row.record["provider_context"].(map[string]any))
	pc["parent"].(map[string]any)["lease_expires_at"] = d.now.Add(2 * time.Minute).Format(time.RFC3339Nano)
	nativeMemberDDLCode(t, nativeMemberDDLUpdate(t.Context(), d.db, row.id, "issued", map[string]any{"provider_context": pc, "dispatch_started_at": d.now.Format(time.RFC3339Nano)}), "P0001")
}

func TestNativeAdmittedRetirementPostgresDispatchJoinsOnlyItsIssuedChild(t *testing.T) {
	d := nativeMemberDDLFixture(t)
	left, right := nativeAdmittedDDLFixture(t, d, 0), nativeAdmittedDDLFixture(t, d, 1)
	for _, f := range []nativeAdmittedDDL{left, right} {
		if err := f.insert(t); err != nil {
			t.Fatal(err)
		}
	}
	child := left.child()
	if err := nativeMemberDDLInsert(t.Context(), d.db, child); err != nil {
		t.Fatal(err)
	}
	dispatch := func(plan, permit uuid.UUID) error {
		_, err := d.db.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_member_plans
			SET revision=revision+1,record=record||jsonb_build_object('revision',revision+1,
				'provider_permit_id',$2::text,'provider_dispatch_started_at',$3::text)
			WHERE id=$1`, plan, permit, d.now.Format(time.RFC3339Nano))
		return err
	}
	nativeMemberDDLCode(t, dispatch(right.plan, child.id), "P0001")
	nativeMemberDDLCode(t, dispatch(left.plan, uuid.New()), "P0001")
	if err := dispatch(left.plan, child.id); err != nil {
		t.Fatal("same plan/attempt issued provider child refused", err)
	}
	nativeMemberDDLCode(t, dispatch(left.plan, uuid.New()), "P0001")
}

func TestNativeAdmittedRetirementPostgresDownRetainsAllAdmittedHistory(t *testing.T) {
	d := nativeMemberDDLFixture(t)
	f := nativeAdmittedDDLFixture(t, d, 0)
	if err := f.insert(t); err != nil {
		t.Fatal(err)
	}
	err := goose.DownTo(d.db, "../db/migrations", 123)
	if err == nil || !strings.Contains(err.Error(), "admitted retirement authority and custody cannot be discarded") {
		t.Fatal("down lost its precise retained-history barrier", err)
	}
	var version int64
	if err := d.db.QueryRowContext(t.Context(), `SELECT max(version_id) FROM public.goose_db_version WHERE is_applied`).Scan(&version); err != nil || version != 124 {
		t.Fatal("failed Down changed migration provenance", version, err)
	}
	var exists bool
	if err := d.db.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans WHERE id=$1)`, f.plan).Scan(&exists); err != nil || !exists {
		t.Fatal("failed Down discarded admitted history", err)
	}
}
