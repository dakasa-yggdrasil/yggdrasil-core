package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Actual disposable PostgreSQL/126 tables and real reserved Attempt FKs. The
// endpoint declarations and encrypted archive contents are synthetic SQL data,
// never a constructed runtime, SDK observation, decrypted cut or send grant.
func nativeProfileInstallationHistoryFixture(t *testing.T) nativeProfileDDL {
	t.Helper()
	f := nativeProfileDDLFixture(t)
	a := f.d.attempts[0]
	f.identity["reader"] = model.CapacityNativeWorkerMemberEndpoint{Adapter: a.Execution.Adapter,
		BindingName: "ci-profile-reader", SourceCommit: strings.Repeat("b", 40),
		ScopeSHA256: strings.Repeat("c", 64), Capability: "observe_native_worker_pool"}
	f.identity["from_profile"], f.identity["to_profile"] = "ci-prior-profile", a.Profile
	f.identity["reservation"], f.identity["original_reservation_sha256"] = a.Reservation, nativeMemberDigest(a.Reservation)
	f.identity["original_cohort_sha256"] = nativeMemberDigest([]model.CapacityNativeWorkerProfileTransitionMember{})
	f.record["identity"] = f.identity
	if err := f.insertParent(t); err != nil {
		t.Fatal("real SQL profile parent prerequisite", err)
	}
	if _, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_events
 (transition_id,policy_id,namespace,action,payload) VALUES($1,$2,$3,'original_prepare_retained',$4)`,
		f.id, a.PolicyID, a.Namespace, nativeMemberDDLJSON(t, f.record)); err != nil {
		t.Fatal("retained original parent event prerequisite", err)
	}
	return f
}

func nativeProfileInstallationHistoryRead(t *testing.T, f nativeProfileDDL) nativeMemberInstallationMemberHistory {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := f.d.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var policy []byte
	if err = tx.QueryRowContext(ctx, nativeMemberInstallationSnapshotSQL[0].SQL, f.d.attempts[0].PolicyID).Scan(&policy); err != nil {
		t.Fatal("existing policy-lock prerequisite", err)
	}
	h, err := nativeMemberInstallationHistory(ctx, tx, f.d.attempts[0].PolicyID.String())
	if err != nil || !nativeMemberInstallationHistoryValid(h) {
		t.Fatal("complete four-lane profile history", err)
	}
	return h
}

func TestNativeProfileTransitionPostgresInstallationCountsEveryParentChildCaptureAndUnknown(t *testing.T) {
	f := nativeProfileInstallationHistoryFixture(t)
	a := f.d.attempts[0]
	base := nativeProfileInstallationHistoryRead(t, f)
	if base.Plans.TotalRows != 2 || base.Plans.HistoricalRows != 2 || base.Plans.UnsafeHistoricalRows != 1 || base.Plans.MalformedRows != 0 ||
		base.Events.TotalRows != 1 || base.Events.HistoricalRows != 1 || base.Events.UnsafeHistoricalRows != 1 || base.Events.MalformedRows != 0 {
		t.Fatal("owner/control bookkeeping hid or settled the live parent", base)
	}
	if _, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_children
 (transition_id,policy_id,namespace,attempt_id,kind) VALUES($1,$2,$3,$4,'replacement')`, f.id, a.PolicyID, a.Namespace, a.ID); err != nil {
		t.Fatal("real original-generation replacement FK", err)
	}
	mapped := nativeProfileInstallationHistoryRead(t, f)
	if mapped.Plans.TotalRows != base.Plans.TotalRows+1 || mapped.Plans.HistoricalRows != base.Plans.HistoricalRows+1 ||
		mapped.Plans.UnsafeHistoricalRows != base.Plans.UnsafeHistoricalRows+1 || mapped.Plans.MalformedRows != 0 {
		t.Fatal("mapped replacement was omitted or mistaken for closure", mapped)
	}
	base = mapped
	// No live TTL is needed to classify retained history. Even an expired owner
	// does not settle its preparing parent or remove the original event.
	if _, err := f.d.db.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_profile_owners
 SET expires_at=clock_timestamp()-interval '1 second',revision=revision+1 WHERE policy_id=$1 AND namespace=$2`, a.PolicyID, a.Namespace); err != nil {
		t.Fatal(err)
	}
	expired := nativeProfileInstallationHistoryRead(t, f)
	if expired != base {
		t.Fatal("expiry changed ALL-history classification", expired, base)
	}
	// Restore only the same SQL fixture lease, so a NEW explicit child can be
	// inserted under the actual 126 introduction guard. No old Context is reset.
	if _, err := f.d.db.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_profile_owners
 SET expires_at=$3,revision=revision+1 WHERE policy_id=$1 AND namespace=$2`, a.PolicyID, a.Namespace, f.claim["lease_expires_at"]); err != nil {
		t.Fatal(err)
	}
	var issueNow time.Time
	if err := f.d.db.QueryRowContext(t.Context(), `SELECT clock_timestamp()`).Scan(&issueNow); err != nil {
		t.Fatal(err)
	}
	id, c, record := f.permit(t, issueNow.UTC().Add(20*time.Second))
	c["from_profile"], c["to_profile"] = f.identity["from_profile"], f.identity["to_profile"]
	// The CAS realm is the registry namespace, not the policy namespace.
	c["realm_namespace"] = a.Registry.Namespace
	if err := f.insertPermit(t, id, c, record); err != nil {
		t.Fatal(err)
	}
	issued := nativeProfileInstallationHistoryRead(t, f)
	if issued.Permits.TotalRows != 1 || issued.Permits.HistoricalRows != 1 || issued.Permits.UnsafeHistoricalRows != 1 || issued.Permits.MalformedRows != 0 {
		t.Fatal("issued profile right omitted or settled", issued)
	}
	for _, state := range []string{"redeemed", "unknown"} {
		record["state"] = state
		record["revision"] = record["revision"].(int) + 1
		record["settlement_token_sha256"], record["redeemed_at"] = strings.Repeat("d", 64), f.d.now.Format(time.RFC3339Nano)
		if _, err := f.d.db.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_profile_permits
 SET state=$2,revision=$3,record=$4 WHERE id=$1`, id, state, record["revision"], nativeMemberDDLJSON(t, record)); err != nil {
			t.Fatal("explicit retained state", state, err)
		}
	}
	unknown := nativeProfileInstallationHistoryRead(t, f)
	if unknown.Permits.TotalRows != issued.Permits.TotalRows || unknown.Permits.UnsafeHistoricalRows != 1 || unknown.Permits.MalformedRows != 0 {
		t.Fatal("UNKNOWN was dropped or treated as closure", unknown)
	}
	// Exact captured rows are retained even when their current state advances.
	// This SQL-only child is a real FK, not a fabricated physical observation.
	_, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_children
 (transition_id,policy_id,namespace,attempt_id,kind) VALUES($1,$2,$3,$4,'retirement')`,
		f.id, a.PolicyID, a.Namespace, f.d.attempts[1].ID)
	nativeMemberDDLCode(t, err, "P0001")
	var attemptRaw json.RawMessage
	if err = f.d.db.QueryRowContext(t.Context(), `SELECT attempt FROM public.capacity_native_worker_attempts WHERE id=$1`, a.ID).Scan(&attemptRaw); err != nil {
		t.Fatal(err)
	}
	validCapture := map[string]any{"schema": "native_worker_profile_right_capture_v1", "transition_id": f.id.String(),
		"entity_kind": "capacity_native_worker_attempts", "entity_id": a.ID.String(), "attempt_id": a.ID.String(),
		"state": a.State, "core_source_commit": a.SourceCommit, "controller_claim": f.claim, "right": attemptRaw}
	beforeCapture := nativeProfileInstallationHistoryRead(t, f)
	if _, err = f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_events
 (transition_id,policy_id,namespace,action,payload) VALUES($1,$2,$3,'right_captured',$4)`, f.id, a.PolicyID, a.Namespace, nativeMemberDDLJSON(t, validCapture)); err != nil {
		t.Fatal(err)
	}
	afterCapture := nativeProfileInstallationHistoryRead(t, f)
	if afterCapture.Events.TotalRows != beforeCapture.Events.TotalRows+1 || afterCapture.Events.HistoricalRows != beforeCapture.Events.HistoricalRows+1 ||
		afterCapture.Events.UnsafeHistoricalRows != beforeCapture.Events.UnsafeHistoricalRows+1 || afterCapture.Events.MalformedRows != 0 {
		t.Fatal("exact right introduction lost native custody or settled a live Attempt", afterCapture)
	}
	insertEvent := func(action string, permit any, payload any, malformed bool) {
		t.Helper()
		before := nativeProfileInstallationHistoryRead(t, f)
		if _, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_events
 (transition_id,permit_id,policy_id,namespace,action,payload) VALUES($1,$2,$3,$4,$5,$6)`,
			f.id, permit, a.PolicyID, a.Namespace, action, nativeMemberDDLJSON(t, payload)); err != nil {
			t.Fatal("exact driver event fixture", action, err)
		}
		after := nativeProfileInstallationHistoryRead(t, f)
		malformedDelta := int64(0)
		if malformed {
			malformedDelta = 1
		}
		if after.Events.TotalRows != before.Events.TotalRows+1 || after.Events.MalformedRows != before.Events.MalformedRows+malformedDelta || after.Permits != before.Permits {
			t.Fatal("driver event omitted, falsely malformed or changed rights", action, before, after)
		}
	}
	insertEvent("replacement_reserved", nil, attemptRaw, false)
	// Historical group payloads have NO state field. Their parent may already
	// be in a later phase, and valid_until may legitimately be in the past.
	f.record["state"], f.record["revision"] = "promoting", 2
	if _, err := f.d.db.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_profile_transitions
 SET state='promoting',revision=2,record=$2 WHERE id=$1`, f.id, nativeMemberDDLJSON(t, f.record)); err != nil {
		t.Fatal(err)
	}
	reader := f.identity["reader"].(model.CapacityNativeWorkerMemberEndpoint)
	pool := model.CapacityNativeWorkerPoolObservation{Schema: "native_worker_pool_v1", SourceCommit: reader.SourceCommit,
		Adapter: reader.Adapter, RealmUID: f.d.realm, PoolUID: a.PoolUID, Owner: "ci-owner", CurrentProfile: "ci-prior-profile",
		OwnerEpoch: a.PoolEpoch, RegistryRef: a.Registry, OwnerResourceUID: a.Registry.UID,
		OwnerResourceVersion: "ci-retained-registry-rv", CollectionResourceVersion: "ci-retained-list-rv",
		EvidenceSHA256: strings.Repeat("6", 64), ObservedAt: f.d.now, Complete: true, Nodes: []model.CapacityNativeWorkerNode{},
		ProfileInventory: &model.CapacityNativeWorkerProfileInventory{Schema: "native_worker_profile_inventory_v1",
			RegistryAnnotationSHA256: strings.Repeat("9", 64), UnregisteredNodes: []model.CapacityNativeWorkerUnregisteredProfileNode{}}}
	inputs := nativeProfileCurrentInputs{Schema: "native_worker_profile_current_inputs_v1", TransitionID: f.id.String(),
		OriginalDecisionSHA256: f.original["decision_sha256"].(string),
		Pool:                   pool, ValidUntil: f.d.now.Add(-time.Minute),
		Assessment: model.CapacityAssessment{Snapshot: model.CapacitySnapshot{ObservedAt: f.d.now}, Evidence: []model.CapacityEvidence{},
			Market: &model.CapacityMarketAssessment{Schema: "capacity_market_v1"}, NativeWorkerPool: &pool}}
	claimRaw, err := json.Marshal(f.claim)
	if err != nil || json.Unmarshal(claimRaw, &inputs.ControllerClaim) != nil {
		t.Fatal("typed historical claim fixture", err)
	}
	for _, action := range []string{"replacement_group_creating", "replacement_group_retiring", "replacement_group_promoting"} {
		insertEvent(action, nil, inputs, false)
	}
	// The group event must not borrow the valid integer claim from the
	// same parent's journal merely because JSONB numbers compare equal.
	var fractionalInputs map[string]json.RawMessage
	if err := json.Unmarshal([]byte(nativeMemberDDLJSON(t, inputs)), &fractionalInputs); err != nil {
		t.Fatal(err)
	}
	fractionalClaim := nativeAdmittedDDLCopy(t, f.claim)
	fractionalClaim["controller_generation"] = json.RawMessage("1.0")
	fractionalInputs["controller_claim"] = json.RawMessage(nativeMemberDDLJSON(t, fractionalClaim))
	insertEvent("replacement_group_promoting", nil, fractionalInputs, true)
	insertEvent("retirement_seed_retained", nil, map[string]any{"plan_id": uuid.NewString()}, true)
	insertEvent("transition_observed", nil, inputs, true)
	insertEvent("cas_explicit_never_exposed_disposition", id,
		nativeProfileIndependentObservation{Schema: "native_worker_profile_independent_observation_v1", ContextSHA256: strings.Repeat("5", 64), Pool: pool, State: "no_effect"}, true)
	insertEvent("replacement_group_caller_selected", nil, inputs, true)
	for _, scalar := range []json.RawMessage{json.RawMessage("null"), json.RawMessage(`"not-a-cipher"`)} {
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(attemptRaw, &payload); err != nil {
			t.Fatal(err)
		}
		// The event itself remains an object and satisfies the real DDL CHECK.
		// Nested malformed archive cells must not execute scalar JSONB deletion.
		payload["original"] = scalar
		insertEvent("replacement_reserved", nil, payload, true)
	}
	// A malformed, unknown/null capture is counted as malformed, never omitted
	// by its Source, expiry, foreign embedded policy or a missing referenced row.
	for _, fault := range []string{"unknown-kind", "missing-parent", "foreign-policy", "null-right", "missing-right", "string-generation", "fractional-generation"} {
		t.Run(fault, func(t *testing.T) {
			payload := map[string]any{"schema": "native_worker_profile_right_capture_v1", "transition_id": f.id.String(),
				"entity_kind": "capacity_native_worker_attempts", "entity_id": a.ID.String(), "attempt_id": a.ID.String(),
				"state": a.State, "core_source_commit": a.SourceCommit, "controller_claim": f.claim, "right": attemptRaw}
			switch fault {
			case "unknown-kind":
				payload["entity_kind"] = "caller_selected_permission"
			case "missing-parent":
				payload["transition_id"] = uuid.NewString()
			case "foreign-policy":
				var copy map[string]json.RawMessage
				if err := json.Unmarshal(attemptRaw, &copy); err != nil {
					t.Fatal(err)
				}
				copy["policy_id"] = json.RawMessage(`"` + uuid.NewString() + `"`)
				payload["right"] = copy
			case "null-right":
				payload["right"] = nil
			case "missing-right":
				delete(payload, "right")
			case "string-generation", "fractional-generation":
				claim := nativeAdmittedDDLCopy(t, f.claim)
				claim["controller_generation"] = "1"
				if fault == "fractional-generation" {
					claim["controller_generation"] = json.RawMessage("1.0")
				}
				payload["controller_claim"] = claim
			}
			before := nativeProfileInstallationHistoryRead(t, f)
			if _, err := f.d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_events
 (transition_id,policy_id,namespace,action,payload) VALUES($1,$2,$3,'right_captured',$4)`, f.id, a.PolicyID, a.Namespace, nativeMemberDDLJSON(t, payload)); err != nil {
				t.Fatal(err)
			}
			after := nativeProfileInstallationHistoryRead(t, f)
			if after.Events.TotalRows != before.Events.TotalRows+1 || after.Events.MalformedRows != before.Events.MalformedRows+1 || after.Permits != before.Permits {
				t.Fatal("malformed retained capture escaped its lane", fault, before, after)
			}
		})
	}
	for _, scalar := range []string{"null", `"not-an-event-object"`} {
		t.Run("malformed-archive-"+scalar, func(t *testing.T) {
			before := nativeProfileInstallationHistoryRead(t, f)
			tx, err := f.d.db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			// Production126 DOES require an object payload. This transaction
			// explicitly simulates a damaged/partial historical archive, then
			// rolls back BOTH the dropped CHECK and the malformed row.
			if _, err = tx.ExecContext(t.Context(), `ALTER TABLE public.capacity_native_worker_profile_events DROP CONSTRAINT capacity_native_worker_profile_events_payload_check`); err != nil {
				t.Fatal("malformed archive fixture CHECK prerequisite", err)
			}
			if _, err = tx.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_profile_events
 (transition_id,policy_id,namespace,action,payload) VALUES($1,$2,$3,'replacement_reserved',$4::jsonb)`, f.id, a.PolicyID, a.Namespace, scalar); err != nil {
				t.Fatal(err)
			}
			after, err := nativeMemberInstallationHistory(t.Context(), tx, a.PolicyID.String())
			if err != nil || after.Events.TotalRows != before.Events.TotalRows+1 || after.Events.MalformedRows != before.Events.MalformedRows+1 {
				t.Fatal("scalar archive row did not remain classified as malformed", err, before, after)
			}
		})
	}
	// In the compiled 126 cohort a partial schema is an error/HOLD. Table
	// absence never selects a legacy classifier or synthesizes four zero lanes.
	for _, table := range []string{"owners", "transitions", "children", "permits", "events"} {
		t.Run("missing-table-"+table, func(t *testing.T) {
			tx, err := f.d.db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			// Both identifiers are fixture-compiled literals from the closed list.
			if _, err = tx.ExecContext(t.Context(), `ALTER TABLE public.capacity_native_worker_profile_`+table+` RENAME TO missing_history_table`); err != nil {
				t.Fatal(err)
			}
			if _, err = nativeMemberInstallationHistory(t.Context(), tx, a.PolicyID.String()); err == nil {
				t.Fatal("partial 126 schema inferred empty authority", table)
			}
		})
	}
}
