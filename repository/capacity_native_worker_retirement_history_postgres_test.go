package repository

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Real migration125 bookkeeping and child history, deliberately SQL-only.
// No row below is represented as an independently verified runtime grant.
func TestNativeMemberAdmittedHistoryPostgresCountsAllWorkerlessChildrenWithoutExpiringRights(t *testing.T) {
	d := nativeWorkloadDDLFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	read := func() nativeMemberInstallationMemberHistory {
		t.Helper()
		tx, err := d.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		var policy []byte
		if err = tx.QueryRowContext(ctx, nativeMemberInstallationSnapshotSQL[0].SQL, d.policy).Scan(&policy); err != nil {
			t.Fatal(err)
		}
		h, err := nativeMemberInstallationHistory(ctx, tx, d.policy.String())
		if err != nil {
			t.Fatal("complete native history aggregate", err)
		}
		return h
	}
	before := read()
	if before.Plans.TotalRows != 2 || before.Plans.HistoricalRows != 2 || before.Plans.UnsafeHistoricalRows != 0 || before.Plans.MalformedRows != 0 || before.Reads.TotalRows != 0 || before.Events.TotalRows < 3 || before.Events.UnsafeHistoricalRows != 0 || before.Events.MalformedRows != 0 {
		t.Fatal("workerless read/control history was treated as an exposed right", before)
	}
	// A separate preparing read UUID has no right, even after Source changes.
	// Its eventual child permits/events are counted in their own lanes.
	d.request = uuid.New()
	d.context["request_id"] = d.request.String()
	d.context["deployment_name"] = "nw-ci-zero"
	d.context["deployment_uid"] = uuid.NewString()
	d.context["realm_namespace"] = "ci-workload"
	record := map[string]any{"context": d.context, "state": "preparing", "revision": 1}
	if _, err := d.db.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_workload_requests
		(id,policy_id,namespace,contract_id,controller_generation,controller_fencing_token,state,revision,context,record,expires_at,created_at,updated_at)
		VALUES($1,$2,'ci-workload',$3,1,1,'preparing',1,$4,$5,$6,$7,$7)`, d.request, d.policy, d.contract, nativeMemberDDLJSON(t, d.context), nativeMemberDDLJSON(t, record), d.expires, d.now); err != nil {
		t.Fatal(err)
	}
	preparing := read()
	if preparing.Plans.TotalRows != before.Plans.TotalRows+1 || preparing.Plans.UnsafeHistoricalRows != 0 || preparing.Events.UnsafeHistoricalRows != 0 || preparing.Events.MalformedRows != 0 {
		t.Fatal("preparing read blocked historical closure", preparing)
	}
	if _, err := d.db.ExecContext(ctx, `UPDATE public.capacity_native_worker_workload_requests SET state='observed',revision=2,
		record=jsonb_set(jsonb_set(record,'{state}','"observed"'),'{revision}','2'),updated_at=clock_timestamp() WHERE id=$1`, d.request); err != nil {
		t.Fatal(err)
	}
	id, c, r := d.permit(t)
	proof := c["workload_down_proof"].(map[string]any)
	proof["namespace"], proof["deployment_name"], proof["deployment_uid"] = "ci-workload", d.context["deployment_name"], d.context["deployment_uid"]
	if err := d.insert(ctx, d.db, t, id, c, r); err != nil {
		t.Fatal(err)
	}
	issued := read()
	if issued.Permits.TotalRows != 1 || issued.Permits.HistoricalRows != 1 || issued.Permits.UnsafeHistoricalRows != 1 || issued.Permits.MalformedRows != 0 || issued.Events.UnsafeHistoricalRows != 1 || issued.Events.MalformedRows != 0 {
		t.Fatal("issued child omitted or settled from a read/lease", issued)
	}
	if err := d.update(ctx, id, "redeemed", map[string]any{"settlement_token_sha256": strings.Repeat("3", 64), "redeemed_at": d.now}); err != nil {
		t.Fatal(err)
	}
	if err := d.update(ctx, id, "unknown", nil); err != nil {
		t.Fatal(err)
	}
	unknown := read()
	if unknown.Permits.UnsafeHistoricalRows != 1 || unknown.Events.TotalRows <= issued.Events.TotalRows || unknown.Events.UnsafeHistoricalRows < 3 || unknown.Events.MalformedRows != 0 || unknown.Plans.UnsafeHistoricalRows != 0 {
		t.Fatal("UNKNOWN exposure or its immutable events disappeared", unknown)
	}
	// Terminal classification is a real explicit transition, never a TTL test.
	if err := d.update(ctx, id, "observed", nil); err != nil {
		t.Fatal(err)
	}
	observed := read()
	if observed.Permits.TotalRows != unknown.Permits.TotalRows || observed.Permits.UnsafeHistoricalRows != 0 || observed.Events.TotalRows <= unknown.Events.TotalRows || observed.Events.UnsafeHistoricalRows != 0 || observed.Events.MalformedRows != 0 {
		t.Fatal("explicit closure lost history or failed to join children", observed)
	}
}
