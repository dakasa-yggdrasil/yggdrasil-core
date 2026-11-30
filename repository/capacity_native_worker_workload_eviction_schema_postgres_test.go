package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

// These adversaries are migration125 data, not verified runtime grants. The
// first fixture deliberately contains zero Worker/Attempt/Node/provider rows.
// nativeAttemptDatabase permits execution only in the GitHub PostgreSQL service.
type nativeWorkloadDDL struct {
	db                          *sql.DB
	policy, request, realm, pod uuid.UUID
	contract                    string
	namespace                   string
	now, expires                time.Time
	context                     map[string]any
}

func nativeWorkloadDDLFixture(t *testing.T) nativeWorkloadDDL {
	return nativeWorkloadDDLFixtureTTL(t, 20*time.Second)
}
func nativeWorkloadDDLFixtureTTL(t *testing.T, ttl time.Duration) nativeWorkloadDDL {
	t.Helper()
	db := nativeAttemptDatabase(t)
	d := nativeWorkloadDDL{db: db, policy: uuid.New(), request: uuid.New(), realm: uuid.New(), pod: uuid.New(), contract: "ci-zero-idle", namespace: "ci-workload", now: time.Now().UTC().Truncate(time.Microsecond)}
	d.expires = d.now.Add(ttl)
	_, err := db.ExecContext(t.Context(), `INSERT INTO public.manifests(id,api_version,kind,namespace,name,version,spec,checksum)
		VALUES($1,'yggdrasil.io/v1alpha1','capacity_policy','ci-workload','sql-only',1,'{}',$2)`, d.policy, strings.Repeat("1", 64))
	if err != nil {
		t.Fatal(err)
	}
	return nativeWorkloadDDLSetup(t, d)
}
func nativeWorkloadDDLSetup(t *testing.T, d nativeWorkloadDDL) nativeWorkloadDDL {
	t.Helper()
	_, err := d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_workload_owners
		(policy_id,namespace,contract_id,lease_owner,generation,fencing_token,revision,source_commit,scope_sha256,expires_at,created_at,updated_at)
		VALUES($1,$8,$2,$3,1,1,1,$4,$5,$6,$7,$7)`, d.policy, d.contract, uuid.New(), strings.Repeat("a", 40), strings.Repeat("2", 64), d.now.Add(time.Minute), d.now, d.namespace)
	if err != nil {
		t.Fatal(err)
	}
	d.context = map[string]any{"schema": "native_worker_workload_observe_context_v1", "request_id": d.request.String(), "policy_id": d.policy.String(), "policy_checksum": strings.Repeat("1", 64), "core_source_commit": strings.Repeat("a", 40), "namespace": d.namespace, "contract_id": d.contract, "realm_uid": d.realm.String(), "pool_uid": uuid.NewString(), "owner": "ci-owner", "epoch": 1, "observer": map[string]any{"capability": "observe_native_worker_pod_placement"}, "not_after": d.expires}
	record := map[string]any{"context": d.context, "state": "preparing", "revision": 1}
	_, err = d.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_workload_requests
		(id,policy_id,namespace,contract_id,controller_generation,controller_fencing_token,state,revision,context,record,expires_at,created_at,updated_at)
		VALUES($1,$2,$8,$3,1,1,'preparing',1,$4,$5,$6,$7,$7)`, d.request, d.policy, d.contract, nativeMemberDDLJSON(t, d.context), nativeMemberDDLJSON(t, record), d.expires, d.now, d.namespace)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.db.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_workload_requests SET state='observed',revision=2,
		record=jsonb_set(jsonb_set(record,'{state}','"observed"'),'{revision}','2'),updated_at=clock_timestamp() WHERE id=$1`, d.request)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func (d nativeWorkloadDDL) permit(t *testing.T) (uuid.UUID, map[string]any, map[string]any) {
	t.Helper()
	id := uuid.New()
	c := nativeAdmittedDDLCopy(t, d.context)
	c["schema"] = "native_worker_workload_eviction_context_v1"
	c["permit_origin"] = "workload_zero_idle_v1"
	c["permit_id"] = id.String()
	c["controller_generation"], c["controller_fencing_token"] = 1, 1
	c["pod"] = map[string]any{"namespace": d.namespace, "name": "nw-ci-pending", "uid": d.pod.String(), "resource_version": "1"}
	c["workload_down_proof"] = map[string]any{"contract_id": d.contract, "desired_replicas": 0}
	c["actor"] = map[string]any{"capability": "destroy_native_worker_pod_placement"}
	return id, c, map[string]any{"context": c, "state": "issued", "revision": 1}
}
func (d nativeWorkloadDDL) insert(ctx context.Context, exec nativeMemberDDLExecutor, t *testing.T, id uuid.UUID, c, r map[string]any) error {
	t.Helper()
	_, err := exec.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_workload_permits
		(id,request_id,policy_id,namespace,contract_id,realm_uid,pod_uid,state,revision,context,record,expires_at,created_at,updated_at)
		VALUES($1,$2,$3,$11,$4,$5,$6,'issued',1,$7,$8,$9,$10,$10)`, id, d.request, d.policy, d.contract, d.realm, d.pod, nativeMemberDDLJSON(t, c), nativeMemberDDLJSON(t, r), d.expires, d.now, d.namespace)
	return err
}
func (d nativeWorkloadDDL) update(ctx context.Context, id uuid.UUID, state string, extra map[string]any) error {
	if extra == nil {
		extra = map[string]any{}
	}
	raw, err := json.Marshal(extra)
	if err != nil {
		return err
	}
	_, err = d.db.ExecContext(ctx, `UPDATE public.capacity_native_worker_workload_permits SET state=$2,revision=revision+1,
		record=jsonb_set(jsonb_set(record||$3::jsonb,'{state}',to_jsonb($2::text)),'{revision}',to_jsonb(revision+1)),updated_at=clock_timestamp() WHERE id=$1`, id, state, string(raw))
	return err
}

func TestNativeWorkloadEvictionPostgresWorksBeforeAnyWorkerAndRetainsIdentity(t *testing.T) {
	d := nativeWorkloadDDLFixture(t)
	id, c, r := d.permit(t)
	if err := d.insert(t.Context(), d.db, t, id, c, r); err != nil {
		t.Fatal(err)
	}
	var attempts, workers, permits int
	if err := d.db.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM public.capacity_native_worker_attempts),(SELECT count(*) FROM public.capacity_native_worker_member_plans),(SELECT count(*) FROM public.capacity_native_worker_workload_permits)`).Scan(&attempts, &workers, &permits); err != nil || attempts != 0 || workers != 0 || permits != 1 {
		t.Fatal("workerless SQL data borrowed a VM", attempts, workers, permits, err)
	}
	for _, q := range []string{
		`DELETE FROM public.capacity_native_worker_workload_permits WHERE id=$1`,
		`UPDATE public.capacity_native_worker_workload_permits SET revision=revision+1,context=jsonb_set(context,'{permit_origin}','"admitted_retirement_v1"'),record=jsonb_set(jsonb_set(record,'{context,permit_origin}','"admitted_retirement_v1"'),'{revision}',to_jsonb(revision+1)) WHERE id=$1`,
		`UPDATE public.capacity_native_worker_workload_permits SET revision=revision+1,expires_at=expires_at+interval '1 second',record=jsonb_set(record,'{revision}',to_jsonb(revision+1)) WHERE id=$1`,
	} {
		_, err := d.db.ExecContext(t.Context(), q, id)
		nativeMemberDDLCode(t, err, "P0001")
	}
	if err := d.update(t.Context(), id, "redeemed", map[string]any{"settlement_token_sha256": strings.Repeat("3", 64), "redeemed_at": d.now}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeWorkloadEvictionPostgresOriginalAndUnknownNeverReopen(t *testing.T) {
	d := nativeWorkloadDDLFixture(t)
	id, c, r := d.permit(t)
	if err := d.insert(t.Context(), d.db, t, id, c, r); err != nil {
		t.Fatal(err)
	}
	if err := d.update(t.Context(), id, "redeemed", map[string]any{"settlement_token_sha256": strings.Repeat("3", 64), "redeemed_at": d.now}); err != nil {
		t.Fatal(err)
	}
	original := map[string]any{"nonce": "Y2ktbm9uY2U=", "ciphertext": "Y2ktY2lwaGVydGV4dA=="}
	if err := d.update(t.Context(), id, "unknown", map[string]any{"original": original}); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		state string
		extra map[string]any
	}{
		{"issued", nil}, {"redeemed", nil}, {"unknown", map[string]any{"settlement_token_sha256": strings.Repeat("4", 64)}}, {"unknown", map[string]any{"original": map[string]any{"nonce": "other", "ciphertext": "other"}}},
	} {
		nativeMemberDDLCode(t, d.update(t.Context(), id, variant.state, variant.extra), "P0001")
	}
	id2, c2, r2 := d.permit(t)
	nativeMemberDDLCode(t, d.insert(t.Context(), d.db, t, id2, c2, r2), "23505")
	if err := d.update(t.Context(), id, "observed", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.insert(t.Context(), d.db, t, id2, c2, r2); err != nil {
		t.Fatal("independently closed UID did not release its arbiter", err)
	}
	_, err := d.db.ExecContext(t.Context(), `DELETE FROM public.capacity_native_worker_workload_events WHERE policy_id=$1`, d.policy)
	nativeMemberDDLCode(t, err, "P0001")
}

func TestNativeWorkloadEvictionPostgresPodArbiterWaitUsesFinalClock(t *testing.T) {
	d := nativeWorkloadDDLFixtureTTL(t, 2*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	block, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer block.Rollback()
	if err = nativeWorkloadEvictionPodLockTx(ctx, block, d.realm.String(), d.pod.String()); err != nil {
		t.Fatal(err)
	}
	reader, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := make(chan struct{})
	started := false
	defer func() {
		cancel()
		_ = block.Rollback()
		if started {
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case <-joined:
			case <-timer.C:
				t.Error("workload SQL child did not join after cancelling and releasing its blocker")
			}
		}
		_ = reader.Rollback()
	}()
	var pid int
	if err = reader.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	id, c, r := d.permit(t)
	done := make(chan error, 1)
	started = true
	go func() { defer close(joined); done <- d.insert(ctx, reader, t, id, c, r) }()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err = d.db.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("workload grant never reached actual arbiter lock")
		case <-ticker.C:
		}
	}
	if _, err = block.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM($1::timestamptz-clock_timestamp())))+0.03)`, d.expires); err != nil {
		t.Fatal(err)
	}
	if err = block.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		nativeMemberDDLCode(t, err, "P0001")
	case <-ctx.Done():
		t.Fatal("blocked workload insert did not finish", ctx.Err())
	}
	var count int
	if err = d.db.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_workload_permits`).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired blocked right was exposed", count, err)
	}
}

func TestNativeWorkloadEvictionPostgresDownRetainsEveryOwnerAndOriginal(t *testing.T) {
	d := nativeWorkloadDDLFixture(t)
	if err := goose.DownTo(d.db, "../db/migrations", 125); err != nil {
		t.Fatal("empty profile-transition Down did not reach schema125", err)
	}
	err := goose.Down(d.db, "../db/migrations")
	pg := nativeMemberDDLCode(t, err, "P0001")
	if pg.Message != "workerless workload authority and original history cannot be discarded" {
		t.Fatal("schema125 Down did not refuse at the workload history guard", pg.Message)
	}
	if version, err := goose.GetDBVersion(d.db); err != nil || version != 125 {
		t.Fatal("failed Down changed the applied version", version, err)
	}
	var count int
	if err := d.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_workload_requests`).Scan(&count); err != nil || count != 1 {
		t.Fatal("Down lost original request", count, err)
	}
}

func TestNativeWorkloadEvictionPostgresMemberAndWorkerlessHaveOnePodArbiter(t *testing.T) {
	member := nativeMemberDDLFixture(t)
	for _, action := range []string{"bind_pod", "evict_pod"} {
		t.Run(action, func(t *testing.T) {
			pod := uuid.New()
			now := time.Now().UTC().Truncate(time.Microsecond)
			data := nativeWorkloadDDLSetup(t, nativeWorkloadDDL{db: member.db, policy: member.attempts[0].PolicyID, request: uuid.New(), realm: uuid.MustParse(member.realm), pod: pod, contract: "ci-workload-" + action, namespace: member.attempts[0].Namespace, now: now, expires: now.Add(20 * time.Second)})
			plan := nativeMemberDDLPlan(t, member, member.attempts[0], "placement", "active", pod)
			capability := "ensure_native_worker_pod_placement"
			if action == "evict_pod" {
				capability = "destroy_native_worker_pod_placement"
			}
			m := nativeMemberDDLPermit(member, member.attempts[0], plan, action, capability, pod, uuid.New(), "issued")
			id, c, r := data.permit(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			start := make(chan struct{})
			results := make(chan error, 2)
			joined := make(chan struct{}, 2)
			go func() {
				defer func() { joined <- struct{}{} }()
				<-start
				results <- nativeMemberDDLInsert(ctx, member.db, m)
			}()
			go func() {
				defer func() { joined <- struct{}{} }()
				<-start
				results <- data.insert(ctx, member.db, t, id, c, r)
			}()
			close(start)
			defer func() {
				cancel()
				timer := time.NewTimer(5 * time.Second)
				defer timer.Stop()
				for range 2 {
					select {
					case <-joined:
					case <-timer.C:
						t.Error("cross-family SQL child did not join after cancellation")
						return
					}
				}
			}()
			wins := 0
			for range 2 {
				select {
				case err := <-results:
					if err == nil {
						wins++
					} else {
						nativeMemberDDLCode(t, err, "P0001")
					}
				case <-ctx.Done():
					t.Fatal("cross-family Pod arbiter deadlocked", ctx.Err())
				}
			}
			if wins != 1 {
				t.Fatal("two independent permit families exposed the same Pod", wins)
			}
			var count int
			if err := member.db.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM public.capacity_native_worker_member_permits WHERE context->>'realm_uid'=$1 AND subject_uid=$2) +
				(SELECT count(*) FROM public.capacity_native_worker_workload_permits WHERE realm_uid=$1::uuid AND pod_uid=$2)`, member.realm, pod).Scan(&count); err != nil || count != 1 {
				t.Fatal("cross-family retention disagrees with actual winner", count, err)
			}
			// Another UID must progress without releasing the retained winner.
			data.pod = uuid.New()
			other, otherContext, otherRecord := data.permit(t)
			if err := data.insert(ctx, member.db, t, other, otherContext, otherRecord); err != nil {
				t.Fatal("unrelated Pod was globally blocked", err)
			}
		})
	}
}
