package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

func nativeRevisionPGFixture(t *testing.T, lifetime time.Duration) (marketRepositoryFixture, nativeRevisionTestFixture, *NativeWorkerMemberVerifiedRevisionCatalog) {
	t.Helper()
	db, _, _, _ := nativeAttemptFixture(t)
	f := nativeRevisionFixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	f.now = now
	f.signed.Catalog.NotBefore = now.Add(-time.Minute)
	f.signed.Catalog.NotAfter = now.Add(lifetime)
	f.signed.Catalog.Revisions[0].NotBefore = f.signed.Catalog.NotBefore
	f.signed.Catalog.Revisions[0].NotAfter = f.signed.Catalog.NotAfter
	nativeRevisionSign(t, &f)
	f.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(f.signed.Catalog)
	v := nativeRevisionVerify(t, f)
	return db, f, v
}
func nativeRevisionPGSuccessor(t *testing.T, f nativeRevisionTestFixture, previous string) nativeRevisionTestFixture {
	t.Helper()
	c := f.signed.Catalog
	c.Sequence++
	c.PreviousSnapshotSHA256 = previous
	old := c.Revisions[0]
	old.State = "drain_only"
	next := old
	next.State = "active"
	next.Identity.ReplicaSetName = "nw-service-fixture-next"
	next.Identity.ReplicaSetUID = uuid.NewString()
	next.Identity.DeploymentRevision++
	next.Identity.Image = "registry.invalid/fixture@sha256:" + strings.Repeat("e", 64)
	next.Identity.PodContract.Image = next.Identity.Image
	var e error
	next.RevisionSHA256, e = NativeWorkerMemberRevisionIdentitySHA(next.Identity)
	if e != nil {
		t.Fatal(e)
	}
	c.Revisions = []model.CapacityNativeWorkerRevisionApproval{old, next}
	sort.Slice(c.Revisions, func(i, j int) bool { return c.Revisions[i].RevisionSHA256 < c.Revisions[j].RevisionSHA256 })
	f.signed.Catalog = c
	nativeRevisionSign(t, &f)
	return f
}

// Actual PostgreSQL transactions/constraints; approval/provider/workload values
// are synthetic. These tests issue no member/provider/Kubernetes mutation.
func TestNativeMemberPostgresRevisionHeadCASAndImmutableHistory(t *testing.T) {
	t.Run("empty-down-restores122", func(t *testing.T) {
		db := nativeAttemptDatabase(t)
		var before, after string
		if e := db.QueryRowContext(t.Context(), `SELECT pg_get_functiondef('public.capacity_native_worker_member_permit_guard()'::regprocedure)`).Scan(&before); e != nil {
			t.Fatal(e)
		}
		if e := goose.DownTo(db, "../db/migrations", 122); e != nil {
			t.Fatal("empty revision Down", e)
		}
		if version, e := goose.GetDBVersion(db); e != nil || version != 122 {
			t.Fatal("empty revision Down version", version, e)
		}
		if e := db.QueryRowContext(t.Context(), `SELECT pg_get_functiondef('public.capacity_native_worker_member_permit_guard()'::regprocedure)`).Scan(&after); e != nil || before != after {
			t.Fatal("prior member guard changed", e)
		}
	})
	db, f, v := nativeRevisionPGFixture(t, 10*time.Minute)
	scope := strings.Repeat("7", 64)
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- NativeWorkerMemberAcceptRevisionCatalog(t.Context(), db.db, db.policy, scope, f.binding, v)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal("same immutable snapshot race", e)
		}
	}
	var count int
	if e := db.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_revision_snapshots WHERE policy_id=$1`, db.policy.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("replay multiplied history", count, e)
	}
	next := nativeRevisionPGSuccessor(t, f, v.sha)
	v2 := nativeRevisionVerify(t, next)
	if e := NativeWorkerMemberAcceptRevisionCatalog(t.Context(), db.db, db.policy, scope, f.binding, v2); e != nil {
		t.Fatal("actual successor CAS", e)
	}
	if e := NativeWorkerMemberAcceptRevisionCatalog(t.Context(), db.db, db.policy, scope, f.binding, v); e == nil {
		t.Fatal("accepted old signed head rolled history back")
	}
	for _, query := range []string{
		`UPDATE public.capacity_native_worker_revision_snapshots SET record=record WHERE policy_id=$1`,
		`DELETE FROM public.capacity_native_worker_revision_heads WHERE policy_id=$1`,
		`UPDATE public.capacity_native_worker_revision_heads SET sequence=1,snapshot_sha256=(SELECT snapshot_sha256 FROM public.capacity_native_worker_revision_snapshots WHERE policy_id=$1 AND sequence=1) WHERE policy_id=$1`,
	} {
		if _, e := db.db.ExecContext(t.Context(), query, db.policy.ID); e == nil {
			t.Fatal("direct SQL rewrote retained history")
		}
	}
	if e := goose.DownTo(db.db, "../db/migrations", 122); e == nil {
		t.Fatal("Down discarded accepted approval history")
	}
	if version, e := goose.GetDBVersion(db.db); e != nil || version != 123 {
		t.Fatal("failed Down changed revision schema", version, e)
	}
}

// The same head lock used by the final grant path is real. Expiry occurs while
// it waits, so a pre-lock valid cut cannot be accepted using an earlier clock.
func TestNativeMemberPostgresRevisionHeadWaitUsesFinalDatabaseClock(t *testing.T) {
	db, f, v := nativeRevisionPGFixture(t, 2*time.Second)
	scope := strings.Repeat("7", 64)
	if e := NativeWorkerMemberAcceptRevisionCatalog(t.Context(), db.db, db.policy, scope, f.binding, v); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	block, e := db.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer block.Rollback()
	var seq int64
	if e = block.QueryRowContext(ctx, `SELECT sequence FROM public.capacity_native_worker_revision_heads WHERE policy_id=$1 FOR UPDATE`, db.policy.ID).Scan(&seq); e != nil {
		t.Fatal(e)
	}
	reader, e := db.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Rollback()
	var pid int
	if e = reader.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
		t.Fatal(e)
	}
	cut := &nativeMemberRevisionCut{Binding: f.binding, Catalogs: []*NativeWorkerMemberVerifiedRevisionCatalog{v}, Lineage: map[string][]model.CapacityNativeWorkerMemberController{}}
	done := make(chan error, 1)
	go func() {
		e := nativeMemberRevisionCutLocksTx(ctx, reader, db.policy, scope, cut)
		if e == nil {
			var now time.Time
			e = reader.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
			if e == nil && nativeMemberRevisionCutValidAt(cut, now.UTC()) {
				e = sql.ErrNoRows
			}
		}
		done <- e
	}()
	// Observe the exact backend waiting on the actual holder; no timing guess
	// or scripted database driver is used to stand in for the row-lock seam.
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if e = db.db.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("reader did not reach actual head lock", ctx.Err())
		case <-ticker.C:
		}
	}
	if _, e = block.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM ($1::timestamptz-clock_timestamp())))+0.03)`, f.signed.Catalog.NotAfter); e != nil {
		t.Fatal(e)
	}
	if e = block.Commit(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("expired cut retained authority or query failed", e)
	}
}

// This is actual Store/PG custody over SQL-only member exposure and synthetic
// signed approvals. It qualifies neither Issue/Redeem nor a Kubernetes effect.
func TestNativeMemberPostgresExpiredRevisionReadRetainsExactOriginalWithoutResolver(t *testing.T) {
	f := nativeMemberReceivingPGFixture(t)
	runtime := &nativeRevisionHistoryRuntime{nativeMemberReceivingRuntime: f.store.state.runtime.(*nativeMemberReceivingRuntime)}
	f.store.state.runtime = runtime
	rf := nativeRevisionFixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	rf.now = now
	rf.signed.Catalog.RealmUID = f.f.p.NativeWorkerPoolBinding.RealmUID
	rf.signed.Catalog.PoolUID = f.f.p.NativeWorkerPoolBinding.PoolUID
	rf.signed.Catalog.NotBefore, rf.signed.Catalog.NotAfter = now.Add(-time.Minute), now.Add(3*time.Second)
	rf.signed.Catalog.Revisions[0].NotBefore, rf.signed.Catalog.Revisions[0].NotAfter = rf.signed.Catalog.NotBefore, rf.signed.Catalog.NotAfter
	nativeRevisionSign(t, &rf)
	rf.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(rf.signed.Catalog)
	initial := nativeRevisionVerify(t, rf)
	owner := runtime.current.state
	owner.revisionBinding = &rf.binding
	if e := NativeWorkerMemberAcceptRevisionCatalog(t.Context(), f.f.db, f.f.policy, owner.ownerScopeSHA256, rf.binding, initial); e != nil {
		t.Fatal("real retained original approval prerequisite", e)
	}
	next := nativeRevisionPGSuccessor(t, rf, initial.sha)
	next.signed.Catalog.NotAfter = now.Add(5 * time.Minute)
	for i := range next.signed.Catalog.Revisions {
		// This is an explicit newly signed approval of the immutable old
		// identity, not a renewal of the original permit/catalog.
		next.signed.Catalog.Revisions[i].NotAfter = next.signed.Catalog.NotAfter
	}
	nativeRevisionSign(t, &next)
	if e := NativeWorkerMemberAcceptRevisionCatalog(t.Context(), f.f.db, f.f.policy, owner.ownerScopeSHA256, rf.binding, nativeRevisionVerify(t, next)); e != nil {
		t.Fatal("real successor head prerequisite", e)
	}
	seed, _ := f.row(t, "cordon", false, rf.signed.Catalog.NotAfter)
	c := seed.Context
	c.PermitID, c.Action = uuid.NewString(), "evict_pod"
	c.Actor = capacity.NativeWorkerMemberEndpoint(f.f.p.NativeWorkerLifecycleBinding.Members.Writer, "destroy_native_worker_pool_member")
	c.Pod = &model.CapacityNativeWorkerMemberPod{Namespace: rf.binding.StableContracts[0].Namespace, Name: "nw-history-worker", UID: uuid.NewString(), ResourceVersion: "ci-original-pod-rv"}
	c.WorkloadRevision = &model.CapacityNativeWorkerRevisionSeal{Schema: model.CapacityNativeWorkerRevisionSealSchema, CatalogID: rf.binding.CatalogID, SnapshotSHA256: initial.sha, Sequence: 1, RevisionSHA256: rf.signed.Catalog.Revisions[0].RevisionSHA256}
	if e := capacity.NativeWorkerMemberContextValid(f.f.p, f.a, c, now, false); e != nil {
		t.Fatal("SQL-only history lost the actual Attempt identity", e)
	}
	r := nativeMemberRecord{Context: c, State: "issued", Revision: 1}
	if _, e := f.f.db.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_member_permits(id,plan_id,attempt_id,policy_id,namespace,action,capability,subject_uid,state,revision,context,record,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'issued',1,$9,$10,$11,$11)`, c.PermitID, c.PlanID, f.a.ID, f.a.PolicyID, f.a.Namespace, c.Action, c.Actor.Capability, c.Pod.UID, nativeMemberDDLJSON(t, c), nativeMemberDDLJSON(t, r), now); e != nil {
		t.Fatal("SQL-only exposed history fixture", e)
	}
	id := uuid.MustParse(c.PermitID)
	if e := nativeMemberDDLUpdate(t.Context(), f.f.db, id, "issued", map[string]any{"dispatch_started_at": now}); e != nil {
		t.Fatal(e)
	}
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{61}, 32))
	tokenSHA, _ := nativeReadinessTokenSHA(token)
	if e := nativeMemberDDLUpdate(t.Context(), f.f.db, id, "redeemed", map[string]any{"settlement_token_sha256": tokenSHA, "redeemed_at": now}); e != nil {
		t.Fatal(e)
	}
	if e := nativeMemberDDLUpdate(t.Context(), f.f.db, id, "unknown", nil); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	block, e := f.f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer block.Rollback()
	third := next
	third.signed.Catalog.Sequence = 3
	third.signed.Catalog.PreviousSnapshotSHA256 = nativeMemberRevisionSHA(next.signed.Catalog)
	nativeRevisionSign(t, &third)
	v3 := nativeRevisionVerify(t, third)
	// A real uncommitted head update holds the row lock. A historical reader
	// must observe committed sequence 2 through MVCC, not wait for sequence 3.
	if _, e = block.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_revision_snapshots(policy_id,catalog_id,contract_id,sequence,snapshot_sha256,previous_snapshot_sha256,binding_sha256,owner_scope_sha256,policy_checksum,record,accepted_at) VALUES($1,$2,$3,3,$4,$5,$6,$7,$8,$9,clock_timestamp())`, f.a.PolicyID, rf.binding.CatalogID, third.signed.Catalog.ContractID, v3.sha, third.signed.Catalog.PreviousSnapshotSHA256, nativeMemberRevisionSHA(rf.binding), owner.ownerScopeSHA256, f.f.policy.Checksum, third.raw); e != nil {
		t.Fatal("SQL-only uncommitted snapshot fixture", e)
	}
	var seq int64
	if e = block.QueryRowContext(ctx, `UPDATE public.capacity_native_worker_revision_heads SET sequence=3,snapshot_sha256=$2 WHERE policy_id=$1 RETURNING sequence`, f.a.PolicyID, v3.sha).Scan(&seq); e != nil || seq != 3 {
		t.Fatal("successor head writer", seq, e)
	}
	if _, e = block.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM ($1::timestamptz-clock_timestamp())))+0.03)`, c.NotAfter); e != nil {
		t.Fatal(e)
	}
	var dbNow time.Time
	if e = f.f.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); e != nil || dbNow.Before(c.NotAfter) {
		t.Fatal("history did not expire on database clock", e)
	}
	if _, e = NativeWorkerMemberVerifyRevisionCatalog(rf.raw, rf.binding, c.RealmUID, c.PoolUID, dbNow.UTC()); e == nil {
		t.Fatal("expired original acquired current approval")
	}
	readCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	in := model.CapacityNativeWorkerMemberSelectors{BindingName: c.Actor.BindingName, PermitID: c.PermitID}
	read, e := f.store.Read(readCtx, in, f.writer())
	if e != nil || read.Schema != model.CapacityNativeWorkerMemberRevisionReadSchema || read.Redeemable || read.MutationPermitted || len(read.WorkloadApprovals) != 0 || read.ApprovalBindingSHA256 != nativeMemberRevisionSHA(rf.binding) || read.OriginalWorkloadApproval == nil || !reflect.DeepEqual(read.Context, c) {
		t.Fatal("historical writer read required a current head/approval", e)
	}
	raw, e := read.OriginalWorkloadApproval.MarshalPrivateJSON()
	if e != nil || !bytes.Equal(raw, rf.raw) {
		t.Fatal("original snapshot was replaced by successor or renewed", e)
	}
	for _, change := range []func(*model.CapacityNativeWorkerRevisionSeal){
		func(s *model.CapacityNativeWorkerRevisionSeal) { s.SnapshotSHA256 = strings.Repeat("8", 64) },
		func(s *model.CapacityNativeWorkerRevisionSeal) { s.Sequence++ },
		func(s *model.CapacityNativeWorkerRevisionSeal) { s.RevisionSHA256 = strings.Repeat("8", 64) },
	} {
		wrong := c
		seal := *c.WorkloadRevision
		wrong.WorkloadRevision = &seal
		change(&seal)
		if _, err := nativeMemberRevisionOriginal(raw, rf.binding, wrong); err == nil {
			t.Fatal("tampered original seal passed historical verification")
		}
	}
	reader := NativeWorkerMemberCaller{Role: NativeMemberReaderRole, Binding: f.f.p.NativeWorkerLifecycleBinding.Members.Reader}
	in.BindingName = reader.Binding.Name
	observed, e := f.store.Read(readCtx, in, reader)
	if e != nil || observed.Redeemable || observed.OriginalWorkloadApproval == nil || observed.Context.NotAfter != c.NotAfter || len(observed.WorkloadApprovals) != 1 || observed.WorkloadApprovals[0].Catalog.Sequence != 2 {
		t.Fatal("historical reader was blocked or renewed", e)
	}
	currentRaw, err := observed.WorkloadApprovals[0].MarshalPrivateJSON()
	if err != nil {
		t.Fatal(err)
	}
	currentApproval, err := NativeWorkerMemberVerifyRevisionCatalog(currentRaw, rf.binding, c.RealmUID, c.PoolUID, dbNow.UTC())
	if err != nil {
		t.Fatal("optional current roster cannot serve the observation consumer", err)
	}
	if _, err = currentApproval.Approval(c.WorkloadRevision.RevisionSHA256, false, dbNow.UTC()); err != nil {
		t.Fatal("current signed drain approval absent", err)
	}
	previousScope := owner.ownerScopeSHA256
	owner.ownerScopeSHA256 = strings.Repeat("8", 64)
	without, e := f.store.Read(readCtx, in, reader)
	owner.ownerScopeSHA256 = previousScope
	if e != nil || without.OriginalWorkloadApproval == nil || len(without.WorkloadApprovals) != 0 || without.Redeemable {
		t.Fatal("invalid optional roster blocked historical custody", e)
	}
	body := []byte(`{"fixture":"late-original-custody-only"}`)
	if e = f.store.Receive(readCtx, model.CapacityNativeWorkerMemberReceive{Schema: model.CapacityNativeWorkerMemberReceiveSchema, BindingName: c.Actor.BindingName, PermitID: c.PermitID, SettlementToken: token, HTTPStatus: 200, CompletedAt: c.NotAfter.Add(-time.Millisecond), TransportCompleted: true, CaptureComplete: true, OriginalReturn: body}, f.writer()); e != nil {
		t.Fatal("late writer original became unreceivable", e)
	}
	if e = f.store.ReceiveRead(readCtx, model.CapacityNativeWorkerMemberReadOriginal{Schema: model.CapacityNativeWorkerMemberReadOriginalSchema, BindingName: reader.Binding.Name, PermitID: c.PermitID, ReadID: observed.ReadID, Kind: "kubelet_configz", HTTPStatus: 200, CompletedAt: time.Now().UTC(), TransportCompleted: true, CaptureComplete: true, OriginalReturn: body}, reader); e != nil {
		t.Fatal("late read original became unreceivable", e)
	}
	if runtime.resolves != 0 || runtime.sends != 0 {
		t.Fatal("historical custody resolved fresh authority or sent an effect", runtime.resolves, runtime.sends)
	}
}

type nativeRevisionHistoryRuntime struct {
	*nativeMemberReceivingRuntime
	resolves, sends int
}

func (r *nativeRevisionHistoryRuntime) CurrentAuthority(context.Context, model.CapacityNativeWorkerAllocatorFenceContext, string) (NativeWorkerMemberVerifiedFence, error) {
	r.resolves++
	return NativeWorkerMemberVerifiedFence{}, errNativeMember
}
func (r *nativeRevisionHistoryRuntime) Send(context.Context, model.CapacityNativeWorkerMemberContext) error {
	r.sends++
	return errNativeMember
}
