package repository

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func TestNativeProfileTransitionPostgresActualParentCASOnceAndUnknownSurvivesRestart(t *testing.T) {
	f := nativeProfilePGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	c, err := f.store.issueCAS(ctx, id, "empty")
	if err != nil {
		t.Fatal("real empty-pool CAS issue", err)
	}
	in := model.CapacityNativeWorkerMemberSelectors{BindingName: c.Actor.BindingName, PermitID: c.PermitID}
	caller, err := f.store.ResolveCaller(f.p.NativeWorkerLifecycleBinding.ProfileTransition.Writer.PrincipalID, c.Actor.SourceCommit, c.Actor.BindingName)
	if err != nil {
		t.Fatal(err)
	}
	read, err := f.store.Read(ctx, in, caller)
	if err != nil || read.Context != c || read.Redeemable || read.MutationPermitted {
		t.Fatal("read became a send grant or changed the captured context", err)
	}
	if grant, err := f.store.Redeem(ctx, in, caller); err == nil {
		_ = grant.Close()
		t.Fatal("redeem preceded the durable one-send dispatch slot")
	}
	var token string
	f.store.state.life.ports.Mutate = func(ctx context.Context, e model.CapacityNativeWorkerMemberEndpoint, selectors model.CapacityNativeWorkerProfileTransitionSelectors) error {
		f.sends++
		if e != c.Actor || selectors.PermitID != c.PermitID || selectors.PermitOrigin != model.CapacityNativeWorkerProfileTransitionOrigin {
			return errNativeMember
		}
		grant, err := f.store.Redeem(ctx, in, caller)
		if err != nil {
			return err
		}
		defer grant.Close()
		var wire bytes.Buffer
		if err = grant.WritePrivateJSON(&wire); err != nil {
			return err
		}
		var v struct {
			Schema            string                                             `json:"schema"`
			Context           model.CapacityNativeWorkerProfileTransitionContext `json:"context"`
			State             string                                             `json:"state"`
			MutationPermitted bool                                               `json:"mutation_permitted"`
			SettlementToken   string                                             `json:"settlement_token"`
		}
		if err = json.Unmarshal(wire.Bytes(), &v); err != nil || v.Context != c || !v.MutationPermitted || v.State != "redeemed" {
			return errNativeMember
		}
		token = v.SettlementToken
		return errors.New("controlled SDK lost ACK after its single call")
	}
	if err = f.store.callCAS(ctx, c); !errors.Is(err, ErrCapacityNativeReturnPending) || f.sends != 1 || token == "" {
		t.Fatal("first synchronous dispatch did not retain exactly one call", f.sends, err)
	}
	if err = f.store.callCAS(ctx, c); !errors.Is(err, ErrCapacityNativeReturnPending) || f.sends != 1 {
		t.Fatal("a lost ACK caused a second send", f.sends, err)
	}
	if err = f.store.Close(); !errors.Is(err, ErrCapacityNativeReturnPending) || len(f.store.state.life.key) != 32 {
		t.Fatal("shutdown discarded unjoined authority/custody", err)
	}
	if _, err = f.db.ExecContext(ctx, `UPDATE public.capacity_native_worker_profile_owners SET expires_at=clock_timestamp()-interval '1 second',revision=revision+1 WHERE policy_id=$1`, f.policy.ID); err != nil {
		t.Fatal(err)
	}
	// A new process owns the SAME retained key/config, not a replacement grant.
	restarted, err := NewCapacityNativeWorkerProfileTransitionStore(NativeWorkerProfileTransitionStoreConfig{DB: f.db, Policy: f.policy,
		Workers: f.store.state.life.workers, Ports: f.store.state.life.ports, Key: bytes.Repeat([]byte{67}, 32), ScopeSHA: f.store.state.life.scope, Enabled: true})
	if err != nil {
		t.Fatal("actual public restart constructor", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	original := model.CapacityNativeWorkerProfileTransitionReceive{Schema: model.CapacityNativeWorkerProfileTransitionReceiveSchema,
		PermitID: c.PermitID, BindingName: c.Actor.BindingName, SettlementToken: token, HTTPStatus: 200, CompletedAt: time.Now().UTC(),
		OriginalReturn: []byte(`{"partial":"ACK`), CaptureComplete: false, TransportCompleted: false, ErrorClass: "body_read"}
	if err = restarted.Receive(ctx, original, caller); err != nil {
		t.Fatal("late original custody incorrectly required an active owner lease", err)
	}
	if err = restarted.Receive(ctx, original, caller); err != nil {
		t.Fatal("same original replay lost idempotent custody", err)
	}
	changed := original
	changed.OriginalReturn = []byte(`{"different":"prefix`)
	if err = restarted.Receive(ctx, changed, caller); err == nil {
		t.Fatal("restart replaced the original partial return")
	}
	state, err := restarted.reconcileCAS(ctx, uuid.MustParse(c.PermitID))
	if !errors.Is(err, ErrCapacityNativeReturnPending) || state != "unknown" {
		t.Fatal("partial ACK/expiry became an effect/no-effect proof", state, err)
	}
	retained, err := restarted.Read(ctx, in, caller)
	if err != nil || retained.Context != c || retained.State != "unknown" || retained.Redeemable || retained.MutationPermitted || f.sends != 1 {
		t.Fatal("restart changed immutable history or replayed the send", err)
	}
}

func TestNativeProfileTransitionPostgresTakeoverCreatesNewCaptureAndKeepsHistoricalCAS(t *testing.T) {
	f := nativeProfilePGFixture(t)
	f.attachEmptyMember(t)
	f.installCAS(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	c, err := f.store.issueCAS(ctx, id, "empty")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.callCAS(ctx, c); !errors.Is(err, ErrCapacityNativeReturnPending) {
		t.Fatal(err)
	}
	if state, e := f.store.reconcileCAS(ctx, uuid.MustParse(c.PermitID)); e != nil || state != "observed" {
		t.Fatal("real CAS prerequisite", state, e)
	}
	var before []byte
	if err = f.db.QueryRowContext(ctx, "SELECT identity::text FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	f.returnOriginalDispatch(t, ctx)
	if _, err = f.db.ExecContext(ctx, "UPDATE public.capacity_native_worker_profile_owners SET expires_at=clock_timestamp()-interval '1 second',revision=revision+1 WHERE policy_id=$1", f.policy.ID); err != nil {
		t.Fatal(err)
	}
	// A distinct actual dispatch cannot share the scheduler's same-second
	// idempotency key. Wait for a genuinely new scheduled tick, never rewrite it.
	tick := time.Now().UTC().Truncate(time.Second)
	for time.Now().UTC().Truncate(time.Second).Equal(tick) {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	owner := f.owner
	owner.ExecutorID = uuid.NewString()
	job := nativeAdmittedPGDispatch(t, marketRepositoryFixture{db: f.db, p: f.p, policy: f.policy, store: owner})
	owner.OriginalRunID = job.RunID
	restarted, err := NewCapacityNativeWorkerProfileTransitionStore(NativeWorkerProfileTransitionStoreConfig{DB: f.db, Policy: f.policy,
		Workers: f.store.state.life.workers, Ports: f.store.state.life.ports, Key: bytes.Repeat([]byte{67}, 32), ScopeSHA: strings.Repeat("d", 64), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if err = restarted.resume(ctx, owner, id); err != nil {
		t.Fatal("real owner takeover with all old rights closed", err)
	}
	child, err := restarted.reserveReplacement(ctx, owner, id)
	if err != nil {
		t.Fatal("new captured replacement under new real owner", err)
	}
	var record nativeProfileTransitionRecord
	var raw []byte
	if err = f.db.QueryRowContext(ctx, "SELECT record FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&raw); err != nil || json.Unmarshal(raw, &record) != nil {
		t.Fatal(err)
	}
	if record.ControllerClaim.ControllerGeneration != c.Parent.ControllerClaim.ControllerGeneration+1 || record.ControllerClaim.ControllerFencingToken != c.Parent.ControllerClaim.ControllerFencingToken+1 || record.ControllerClaim.DispatchRunID != job.RunID.String() {
		t.Fatal("takeover did not capture actual monotone owner/dispatch")
	}
	if child.ID.String() == c.PermitID || child.State != "reserved" {
		t.Fatal("old UUID was revived")
	}
	var after []byte
	if err = f.db.QueryRowContext(ctx, "SELECT identity::text FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&after); err != nil || !bytes.Equal(before, after) {
		t.Fatal("takeover rewrote original prepare/cohort", err)
	}
	read, err := restarted.Read(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: c.Actor.BindingName, PermitID: c.PermitID}, NativeWorkerProfileTransitionCaller{Role: model.CapacityNativeWorkerProfileTransitionWriterClass, Binding: f.p.NativeWorkerLifecycleBinding.ProfileTransition.Writer})
	if err != nil || read.Context != c || read.Redeemable || read.MutationPermitted {
		t.Fatal("historical context adopted new claim", err)
	}
	// An unexposed reservation is still retained: expiry/owner change is not
	// permission to silently forget this new creation right.
	if err = restarted.Close(); err == nil || len(restarted.state.life.key) != 32 {
		t.Fatal("unsettled child released receiving key", err)
	}
}

func TestNativeProfileTransitionPostgresShortCallerCapsNewChildWithoutShrinkingOwner(t *testing.T) {
	f := nativeProfilePGFixture(t)
	f.attachEmptyMember(t)
	f.installCAS(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	c, err := f.store.issueCAS(ctx, id, "empty")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.callCAS(ctx, c); !errors.Is(err, ErrCapacityNativeReturnPending) {
		t.Fatal(err)
	}
	if state, e := f.store.reconcileCAS(ctx, uuid.MustParse(c.PermitID)); e != nil || state != "observed" {
		t.Fatal(state, e)
	}
	var before time.Time
	if err = f.db.QueryRowContext(ctx, "SELECT expires_at FROM public.capacity_native_worker_profile_owners WHERE policy_id=$1", f.policy.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	end := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond)
	short, stop := context.WithDeadline(ctx, end)
	defer stop()
	if err = f.store.resume(short, f.owner, id); err != nil {
		t.Fatal("same holder shorter invocation", err)
	}
	a, err := f.store.reserveReplacement(short, f.owner, id)
	if err != nil {
		t.Fatal(err)
	}
	var after time.Time
	var raw []byte
	var command nativeWorkerCommandContext
	if err = f.db.QueryRowContext(ctx, "SELECT expires_at FROM public.capacity_native_worker_profile_owners WHERE policy_id=$1", f.policy.ID).Scan(&after); err != nil || !after.Equal(before) {
		t.Fatal("caller collapsed the retained owner availability", err)
	}
	if err = f.db.QueryRowContext(ctx, "SELECT record FROM public.capacity_native_worker_command_contexts WHERE attempt_id=$1", a.ID).Scan(&raw); err != nil || json.Unmarshal(raw, &command) != nil || command.ExpiresAt.After(end) || !command.ExpiresAt.After(time.Now().UTC()) {
		t.Fatal("new creation context widened caller or lost the original ceiling", err)
	}
}

func TestNativeProfileTransitionPostgresMemberCloseIsNotAReceivingJoin(t *testing.T) {
	for _, joined := range []bool{false, true} {
		t.Run(map[bool]string{false: "standalone-close", true: "sealed-and-joined"}[joined], func(t *testing.T) {
			f := nativeProfilePGFixture(t)
			f.attachEmptyMember(t)
			member := f.store.state.life.workers.Members
			if joined {
				member.Seal()
				if err := member.ReceivingOriginalsJoined(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			if err := member.Close(); err != nil {
				t.Fatal(err)
			}
			err := f.store.Close()
			if joined && err != nil {
				t.Fatal("actual sealed Member join was lost", err)
			}
			if !joined && (err == nil || len(f.store.state.life.key) != 32) {
				t.Fatal("Member.closed fabricated a full receiving join", err)
			}
		})
	}
}

func TestNativeProfileTransitionPostgresOldIncarnationCannotIssueOrRedeemNewClaim(t *testing.T) {
	f := nativeProfilePGFixture(t)
	f.attachEmptyMember(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	f.returnOriginalDispatch(t, ctx)
	if _, err := f.db.ExecContext(ctx, "UPDATE public.capacity_native_worker_profile_owners SET expires_at=clock_timestamp()-interval '1 second',revision=revision+1 WHERE policy_id=$1", f.policy.ID); err != nil {
		t.Fatal(err)
	}
	tick := time.Now().UTC().Truncate(time.Second)
	for time.Now().UTC().Truncate(time.Second).Equal(tick) {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	owner := f.owner
	owner.ExecutorID = uuid.NewString()
	job := nativeAdmittedPGDispatch(t, marketRepositoryFixture{db: f.db, p: f.p, policy: f.policy, store: owner})
	owner.OriginalRunID = job.RunID
	current, err := NewCapacityNativeWorkerProfileTransitionStore(NativeWorkerProfileTransitionStoreConfig{DB: f.db, Policy: f.policy, Workers: f.store.state.life.workers,
		Ports: f.store.state.life.ports, Key: bytes.Repeat([]byte{67}, 32), ScopeSHA: strings.Repeat("d", 64), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = current.Close() })
	if err = current.resume(ctx, owner, id); err != nil {
		t.Fatal("closed-rights actual takeover prerequisite", err)
	}
	if _, err = f.store.issueCAS(ctx, id, "empty"); err == nil {
		t.Fatal("old Store issued under a different actual owner incarnation")
	}
	c, err := current.issueCAS(ctx, id, "empty")
	if err != nil {
		t.Fatal("current incarnation issue", err)
	}
	if won, err := f.store.dispatchCAS(ctx, uuid.MustParse(c.PermitID)); err == nil || won {
		t.Fatal("old incarnation borrowed new child's dispatch slot", err)
	}
	if won, err := current.dispatchCAS(ctx, uuid.MustParse(c.PermitID)); err != nil || !won {
		t.Fatal("current one-send slot", err)
	}
	caller := NativeWorkerProfileTransitionCaller{Role: model.CapacityNativeWorkerProfileTransitionWriterClass, Binding: f.p.NativeWorkerLifecycleBinding.ProfileTransition.Writer}
	in := model.CapacityNativeWorkerMemberSelectors{BindingName: c.Actor.BindingName, PermitID: c.PermitID}
	if g, err := f.store.Redeem(ctx, in, caller); err == nil {
		_ = g.Close()
		t.Fatal("old incarnation redeemed another owner's capture")
	}
	g, err := current.Redeem(ctx, in, caller)
	if err != nil {
		t.Fatal("current exact capture redeem", err)
	}
	defer g.Close()
	read, err := f.store.Read(ctx, in, caller)
	if err != nil || read.Context != c || read.Redeemable || read.MutationPermitted {
		t.Fatal("incarnation check incorrectly blocked historical read or made it authority", err)
	}
}

func TestNativeProfileTransitionPostgresReceiveLocksHistoricalParentBeforeChild(t *testing.T) {
	f := nativeProfilePGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	c, err := f.store.issueCAS(ctx, id, "empty")
	if err != nil {
		t.Fatal(err)
	}
	caller := NativeWorkerProfileTransitionCaller{Role: model.CapacityNativeWorkerProfileTransitionWriterClass, Binding: f.p.NativeWorkerLifecycleBinding.ProfileTransition.Writer}
	var token string
	f.store.state.life.ports.Mutate = func(ctx context.Context, _ model.CapacityNativeWorkerMemberEndpoint, _ model.CapacityNativeWorkerProfileTransitionSelectors) error {
		g, e := f.store.Redeem(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: c.Actor.BindingName, PermitID: c.PermitID}, caller)
		if e != nil {
			return e
		}
		defer g.Close()
		var b bytes.Buffer
		if e = g.WritePrivateJSON(&b); e != nil {
			return e
		}
		var v struct {
			SettlementToken string `json:"settlement_token"`
		}
		if e = json.Unmarshal(b.Bytes(), &v); e != nil {
			return e
		}
		token = v.SettlementToken
		return nil
	}
	if err = f.store.callCAS(ctx, c); !errors.Is(err, ErrCapacityNativeReturnPending) || token == "" {
		t.Fatal(err)
	}
	blocker, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	var pid int
	if err = blocker.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err = blocker.ExecContext(ctx, "SELECT 1 FROM public.capacity_native_worker_profile_transitions WHERE id=$1 FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}
	child, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	original := model.CapacityNativeWorkerProfileTransitionReceive{Schema: model.CapacityNativeWorkerProfileTransitionReceiveSchema, PermitID: c.PermitID,
		BindingName: c.Actor.BindingName, SettlementToken: token, OriginalReturn: []byte{}, ErrorClass: "request_not_sent", CompletedAt: time.Now().UTC()}
	go func() { done <- f.store.Receive(child, original, caller) }()
	defer func() {
		stop()
		_ = blocker.Rollback()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("receive did not join")
		}
	}()
	blocked := false
	for !blocked && ctx.Err() == nil {
		if err = f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%capacity_native_worker_profile_transitions%FOR UPDATE%')`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if !blocked {
		t.Fatal("receive did not reach the historical parent lock")
	}
	probe, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = probe.ExecContext(ctx, "SELECT 1 FROM public.capacity_native_worker_profile_permits WHERE id=$1 FOR UPDATE NOWAIT", c.PermitID)
	_ = probe.Rollback()
	if err != nil {
		t.Fatal("receive held child while blocked behind parent: inverse lock order", err)
	}
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		done <- err
		if err != nil {
			t.Fatal("historical receive failed after parent release", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestNativeProfileTransitionPostgresIssueUsesFinalClockAfterContendedOwner(t *testing.T) {
	f := nativeProfilePGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	blocker, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.ExecContext(ctx, "SELECT 1 FROM public.capacity_native_worker_profile_owners WHERE policy_id=$1 FOR UPDATE", f.policy.ID); err != nil {
		t.Fatal(err)
	}
	child, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	joined := make(chan error, 1)
	go func() { _, err := f.store.issueCAS(child, id, "empty"); joined <- err }()
	defer func() {
		stop()
		_ = blocker.Rollback()
		select {
		case <-joined:
		case <-time.After(5 * time.Second):
			t.Error("blocked issue did not join")
		}
	}()
	var blockerPID int
	if err = blocker.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	waiting := false
	for !waiting && child.Err() == nil {
		if err = f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
 AND query LIKE '%capacity_native_worker_profile_owners%FOR UPDATE%')`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			select {
			case <-child.Done():
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if !waiting {
		t.Fatal("the issue did not reach the actual owner row-lock boundary")
	}
	<-child.Done()
	if err = blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-joined:
		// Put the result back for the mandatory bounded cleanup join.
		joined <- err
		if err == nil {
			t.Fatal("caller expired behind the owner lock but received authority")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var rights int
	if err = f.db.QueryRowContext(ctx, "SELECT count(*) FROM public.capacity_native_worker_profile_permits WHERE transition_id=$1", id).Scan(&rights); err != nil || rights != 0 {
		t.Fatal("contended expiry introduced a right", rights, err)
	}
}
