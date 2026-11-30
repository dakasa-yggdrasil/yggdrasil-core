package repository

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Actual PostgreSQL/control/custody integration with explicit synthetic SDK
// observations. A successful chain does not qualify live infrastructure.
func TestNativeProfileTransitionPostgresEmptyCASAndGrowCompleteOneOriginalPrepare(t *testing.T) {
	f := nativeProfilePGFixture(t)
	f.attachEmptyMember(t)
	f.installCAS(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id := f.begin(t, ctx)
	var before []byte
	if err := f.db.QueryRowContext(ctx, "SELECT identity::text FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	children := 0
	result, err := f.store.RunProfileTransition(ctx, f.owner, func(ctx context.Context, session *NativeWorkerExecutionSession, a model.CapacityNativeWorkerAttempt) error {
		children++
		return f.admitReplacement(ctx, session, a)
	})
	if err != nil || result.Phase != "promoted" || children != 1 || f.sends != 1 || f.pool.CurrentProfile != f.p.Profiles[1].Name {
		t.Fatal("actual empty CAS/grow chain", result.Phase, children, f.sends, err)
	}
	var after []byte
	var state string
	if err = f.db.QueryRowContext(ctx, "SELECT identity::text,state FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&after, &state); err != nil || string(before) != string(after) || state != "observed" {
		t.Fatal("completion replaced the immutable original prepare", err)
	}
	if result.Decision.Units != 1 || len(f.pool.Nodes) != 1 || f.pool.Nodes[0].Profile != f.p.Profiles[1].Name {
		t.Fatal("physical allocation/target identity drifted")
	}
	if err = f.store.Close(); err != nil {
		t.Fatal("settled empty chain failed full-family custody join", err)
	}
}

type nativeProfileLostMemberRuntime struct {
	*nativeAdmittedPGRuntime
	stop context.CancelFunc
}

func (r *nativeProfileLostMemberRuntime) Send(ctx context.Context, c model.CapacityNativeWorkerMemberContext) error {
	caller := NativeWorkerMemberCaller{Role: NativeMemberWriterRole, Binding: r.spec.NativeWorkerLifecycleBinding.Members.Writer}
	g, err := r.store.Redeem(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: caller.Binding.Name, PermitID: c.PermitID}, caller)
	if err != nil {
		return err
	}
	issued, err := g.PublicContext()
	if err != nil || issued.PermitID != c.PermitID || issued.Action != c.Action {
		return errNativeMember
	}
	if c.Action != "cordon" {
		return errNativeMember
	}
	r.memberCalls.Add(1)
	r.mu.Lock()
	r.cordoned = true
	r.mu.Unlock()
	// The fixture's actual Member grant was redeemed and the remote effect
	// may exist, but its sender original is deliberately lost. Cancellation
	// does not turn this into request_not_sent or a retryable expired right.
	r.stop()
	return context.Canceled
}

func TestNativeProfileTransitionPostgresMemberUnknownBlocksOtherOwnerAndRetainsShutdown(t *testing.T) {
	f, old := nativeProfileOverlapPGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	initial, err := old.runtime.assessment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.pool = *initial.NativeWorkerPool
	id := f.begin(t, ctx)
	driver, stop := context.WithCancel(ctx)
	defer stop()
	m := f.store.state.life.workers.Members
	m.state.runtime = &nativeProfileLostMemberRuntime{nativeAdmittedPGRuntime: old.runtime, stop: stop}
	_, err = f.store.RunProfileTransition(driver, f.owner, func(ctx context.Context, s *NativeWorkerExecutionSession, a model.CapacityNativeWorkerAttempt) error {
		return f.admitReplacement(ctx, s, a)
	})
	if err == nil || old.runtime.memberCalls.Load() != 1 || old.runtime.providerCalls.Load() != 0 || f.sends != 0 {
		t.Fatal("missing Member original did not stop before provider/final CAS", err)
	}
	var pending int
	if err = f.db.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_member_permits m
 JOIN public.capacity_native_worker_profile_children c ON c.member_plan_id=m.plan_id
 WHERE c.transition_id=$1 AND m.action='cordon' AND m.state IN('redeemed','unknown') AND NOT(m.record?'original')`, id).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("actual redeemed Member custody was not retained", pending, err)
	}
	if _, err = f.db.ExecContext(ctx, "UPDATE public.capacity_native_worker_profile_owners SET expires_at=clock_timestamp()-interval '1 second',revision=revision+1 WHERE policy_id=$1", f.policy.ID); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewCapacityNativeWorkerProfileTransitionStore(NativeWorkerProfileTransitionStoreConfig{DB: f.db, Policy: f.policy, Workers: f.store.state.life.workers,
		Ports: f.store.state.life.ports, Key: bytes.Repeat([]byte{67}, 32), ScopeSHA: strings.Repeat("d", 64), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	if err = restarted.resume(ctx, f.owner, id); err == nil {
		t.Fatal("Member uncertainty was freed by owner expiry/restart")
	}
	if err = restarted.Close(); err == nil || len(restarted.state.life.key) != 32 {
		t.Fatal("standalone Profile Close erased the Member receiving dependency", err)
	}
	if old.runtime.providerCalls.Load() != 0 || f.sends != 0 {
		t.Fatal("blocked takeover sent another physical/CAS effect")
	}
}

func TestNativeProfileTransitionPostgresOverlapRetiresAdmittedOldCohortBeforeFinalCAS(t *testing.T) {
	f, old := nativeProfileOverlapPGFixture(t)
	// This success case executes every retirement step and the final CAS
	// under race instrumentation. Its caller remains bounded below the
	// fixture's 90-second dispatch lease. Short caller and expired lease
	// behavior are exercised by separate cases with their own deadlines.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	initial, err := old.runtime.assessment(ctx)
	if err != nil || initial.NativeWorkerPool == nil || len(initial.NativeWorkerPool.Nodes) != 1 {
		t.Fatal("retained old admitted capacity prerequisite", err)
	}
	f.pool = *initial.NativeWorkerPool
	f.value = .5
	id := f.begin(t, ctx)
	var identity nativeProfileTransitionIdentity
	var raw []byte
	var controllerGeneration, controllerFence int64
	if err = f.db.QueryRowContext(ctx, `SELECT identity,
 (record#>>'{controller_claim,controller_generation}')::bigint,
 (record#>>'{controller_claim,controller_fencing_token}')::bigint
 FROM public.capacity_native_worker_profile_transitions WHERE id=$1`, id).
		Scan(&raw, &controllerGeneration, &controllerFence); err != nil || json.Unmarshal(raw, &identity) != nil || len(identity.OriginalCohort) != 1 {
		t.Fatal("original admitted cohort was not sealed", err)
	}
	// The incumbent was produced by a prior planner generation and claim.
	// This is the first profile controller claim, with its own counters.
	if controllerGeneration != 1 || controllerFence != 1 ||
		identity.OriginalPrepare.IntentGeneration <= controllerGeneration ||
		identity.OriginalPrepare.IntentFencingToken <= controllerFence {
		t.Fatal("fixture did not exercise independent planner and profile controller counters")
	}
	original := identity
	children := 0
	result, err := f.store.RunProfileTransition(ctx, f.owner, func(ctx context.Context, session *NativeWorkerExecutionSession, a model.CapacityNativeWorkerAttempt) error {
		children++
		if old.runtime.providerCalls.Load() != 0 || old.runtime.memberCalls.Load() != 0 || f.sends != 0 {
			return errNativeMember
		}
		return f.admitReplacement(ctx, session, a)
	})
	if err != nil || result.Phase != "promoted" || children != identity.ReplacementUnits || old.runtime.providerCalls.Load() != 1 || old.runtime.memberCalls.Load() != 4 || f.sends != 1 {
		inspect, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		var parentState, incumbentState string
		readErr := f.db.QueryRowContext(inspect, `SELECT p.state,a.state FROM public.capacity_native_worker_profile_transitions p
 CROSS JOIN public.capacity_native_worker_attempts a WHERE p.id=$1 AND a.id=$2`, id, old.base.a.ID).Scan(&parentState, &incumbentState)
		var planState, networkState string
		var networkClaimed bool
		planErr := f.db.QueryRowContext(inspect, `SELECT m.state, COALESCE(n.state, ''),
 (m.record->>'network_dispatch_started_at') IS NOT NULL
 FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_member_plans m ON m.id=c.member_plan_id AND m.attempt_id=c.attempt_id
 LEFT JOIN public.capacity_native_worker_network_permits n ON n.attempt_id=c.attempt_id AND n.action='remove'
 WHERE c.transition_id=$1 AND c.kind='retirement' AND c.attempt_id=$2
 ORDER BY n.revision DESC LIMIT 1`, id, old.base.a.ID).Scan(&planState, &networkState, &networkClaimed)
		t.Fatalf("overlap chain: phase=%q parent=%q incumbent=%q replacements=%d provider=%d member=%d final_cas=%d: %v (state read: %v); member_states=%s; plan=%q network=%q network_claimed=%t network_calls=%d network_boundary=%s (plan read: %v)",
			result.Phase, parentState, incumbentState, children, old.runtime.providerCalls.Load(), old.runtime.memberCalls.Load(), f.sends, err, readErr,
			old.diagnostic(t), planState, networkState, networkClaimed, old.runtime.network.calls.Load(), old.runtime.network.removeBoundary(), planErr)
	}
	var oldState, planState string
	if err = f.db.QueryRowContext(ctx, `SELECT a.state,m.state FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id JOIN public.capacity_native_worker_member_plans m ON m.id=c.member_plan_id
 WHERE c.transition_id=$1 AND c.kind='retirement' AND a.id=$2`, id, old.base.a.ID).Scan(&oldState, &planState); err != nil || oldState != "absent" || planState != "settled" {
		t.Fatal("final CAS preceded admitted retirement settlement", err)
	}
	if err = f.db.QueryRowContext(ctx, "SELECT identity FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&raw); err != nil || json.Unmarshal(raw, &identity) != nil || nativeMemberDigest(identity) != nativeMemberDigest(original) {
		t.Fatal("overlap changed original cohort/decision/prepare", err)
	}
	if f.pool.CurrentProfile != identity.ToProfile || len(f.pool.Nodes) != identity.ReplacementUnits || len(f.pool.AbsentRegistrations) != 0 {
		t.Fatal("old registry identity disappeared before complete typed read")
	}
	if err = f.store.Close(); err != nil {
		t.Fatal("observed overlap did not join all family originals", err)
	}
}
