package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Real PostgreSQL, actual parent/command/Attempt FKs and production persistence
// helpers. The provider, fence verifier and semantic facts are explicitly
// synthetic CI vectors. These rows do not qualify Issue, a VM, a VAP, a guest,
// a Node or admission. Production still has no CurrentAuthority factory.
type nativeMemberCurrentPG struct {
	base      nativeMemberReceivingPG
	cut       nativeMemberCurrentCut
	record    nativeMemberRecord
	preflight nativeMemberPreflight
}

func nativeMemberCurrentPGFixture(t *testing.T, lifetime time.Duration) nativeMemberCurrentPG {
	t.Helper()
	f := nativeMemberReceivingPGFixture(t)
	rt := f.store.state.runtime.(*nativeMemberReceivingRuntime)
	// A new independent synthetic cut, without changing retained command,
	// Attempt, policy, quote or existing creator authorization.
	now := time.Now().UTC()
	for i := range rt.authority.Enforcement {
		rt.authority.Enforcement[i].ObservedAt = now
	}
	resolve := rt.current.state.resolve
	rt.current.state.resolve = func(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
		v, err := resolve(ctx, c, sha)
		if err == nil {
			v.state.ValidUntil = nativeMemberMin(v.state.ValidUntil, now.Add(lifetime))
		}
		return v, err
	}
	fc, fo, err := rt.AllocatorFence(t.Context(), f.a)
	if err != nil {
		t.Fatal("actual retained parent context prerequisite", err)
	}
	cut, err := f.store.state.currentCut(t.Context(), f.a, fc, fo)
	if err != nil {
		t.Fatal("explicit synthetic cut prerequisite", err)
	}
	return nativeMemberCurrentPG{base: f, cut: cut}
}

// Insert a distinct read_preflight seed, then use the actual immutable
// preparing -> no_effect/cancelled writes and encrypted audit. This is SQL-only
// semantic history, not a claim that admissionPreflight collected real facts.
func (f *nativeMemberCurrentPG) retain(t *testing.T, lanes ...string) {
	t.Helper()
	b, a, p := f.base, f.base.a, f.base.f.p
	st, pool := b.store.state, p.NativeWorkerPoolBinding
	db := b.f.db
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var now time.Time
	if err = tx.QueryRowContext(t.Context(), "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	name, err := capacity.NativeWorkerBootstrapNodeName(a)
	if err != nil {
		t.Fatal(err)
	}
	id := nativeMemberPlanIdentity{Schema: "native_worker_member_plan_v1", PlanID: uuid.New(), AttemptID: a.ID, PolicyID: a.PolicyID, PolicyChecksum: a.PolicyChecksum, Namespace: a.Namespace, Kind: "read_preflight", Mode: "never_admitted", SubjectUID: a.NodeUID, SourceCommit: a.SourceCommit, BirthSHA256: a.BirthSHA256, Generation: a.Generation, Fence: a.FencingToken, ParentKind: "read_preflight_v1", RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Epoch: pool.ExpectedPoolEpoch, ExecutorID: b.f.store.ExecutorID}
	plan := nativeMemberPlanRecord{Identity: id, State: "preparing", Revision: 1}
	binding := p.NativeWorkerLifecycleBinding.Members
	c := model.CapacityNativeWorkerMemberContext{Schema: model.CapacityNativeWorkerMemberContextSchema, PlanID: id.PlanID.String(), PermitID: uuid.NewString(), AttemptID: a.ID.String(), CoreSourceCommit: a.SourceCommit, Mode: "never_admitted", Action: "cordon", Actor: capacity.NativeWorkerMemberEndpoint(binding.Writer, capacity.NativeWorkerMemberCapability("cordon", "retirement")), Observer: capacity.NativeWorkerMemberEndpoint(binding.Reader, capacity.NativeWorkerMemberReadCapability("cordon")), PolicyID: a.PolicyID.String(), PolicyChecksum: a.PolicyChecksum, IntentGeneration: a.Generation, FencingToken: a.FencingToken, RealmNamespace: pool.RegistryRef.Namespace, RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch, Profile: a.Profile, BirthSHA256: a.BirthSHA256, Physical: *a.Physical, OverlayIPv4: a.OverlayIPv4, Node: &model.CapacityNativeWorkerMemberNode{Name: name, UID: a.NodeUID, ResourceVersion: "ci-synthetic-current-rv", ProviderID: a.Physical.ProviderID}, Registry: a.Registry, BootstrapPolicySHA256: binding.BootstrapPolicySHA256, NotAfter: f.cut.verified.state.ValidUntil}
	if err = capacity.NativeWorkerMemberContextValid(p, a, c, now, true); err != nil {
		t.Fatal("synthetic seed identity invalid", err)
	}
	record := nativeMemberRecord{Context: c, State: "preparing", Revision: 1}
	if err = nativeMemberPlanWriteTx(t.Context(), tx, b.f.policy, plan, true, now); err != nil {
		t.Fatal(err)
	}
	if err = nativeMemberWriteTx(t.Context(), tx, b.f.policy, record, true, now); err != nil {
		t.Fatal(err)
	}
	facts := capacity.NativeWorkerMemberFacts{Fence: f.cut.fence, ValidUntil: f.cut.verified.state.ValidUntil, Physical: &capacity.NativeWorkerMemberPhysicalFact{Physical: *a.Physical, ObservedAt: now}}
	facts.Observation.ObservedAt, facts.Observation.Inventory.ObservedAt, facts.Observation.Inventory.Phase.ObservedAt = now, now, now
	// The actual Phase decoder rejects null arrays. Empty arrays are SQL-only
	// framing; no completeness, API observation or canary is manufactured here.
	facts.Observation.Inventory.Phase.Registrations = []model.CapacityNativeWorkerRegistryEntry{}
	facts.Observation.Inventory.Phase.Candidates = []model.CapacityNativeWorkerPhaseCandidate{}
	facts.Bootstrap.ObservedAt = now
	rawFacts, err := json.Marshal(facts)
	if err != nil {
		t.Fatal("SQL-only facts marshal prerequisite", err)
	}
	var roundTripFacts capacity.NativeWorkerMemberFacts
	if err = json.Unmarshal(rawFacts, &roundTripFacts); err != nil {
		t.Fatal("SQL-only facts real decoder prerequisite", err)
	}
	if capacity.NativeWorkerMemberFactsSHA(roundTripFacts) != capacity.NativeWorkerMemberFactsSHA(facts) {
		t.Fatal("SQL-only fact identity changed during JSON round trip")
	}
	until := nativeMemberMin(c.NotAfter, capacity.NativeWorkerMemberFactsValidUntil(p, a, facts))
	if !until.After(now) {
		t.Fatal("SQL-only fact clocks already expired")
	}
	final, err := st.currentCutTx(t.Context(), tx, p, a, f.cut, until)
	if err != nil {
		t.Fatal("actual locked authority prerequisite", err)
	}
	for _, lane := range lanes {
		if err = st.sealCurrentCutTx(t.Context(), tx, a, c, f.cut, lane, final); err != nil {
			t.Fatal("retaining lane", lane, err)
		}
	}
	record.State, record.Revision, record.Facts = "no_effect", 2, &facts
	plan.State, plan.Revision, plan.SealedFacts = "cancelled", 2, &facts
	if err = nativeMemberWriteTx(t.Context(), tx, b.f.policy, record, false, final); err != nil {
		t.Fatal(err)
	}
	if err = nativeMemberPlanWriteTx(t.Context(), tx, b.f.policy, plan, false, final); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	f.record = record
	f.preflight = nativeMemberPreflight{SeedID: uuid.MustParse(c.PermitID), EvidenceSHA256: capacity.NativeWorkerMemberFactsSHA(facts), ObservedAt: now, ValidUntil: until, cut: f.cut}
}

func (f nativeMemberCurrentPG) tx(t *testing.T, fn func(*sql.Tx) error) error {
	t.Helper()
	tx, err := f.base.f.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	return fn(tx)
}

func TestNativeMemberCurrentAuthorityPostgresReloadsSameEncryptedCut(t *testing.T) {
	f := nativeMemberCurrentPGFixture(t, 25*time.Second)
	lanes := []string{"issue", "redeem", "phase_preflight", "reconcile", "recovery", "provider_redeem", "network_redeem", "retirement", "settlement"}
	f.retain(t, lanes...)
	st, rt := f.base.store.state, f.base.store.state.runtime.(*nativeMemberReceivingRuntime)
	var calls atomic.Int32
	rt.current.state.resolve = func(context.Context, model.CapacityNativeWorkerAllocatorFenceContext, string) (NativeWorkerMemberVerifiedFence, error) {
		calls.Add(1)
		return NativeWorkerMemberVerifiedFence{}, errNativeMember
	}
	// A real JSON round trip drops the private Go handle. Reload must use the
	// SAME append-only AEAD event by SeedID; it cannot ask for a "latest" cut.
	raw, err := json.Marshal(f.preflight)
	var wire map[string]json.RawMessage
	var restored nativeMemberPreflight
	if err != nil || json.Unmarshal(raw, &wire) != nil || len(wire) != 4 || json.Unmarshal(raw, &restored) != nil || restored.cut.store != nil || !restored.ValidUntil.Equal(f.preflight.ValidUntil) {
		t.Fatal("legacy four-field preflight did not survive restart")
	}
	if err = f.tx(t, func(tx *sql.Tx) error {
		return nativeMemberPreflightValidTx(t.Context(), tx, f.base.f.policy, f.base.f.p, f.base.a, &restored, f.base.store, time.Now().UTC())
	}); err != nil {
		t.Fatal("retained preflight failed without a resolver", err)
	}
	for _, lane := range lanes {
		if err = f.tx(t, func(tx *sql.Tx) error {
			got, e := st.loadRetainedCurrentCutTx(t.Context(), tx, f.base.a, f.record.Context, lane, time.Now().UTC())
			if e != nil {
				return e
			}
			if got.verified.state.ProjectionSHA256 != f.cut.verified.state.ProjectionSHA256 || got.verified.state.CustodyReference != f.cut.verified.state.CustodyReference || !got.verified.state.ValidUntil.Equal(f.cut.verified.state.ValidUntil) || got.verified.state.ContextSHA256 != f.cut.verified.state.ContextSHA256 {
				t.Fatal("retained cut changed", lane)
			}
			return nil
		}); err != nil {
			t.Fatal("lane reload", lane, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("database reload invoked CurrentAuthority/WAN", calls.Load())
	}
	rows, err := f.base.f.db.QueryContext(t.Context(), `SELECT kind,record FROM public.capacity_native_worker_member_events WHERE permit_id=$1 AND kind LIKE 'current_authority_%' ORDER BY kind`, restored.SeedID)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for rows.Next() {
		var kind string
		var r []byte
		if err = rows.Scan(&kind, &r); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		var seal struct {
			Schema string              `json:"schema"`
			Cipher *nativeMemberCipher `json:"cipher"`
		}
		if json.Unmarshal(r, &seal) != nil || seal.Schema != nativeMemberAuthoritySealSchema || seal.Cipher == nil || len(seal.Cipher.Nonce) == 0 || len(seal.Cipher.Ciphertext) == 0 || bytes.Contains(r, []byte(f.cut.verified.state.CustodyReference)) || bytes.Contains(r, []byte(f.cut.verified.state.ProjectionSHA256)) {
			rows.Close()
			t.Fatal("audit did not retain only encrypted payload", kind)
		}
		count++
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	if err = rows.Close(); err != nil || count != len(lanes) {
		t.Fatal("exact encrypted lane census", count, err)
	}
	for _, which := range []string{"missing", "foreign_context", "wrong_revision", "nil_factory", "expired"} {
		t.Run(which, func(t *testing.T) {
			c, lane, at := f.record.Context, "phase_preflight", time.Now().UTC()
			saved := rt.current
			defer func() { rt.current = saved }()
			switch which {
			case "missing":
				lane = "not-a-retained-lane"
			case "foreign_context":
				c.Node = &model.CapacityNativeWorkerMemberNode{}
				*c.Node = *f.record.Context.Node
				c.Node.UID = uuid.NewString()
			case "wrong_revision":
				st.authority.WorkloadContracts = []string{"another-approved-revision"}
				defer func() { st.authority.WorkloadContracts = nil }()
			case "nil_factory":
				rt.current = nil
			case "expired":
				at = f.cut.verified.state.ValidUntil
			}
			if e := f.tx(t, func(tx *sql.Tx) error {
				_, e := st.loadRetainedCurrentCutTx(t.Context(), tx, f.base.a, c, lane, at)
				return e
			}); e == nil {
				t.Fatal("unqualified retained authority accepted", which)
			}
		})
	}
	// Audit is immutable, including ciphertext. A failed SQL attempt rolls
	// back and leaves the genuine sealed cut available.
	if e := f.tx(t, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(t.Context(), `UPDATE public.capacity_native_worker_member_events SET record='{}'::jsonb WHERE permit_id=$1 AND kind='current_authority_phase_preflight'`, restored.SeedID)
		return e
	}); e == nil {
		t.Fatal("append-only authority original was editable")
	}
	f.base.store.Seal()
	if err = f.base.store.ReceivingOriginalsJoined(t.Context()); err != nil {
		t.Fatal("encrypted audit was mistaken for an exposed SDK original", err)
	}
	if calls.Load() != 0 {
		t.Fatal("negative reload invoked resolver")
	}
}

// These are final-clock and min-ALL helpers consumed by abort, network and
// recovery. This SQL-only vector does not execute their mutation orchestration.
func TestNativeMemberCurrentAuthorityPostgresCapsOriginalLifetimes(t *testing.T) {
	f := nativeMemberCurrentPGFixture(t, 20*time.Second)
	f.retain(t, "phase_preflight")
	end := f.cut.verified.state.ValidUntil
	baseline := nativeMemberCurrentFacts{facts: *f.record.Facts, cut: f.cut}
	if !nativeMemberCurrentFactsEnd(f.base.f.p, f.base.a, baseline).Equal(end) {
		t.Fatal("current cut was not the min-ALL upper bound")
	}
	age := time.Duration(f.base.f.p.NativeWorkerLifecycleBinding.Members.MaxReadAgeSeconds) * time.Second
	old := end.Add(-time.Nanosecond).Add(-age)
	cases := map[string]func(*capacity.NativeWorkerMemberFacts){
		"outer":                    func(f *capacity.NativeWorkerMemberFacts) { f.Observation.ObservedAt = old },
		"inventory":                func(f *capacity.NativeWorkerMemberFacts) { f.Observation.Inventory.ObservedAt = old },
		"phase":                    func(f *capacity.NativeWorkerMemberFacts) { f.Observation.Inventory.Phase.ObservedAt = old },
		"guest":                    func(f *capacity.NativeWorkerMemberFacts) { f.Bootstrap.ObservedAt = old },
		"physical":                 func(f *capacity.NativeWorkerMemberFacts) { f.Physical.ObservedAt = old },
		"fence":                    func(f *capacity.NativeWorkerMemberFacts) { f.Fence.ObservedAt = old },
		"one_enforcement_original": func(f *capacity.NativeWorkerMemberFacts) { f.Fence.Enforcement[0].ObservedAt = old },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			owned, err := nativeMemberOwnedFacts(baseline.facts)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&owned)
			got := nativeMemberCurrentFactsEnd(f.base.f.p, f.base.a, nativeMemberCurrentFacts{facts: owned, cut: f.cut})
			// Fresh other reads and the new cut cannot renew one older
			// original. Existing immutable permit coverage compares this
			// exact result against original expires_at, without truncation.
			if !got.Equal(end.Add(-time.Nanosecond)) || !got.Before(end) {
				t.Fatal("an original cap was renewed or rounded", name)
			}
		})
	}
	if err := f.tx(t, func(tx *sql.Tx) error {
		_, e := f.base.store.state.currentCutTx(t.Context(), tx, f.base.f.p, f.base.a, f.cut, end)
		return e
	}); err != nil {
		t.Fatal("equal future original cap refused", err)
	}
	bad := f.cut
	bad.verified = nativeMemberCloneVerifiedFence(f.cut.verified)
	bad.context.PolicyChecksum = strings.Repeat("0", 64)
	bad.verified.state.Context = bad.context
	bad.verified.state.ContextSHA256 = nativeMemberDigest(bad.context)
	if err := f.tx(t, func(tx *sql.Tx) error {
		_, e := f.base.store.state.currentCutTx(t.Context(), tx, f.base.f.p, f.base.a, bad, end)
		return e
	}); err == nil {
		t.Fatal("coherent foreign policy accepted")
	}
	for _, cap := range []time.Time{{}, time.Now().UTC().Add(-time.Nanosecond)} {
		if err := f.tx(t, func(tx *sql.Tx) error {
			_, e := f.base.store.state.currentCutTx(t.Context(), tx, f.base.f.p, f.base.a, f.cut, cap)
			return e
		}); err == nil {
			t.Fatal("zero/expired immutable original cap accepted")
		}
	}
}

func (f nativeMemberCurrentPG) phase(t *testing.T) (CapacityNativeWorkerPhaseStore, model.CapacityNativeWorkerPhaseCaller, uuid.UUID) {
	t.Helper()
	p, a := f.base.f.p, f.base.a
	runtime := &phasePermitRuntime{p: p, nodes: map[uuid.UUID]string{}}
	prepared, err := runtime.PreparePhase(t.Context(), a, "admit_registry")
	if err != nil {
		t.Fatal(err)
	}
	c := prepared.Context
	c.Node.Name, err = capacity.NativeWorkerBootstrapNodeName(a)
	if err != nil {
		t.Fatal(err)
	}
	w := *p.NativeWorkerLifecycleBinding.RegistryWriter
	c.Schema, c.PermitID, c.AttemptID, c.PolicyID = model.CapacityNativeWorkerPhasePermitSchema, uuid.New(), a.ID, a.PolicyID
	c.BindingName, c.WriterScopeSHA256, c.Operation, c.Action = w.BindingName, w.ScopeSHA256, w.Capability, "admit_registry"
	c.IntentGeneration, c.FencingToken, c.PoolUID, c.Owner, c.Epoch = a.Generation, a.FencingToken, a.PoolUID, p.Owner, a.PoolEpoch
	c.PhaseState, c.ExpiresAt = "issued", nativeMemberMin(a.QualificationValidUntil, f.cut.context.NotAfter, f.preflight.ValidUntil)
	if !phaseAttemptMatches(p, a, c, time.Now().UTC()) {
		t.Fatal("SQL-only admission identity prerequisite invalid")
	}
	raw, err := json.Marshal(f.preflight)
	var restored nativeMemberPreflight
	if err != nil || json.Unmarshal(raw, &restored) != nil || restored.cut.store != nil {
		t.Fatal("private pointer survived JSON", err)
	}
	r := nativeWorkerPhaseRecord{Context: c, Writer: w, MaxReadAgeSeconds: p.NativeWorkerLifecycleBinding.MaxReadAgeSeconds, PolicyChecksum: f.base.f.policy.Checksum, ExecutorID: f.base.f.store.ExecutorID, WorkflowID: f.base.f.store.WorkflowID, Revision: 1, MemberPreflight: &restored}
	tx, err := f.base.f.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = nativePhaseInsertTx(t.Context(), tx, r, a.Namespace, time.Now().UTC()); err != nil {
		t.Fatal("SQL-only issued phase fixture", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s := CapacityNativeWorkerPhaseStore{Workers: f.base.store.state.workers, Runtime: runtime, Enabled: true, Members: f.base.store}
	caller := model.CapacityNativeWorkerPhaseCaller{Adapter: w.Adapter, PrincipalID: w.PrincipalID, BindingName: w.BindingName, SourceCommit: w.SourceCommit}
	return s, caller, c.PermitID
}

func TestNativeMemberCurrentAuthorityPostgresPhaseRedeemWaitUsesFinalDBClock(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		name := "fresh_actual_redeem"
		if blocked {
			name = "manifest_wait_crosses_same_cut_expiry"
		}
		t.Run(name, func(t *testing.T) {
			f := nativeMemberCurrentPGFixture(t, 25*time.Second)
			if blocked {
				// This expiry is explicit in the synthetic factory's returned
				// handle BEFORE it is retained; no stored cap is renewed.
				f.cut.verified.state.ValidUntil = time.Now().UTC().Add(3 * time.Second)
			}
			f.retain(t, "phase_preflight")
			s, caller, id := f.phase(t)
			rt := f.base.store.state.runtime.(*nativeMemberReceivingRuntime)
			var resolves atomic.Int32
			rt.current.state.resolve = func(context.Context, model.CapacityNativeWorkerAllocatorFenceContext, string) (NativeWorkerMemberVerifiedFence, error) {
				resolves.Add(1)
				return NativeWorkerMemberVerifiedFence{}, errNativeMember
			}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			if !blocked {
				out, err := s.Redeem(ctx, f.base.f.policy, id, caller)
				if err != nil || !out.MutationPermitted || out.SettlementToken == "" {
					t.Fatal("direct fresh Redeem did not prove prerequisites", err)
				}
				if resolves.Load() != 0 {
					t.Fatal("phase reload called resolver")
				}
				return
			}
			lock, err := f.base.f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Rollback()
			var lockerPID int
			var key string
			if err = lock.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&lockerPID); err != nil {
				t.Fatal(err)
			}
			if err = lock.QueryRowContext(ctx, `SELECT id::text FROM public.manifests WHERE id=$1 FOR UPDATE`, f.base.f.p.NativeWorkerLifecycleBinding.RegistryWriter.Adapter.IntegrationTypeID).Scan(&key); err != nil {
				t.Fatal(err)
			}
			type result struct {
				out model.CapacityNativeWorkerPhasePermit
				err error
			}
			done := make(chan result, 1)
			go func() { o, e := s.Redeem(ctx, f.base.f.policy, id, caller); done <- result{o, e} }()
			joined := false
			defer func() {
				_ = lock.Rollback()
				cancel()
				if !joined {
					select {
					case <-done:
					case <-time.After(time.Second):
						t.Error("canceled phase waiter did not join")
					}
				}
			}()
			// Observe the actual PostgreSQL waiter behind this exact writer.
			// Elapsed time alone must not be mistaken for exercising the lock.
			observed := false
			for !observed {
				if err = f.base.f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%kind=''integration_type'' FOR SHARE%')`, lockerPID).Scan(&observed); err != nil {
					t.Fatal(err)
				}
				select {
				case r := <-done:
					joined = true
					t.Fatal("Redeem never reached blocked integration lock", r.err)
				default:
				}
				if !observed {
					select {
					case <-ctx.Done():
						t.Fatal("integration lock waiter not observed")
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
			// Use the database clock for expiry, not a long fixed wall sleep.
			for {
				var now time.Time
				if err = f.base.f.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
					t.Fatal(err)
				}
				if !now.Before(f.preflight.ValidUntil) {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("expiry wait context ended")
				case <-time.After(5 * time.Millisecond):
				}
			}
			if err = lock.Rollback(); err != nil {
				t.Fatal(err)
			}
			var r result
			select {
			case r = <-done:
				joined = true
			case <-ctx.Done():
				t.Fatal("Redeem did not join after releasing manifest writer")
			}
			if r.err == nil || r.out.MutationPermitted || r.out.Redeemable || r.out.SettlementToken != "" {
				t.Fatal("expired retained cut escaped direct Redeem", r.err)
			}
			stored := nativePhaseStored(t, f.base.f, id)
			if stored.Context.PhaseState != "issued" || stored.Revision != 1 || stored.SettlementTokenSHA256 != "" {
				t.Fatal("refused redemption persisted a mutation token")
			}
			var events int
			if err = f.base.f.db.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_phase_permit_events WHERE permit_id=$1`, id).Scan(&events); err != nil || events != 1 {
				t.Fatal("refusal changed phase event history", events, err)
			}
			if resolves.Load() != 0 {
				t.Fatal("waiting phase requested a newer cut")
			}
		})
	}
}
