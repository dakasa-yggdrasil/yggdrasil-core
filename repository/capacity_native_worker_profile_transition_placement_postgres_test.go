package repository

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Only the independent target read is controlled here. The public Member Seed
// and actual mapped Attempt/admission rows remain the production paths.
type nativeProfilePlacementTargetRuntime struct {
	NativeWorkerMemberRuntime
	p model.CapacityPolicySpec
}

func (r nativeProfilePlacementTargetRuntime) Target(_ context.Context, a model.CapacityNativeWorkerAttempt) (model.CapacityNativeWorkerPhaseReadObservation, error) {
	o := phaseAuthorityTestHeader(r.p)
	o.ObservedAt = time.Now().UTC()
	o.CandidateSelected, o.RequestedProviderID, o.RequestedCreationProofSHA256 = true, a.Physical.ProviderID, a.BirthSHA256
	o.Registry.CurrentProfile = a.Profile
	var registration string
	for _, p := range r.p.NativeWorkerPoolBinding.Profiles {
		if p.Profile == a.Profile {
			registration = p.RegistrationBindingSHA
		}
	}
	o.Registrations = []model.CapacityNativeWorkerRegistryEntry{nativeAdmittedPGRegistration(a, registration)}
	name, err := capacity.NativeWorkerBootstrapNodeName(a)
	if err != nil {
		return o, err
	}
	o.Candidates = []model.CapacityNativeWorkerPhaseCandidate{{NodeName: name, NodeUID: a.NodeUID,
		NodeResourceVersion: "node-1", ProviderID: a.Physical.ProviderID, PoolUIDLabel: a.PoolUID,
		CreationProofSHA256Label: a.BirthSHA256, ProfileLabel: a.Profile, PhysicalSpecSHA256Label: a.PhysicalSpecSHA256,
		PolicyIDLabel: a.PolicyID.String(), Ready: true, Registrations: append([]model.CapacityNativeWorkerRegistryEntry{}, o.Registrations...)}}
	return o, nil
}

func TestNativeProfileTransitionPostgresReplacementPlacementKeepsClaimAndOriginalSeedCaps(t *testing.T) {
	f := nativeProfilePGFixture(t)
	f.attachEmptyMember(t)
	f.installCAS(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	claimCtx, claimCancel := context.WithTimeout(ctx, 4*time.Second)
	defer claimCancel()
	id := f.begin(t, claimCtx)
	stop := errors.New("CI stop after actual replacement admission")
	var replacement uuid.UUID
	_, err := f.store.RunProfileTransition(claimCtx, f.owner, func(ctx context.Context, s *NativeWorkerExecutionSession, a model.CapacityNativeWorkerAttempt) error {
		if err := f.admitReplacement(ctx, s, a); err != nil {
			return err
		}
		replacement = a.ID
		return stop
	})
	if !errors.Is(err, stop) || replacement == uuid.Nil {
		t.Fatal("actual mapped admitted replacement prerequisite", err)
	}
	m := f.store.state.life.workers.Members
	m.state.runtime = nativeProfilePlacementTargetRuntime{NativeWorkerMemberRuntime: m.state.runtime, p: f.p}
	pod := model.CapacityNativeWorkerMemberPod{Namespace: "infra", Name: "nw-placement-cap", UID: uuid.NewString(), ResourceVersion: "pod-cap-1"}
	seed, err := m.Seed(ctx, replacement, "placement", &pod)
	if err != nil {
		t.Fatal("ordinary public placement under active transition", err)
	}
	var raw []byte
	if err = f.db.QueryRowContext(ctx, "SELECT record FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var parent nativeProfileTransitionRecord
	if err = nativeMemberDecode(raw, &parent); err != nil || seed.NotAfter.After(parent.ControllerClaim.LeaseExpiresAt) ||
		seed.NotAfter.Location() != time.UTC || !seed.NotAfter.After(time.Now().UTC()) || seed.Action != "bind_pod" {
		t.Fatal("placement exceeded captured current claim", err)
	}
	if deadline, _ := claimCtx.Deadline(); seed.NotAfter.After(deadline) {
		t.Fatal("short actual controller call was widened by 20s placement caller")
	}
	before := mustNativeProfileRecordJSON(t, seed)
	if err = f.store.resume(ctx, f.owner, id); err != nil {
		t.Fatal("same-holder availability renewal", err)
	}
	again, err := m.Seed(ctx, replacement, "placement", &pod)
	if err != nil || string(before) != string(mustNativeProfileRecordJSON(t, again)) {
		t.Fatal("renewal replaced or widened the old preparing seed", err)
	}
	var stored nativeMemberRecord
	if err = f.db.QueryRowContext(ctx, "SELECT record FROM public.capacity_native_worker_member_permits WHERE id=$1", seed.PermitID).Scan(&raw); err != nil || nativeMemberDecode(raw, &stored) != nil || stored.Context.NotAfter != seed.NotAfter {
		t.Fatal("immutable original preparing context changed", err)
	}
}

func TestNativeProfileTransitionPostgresIncumbentPlacementKeepsOrdinaryDeadline(t *testing.T) {
	f, old := nativeProfileOverlapPGFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	initial, err := old.runtime.assessment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.pool = *initial.NativeWorkerPool
	claimCtx, claimCancel := context.WithTimeout(ctx, 8*time.Second)
	defer claimCancel()
	id := f.begin(t, claimCtx)
	var raw []byte
	if err = f.db.QueryRowContext(ctx, "SELECT record FROM public.capacity_native_worker_profile_transitions WHERE id=$1", id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var parent nativeProfileTransitionRecord
	if err = nativeMemberDecode(raw, &parent); err != nil || parent.State != "preparing" || len(parent.Identity.OriginalCohort) != 1 {
		t.Fatal("actual incumbent cohort before replacement creation", err)
	}
	m := f.store.state.life.workers.Members
	m.state.runtime = nativeProfilePlacementTargetRuntime{NativeWorkerMemberRuntime: m.state.runtime, p: f.p}
	idOld := uuid.MustParse(parent.Identity.OriginalCohort[0].AttemptID)
	pod := model.CapacityNativeWorkerMemberPod{Namespace: "infra", Name: "nw-incumbent-placement", UID: uuid.NewString(), ResourceVersion: "pod-incumbent-1"}
	seed, err := m.Seed(ctx, idOld, "placement", &pod)
	deadline, _ := ctx.Deadline()
	if err != nil || seed.Action != "bind_pod" || !seed.NotAfter.Equal(deadline) ||
		!seed.NotAfter.After(parent.ControllerClaim.LeaseExpiresAt) {
		t.Fatal("serving incumbent lost its independent placement or ordinary deadline", err)
	}
	if err = m.state.workers.tx(ctx, f.policy, func(tx *sql.Tx, _ model.CapacityPolicySpec, _ time.Time) error {
		a, _, err := nativeAttemptLoadTx(ctx, tx, f.policy, idOld)
		if err != nil {
			return err
		}
		foreign := a
		foreign.ID = uuid.New()
		if _, err = m.state.profilePlacementCapTx(ctx, tx, foreign, seed.AdmissionReceiptSHA256, deadline); !errors.Is(err, errNativeMember) {
			t.Fatalf("unmapped old-profile Attempt did not fail closed: %v", err)
		}
		if _, err = m.state.profilePlacementCapTx(ctx, tx, a, strings.Repeat("9", 64), deadline); !errors.Is(err, errNativeMember) {
			t.Fatalf("incumbent without its retained admission receipt did not fail closed: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Exercise the new SQL gate using the real Attempt and stock-scheduler
	// Seed. The issued/redeemed rows are explicitly SQL-only fixtures; this
	// does not qualify the allocator-fence RPCs or an actual Pod Bind.
	issued := seed
	issued.PermitID = uuid.NewString()
	issued.PlacementFenceSHA256 = strings.Repeat("6", 64)
	seedID := uuid.MustParse(seed.PermitID)
	writeIssued := func(c model.CapacityNativeWorkerMemberContext) error {
		return m.state.workers.tx(ctx, f.policy, func(tx *sql.Tx, _ model.CapacityPolicySpec, now time.Time) error {
			return nativeMemberWriteTx(ctx, tx, f.policy, nativeMemberRecord{Context: c, State: "issued", Revision: 1, SeedID: seedID}, true, now)
		})
	}
	const incumbentGuard = "incumbent placement requires its exact serving cohort and ordinary plan"
	unrelated := issued
	node := *unrelated.Node
	node.UID = uuid.NewString()
	unrelated.Node = &node
	if got := nativeMemberDDLCode(t, writeIssued(unrelated), "P0001"); got.Message != incumbentGuard {
		t.Fatalf("unrelated Node reached a different SQL gate: %v", got)
	}
	if err = writeIssued(issued); err != nil {
		t.Fatal("real SQL issued incumbent exceeded only the Profile clock", err)
	}
	permitID := uuid.MustParse(issued.PermitID)
	if err = m.state.workers.tx(ctx, f.policy, func(tx *sql.Tx, _ model.CapacityPolicySpec, now time.Time) error {
		plan, err := nativeMemberPlanLoadTx(ctx, tx, f.policy, uuid.MustParse(seed.PlanID))
		if err != nil {
			return err
		}
		plan.State, plan.Revision = "active", plan.Revision+1
		if err = nativeMemberPlanWriteTx(ctx, tx, f.policy, plan, false, now); err != nil {
			return err
		}
		return nativeMemberDDLUpdate(ctx, tx, permitID, "issued", map[string]any{"dispatch_started_at": now})
	}); err != nil {
		t.Fatal("SQL dispatch framing prerequisite", err)
	}
	if err = nativeMemberDDLUpdate(ctx, f.db, permitID, "redeemed", map[string]any{
		"settlement_token_sha256": strings.Repeat("7", 64), "redeemed_at": time.Now().UTC(),
	}); err != nil {
		t.Fatal("real SQL incumbent redeem lost the ordinary placement deadline", err)
	}
	if err = m.state.workers.tx(ctx, f.policy, func(tx *sql.Tx, _ model.CapacityPolicySpec, now time.Time) error {
		a, _, err := nativeAttemptLoadTx(ctx, tx, f.policy, idOld)
		if err != nil {
			return err
		}
		// Model the retained draining state that begins retirement. No effect
		// or staged retirement authority is fabricated by this fixture.
		a.State, a.Revision, a.UpdatedAt = "draining", a.Revision+1, now
		return nativeAttemptWriteTx(ctx, tx, a, nil, false, nil)
	}); err != nil {
		t.Fatal("retained draining-state prerequisite", err)
	}
	issued.PermitID = uuid.NewString()
	if got := nativeMemberDDLCode(t, writeIssued(issued), "P0001"); got.Message != incumbentGuard {
		t.Fatalf("draining incumbent reached a different SQL gate: %v", got)
	}

}
