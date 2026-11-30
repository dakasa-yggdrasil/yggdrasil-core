package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// This wrapper reports the actual compiled CI Source, never an injected source
// string. The underlying provider port remains explicitly synthetic.
type nativeProfileBirthSource struct{ NativeWorkerRuntime }

func (nativeProfileBirthSource) SourceCommit() string { return capacity.CurrentGuestCoreSource() }
func (r nativeProfileBirthSource) ObservePhaseAuthority(ctx context.Context, p model.Manifest) (*model.CapacityNativeWorkerPhaseReadObservation, error) {
	return r.NativeWorkerRuntime.(NativeWorkerPhaseAuthorityRuntime).ObservePhaseAuthority(ctx, p)
}

func (f *nativeProfilePG) attachEmptyMember(t *testing.T) {
	t.Helper()
	// The empty-pool path redeems a creation permit through the real Member
	// allocator fence. Only the external fence observation is synthetic.
	now := time.Now().UTC()
	authority := capacity.NativeWorkerMemberAuthority{SystemSourceCommit: f.p.NativeWorkerLifecycleBinding.Profiles[0].BootstrapSourceCommit,
		FenceObjects:      []model.CapacityNativeWorkerFenceObject{{APIVersion: "v1", Kind: "Namespace", Name: "infra", UID: f.p.NativeWorkerPoolBinding.RealmUID, ResourceVersion: "1", PublicContentSHA256: strings.Repeat("e", 64)}},
		LegacyControllers: []model.CapacityNativeWorkerLegacyController{}}
	for _, operation := range []string{"bind", "node_assignment", "pod_delete", "eviction"} {
		authority.Enforcement = append(authority.Enforcement, model.CapacityNativeWorkerFenceEnforcement{APIServerID: "ci-synthetic", PolicyUID: uuid.NewString(),
			Operation: operation, ObservedAt: now, HTTPStatus: 403, Reason: "synthetic allocator fence prerequisite"})
	}
	r := &nativeMemberReceivingRuntime{db: f.db, policy: f.policy, spec: f.p, authority: authority}
	r.current = nativeMemberSyntheticCurrentPort(f.policy, f.p, authority, func() nativeMemberFenceProjection { return r.projection })
	m, err := NewCapacityNativeWorkerMemberStore(NativeWorkerMemberStoreConfig{Workers: f.store.state.life.workers, Policy: f.policy,
		Runtime: r, Authority: authority, Key: bytes.Repeat([]byte{71}, 32), Enabled: true, ScopeSHA256: strings.Repeat("f", 64), ProfileTransitions: f.store})
	if err != nil {
		t.Fatal("empty profile/member public composition", err)
	}
	t.Cleanup(func() { m.Seal(); _ = m.Close(); _ = r.current.Close() })
}

func nativeProfileOverlapPGFixture(t *testing.T) (*nativeProfilePG, nativeAdmittedPG) {
	t.Helper()
	var policy model.CapacityPolicySpec
	f := nativeAdmittedPGFixture(t, nativeAdmittedPGOptions{profileTransition: true,
		configureFixture: func(t *testing.T, base *marketRepositoryFixture) {
			policy, _, _ = nativeProfileCatalogPolicy(t, base.db, nativeProfilePolicyFixture(t), false)
			base.p = policy
			b := policy.NativeWorkerPoolBinding
			*base.pool = model.CapacityNativeWorkerPoolObservation{Schema: b.Mode, SourceCommit: b.SourceCommit, Adapter: b.Adapter,
				RealmUID: b.RealmUID, PoolUID: b.PoolUID, Owner: b.Owner, CurrentProfile: policy.Profiles[0].Name, OwnerEpoch: b.ExpectedPoolEpoch,
				RegistryRef: b.RegistryRef, OwnerResourceUID: b.RegistryRef.UID, OwnerResourceVersion: "1", CollectionResourceVersion: "2",
				EvidenceSHA256: strings.Repeat("c", 64), ObservedAt: time.Now().UTC(), Complete: true, Nodes: []model.CapacityNativeWorkerNode{}}
			temp := nativeProfilePG{p: policy}
			if err := temp.refreshMarket(t.Context()); err != nil {
				t.Fatal("initial incumbent fixture market", err)
			}
			// The incumbent was legitimately cheaper at its original grow.
			temp.market.Profiles[0].Costs[0].PriceMicros = 1
			temp.market.Profiles[0].Costs[0].LowerBoundMicros = 60
			temp.market.Profiles[1].Costs[0].PriceMicros = 2
			temp.market.Profiles[1].Costs[0].LowerBoundMicros = 120
			*base.market = temp.market
			base.store.MarketObserver = func(context.Context, model.Manifest) (*model.CapacityMarketAssessment, *model.CapacityNativeWorkerPoolObservation, error) {
				return base.market, base.pool, nil
			}
		},
		beforeReserve: func(_ *testing.T, _ marketRepositoryFixture, w *CapacityNativeWorkerStore) {
			w.Runtime = nativeProfileBirthSource{w.Runtime}
		},
	})
	// Retain the real initial grow/birth/install/admission rows from the
	// established fixture. No ordinary drain is proposed or borrowed here.
	b := &nativeProfilePG{t: t, db: f.base.f.db, p: f.base.f.p, policy: f.base.f.policy, owner: f.base.f.store, value: .5, pool: *f.base.f.pool}
	b.run = &nativeProfilePGRuntime{nativeAttemptRuntime: &nativeAttemptRuntime{db: b.db, pool: &b.pool}, p: b.p}
	b.owner.MarketObserver = func(ctx context.Context, _ model.Manifest) (*model.CapacityMarketAssessment, *model.CapacityNativeWorkerPoolObservation, error) {
		if err := b.refreshMarket(ctx); err != nil {
			return nil, nil, err
		}
		o := b.ordinary()
		return &b.market, &o, nil
	}
	workers := f.base.store.state.workers
	workers.Members = nil
	workers.Capacity = b.owner
	workers.Runtime = b.run
	ports := NativeWorkerProfileTransitionSDKPorts{Observe: func(ctx context.Context, _ model.CapacityNativeWorkerMemberEndpoint) (model.CapacityNativeWorkerPoolObservation, error) {
		// The established independent target reader reports every old Node /
		// absent registration, including the interval before RegistryRetire.
		a, err := f.runtime.assessment(ctx)
		if err != nil {
			return model.CapacityNativeWorkerPoolObservation{}, err
		}
		old := a.NativeWorkerPool
		b.pool.Nodes = append([]model.CapacityNativeWorkerNode{}, old.Nodes...)
		b.pool.AbsentRegistrations = append([]model.CapacityNativeWorkerRegistryEntry(nil), old.AbsentRegistrations...)
		if err = b.appendReplacementNodes(ctx); err != nil {
			return model.CapacityNativeWorkerPoolObservation{}, err
		}
		return b.profile(), nil
	}, ObserveOrdinary: func(ctx context.Context) (model.CapacityNativeWorkerPoolObservation, error) {
		if err := b.appendReplacementNodes(ctx); err != nil {
			return model.CapacityNativeWorkerPoolObservation{}, err
		}
		return b.ordinary(), nil
	}, Assess: func(ctx context.Context, _ model.Manifest) (model.CapacityAssessment, error) {
		return b.assessment(ctx)
	},
		Mutate: func(context.Context, model.CapacityNativeWorkerMemberEndpoint, model.CapacityNativeWorkerProfileTransitionSelectors) error {
			return errNativeMember
		}}
	var err error
	b.store, err = NewCapacityNativeWorkerProfileTransitionStore(NativeWorkerProfileTransitionStoreConfig{DB: b.db, Policy: b.policy, Workers: workers,
		Ports: ports, Key: bytes.Repeat([]byte{67}, 32), ScopeSHA: strings.Repeat("d", 64), Enabled: true})
	if err != nil {
		t.Fatal("overlap public profile factory", err)
	}
	// Same retained Member key and current authority, reconstructed through its
	// PUBLIC constructor. This is process composition, never a public grant.
	m, err := NewCapacityNativeWorkerMemberStore(NativeWorkerMemberStoreConfig{Workers: workers, Policy: b.policy, Runtime: f.runtime,
		Authority: f.runtime.authority, Key: f.base.key, Enabled: true, ScopeSHA256: f.base.store.state.scope,
		Network: f.runtime.network, PrepareAdmittedProvider: f.runtime.prepareProvider, RetirementReader: f.runtime, ProfileTransitions: b.store})
	if err != nil {
		t.Fatal("profile/member public composition", err)
	}
	f.runtime.store = m
	f.runtime.network.store.Workers = m.state.workers
	f.runtime.f.store = b.owner
	f.runtime.f.market = &b.market
	f.runtime.f.pool = &b.pool
	// Old target facts share current Source pins; mixed pool capacity comes
	// solely from the separate complete profile observation above.
	b.owner.MarketObserver = func(ctx context.Context, _ model.Manifest) (*model.CapacityMarketAssessment, *model.CapacityNativeWorkerPoolObservation, error) {
		if err := b.refreshMarket(ctx); err != nil {
			return nil, nil, err
		}
		o := b.ordinary()
		return &b.market, &o, nil
	}
	b.store.state.life.workers.Capacity = b.owner
	t.Cleanup(func() { m.Seal(); _ = m.Close(); _ = b.store.Close() })
	b.installCAS(t)
	return b, f
}

func (f *nativeProfilePG) appendReplacementNodes(ctx context.Context) error {
	kept := f.pool.Nodes[:0]
	for _, n := range f.pool.Nodes {
		if n.Profile != f.p.Profiles[1].Name {
			kept = append(kept, n)
		}
	}
	f.pool.Nodes = kept
	rows, err := f.db.QueryContext(ctx, `SELECT attempt FROM public.capacity_native_worker_attempts
 WHERE policy_id=$1 AND attempt->>'profile'=$2 AND state='admitted' ORDER BY id`, f.policy.ID, f.p.Profiles[1].Name)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var a model.CapacityNativeWorkerAttempt
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &a) != nil || a.Physical == nil {
			return errNativeMember
		}
		f.pool.Nodes = append(f.pool.Nodes, f.node(a))
	}
	return rows.Err()
}

func (f *nativeProfilePG) node(a model.CapacityNativeWorkerAttempt) model.CapacityNativeWorkerNode {
	registration := ""
	for _, p := range f.p.NativeWorkerPoolBinding.Profiles {
		if p.Profile == a.Profile {
			registration = p.RegistrationBindingSHA
		}
	}
	return model.CapacityNativeWorkerNode{NodeUID: a.NodeUID, NodeResourceVersion: "node-1", ProviderID: a.Physical.ProviderID, Provider: a.Provider,
		Profile: a.Profile, PoolUID: a.PoolUID, RegistrationEpoch: a.PoolEpoch, RegistrationBindingSHA256: registration, PhysicalSpecSHA256: a.PhysicalSpecSHA256,
		CurrentRegistration: true, CapacityPolicyID: a.PolicyID.String(), IntentGeneration: a.Generation, FencingToken: a.FencingToken,
		RegistrationReceiptSHA256: a.BirthSHA256, Ready: true, SchedulingAdmitted: true, AdmissionReceiptSHA256: strings.Repeat("6", 64),
		AdmissionRegistryUID: a.Registry.UID, AdmissionRegistryResourceVersion: f.pool.OwnerResourceVersion, ReadyObservedAt: time.Now().UTC(),
		AllocatableMilliCPU: 1000, AllocatableMemoryBytes: 1 << 30}
}

// Admit only after the real one-send/received birth and registration ledger.
// These external admission receipts are explicit synthetic prerequisites, as
// in the existing lifecycle PG fixture, not proof of an SDK/installer rollout.
func (f *nativeProfilePG) admitReplacement(ctx context.Context, s *NativeWorkerExecutionSession, a model.CapacityNativeWorkerAttempt) error {
	won, err := s.ClaimDispatch(ctx, a.ID, "provider_create", a.ID)
	if err != nil || !won {
		return fmt.Errorf("actual creation dispatch: %w", err)
	}
	if _, err = s.workers.Redeem(ctx, s.policy, s.authority, a.ID); err != nil {
		return fmt.Errorf("actual creation redemption: %w", err)
	}
	for _, state := range []string{"acknowledged", "registered"} {
		a, err = s.Record(ctx, a.ID)
		if err != nil || a.State != state {
			return fmt.Errorf("actual retained birth %s: %w", state, err)
		}
	}
	err = s.workers.tx(ctx, s.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		actual, _, err := nativeAttemptLoadTx(ctx, tx, s.policy, a.ID)
		if err != nil {
			return err
		}
		for _, action := range []string{"admit_registry", "release_quarantine"} {
			id := uuid.New()
			token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{47}, 32))
			hash, _ := nativeReadinessTokenSHA(token)
			c := model.CapacityNativeWorkerPhasePermit{Schema: model.CapacityNativeWorkerPhasePermitSchema, PermitID: id, AttemptID: a.ID, Action: action,
				BindingName: p.NativeWorkerLifecycleBinding.RegistryWriter.BindingName, PhaseState: "observed", Node: model.CapacityNativeWorkerPhaseNode{UID: a.NodeUID, ProviderID: a.Physical.ProviderID, CreationProofSHA256: a.BirthSHA256},
				Admission: model.CapacityNativeWorkerPhaseAdmission{ReceiptSHA256: strings.Repeat("6", 64)}, ExpiresAt: now.Add(-time.Second)}
			r := nativeWorkerPhaseRecord{Context: c, Revision: 1, MaxReadAgeSeconds: 30, SettlementTokenSHA256: hash,
				Original: &model.CapacityNativeWorkerPhaseReceive{PermitID: id, BindingName: c.BindingName, SettlementToken: token, HTTPStatus: 200, TransportCompleted: true,
					CompletedAt: now.Add(-time.Millisecond), OriginalReturn: []byte(`{"ci":"synthetic admission prerequisite"}`)}, Observed: &model.CapacityNativeWorkerPhaseObservation{Applied: true}}
			if _, err = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_phase_permits(id,attempt_id,policy_id,namespace,action,state,revision,record,issued_at,expires_at)
 VALUES($1,$2,$3,$4,$5,'observed',1,$6,$7,$8)`, id, a.ID, a.PolicyID, a.Namespace, action, mustNativeProfileRecordJSON(f.t, r), now.Add(-time.Minute), c.ExpiresAt); err != nil {
				return err
			}
		}
		actual.State = "admitted"
		actual.Revision++
		actual.UpdatedAt = now
		if err = nativeAttemptWriteTx(ctx, tx, actual, nil, false, nil); err == nil {
			a = actual
		}
		return err
	})
	if err == nil {
		f.pool.Nodes = append(f.pool.Nodes, f.node(a))
	}
	return err
}

func (f *nativeProfilePG) installCAS(t *testing.T) {
	t.Helper()
	f.store.state.life.ports.Mutate = func(ctx context.Context, e model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerProfileTransitionSelectors) error {
		f.sends++
		caller, err := f.store.ResolveCaller(f.p.NativeWorkerLifecycleBinding.ProfileTransition.Writer.PrincipalID, e.SourceCommit, e.BindingName)
		if err != nil {
			return err
		}
		grant, err := f.store.Redeem(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: in.BindingName, PermitID: in.PermitID}, caller)
		if err != nil {
			return err
		}
		defer grant.Close()
		var raw bytes.Buffer
		if err = grant.WritePrivateJSON(&raw); err != nil {
			return err
		}
		var g struct {
			Context         model.CapacityNativeWorkerProfileTransitionContext `json:"context"`
			SettlementToken string                                             `json:"settlement_token"`
		}
		if err = json.Unmarshal(raw.Bytes(), &g); err != nil {
			return err
		}
		registrations := []model.CapacityNativeWorkerRegistryEntry{}
		for _, node := range f.pool.Nodes {
			var body []byte
			var a model.CapacityNativeWorkerAttempt
			if err = f.db.QueryRowContext(ctx, `SELECT attempt FROM public.capacity_native_worker_attempts WHERE policy_id=$1 AND attempt->>'node_uid'=$2`, f.policy.ID, node.NodeUID).Scan(&body); err != nil || json.Unmarshal(body, &a) != nil {
				return errNativeMember
			}
			registrations = append(registrations, nativeAdmittedPGRegistration(a, node.RegistrationBindingSHA256))
		}
		c := g.Context
		holder, epoch := c.Owner, int32(c.Epoch)
		registry := nativeProfileRegistry{Schema: "native_worker_pool_registry_v1", RealmUID: c.RealmUID, PoolUID: c.PoolUID, Owner: c.Owner, Epoch: c.Epoch, CurrentProfile: c.ToProfile, Registrations: registrations}
		annotation := mustNativeProfileRecordJSON(t, registry)
		lease := coordinationv1.Lease{TypeMeta: metav1.TypeMeta{APIVersion: "coordination.k8s.io/v1", Kind: "Lease"}, ObjectMeta: metav1.ObjectMeta{Namespace: c.Registry.Namespace, Name: c.Registry.Name, UID: types.UID(c.Registry.UID), ResourceVersion: "after-" + c.PermitID, Annotations: map[string]string{nativeProfileRegistryAnnotation: string(annotation)}}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, LeaseTransitions: &epoch}}
		body, err := json.Marshal(lease)
		if err != nil {
			return err
		}
		f.pool.CurrentProfile = c.ToProfile
		f.pool.OwnerResourceVersion = lease.ResourceVersion
		// The independent reader retains the SHA of the actual annotation string.
		f.registrySHA = nativeMemberRawSHA(annotation)
		return f.store.Receive(ctx, model.CapacityNativeWorkerProfileTransitionReceive{Schema: model.CapacityNativeWorkerProfileTransitionReceiveSchema,
			PermitID: c.PermitID, BindingName: c.Actor.BindingName, SettlementToken: g.SettlementToken, HTTPStatus: 200, OriginalReturn: body,
			CaptureComplete: true, TransportCompleted: true, CompletedAt: time.Now().UTC()}, caller)
	}
}
