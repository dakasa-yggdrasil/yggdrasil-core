package repository

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Actual PostgreSQL and Store Issue/Dispatch/Redeem; the protected Go cut and
// SDK/guest/provider facts are synthetic. No System, Kubernetes, provider or
// production-factory qualification is claimed by this integration fixture.
type nativeMemberInstallerPGFlowRuntime struct {
	*nativeMemberReceivingRuntime
	store          *CapacityNativeWorkerMemberStore
	revisions      *nativeMemberRevisionCut
	end            time.Time
	ready, release chan struct{}
	readyOnce      sync.Once
	sends          atomic.Int32
	resolves       atomic.Int32
	diagnostic     atomic.Int32 // CI-only fixed-stage diagnostic; never an authority.
}

func (r *nativeMemberInstallerPGFlowRuntime) ObserveAbort(context.Context, model.Manifest, model.CapacityNativeWorkerAttempt) (model.CapacityNativeWorkerAbortObservation, error) {
	return model.CapacityNativeWorkerAbortObservation{}, errors.New("CI fixture has no provider/abort observation transport")
}

func (r *nativeMemberInstallerPGFlowRuntime) Send(context.Context, model.CapacityNativeWorkerMemberContext) error {
	r.sends.Add(1)
	return nil // Exposure callback fixture; it sends no HTTP/provider request.
}

func (r *nativeMemberInstallerPGFlowRuntime) Facts(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext) (capacity.NativeWorkerMemberFacts, error) {
	zero := capacity.NativeWorkerMemberFacts{}
	b, pool := r.spec.NativeWorkerLifecycleBinding.Members, r.spec.NativeWorkerPoolBinding
	reader := NativeWorkerMemberCaller{Role: NativeMemberReaderRole, Binding: b.Reader}
	r.diagnostic.Store(1) // actual Store Read
	read, e := r.store.Read(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: reader.Binding.Name, PermitID: c.PermitID}, reader)
	if e != nil || read.ReadID == "" {
		return zero, errNativeMember
	}
	r.diagnostic.Store(2) // actual original receiving
	completed := time.Now().UTC()
	configz := []byte(`{"kubeletconfig":{"enableServer":true,"enableDebuggingHandlers":true,"port":10250,"authorization":{"mode":"Webhook"},"authentication":{"x509":{"clientCAFile":"/ci/fixture/ca.crt"},"anonymous":{"enabled":false}},"staticPodPath":"","staticPodURL":""}}`)
	if e = r.store.ReceiveRead(ctx, model.CapacityNativeWorkerMemberReadOriginal{Schema: model.CapacityNativeWorkerMemberReadOriginalSchema, BindingName: reader.Binding.Name, PermitID: c.PermitID, ReadID: read.ReadID, Kind: "kubelet_configz", HTTPStatus: 200, OriginalReturn: configz, CaptureComplete: true, TransportCompleted: true, CompletedAt: completed}, reader); e != nil {
		return zero, e
	}
	now := time.Now().UTC()
	phase := phaseAuthorityTestHeader(r.spec)
	phase.SourceCommit, phase.Adapter, phase.BindingName, phase.BindingScopeSHA256 = b.Reader.SourceCommit, b.Reader.Adapter, b.Reader.Name, b.Reader.ScopeSHA256
	phase.Registry.RealmNamespace = pool.RegistryRef.Namespace
	phase.ObservedAt, phase.CandidateSelected, phase.RequestedProviderID, phase.RequestedCreationProofSHA256 = now, true, a.Physical.ProviderID, a.BirthSHA256
	phase.Candidates = []model.CapacityNativeWorkerPhaseCandidate{{NodeName: c.Node.Name, NodeUID: a.NodeUID, NodeResourceVersion: "ci-node-rv", ProviderID: a.Physical.ProviderID, PoolUIDLabel: pool.PoolUID, Ready: true, Unschedulable: true, Heartbeat: model.CapacityNativeWorkerPhaseHeartbeat{Present: true, Fresh: true, UID: uuid.NewString(), ResourceVersion: "ci-heartbeat-rv", ObservedAt: now}, AllocatableKnown: true, AllocatableMilliCPU: pool.Profiles[0].MinAllocatableMilliCPU, AllocatableMemoryBytes: pool.Profiles[0].MinAllocatableMemory, Taints: []model.CapacityNativeWorkerPhaseTaint{{Key: capacity.NativeWorkerReservedTaint, Value: pool.PoolUID, Effect: "NoSchedule"}, {Key: r.spec.NativeWorkerLifecycleBinding.PhaseObserver.QuarantineTaintKey, Value: pool.PoolUID, Effect: "NoSchedule"}}, Addresses: []model.CapacityNativeWorkerPhaseAddress{{Type: "InternalIP", Address: a.OverlayIPv4}}}}
	phase.Registrations = []model.CapacityNativeWorkerRegistryEntry{{NodeUID: a.NodeUID, ProviderID: a.Physical.ProviderID, Profile: a.Profile, PhysicalSpecSHA256: a.PhysicalSpecSHA256, RegistrationBindingSHA256: pool.Profiles[0].RegistrationBindingSHA, CapacityPolicyID: a.PolicyID.String(), IntentGeneration: a.Generation, FencingToken: a.FencingToken, CreationProofSHA256: a.BirthSHA256, Admission: model.CapacityNativeWorkerRegistryAdmission{State: "quarantined"}}}
	phase.Candidates[0].Registrations = append([]model.CapacityNativeWorkerRegistryEntry{}, phase.Registrations...)
	approval := r.revisions.Catalogs[0].signed.Catalog.Revisions[0]
	pod := model.CapacityNativeWorkerMemberPodFact{Identity: *c.Pod, NodeName: c.Node.Name, Phase: "Running", TerminationGraceSeconds: 30, Finalizers: []string{}, Controllers: r.revisions.Lineage[approval.RevisionSHA256], PDBs: []model.CapacityNativeWorkerMemberPDB{}, ContractID: approval.Identity.ContractID, ContractMatched: true, StorageKinds: []string{"downward_api"}, WorkloadRevisionSHA256: approval.RevisionSHA256}
	inventory := model.CapacityNativeWorkerAbortInventoryObservation{Schema: "native_worker_abort_inventory_v1", SourceCommit: b.Reader.SourceCommit, BindingScopeSHA256: b.Reader.ScopeSHA256, Adapter: b.Reader.Adapter, BindingName: b.Reader.Name, Requested: model.CapacityNativeWorkerAbortInventoryRequest{BindingName: b.Reader.Name, ProviderID: a.Physical.ProviderID, CreationProofSHA256: a.BirthSHA256, NodeName: c.Node.Name}, ObservedAt: now, Phase: phase, BeforePhaseEvidence: phase.EvidenceSHA256, TargetActivePods: 1, Complete: true, PodsComplete: true, PodsAllNamespaces: true, PodCollectionVersion: "ci-all-target-pods-rv", TargetPodEvidenceSHA256: strings.Repeat("2", 64), EvidenceSHA256: strings.Repeat("3", 64)}
	observation := model.CapacityNativeWorkerMemberObservation{Schema: model.CapacityNativeWorkerMemberObservationSchema, BindingName: b.Reader.Name, PermitID: c.PermitID, SourceCommit: b.Reader.SourceCommit, ScopeSHA256: b.Reader.ScopeSHA256, Adapter: b.Reader.Adapter, ContextSHA256: capacity.NativeWorkerMemberContextSHA(c), ReadID: read.ReadID, ObservedAt: now, Inventory: inventory, Pods: []model.CapacityNativeWorkerMemberPodFact{pod}, ControllerReadsComplete: true, PDBReadsComplete: true, StorageReadsComplete: true, Complete: true, Configuration: &model.CapacityNativeWorkerKubeConfigurationObservation{Schema: model.CapacityNativeWorkerKubeConfigurationSchema, NodeName: c.Node.Name, NodeUID: a.NodeUID, NodeResourceVersion: "ci-node-rv", KubeletVersion: r.authority.KubeletVersion, EndpointIPv4: a.OverlayIPv4, ServerLeafSHA256: strings.Repeat("4", 64), ObservedAt: completed, HTTPStatus: 200, ConfigurationPresent: true, ReadComplete: true, PrivateOriginalRef: read.ReadID}}
	observation.PodRosterSHA256 = capacity.NativeWorkerMemberPodRosterSHA(observation.Pods)
	r.diagnostic.Store(3) // original SDK fence context
	_, fence, e := r.AllocatorFence(ctx, a)
	if e != nil {
		return zero, e
	}
	bootstrap := model.CapacityNativeWorkerPlacementBootstrapObservation{Schema: model.CapacityNativeWorkerPlacementBootstrapSchema, SourceCommit: a.Execution.BootstrapSourceCommit, AttemptID: a.ID.String(), LaunchSHA256: a.LaunchSHA256, ProviderID: a.Physical.ProviderID, NodeName: c.Node.Name, ObservedAt: now, AgentPID: 123, AgentStartTicks: 456, ActualAgentArgv: []string{"/usr/local/bin/k3s agent"}, AgentConfigPath: r.authority.AgentConfigPath, ConfiguredKubeletArgs: append([]string{}, r.authority.ConfiguredKubeletArgs...), ConfiguredNodeIPv4: a.OverlayIPv4, AgentConfigComplete: true}
	var physical *capacity.NativeWorkerMemberPhysicalFact
	for _, p := range r.spec.NativeWorkerLifecycleBinding.PhysicalObservers {
		if p.Profile == a.Profile && p.Provider == a.Provider && p.Region == a.Region {
			physical = &capacity.NativeWorkerMemberPhysicalFact{Physical: *a.Physical, Adapter: p.Adapter, SourceCommit: p.SourceCommit, ScopeSHA256: p.ScopeSHA256, ObservedAt: now, EvidenceSHA256: strings.Repeat("5", 64)}
		}
	}
	out := capacity.NativeWorkerMemberFacts{Observation: observation, Fence: fence, Bootstrap: bootstrap, Physical: physical}
	out.ValidUntil = capacity.NativeWorkerMemberFactsValidUntil(r.spec, a, out)
	if r.ready != nil {
		r.readyOnce.Do(func() { close(r.ready) })
		select {
		case <-r.release:
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	r.diagnostic.Store(4) // complete fixture facts returned
	return out, nil
}

type nativeMemberInstallerPGFlow struct {
	base    nativeMemberReceivingPG
	runtime *nativeMemberInstallerPGFlowRuntime
	catalog nativeRevisionTestFixture
	seed    model.CapacityNativeWorkerMemberContext
}

// Preserve the actual CurrentAuthority call; only a fixed stage survives failure.
func (r *nativeMemberInstallerPGFlowRuntime) CurrentAuthority(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
	r.diagnostic.Store(5)
	out, err := r.nativeMemberReceivingRuntime.CurrentAuthority(ctx, c, sha)
	if err == nil {
		r.diagnostic.Store(6)
	}
	return out, err
}

func nativeMemberInstallerPGFlowFixture(t *testing.T) nativeMemberInstallerPGFlow {
	t.Helper()
	f := nativeMemberReceivingPGFixture(t)
	f.f.db.SetMaxOpenConns(8)
	r := &nativeMemberInstallerPGFlowRuntime{nativeMemberReceivingRuntime: f.store.state.runtime.(*nativeMemberReceivingRuntime), store: f.store}
	catalog, cut, _, _ := nativeMemberInstallerRevisionCutFixture(t)
	now := time.Now().UTC()
	catalog.now = now
	catalog.signed.Catalog.RealmUID, catalog.signed.Catalog.PoolUID = f.f.p.NativeWorkerPoolBinding.RealmUID, f.f.p.NativeWorkerPoolBinding.PoolUID
	catalog.signed.Catalog.NotBefore, catalog.signed.Catalog.NotAfter = now.Add(-time.Minute), now.Add(time.Minute)
	catalog.signed.Catalog.Revisions[0].NotBefore, catalog.signed.Catalog.Revisions[0].NotAfter = catalog.signed.Catalog.NotBefore, catalog.signed.Catalog.NotAfter
	nativeRevisionSign(t, &catalog)
	catalog.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(catalog.signed.Catalog)
	verified := nativeRevisionVerify(t, catalog)
	cut.Binding, cut.Catalogs = catalog.binding, []*NativeWorkerMemberVerifiedRevisionCatalog{verified}
	r.revisions = cut
	r.authority.SystemSourceCommit, r.authority.KubeletVersion, r.authority.AgentConfigPath = f.a.Execution.BootstrapSourceCommit, "v1.34.6+k3s1", "/etc/rancher/k3s/config.yaml"
	r.authority.ConfiguredKubeletArgs = []string{"pod-manifest-path=", "manifest-url=", "cloud-provider="}
	owner := r.current.state
	owner.systemSource, owner.revisionBinding = r.authority.SystemSourceCommit, &catalog.binding
	owner.resolve = func(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
		r.resolves.Add(1)
		p := nativeMemberCloneProjection(r.projection)
		end := p.ObservedAt.Add(30 * time.Second)
		for _, e := range p.Enforcement {
			end = nativeMemberMin(end, e.ObservedAt.Add(30*time.Second))
		}
		end = nativeMemberMin(end, catalog.signed.Catalog.NotAfter, catalog.signed.Catalog.Revisions[0].NotAfter)
		if !r.end.IsZero() {
			end = nativeMemberMin(end, r.end)
		}
		if ctx.Err() != nil || nativeMemberProjectionSHA(p) != sha {
			return NativeWorkerMemberVerifiedFence{}, errNativeMember
		}
		return NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{Context: c, ContextSHA256: nativeMemberDigest(c), ProjectionSHA256: sha, OwnerScopeSHA256: owner.ownerScopeSHA256, SystemSourceCommit: owner.systemSource, CustodyReference: "ci-synthetic-installer-cut/no-system-collector", WorkloadSnapshotSHA256: nativeMemberCurrentRevisionSnapshotSHA(cut), ValidUntil: end, Projection: p, revisions: cut}}, nil
	}
	f.store.state.runtime, f.store.state.authority = r, r.authority
	f.store.state.abort = &CapacityNativeWorkerAbortStore{Workers: f.store.state.workers, Runtime: r, RecoveryWorkflowID: f.f.store.WorkflowID, Enabled: true}
	if e := NativeWorkerMemberAcceptRevisionCatalog(t.Context(), f.f.db, f.f.policy, owner.ownerScopeSHA256, catalog.binding, verified); e != nil {
		t.Fatal("real revision-head acceptance", e)
	}
	pool, b, a := f.f.p.NativeWorkerPoolBinding, f.f.p.NativeWorkerLifecycleBinding.Members, f.a
	name, e := capacity.NativeWorkerBootstrapNodeName(a)
	if e != nil {
		t.Fatal(e)
	}
	pod := model.CapacityNativeWorkerMemberPod{Namespace: catalog.binding.StableContracts[0].Namespace, Name: "nw-service-fixture-pod", UID: uuid.NewString(), ResourceVersion: "ci-pod-rv"}
	planID, permitID := uuid.New(), uuid.New()
	seed := model.CapacityNativeWorkerMemberContext{Schema: model.CapacityNativeWorkerMemberContextSchema, PlanID: planID.String(), PermitID: permitID.String(), AttemptID: a.ID.String(), CoreSourceCommit: a.SourceCommit, Mode: "never_admitted", Action: "evict_pod", Actor: capacity.NativeWorkerMemberEndpoint(b.Writer, capacity.NativeWorkerMemberCapability("evict_pod", "retirement")), Observer: capacity.NativeWorkerMemberEndpoint(b.Reader, capacity.NativeWorkerMemberReadCapability("evict_pod")), PolicyID: a.PolicyID.String(), PolicyChecksum: a.PolicyChecksum, IntentGeneration: a.Generation, FencingToken: a.FencingToken, RealmNamespace: pool.RegistryRef.Namespace, RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch, Profile: a.Profile, BirthSHA256: a.BirthSHA256, Physical: *a.Physical, OverlayIPv4: a.OverlayIPv4, Node: &model.CapacityNativeWorkerMemberNode{Name: name, UID: a.NodeUID, ResourceVersion: "ci-node-rv", ProviderID: a.Physical.ProviderID}, Pod: &pod, Registry: a.Registry, BootstrapPolicySHA256: b.BootstrapPolicySHA256, NotAfter: now.Add(25 * time.Second)}
	identity := nativeMemberPlanIdentity{Schema: "native_worker_member_plan_v1", PlanID: planID, AttemptID: a.ID, PolicyID: a.PolicyID, PolicyChecksum: a.PolicyChecksum, Namespace: a.Namespace, Kind: "retirement", Mode: seed.Mode, SubjectUID: a.NodeUID, SourceCommit: a.SourceCommit, BirthSHA256: a.BirthSHA256, Generation: a.Generation, Fence: a.FencingToken, ParentKind: "recovery_workflow_v1", RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Epoch: pool.ExpectedPoolEpoch, ExecutorID: f.f.store.ExecutorID, WorkflowID: f.f.store.WorkflowID}
	// Only a preparatory seed is fixture data. Issue must create the distinct
	// immutable context/seal; Redeem must create the token and retained cut.
	e = f.store.state.workers.tx(t.Context(), f.f.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, at time.Time) error {
		if capacity.NativeWorkerMemberContextValid(p, a, seed, at, true) != nil {
			return errNativeMember
		}
		if e := nativeMemberPlanWriteTx(t.Context(), tx, f.f.policy, nativeMemberPlanRecord{Identity: identity, State: "preparing", Revision: 1}, true, at); e != nil {
			return e
		}
		return nativeMemberWriteTx(t.Context(), tx, f.f.policy, nativeMemberRecord{Context: seed, State: "preparing", Revision: 1}, true, at)
	})
	if e != nil {
		t.Fatal("real parent/FK preparatory seed fixture", e)
	}
	// Exercise the actual read/custody fixture before Store.Issue. In particular,
	// the model's phase decoder refuses null nested collections: a missing
	// candidate registration list must not be hidden by the outer Facts value.
	facts, e := r.Facts(t.Context(), a, seed)
	if e != nil {
		t.Fatal("pre-Issue fixture read/custody facts", e)
	}
	owned, e := nativeMemberOwnedFacts(facts)
	if e != nil || len(owned.Observation.Inventory.Phase.Candidates) != 1 || !reflect.DeepEqual(owned.Observation.Inventory.Phase.Candidates[0].Registrations, facts.Observation.Inventory.Phase.Registrations) {
		t.Fatal("complete fixture Facts must cross the strict owned phase decoder", e)
	}
	registrations := append([]model.CapacityNativeWorkerRegistryEntry{}, facts.Observation.Inventory.Phase.Registrations...)
	bad := facts
	bad.Observation.Inventory.Phase.Candidates = append([]model.CapacityNativeWorkerPhaseCandidate{}, facts.Observation.Inventory.Phase.Candidates...)
	bad.Observation.Inventory.Phase.Candidates[0].Registrations = nil
	if _, e := nativeMemberOwnedFacts(bad); e == nil {
		t.Fatal("null candidate registration list bypassed the existing phase decoder")
	}
	facts.Observation.Inventory.Phase.Candidates[0].Registrations[0].NodeUID = uuid.NewString()
	facts.Observation.Inventory.Phase.Registrations[0].NodeUID = uuid.NewString()
	if !reflect.DeepEqual(owned.Observation.Inventory.Phase.Candidates[0].Registrations, registrations) || !reflect.DeepEqual(owned.Observation.Inventory.Phase.Registrations, registrations) || r.sends.Load() != 0 || r.resolves.Load() != 0 {
		t.Fatal("fixture ownership roundtrip aliased registrations or created a mutation/authority call")
	}
	return nativeMemberInstallerPGFlow{base: f, runtime: r, catalog: catalog, seed: seed}
}

func TestNativeMemberInstallerPostgresIssueRedeemUsesSameRevisionSealAndFinalHeadClock(t *testing.T) {
	for _, delayed := range []bool{false, true} {
		name := "fresh-issue-and-redeem"
		if delayed {
			name = "head-lock-expires-original-cut"
		}
		t.Run(name, func(t *testing.T) {
			f := nativeMemberInstallerPGFlowFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			issued, e := f.base.store.Issue(ctx, uuid.MustParse(f.seed.PermitID))
			if e != nil {
				t.Fatalf("Store Issue did not traverse revision cut and real configz custody: stage=%d resolves=%d error=%v", f.runtime.diagnostic.Load(), f.runtime.resolves.Load(), e)
			}
			expected := f.catalog.signed.Catalog.Revisions[0]
			if issued.PermitID == f.seed.PermitID || issued.WorkloadRevision == nil || issued.WorkloadRevision.RevisionSHA256 != expected.RevisionSHA256 || issued.WorkloadRevision.SnapshotSHA256 != nativeMemberRevisionSHA(f.catalog.signed.Catalog) || issued.NotAfter.After(f.seed.NotAfter) {
				t.Fatal("Issue replaced the original revision identity or renewed the seed")
			}
			if e := f.base.store.Dispatch(ctx, uuid.MustParse(issued.PermitID)); e != nil || f.runtime.sends.Load() != 1 {
				t.Fatal("single dispatch exposure fixture", e)
			}
			type result struct {
				permit model.CapacityNativeWorkerMemberPermit
				err    error
			}
			done := make(chan result, 1)
			var blocker *sql.Tx
			var releaseOnce sync.Once
			joined := false
			defer func() {
				if blocker != nil {
					_ = blocker.Rollback()
				}
				if f.runtime.release != nil {
					releaseOnce.Do(func() { close(f.runtime.release) })
				}
				cancel()
				if !joined {
					select {
					case <-done:
					case <-time.After(2 * time.Second):
						t.Error("Redeem child did not join before fixture dependency cleanup")
					}
				}
			}()
			if delayed {
				f.runtime.ready, f.runtime.release = make(chan struct{}), make(chan struct{})
				f.runtime.end = time.Now().UTC().Add(3 * time.Second)
			}
			go func() {
				p, e := f.base.store.Redeem(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: f.base.writer().Binding.Name, PermitID: issued.PermitID}, f.base.writer())
				done <- result{p, e}
			}()
			if delayed {
				select {
				case <-f.runtime.ready:
				case early := <-done:
					joined = true
					t.Fatal("Redeem returned before final-lock adversary", early.err)
				case <-ctx.Done():
					t.Fatal("facts collection did not reach bounded lock barrier", ctx.Err())
				}
				blocker, e = f.base.f.db.BeginTx(ctx, nil)
				if e != nil {
					t.Fatal(e)
				}
				var pid int
				if e = blocker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
					t.Fatal(e)
				}
				var snapshot string
				if e = blocker.QueryRowContext(ctx, `SELECT snapshot_sha256 FROM public.capacity_native_worker_revision_heads WHERE policy_id=$1 AND catalog_id=$2 AND contract_id=$3 FOR UPDATE`, f.base.f.policy.ID, f.catalog.binding.CatalogID, expected.Identity.ContractID).Scan(&snapshot); e != nil || snapshot != issued.WorkloadRevision.SnapshotSHA256 {
					t.Fatal("actual accepted head lock", e)
				}
				releaseOnce.Do(func() { close(f.runtime.release) })
				ticker := time.NewTicker(20 * time.Millisecond)
				defer ticker.Stop()
				blocked := false
				for !blocked {
					if e := f.base.f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%capacity_native_worker_revision_heads%')`, pid).Scan(&blocked); e != nil {
						t.Fatal(e)
					}
					if !blocked {
						select {
						case early := <-done:
							joined = true
							t.Fatal("Redeem never waited on final head lock", early.err)
						case <-ticker.C:
						case <-ctx.Done():
							t.Fatal("final head lock not observed", ctx.Err())
						}
					}
				}
				for {
					var dbNow time.Time
					if e := f.base.f.db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); e != nil {
						t.Fatal(e)
					}
					if !dbNow.Before(f.runtime.end) {
						if !issued.NotAfter.After(dbNow) {
							t.Fatal("adversary expired the permit instead of only minALL cut")
						}
						break
					}
					select {
					case <-ticker.C:
					case <-ctx.Done():
						t.Fatal("bounded DB clock expiry wait", ctx.Err())
					}
				}
				if e := blocker.Rollback(); e != nil {
					t.Fatal(e)
				}
				blocker = nil
			}
			var got result
			select {
			case got = <-done:
				joined = true
			case <-ctx.Done():
				t.Fatal("bounded Store Redeem result", ctx.Err())
			}
			if delayed && got.err == nil || !delayed && got.err != nil {
				t.Fatal("final head wait changed freshness verdict", got.err)
			}
			if !delayed {
				public, e := got.permit.PublicContext()
				if e != nil || !reflect.DeepEqual(public, issued) {
					t.Fatal("Redeem replaced issued original revision seal/context", e)
				}
			}
			var recordRaw []byte
			var redeemedEvents, sealEvents int
			if e := f.base.f.db.QueryRowContext(ctx, `SELECT record FROM public.capacity_native_worker_member_permits WHERE id=$1`, issued.PermitID).Scan(&recordRaw); e != nil {
				t.Fatal(e)
			}
			var record nativeMemberRecord
			if nativeMemberDecode(recordRaw, &record) != nil || !reflect.DeepEqual(record.Context, issued) {
				t.Fatal("immutable issued context changed during grant")
			}
			if e := f.base.f.db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE kind='redeemed'),count(*) FILTER(WHERE kind LIKE 'current_authority_%') FROM public.capacity_native_worker_member_events WHERE permit_id=$1`, issued.PermitID).Scan(&redeemedEvents, &sealEvents); e != nil {
				t.Fatal(e)
			}
			if delayed {
				if record.State != "issued" || record.SettlementTokenSHA256 != "" || redeemedEvents != 0 || sealEvents != 1 {
					t.Fatal("expired cut exposed a token/event or retained a redeem cut")
				}
			} else {
				if record.State != "redeemed" || !nativeMemberRevisionHash(record.SettlementTokenSHA256) || redeemedEvents != 1 || sealEvents != 2 {
					t.Fatal("fresh grant did not retain token digest/events and both AEAD cuts")
				}
				calls := f.runtime.resolves.Load()
				e = f.base.store.state.workers.tx(ctx, f.base.f.policy, func(tx *sql.Tx, _ model.CapacityPolicySpec, now time.Time) error {
					for _, lane := range []string{"issue", "redeem"} {
						loaded, e := f.base.store.state.loadRetainedCurrentCutTx(ctx, tx, f.base.a, issued, lane, now)
						if e != nil || loaded.verified.state == nil || nativeMemberCurrentRevisionSnapshotSHA(loaded.verified.state.revisions) != nativeMemberCurrentRevisionSnapshotSHA(f.runtime.revisions) {
							return errNativeMember
						}
					}
					return nil
				})
				if e != nil || calls != f.runtime.resolves.Load() {
					t.Fatal("revision AEAD reload changed cut or called external resolver", e)
				}
			}
			if f.runtime.sends.Load() != 1 {
				t.Fatal("Redeem retried actor exposure")
			}
		})
	}
}
