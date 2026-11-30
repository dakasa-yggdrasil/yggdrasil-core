package repository

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Real SQL/Store leases, tokens and custody. All external observations below
// are synthetic protected Go fixtures, not live provider/System/Kube proofs.
type nativeAdmittedPG struct {
	base    nativeMemberReceivingPG
	runtime *nativeAdmittedPGRuntime
	owner   CapacityStore
	job     CapacityDispatchJob
}
type nativeAdmittedBirthRuntime struct {
	NativeWorkerRuntime
	network *networkPGRuntime
}

func (r nativeAdmittedBirthRuntime) Prepare(a model.CapacityNativeWorkerAttempt) (model.CapacityNativeWorkerLaunch, error) {
	return r.network.Prepare(a)
}
func (r nativeAdmittedBirthRuntime) ObservePhaseAuthority(ctx context.Context, p model.Manifest) (*model.CapacityNativeWorkerPhaseReadObservation, error) {
	return r.NativeWorkerRuntime.(NativeWorkerPhaseAuthorityRuntime).ObservePhaseAuthority(ctx, p)
}
func (r nativeAdmittedBirthRuntime) Qualify(ctx context.Context, a model.CapacityNativeWorkerAttempt, o model.CapacityNativeWorkerOriginalReturn) (model.CapacityNativeWorkerObservation, error) {
	out, e := r.NativeWorkerRuntime.Qualify(ctx, a, o)
	if e != nil {
		return out, e
	}
	for _, p := range []*model.CapacityNativeWorkerPhysical{&out.OriginalAcceptance, &out.IndependentCurrent} {
		p.ResourceID, p.ProviderID, p.AccountID, p.Region, p.Zone = "i-0123456789abcdef0", "aws:///us-east-1a/i-0123456789abcdef0", "153828470928", "us-east-1", "us-east-1a"
	}
	if out.NodeProviderID != "" {
		out.NodeProviderID = out.IndependentCurrent.ProviderID
	}
	return out, nil
}

type nativeAdmittedPGRuntime struct {
	*nativeMemberReceivingRuntime
	store                                                   *CapacityNativeWorkerMemberStore
	f                                                       marketRepositoryFixture
	cut                                                     *nativeMemberRevisionCut
	network                                                 *nativeAdmittedPGNetwork
	mu                                                      sync.Mutex
	cordoned, podGone, nodeGone, registryGone, providerGone bool
	pod                                                     model.CapacityNativeWorkerMemberPod
	providerCalls, memberCalls                              atomic.Int32
	pressure, noOriginal, pdbDenied, terminal               atomic.Bool
	prematureAbsent, absentDrift                            atomic.Bool
	absentReads                                             atomic.Int32
	ready, release                                          chan struct{}
	readyOnce                                               sync.Once
	pauseProviderFacts                                      atomic.Bool
	providerCutAge                                          time.Duration
	providerResult                                          chan error
	candidateLabelFault                                     string
	networkCutAge                                           time.Duration
	networkCutReady, networkCutRelease                      chan struct{}
	networkCutOnce                                          sync.Once
}
type nativeAdmittedPGNetwork struct {
	*networkPGRuntime
	store           CapacityNativeWorkerNetworkStore
	calls           atomic.Int32
	preparingRemove atomic.Bool
	removeStage     string
	removeError     error
	removeExpiry    time.Time
	removeCallerEnd time.Time
	issueCutEnd     time.Time
}

func (r *nativeAdmittedPGNetwork) SourceCommit() string {
	return r.p.NativeWorkerLifecycleBinding.SourceCommit
}

func (r *nativeAdmittedPGNetwork) PrepareNetwork(ctx context.Context, p model.Manifest, a model.CapacityNativeWorkerAttempt, action string) (capacity.NativeWorkerNetworkPreparation, error) {
	if action == "remove" {
		r.preparingRemove.Store(true)
	}
	return r.networkPGRuntime.PrepareNetwork(ctx, p, a, action)
}

func (r *nativeAdmittedPGNetwork) removeBoundary() string {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	return fmt.Sprintf("stage=%s error=%v original_grant=%s caller=%s", r.removeStage, r.removeError, r.removeExpiry.UTC().Format(time.RFC3339Nano), r.removeCallerEnd.UTC().Format(time.RFC3339Nano))
}

func (r *nativeAdmittedPGNetwork) RequestNetworkMutation(ctx context.Context, p model.Manifest, action string, id uuid.UUID) (capacity.NativeWorkerNetworkRPCMutationResult, error) {
	if action == "remove" {
		original, e := r.store.load(ctx, p, id)
		end, _ := ctx.Deadline()
		r.networkMu.Lock()
		r.removeStage, r.removeError = "load", e
		r.removeExpiry, r.removeCallerEnd = original.Context.ExpiresAt, end
		r.networkMu.Unlock()
		if e != nil {
			return capacity.NativeWorkerNetworkRPCMutationResult{}, e
		}
	}
	caller := networkPGCaller(r.p, action)
	g, e := r.store.Redeem(ctx, p, id, caller)
	if action == "remove" {
		r.networkMu.Lock()
		r.removeStage, r.removeError = "redeem", e
		r.networkMu.Unlock()
	}
	if e != nil {
		return capacity.NativeWorkerNetworkRPCMutationResult{}, e
	}
	r.calls.Add(1)
	r.networkMu.Lock()
	r.installed = action == "install"
	r.networkMu.Unlock()
	original := networkPGOriginal(g, true)
	original.CaptureComplete, original.ErrorClass = true, ""
	if e = r.store.Receive(ctx, p, caller, original); e != nil {
		if action == "remove" {
			r.networkMu.Lock()
			r.removeStage, r.removeError = "receive", e
			r.networkMu.Unlock()
		}
		return capacity.NativeWorkerNetworkRPCMutationResult{}, e
	}
	if action == "remove" {
		r.networkMu.Lock()
		r.removeStage, r.removeError = "received", nil
		r.networkMu.Unlock()
	}
	return capacity.NativeWorkerNetworkRPCMutationResult{}, nil
}

func nativeAdmittedPGDispatch(t *testing.T, f marketRepositoryFixture) CapacityDispatchJob {
	t.Helper()
	w, e := GetManifestByID(t.Context(), f.db, f.store.WorkflowID)
	if e != nil {
		t.Fatal(e)
	}
	rbac, e := CreateManifestVersion(t.Context(), f.db, model.ManifestDocument{APIVersion: "v1", Kind: "rbac", Metadata: model.ManifestMetadataInput{Namespace: f.policy.Metadata.Namespace, Name: "ci-native-shrink-dispatch"}, Spec: json.RawMessage(`{}`)}, strings.Repeat("7", 64))
	if e != nil {
		t.Fatal(e)
	}
	pin := func(m model.Manifest) CapacityDispatchManifestPin {
		return CapacityDispatchManifestPin{ID: m.ID, Namespace: m.Metadata.Namespace, Name: m.Metadata.Name, Version: m.Version, Checksum: m.Checksum}
	}
	envelope := CapacityDispatchEnvelope{Protocol: CapacityDispatchProtocol, JobID: uuid.New(), RunID: uuid.New(), Realm: f.policy.Metadata.Namespace, Environment: f.p.Environment, Domain: f.p.Domain, Dimension: f.p.Dimension, SourceTick: time.Now().UTC().Truncate(time.Second).Format(time.RFC3339), Policy: pin(f.policy), Workflow: pin(w), RBAC: pin(rbac), MachinePrincipalID: "ci-shrink-dispatch", PrincipalSHA256: strings.Repeat("8", 64), BindingSHA256: strings.Repeat("9", 64), Inputs: map[string]any{"policy": map[string]any{"namespace": f.policy.Metadata.Namespace, "name": f.policy.Metadata.Name}}}
	envelope.Metadata = map[string]any{WorkflowRunCreatorMachinePrincipalMetadataKey: envelope.MachinePrincipalID, "triggered_by": "workflow_scheduler", "manifest_id": w.ID.String(), "scheduled_for": envelope.SourceTick}
	envelope.InputsSHA256, envelope.MetadataSHA256, e = CapacityDispatchEnvelopeHashes(envelope)
	if e != nil {
		t.Fatal(e)
	}
	capacityDispatchEnqueueFixture(t, f.db, envelope)
	job := capacityDispatchClaimFixture(t, f.db, envelope, 90*time.Second)
	job, e = StartCapacityDispatch(t.Context(), f.db, job)
	if e != nil {
		t.Fatal(e)
	}
	return job
}

// Only the profile-transition fixture opts in. No argument preserves the
// original admitted-retirement fixture, budgets and adversaries unchanged.
type nativeAdmittedPGOptions struct {
	configureFixture  func(*testing.T, *marketRepositoryFixture)
	beforeReserve     func(*testing.T, marketRepositoryFixture, *CapacityNativeWorkerStore)
	profileTransition bool
}

func nativeAdmittedPGFixture(t *testing.T, options ...nativeAdmittedPGOptions) nativeAdmittedPG {
	t.Helper()
	if len(options) > 1 {
		t.Fatal("one closed admitted fixture option required")
	}
	var option nativeAdmittedPGOptions
	if len(options) == 1 {
		option = options[0]
	}
	f := nativeMemberReceivingPGFixture(t, nativeMemberReceivingPGOptions{configureFixture: func(t *testing.T, f *marketRepositoryFixture) {
		f.p.Profiles[0].Provider, f.p.Profiles[0].Region = "aws", "us-east-1"
		f.p.MarketBinding.Profiles[0].Provider, f.p.MarketBinding.Profiles[0].Region = "aws", "us-east-1"
		f.p.NativeWorkerPoolBinding.Profiles[0].Provider, f.p.NativeWorkerPoolBinding.Profiles[0].ProviderIDPrefix = "aws", "aws:///"
		f.p.NativeWorkerLifecycleBinding.PhysicalObservers[0].Provider, f.p.NativeWorkerLifecycleBinding.PhysicalObservers[0].Region = "aws", "us-east-1"
		exec := &f.p.NativeWorkerLifecycleBinding.Profiles[0]
		exec.EnsureCapability, exec.ObserveCapability, exec.DestroyCapability = "ensure_native_worker", "observe_native_worker", "destroy_native_worker"
		f.market.Profiles[0].Provider, f.market.Profiles[0].Region = "aws", "us-east-1"
		if option.configureFixture != nil {
			option.configureFixture(t, f)
		}
	}, beforeReserve: func(t *testing.T, f marketRepositoryFixture, w *CapacityNativeWorkerStore) {
		n := &networkPGRuntime{abortPGRuntime: &abortPGRuntime{p: f.p}}
		w.Runtime = nativeAdmittedBirthRuntime{NativeWorkerRuntime: w.Runtime, network: n}
		if option.beforeReserve != nil {
			option.beforeReserve(t, f, w)
		}
	}})
	f.f.db.SetMaxOpenConns(8)
	network := &nativeAdmittedPGNetwork{networkPGRuntime: &networkPGRuntime{abortPGRuntime: &abortPGRuntime{nativeAttemptRuntime: &nativeAttemptRuntime{db: f.f.db, pool: f.f.pool}, p: f.f.p}, basePresent: true}}
	network.store = CapacityNativeWorkerNetworkStore{Workers: f.store.state.workers, Runtime: network, Enabled: true}
	g, e := network.store.Begin(t.Context(), f.f.policy, f.a.ID, "install")
	if e != nil {
		t.Fatal("actual install prerequisite", e)
	}
	if _, e = network.RequestNetworkMutation(t.Context(), f.f.policy, "install", uuid.MustParse(g.PermitID)); e != nil {
		t.Fatal(e)
	}
	if g, e = network.store.Reconcile(t.Context(), f.f.policy, uuid.MustParse(g.PermitID), networkPGCaller(f.f.p, "install")); e != nil || g.State != "observed" {
		t.Fatal("actual install original and goal", e)
	}
	a := f.a
	// Synthetic external admission prerequisites, with complete original
	// transport custody. These are not minted by retirement or claimed live.
	e = f.store.state.workers.tx(t.Context(), f.f.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, at time.Time) error {
		actual, _, e := nativeAttemptLoadTx(t.Context(), tx, f.f.policy, a.ID)
		if e != nil {
			return e
		}
		for _, action := range []string{"admit_registry", "release_quarantine"} {
			id := uuid.New()
			token := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
			hash, _ := nativeReadinessTokenSHA(token)
			c := model.CapacityNativeWorkerPhasePermit{Schema: model.CapacityNativeWorkerPhasePermitSchema, PermitID: id, AttemptID: a.ID, Action: action, BindingName: p.NativeWorkerLifecycleBinding.RegistryWriter.BindingName, PhaseState: "observed", Node: model.CapacityNativeWorkerPhaseNode{UID: a.NodeUID, ProviderID: a.Physical.ProviderID, CreationProofSHA256: a.BirthSHA256}, Admission: model.CapacityNativeWorkerPhaseAdmission{ReceiptSHA256: strings.Repeat("6", 64)}, ExpiresAt: at.Add(-time.Second)}
			r := nativeWorkerPhaseRecord{Context: c, Revision: 1, MaxReadAgeSeconds: 30, SettlementTokenSHA256: hash, Original: &model.CapacityNativeWorkerPhaseReceive{PermitID: id, BindingName: c.BindingName, SettlementToken: token, HTTPStatus: 200, TransportCompleted: true, CompletedAt: at.Add(-time.Millisecond), OriginalReturn: []byte(`{"ci":"synthetic-admission-prerequisite"}`)}, Observed: &model.CapacityNativeWorkerPhaseObservation{Applied: true}}
			raw, e := json.Marshal(r)
			if e != nil {
				return e
			}
			if _, e = tx.ExecContext(t.Context(), `INSERT INTO public.capacity_native_worker_phase_permits(id,attempt_id,policy_id,namespace,action,state,revision,record,issued_at,expires_at)VALUES($1,$2,$3,$4,$5,'observed',1,$6,$7,$8)`, id, a.ID, a.PolicyID, a.Namespace, action, raw, at.Add(-time.Minute), c.ExpiresAt); e != nil {
				return e
			}
		}
		actual.State = "admitted"
		actual.Revision++
		actual.UpdatedAt = at
		if e = nativeAttemptWriteTx(t.Context(), tx, actual, nil, false, nil); e != nil {
			return e
		}
		a = actual
		return nil
	})
	if e != nil {
		t.Fatal("admitted prerequisite history", e)
	}
	f.a = a
	r := &nativeAdmittedPGRuntime{nativeMemberReceivingRuntime: f.store.state.runtime.(*nativeMemberReceivingRuntime), store: f.store, f: f.f, network: network, pod: model.CapacityNativeWorkerMemberPod{Namespace: "infra", Name: "nw-admitted-pod", UID: uuid.NewString(), ResourceVersion: "pod-1"}}
	catalog, cut, _, _ := nativeMemberInstallerRevisionCutFixture(t)
	lineage := append([]model.CapacityNativeWorkerMemberController{}, cut.Lineage[catalog.signed.Catalog.Revisions[0].RevisionSHA256]...)
	nativeRevisionEnableZeroIdle(t, &catalog)
	now := time.Now().UTC()
	catalog.now = now
	catalog.signed.Catalog.RealmUID, catalog.signed.Catalog.PoolUID = f.f.p.NativeWorkerPoolBinding.RealmUID, f.f.p.NativeWorkerPoolBinding.PoolUID
	catalog.signed.Catalog.NotBefore, catalog.signed.Catalog.NotAfter = now.Add(-time.Minute), now.Add(2*time.Minute)
	for i := range catalog.signed.Catalog.Revisions {
		catalog.signed.Catalog.Revisions[i].NotBefore, catalog.signed.Catalog.Revisions[i].NotAfter = catalog.signed.Catalog.NotBefore, catalog.signed.Catalog.NotAfter
	}
	nativeRevisionSign(t, &catalog)
	catalog.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(catalog.signed.Catalog)
	v := nativeRevisionVerify(t, catalog)
	cut.Binding, cut.Catalogs = catalog.binding, []*NativeWorkerMemberVerifiedRevisionCatalog{v}
	cut.Lineage = map[string][]model.CapacityNativeWorkerMemberController{catalog.signed.Catalog.Revisions[0].RevisionSHA256: lineage}
	r.cut = cut
	r.authority.SystemSourceCommit, r.authority.KubeletVersion, r.authority.AgentConfigPath = a.Execution.BootstrapSourceCommit, "v1.34.6+k3s1", "/etc/rancher/k3s/config.yaml"
	r.authority.ConfiguredKubeletArgs = []string{"pod-manifest-path=", "manifest-url=", "cloud-provider="}
	owner := r.current.state
	owner.systemSource, owner.revisionBinding = r.authority.SystemSourceCommit, &catalog.binding
	owner.resolve = func(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
		projection := nativeMemberCloneProjection(r.projection)
		r.mu.Lock()
		revisionCut, e := nativeMemberRevisionCutClone(r.cut)
		r.mu.Unlock()
		if e != nil || nativeMemberProjectionSHA(projection) != sha {
			return NativeWorkerMemberVerifiedFence{}, errNativeMember
		}
		end := nativeMemberMin(projection.ObservedAt.Add(30*time.Second), catalog.signed.Catalog.NotAfter)
		if r.providerCutAge > 0 {
			end = nativeMemberMin(end, projection.ObservedAt.Add(r.providerCutAge))
		}
		if r.network.preparingRemove.Load() && r.networkCutAge > 0 {
			end = nativeMemberMin(end, projection.ObservedAt.Add(r.networkCutAge))
			r.network.networkMu.Lock()
			r.network.issueCutEnd = end
			r.network.networkMu.Unlock()
			if r.networkCutReady != nil {
				r.networkCutOnce.Do(func() { close(r.networkCutReady) })
				select {
				case <-r.networkCutRelease:
				case <-ctx.Done():
					return NativeWorkerMemberVerifiedFence{}, ctx.Err()
				}
			}
		}
		return NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{Context: c, ContextSHA256: nativeMemberDigest(c), ProjectionSHA256: sha, OwnerScopeSHA256: owner.ownerScopeSHA256, SystemSourceCommit: owner.systemSource, CustodyReference: "ci-synthetic-current-cut/no-system-provider", WorkloadSnapshotSHA256: nativeMemberCurrentRevisionSnapshotSHA(revisionCut), ValidUntil: end, Projection: projection, revisions: revisionCut}}, nil
	}
	if e = NativeWorkerMemberAcceptRevisionCatalog(t.Context(), f.f.db, f.f.policy, owner.ownerScopeSHA256, catalog.binding, v); e != nil {
		t.Fatal(e)
	}
	f.store.state.runtime, f.store.state.authority, f.store.state.network, f.store.state.retirementReader = r, r.authority, network, r
	f.store.state.prepareAdmittedProvider = r.prepareProvider
	// Fixture prior grow completion; this does not assert real phase/factory
	// qualification. The following down proposal, Claim and dispatch are real.
	_, e = f.f.store.transactionWithTx(t.Context(), f.f.policy, func(_ model.CapacityPolicySpec, old *model.CapacityIntent, at time.Time, _ *sql.Tx) (model.CapacityIntent, string, error) {
		next := *old
		next.Phase = "promoted"
		next.LeaseOwner, next.LeaseExecutorID, next.LeaseExpiresAt = "", "", nil
		next.Decision.Clock.LastActionAt = at.Add(-10 * time.Second)
		return next, "", nil
	})
	if e != nil {
		t.Fatal(e)
	}
	r.refreshCut(a, now)
	if option.profileTransition {
		return nativeAdmittedPG{base: f, runtime: r, owner: f.f.store}
	}
	assessment, e := r.assessment(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.f.store.Assess(t.Context(), f.f.policy, assessment); e != nil {
		t.Fatal(e)
	}
	select {
	case <-time.After(1100 * time.Millisecond):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	assessment, e = r.assessment(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	proposal, e := f.f.store.Assess(t.Context(), f.f.policy, assessment)
	if e != nil || proposal.Decision.Action != "drain" {
		t.Fatal("actual down proposal", e)
	}
	claimed, e := f.f.store.Claim(t.Context(), f.f.policy, proposal.Generation, assessment)
	if e != nil || claimed.Phase != "draining" {
		t.Fatal("actual shrink Claim", e)
	}
	job := nativeAdmittedPGDispatch(t, f.f)
	ownerStore := f.f.store
	ownerStore.OriginalRunID = job.RunID
	return nativeAdmittedPG{f, r, ownerStore, job}
}

func (r *nativeAdmittedPGRuntime) refreshCut(a model.CapacityNativeWorkerAttempt, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	approval := r.cut.Catalogs[0].signed.Catalog.Revisions[0]
	stable := r.cut.Binding.StableContracts[0]
	dp := r.cut.Lineage[approval.RevisionSHA256][1]
	dp.ResourceVersion = "dp-1"
	dp.ObservedGeneration = dp.Generation
	roster := model.CapacityNativeWorkerWorkloadRoster{Schema: model.CapacityNativeWorkerWorkloadRosterSchema, Namespace: stable.Namespace, ContractID: stable.ID, DeploymentUID: stable.DeploymentUID, ActiveRevisionSHA256: approval.RevisionSHA256, Pods: []model.CapacityNativeWorkerWorkloadRosterPod{}}
	if !r.podGone {
		name, _ := capacity.NativeWorkerBootstrapNodeName(a)
		phase := "Running"
		if r.terminal.Load() {
			phase = "Succeeded"
		}
		roster.Pods = append(roster.Pods, model.CapacityNativeWorkerWorkloadRosterPod{Namespace: r.pod.Namespace, Name: r.pod.Name, UID: r.pod.UID, ResourceVersion: r.pod.ResourceVersion, NodeName: name, Phase: phase, ReplicaSetUID: approval.Identity.ReplicaSetUID, ContractID: stable.ID, RevisionSHA256: approval.RevisionSHA256})
	}
	r.cut.Workloads = map[string]nativeMemberWorkloadCurrent{stable.ID: {Deployment: dp, DesiredReplicas: 0, ActiveRevisionSHA256: approval.RevisionSHA256, ObservedAt: now, Roster: roster}}
}

func nativeAdmittedPGRegistration(a model.CapacityNativeWorkerAttempt, registration string) model.CapacityNativeWorkerRegistryEntry {
	return model.CapacityNativeWorkerRegistryEntry{NodeUID: a.NodeUID, ProviderID: a.Physical.ProviderID, Profile: a.Profile, PhysicalSpecSHA256: a.PhysicalSpecSHA256, RegistrationBindingSHA256: registration, CapacityPolicyID: a.PolicyID.String(), IntentGeneration: a.Generation, FencingToken: a.FencingToken, CreationProofSHA256: a.BirthSHA256, Admission: model.CapacityNativeWorkerRegistryAdmission{State: "admitted", ReceiptSHA256: strings.Repeat("6", 64), NetworkBindingSHA256: a.NetworkBindingSHA256, WarmupEvidenceSHA256: strings.Repeat("7", 64), PhysicalQualificationSHA256: a.QualificationEvidenceSHA256}}
}

func (r *nativeAdmittedPGRuntime) assessment(ctx context.Context) (model.CapacityAssessment, error) {
	r.mu.Lock()
	cordoned, nodeGone, registryGone := r.cordoned, r.nodeGone, r.registryGone
	r.mu.Unlock()
	now := time.Now().UTC()
	var raw []byte
	var a model.CapacityNativeWorkerAttempt
	if e := r.f.db.QueryRowContext(ctx, `SELECT attempt FROM public.capacity_native_worker_attempts WHERE policy_id=$1 ORDER BY (attempt->>'created_at')::timestamptz,id LIMIT 1`, r.f.policy.ID).Scan(&raw); e != nil {
		return model.CapacityAssessment{}, e
	}
	if e := json.Unmarshal(raw, &a); e != nil {
		return model.CapacityAssessment{}, e
	}
	pool := *r.f.pool
	pool.ObservedAt = now
	pool.Nodes = []model.CapacityNativeWorkerNode{}
	pool.AbsentRegistrations = nil
	if !nodeGone && !r.prematureAbsent.Load() {
		pool.Nodes = append(pool.Nodes, model.CapacityNativeWorkerNode{NodeUID: a.NodeUID, NodeResourceVersion: "node-1", ProviderID: a.Physical.ProviderID, Provider: a.Provider, Profile: a.Profile, PoolUID: a.PoolUID, RegistrationEpoch: a.PoolEpoch, RegistrationBindingSHA256: r.f.p.NativeWorkerPoolBinding.Profiles[0].RegistrationBindingSHA, PhysicalSpecSHA256: a.PhysicalSpecSHA256, CurrentRegistration: true, CapacityPolicyID: a.PolicyID.String(), IntentGeneration: a.Generation, FencingToken: a.FencingToken, RegistrationReceiptSHA256: a.BirthSHA256, Ready: true, SchedulingAdmitted: !cordoned, Unschedulable: cordoned, AdmissionReceiptSHA256: strings.Repeat("6", 64), AdmissionRegistryUID: a.Registry.UID, AdmissionRegistryResourceVersion: pool.OwnerResourceVersion, ReadyObservedAt: now, AllocatableMilliCPU: 1000, AllocatableMemoryBytes: 1 << 30})
	}
	if (nodeGone || r.prematureAbsent.Load()) && !registryGone {
		entry := nativeAdmittedPGRegistration(a, r.f.p.NativeWorkerPoolBinding.Profiles[0].RegistrationBindingSHA)
		if r.absentDrift.Load() {
			entry.Admission.WarmupEvidenceSHA256 = strings.Repeat("8", 64)
		}
		pool.AbsentRegistrations = []model.CapacityNativeWorkerRegistryEntry{entry}
		r.absentReads.Add(1)
	}
	value := .1
	if r.pressure.Load() {
		value = .9
	}
	assessment := r.f.a
	assessment.Evidence = append([]model.CapacityEvidence(nil), r.f.a.Evidence...)
	for i := range assessment.Evidence {
		e := &assessment.Evidence[i]
		e.Value, e.RangeMin, e.RangeMax = &value, &value, &value
		e.SourceSampledAt, e.WindowStart, e.WindowEnd = now, now.Add(-time.Minute), now
	}
	assessment.NativeWorkerPool = &pool
	assessment.Market = r.f.market
	var e error
	assessment.Snapshot, e = capacity.NativeWorkerAdmittedRetirementPoolSnapshot(r.f.p, &pool, now)
	// The original fixture observer is a protected source, not caller input.
	*r.f.pool = pool
	return assessment, e
}

func (r *nativeAdmittedPGRuntime) Facts(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext) (capacity.NativeWorkerMemberFacts, error) {
	b, pool := r.spec.NativeWorkerLifecycleBinding.Members, r.spec.NativeWorkerPoolBinding
	reader := NativeWorkerMemberCaller{Role: NativeMemberReaderRole, Binding: b.Reader}
	read, e := r.store.Read(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: reader.Binding.Name, PermitID: c.PermitID}, reader)
	if e != nil {
		return capacity.NativeWorkerMemberFacts{}, e
	}
	now := time.Now().UTC()
	r.refreshCut(a, now)
	r.mu.Lock()
	cordoned, podGone, nodeGone, registryGone := r.cordoned, r.podGone, r.nodeGone, r.registryGone
	r.mu.Unlock()
	phase := phaseAuthorityTestHeader(r.spec)
	phase.SourceCommit, phase.Adapter, phase.BindingName, phase.BindingScopeSHA256 = b.Reader.SourceCommit, b.Reader.Adapter, b.Reader.Name, b.Reader.ScopeSHA256
	phase.Registry.RealmNamespace = pool.RegistryRef.Namespace
	phase.ObservedAt, phase.CandidateSelected, phase.RequestedProviderID, phase.RequestedCreationProofSHA256 = now, true, a.Physical.ProviderID, a.BirthSHA256
	phase.Registrations = []model.CapacityNativeWorkerRegistryEntry{}
	if !registryGone {
		phase.Registrations = append(phase.Registrations, nativeAdmittedPGRegistration(a, pool.Profiles[0].RegistrationBindingSHA))
	}
	phase.Candidates = []model.CapacityNativeWorkerPhaseCandidate{}
	if nodeGone {
		phase.CandidateAbsenceProven = true
	} else {
		candidate := model.CapacityNativeWorkerPhaseCandidate{NodeName: c.Node.Name, NodeUID: a.NodeUID, NodeResourceVersion: "node-1", ProviderID: a.Physical.ProviderID, PoolUIDLabel: pool.PoolUID, CreationProofSHA256Label: a.BirthSHA256, ProfileLabel: a.Profile, PhysicalSpecSHA256Label: a.PhysicalSpecSHA256, PolicyIDLabel: a.PolicyID.String(), Ready: true, Unschedulable: cordoned, Heartbeat: model.CapacityNativeWorkerPhaseHeartbeat{Present: true, Fresh: true, UID: uuid.NewString(), ResourceVersion: "heartbeat-1", ObservedAt: now}, AllocatableKnown: true, AllocatableMilliCPU: 1000, AllocatableMemoryBytes: 1 << 30, Taints: []model.CapacityNativeWorkerPhaseTaint{{Key: capacity.NativeWorkerReservedTaint, Value: pool.PoolUID, Effect: "NoSchedule"}}, Addresses: []model.CapacityNativeWorkerPhaseAddress{{Type: "InternalIP", Address: a.OverlayIPv4}}, Registrations: append([]model.CapacityNativeWorkerRegistryEntry{}, phase.Registrations...)}
		// These are synthetic reads of the SAME admitted Attempt's immutable
		// Node labels, not labels inferred or authorized by retirement.
		switch r.candidateLabelFault {
		case "node-label-birth":
			candidate.CreationProofSHA256Label = ""
		case "node-label-profile":
			candidate.ProfileLabel = ""
		case "node-label-physical":
			candidate.PhysicalSpecSHA256Label = ""
		case "node-label-policy":
			candidate.PolicyIDLabel = ""
		}
		phase.Candidates = append(phase.Candidates, candidate)
	}
	pods := []model.CapacityNativeWorkerMemberPodFact{}
	if !podGone {
		approval := r.cut.Catalogs[0].signed.Catalog.Revisions[0]
		pods = append(pods, model.CapacityNativeWorkerMemberPodFact{Identity: r.pod, NodeName: c.Node.Name, Phase: "Running", TerminationGraceSeconds: 30, Finalizers: []string{}, Controllers: append([]model.CapacityNativeWorkerMemberController{}, r.cut.Lineage[approval.RevisionSHA256]...), PDBs: []model.CapacityNativeWorkerMemberPDB{}, StorageKinds: []string{"downward_api"}, ContractID: approval.Identity.ContractID, ContractMatched: true, WorkloadRevisionSHA256: approval.RevisionSHA256})
	}
	active := len(pods)
	if len(pods) > 0 && r.terminal.Load() {
		pods[0].Phase = "Succeeded"
		active = 0
	}
	if len(pods) > 0 && r.pdbDenied.Load() {
		pods[0].PDBs = []model.CapacityNativeWorkerMemberPDB{{Namespace: r.pod.Namespace, Name: "ci-deny-pdb", UID: uuid.NewString(), ResourceVersion: "pdb-1", Generation: 1, ObservedGeneration: 1, DisruptedPods: map[string]time.Time{}, DisruptionsAllowed: 0}}
	}
	in := model.CapacityNativeWorkerAbortInventoryObservation{Schema: "native_worker_abort_inventory_v1", SourceCommit: b.Reader.SourceCommit, BindingScopeSHA256: b.Reader.ScopeSHA256, Adapter: b.Reader.Adapter, BindingName: b.Reader.Name, Requested: model.CapacityNativeWorkerAbortInventoryRequest{BindingName: b.Reader.Name, ProviderID: a.Physical.ProviderID, CreationProofSHA256: a.BirthSHA256, NodeName: c.Node.Name}, ObservedAt: now, Phase: phase, BeforePhaseEvidence: phase.EvidenceSHA256, TargetActivePods: active, Complete: true, PodsComplete: true, PodsAllNamespaces: true, PodCollectionVersion: "all-node-pods-1", TargetPodEvidenceSHA256: strings.Repeat("2", 64), EvidenceSHA256: strings.Repeat("3", 64)}
	o := model.CapacityNativeWorkerMemberObservation{Schema: model.CapacityNativeWorkerMemberObservationSchema, BindingName: b.Reader.Name, PermitID: c.PermitID, SourceCommit: b.Reader.SourceCommit, ScopeSHA256: b.Reader.ScopeSHA256, Adapter: b.Reader.Adapter, ContextSHA256: capacity.NativeWorkerMemberContextSHA(c), ReadID: read.ReadID, ObservedAt: now, Inventory: in, Pods: pods, ControllerReadsComplete: true, PDBReadsComplete: true, StorageReadsComplete: true, Complete: true}
	if !nodeGone && c.Action != "delete_node" && c.Action != "retire_registry" {
		configz := []byte(`{"kubeletconfig":{"enableServer":true,"enableDebuggingHandlers":true,"port":10250,"authorization":{"mode":"Webhook"},"authentication":{"x509":{"clientCAFile":"/ci/fixture/ca.crt"},"anonymous":{"enabled":false}},"staticPodPath":"","staticPodURL":""}}`)
		if e = r.store.ReceiveRead(ctx, model.CapacityNativeWorkerMemberReadOriginal{Schema: model.CapacityNativeWorkerMemberReadOriginalSchema, BindingName: b.Reader.Name, PermitID: c.PermitID, ReadID: read.ReadID, Kind: "kubelet_configz", HTTPStatus: 200, OriginalReturn: configz, CaptureComplete: true, TransportCompleted: true, CompletedAt: now}, reader); e != nil {
			return capacity.NativeWorkerMemberFacts{}, e
		}
		o.Configuration = &model.CapacityNativeWorkerKubeConfigurationObservation{Schema: model.CapacityNativeWorkerKubeConfigurationSchema, NodeName: c.Node.Name, NodeUID: a.NodeUID, NodeResourceVersion: "node-1", KubeletVersion: r.authority.KubeletVersion, EndpointIPv4: a.OverlayIPv4, ServerLeafSHA256: strings.Repeat("4", 64), ObservedAt: now, HTTPStatus: 200, ConfigurationPresent: true, ReadComplete: true, PrivateOriginalRef: read.ReadID}
	}
	o.PodRosterSHA256 = capacity.NativeWorkerMemberPodRosterSHA(pods)
	_, fence, e := r.AllocatorFence(ctx, a)
	if e != nil {
		return capacity.NativeWorkerMemberFacts{}, e
	}
	bootstrap := model.CapacityNativeWorkerPlacementBootstrapObservation{Schema: model.CapacityNativeWorkerPlacementBootstrapSchema, SourceCommit: a.Execution.BootstrapSourceCommit, AttemptID: a.ID.String(), LaunchSHA256: a.LaunchSHA256, ProviderID: a.Physical.ProviderID, NodeName: c.Node.Name, ObservedAt: now, AgentPID: 123, AgentStartTicks: 456, ActualAgentArgv: []string{"/usr/local/bin/k3s agent"}, AgentConfigPath: r.authority.AgentConfigPath, ConfiguredKubeletArgs: append([]string{}, r.authority.ConfiguredKubeletArgs...), ConfiguredNodeIPv4: a.OverlayIPv4, AgentConfigComplete: true}
	binding := r.spec.NativeWorkerLifecycleBinding.PhysicalObservers[0]
	out := capacity.NativeWorkerMemberFacts{Observation: o, Fence: fence, Bootstrap: bootstrap, Physical: &capacity.NativeWorkerMemberPhysicalFact{Physical: *a.Physical, Adapter: binding.Adapter, SourceCommit: binding.SourceCommit, ScopeSHA256: binding.ScopeSHA256, ObservedAt: now, EvidenceSHA256: strings.Repeat("5", 64)}}
	out.ValidUntil = capacity.NativeWorkerMemberFactsValidUntil(r.spec, a, out)
	if r.ready != nil && r.pauseProviderFacts.Load() {
		r.readyOnce.Do(func() { close(r.ready) })
		select {
		case <-r.release:
		case <-ctx.Done():
			return capacity.NativeWorkerMemberFacts{}, ctx.Err()
		}
	}
	return out, nil
}

func (r *nativeAdmittedPGRuntime) Observe(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext) (model.CapacityNativeWorkerMemberObservation, error) {
	f, e := r.Facts(ctx, a, c)
	return f.Observation, e
}

func (r *nativeAdmittedPGRuntime) Send(ctx context.Context, c model.CapacityNativeWorkerMemberContext) error {
	caller := NativeWorkerMemberCaller{Role: NativeMemberWriterRole, Binding: r.spec.NativeWorkerLifecycleBinding.Members.Writer}
	g, e := r.store.Redeem(ctx, model.CapacityNativeWorkerMemberSelectors{BindingName: caller.Binding.Name, PermitID: c.PermitID}, caller)
	if e != nil {
		return e
	}
	var private struct {
		Schema            string                                  `json:"schema"`
		Context           model.CapacityNativeWorkerMemberContext `json:"context"`
		State             string                                  `json:"state"`
		MutationPermitted bool                                    `json:"mutation_permitted"`
		SettlementToken   string                                  `json:"settlement_token"`
	}
	var b strings.Builder
	if e = g.WritePrivateJSON(&b); e != nil {
		return e
	}
	if e = json.Unmarshal([]byte(b.String()), &private); e != nil || !private.MutationPermitted {
		return errNativeMember
	}
	// The actual SDK member decoder requires canonical UTC in its wire,
	// including each cordon/evict/delete/registry grant, not just the provider.
	var wire struct {
		Context struct {
			NotAfter string `json:"not_after"`
		} `json:"context"`
	}
	if e = json.Unmarshal([]byte(b.String()), &wire); e != nil || wire.Context.NotAfter != private.Context.NotAfter.UTC().Format(time.RFC3339Nano) {
		return fmt.Errorf("synthetic SDK member grant wire requires canonical UTC")
	}
	r.memberCalls.Add(1)
	r.mu.Lock()
	switch c.Action {
	case "cordon":
		r.cordoned = true
	case "evict_pod":
		r.podGone = true
	case "delete_node":
		r.nodeGone = true
	case "retire_registry":
		r.registryGone = true
	default:
		r.mu.Unlock()
		return errNativeMember
	}
	r.mu.Unlock()
	return r.store.Receive(ctx, model.CapacityNativeWorkerMemberReceive{Schema: model.CapacityNativeWorkerMemberReceiveSchema, BindingName: caller.Binding.Name, PermitID: c.PermitID, SettlementToken: private.SettlementToken, HTTPStatus: 200, OriginalReturn: []byte(`{"kind":"Status","apiVersion":"v1","status":"Success"}`), CaptureComplete: true, TransportCompleted: true, CompletedAt: time.Now().UTC()}, caller)
}

func (r *nativeAdmittedPGRuntime) prepareProvider(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerAdmittedRetirementContext) (func() error, error) {
	return func() (result error) {
		defer func() {
			if r.providerResult != nil {
				r.providerResult <- result
			}
		}()
		selector := model.CapacityNativeWorkerMemberSelectors{BindingName: a.Execution.BindingName, PermitID: c.PermitID}
		caller, e := r.store.ResolveAdmittedRetirementCaller(ctx, selector, a.Execution.Adapter.ManifestID, a.Execution.SDKSourceCommit, map[string]bool{"destroy_native_worker": true})
		if e != nil {
			return e
		}
		read, e := r.store.ReadAdmittedRetirement(ctx, selector, caller)
		if e != nil || read.Redeemable || read.MutationPermitted || read.Context != c {
			return errNativeMember
		}
		if r.ready != nil {
			r.pauseProviderFacts.Store(true)
		}
		g, e := r.store.RedeemAdmittedRetirement(ctx, selector, caller)
		if e != nil {
			return e
		}
		defer g.Close()
		var private struct {
			Schema            string                                              `json:"schema"`
			Context           model.CapacityNativeWorkerAdmittedRetirementContext `json:"context"`
			State             string                                              `json:"state"`
			MutationPermitted bool                                                `json:"mutation_permitted"`
			SettlementToken   string                                              `json:"settlement_token"`
		}
		var b strings.Builder
		if e = g.WritePrivateJSON(&b); e != nil {
			return e
		}
		if e = json.Unmarshal([]byte(b.String()), &private); e != nil || !private.MutationPermitted {
			return errNativeMember
		}
		r.providerCalls.Add(1)
		r.mu.Lock()
		r.providerGone = true
		r.mu.Unlock()
		if r.noOriginal.Load() {
			return nil
		}
		body, e := json.Marshal(nativeMemberProviderAWSPublisherFixture{Schema: "aws_native_worker_delete_original_return_v1", AttemptID: a.ID.String(), PermitID: c.PermitID, Action: "TerminateInstances", HTTPStatus: 500, RequestID: "ci-actual-framing-only", TransportCompleted: true, Body: []byte("synthetic closed provider return, not deletion truth")})
		if e != nil {
			return e
		}
		return r.store.ReceiveAdmittedRetirement(ctx, model.CapacityNativeWorkerAdmittedRetirementReceive{Schema: model.CapacityNativeWorkerAdmittedRetirementReceiveSchema, BindingName: caller.BindingName, PermitID: c.PermitID, SettlementToken: private.SettlementToken, OriginalReturn: body, CaptureComplete: true}, caller)
	}, nil
}

func (r *nativeAdmittedPGRuntime) ObserveAdmittedRetirement(_ context.Context, _ model.Manifest, a model.CapacityNativeWorkerAttempt) (model.CapacityNativeWorkerAbortObservation, error) {
	r.mu.Lock()
	gone, nodeGone, registryGone, podGone, cordoned := r.providerGone, r.nodeGone, r.registryGone, r.podGone, r.cordoned
	r.mu.Unlock()
	r.network.networkMu.Lock()
	networkAbsent := !r.network.installed
	r.network.networkMu.Unlock()
	pool := r.spec.NativeWorkerPoolBinding
	o := model.CapacityNativeWorkerAbortObservation{Physical: *a.Physical, RealmUID: pool.RealmUID, PoolUID: a.PoolUID, Owner: pool.Owner, Epoch: a.PoolEpoch, Registry: a.Registry, RegistryResourceVersion: "31", ExecutionScopeSHA256: a.Execution.ScopeSHA256, ObservedAt: time.Now().UTC(), ProviderOutcome: "present", ProviderEvidenceSHA256: strings.Repeat("1", 64), NodeState: "admitted", NodeUID: a.NodeUID, NodeProviderID: a.Physical.ProviderID, NodeResourceVersion: "node-1", NodeEvidenceSHA256: strings.Repeat("2", 64), NodesComplete: true, PodsComplete: true, ApplicationPods: 1, Unschedulable: cordoned, RegistryEntryAbsent: registryGone, RegistryEvidenceSHA256: strings.Repeat("3", 64), NetworkPeerAbsent: networkAbsent, IPAMEntryAbsent: networkAbsent, NetworkEvidenceSHA256: strings.Repeat("4", 64), AncillaryChargesClosed: gone, ChargeEvidenceSHA256: strings.Repeat("5", 64)}
	if gone {
		o.ProviderOutcome = "not_found"
	}
	if nodeGone {
		o.NodeState, o.NodeUID, o.NodeProviderID, o.NodeResourceVersion = "none_confirmed", "", "", ""
	}
	if podGone {
		o.ApplicationPods = 0
	}
	return o, nil
}

func (f nativeAdmittedPG) diagnostic(t *testing.T) string {
	t.Helper()
	rows, e := f.base.f.db.QueryContext(t.Context(), `SELECT action,state,count(*) FROM public.capacity_native_worker_member_permits WHERE policy_id=$1 GROUP BY action,state ORDER BY action,state`, f.base.f.policy.ID)
	if e != nil {
		return "bounded-state-query-unavailable"
	}
	defer rows.Close()
	parts := []string{}
	for rows.Next() {
		var action, state string
		var count int
		if rows.Scan(&action, &state, &count) != nil {
			return "bounded-state-scan-unavailable"
		}
		parts = append(parts, fmt.Sprintf("%s/%s=%d", action, state, count))
	}
	return strings.Join(parts, ",")
}

func TestNativeMemberAdmittedRetirementPostgresActualStoreChainAndTerminalPod(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprint("terminal-", terminal), func(t *testing.T) {
			f := nativeAdmittedPGFixture(t)
			f.runtime.terminal.Store(terminal)
			// The caller cutoff has a submicrosecond tail that PostgreSQL
			// would round up. Provider JSON keeps the exact UTC instant.
			// The network grant uses the earlier representable instant.
			deadline := time.Now().Add(20 * time.Second).Truncate(time.Microsecond).Add(900 * time.Nanosecond).In(time.FixedZone("ci-retirement-deadline", 3*60*60))
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			completed, e := f.base.store.RetireAdmitted(ctx, f.owner, f.runtime.assessment)
			if e != nil {
				t.Fatalf("actual admitted chain held: %v; provider=%d member=%d network=%d states=%s network_boundary=%s", e, f.runtime.providerCalls.Load(), f.runtime.memberCalls.Load(), f.runtime.network.calls.Load(), f.diagnostic(t), f.runtime.network.removeBoundary())
			}
			if f.runtime.absentReads.Load() < 1 {
				t.Fatal("chain skipped actual Node-absent/registration-present observations")
			}
			if completed.Phase != "promoted" || completed.Assessment.Snapshot.Units != 0 || completed.LeaseExpiresAt != nil || f.runtime.providerCalls.Load() != 1 || f.runtime.memberCalls.Load() != 4 || f.runtime.network.calls.Load() != 2 {
				t.Fatal("chain omitted or repeated an effect")
			}
			var wrapperEnd, providerEnd string
			if e = f.base.f.db.QueryRowContext(ctx, `SELECT context->>'not_after',record#>>'{provider_context,not_after}' FROM public.capacity_native_worker_member_permits WHERE attempt_id=$1 AND action='provider_destroy'`, f.base.a.ID).Scan(&wrapperEnd, &providerEnd); e != nil || wrapperEnd != deadline.UTC().Format(time.RFC3339Nano) || providerEnd != wrapperEnd {
				t.Fatal("provider grant changed the original deadline instant or failed canonical UTC custody", e)
			}
			var networkEnd string
			var storedEnd time.Time
			if e = f.base.f.db.QueryRowContext(ctx, `SELECT record#>>'{context,expires_at}', expires_at FROM public.capacity_native_worker_network_permits WHERE attempt_id=$1 AND action='remove'`, f.base.a.ID).Scan(&networkEnd, &storedEnd); e != nil {
				t.Fatal("immutable network grant missing", e)
			}
			end, e := time.Parse(time.RFC3339Nano, networkEnd)
			f.runtime.network.networkMu.Lock()
			originalEnd := f.runtime.network.removeExpiry
			f.runtime.network.networkMu.Unlock()
			if e != nil || end.Location() != time.UTC || end.After(deadline) || !end.Equal(originalEnd) ||
				!end.Equal(storedEnd) || networkEnd != end.UTC().Format(time.RFC3339Nano) {
				t.Fatal("network grant exceeded or changed the original caller deadline", e, f.runtime.network.removeBoundary())
			}
			a, e := f.base.store.state.workers.Read(ctx, f.base.f.policy, f.base.a.ID)
			if e != nil || a.State != "absent" {
				t.Fatal("composed absence not atomic", e)
			}
			var birthGeneration, shrinkGeneration int64
			var plans, originals int
			if e = f.base.f.db.QueryRowContext(ctx, `SELECT count(*),min((identity#>>'{admitted_parent,intent_generation}')::bigint) FROM public.capacity_native_worker_member_plans WHERE attempt_id=$1 AND mode='admitted' AND state='settled'`, a.ID).Scan(&plans, &shrinkGeneration); e != nil || plans != 1 {
				t.Fatal("retained admitted plan missing", e)
			}
			birthGeneration = a.Generation
			if shrinkGeneration == birthGeneration {
				t.Fatal("retirement borrowed original grow generation")
			}
			if e = f.base.f.db.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_member_permits WHERE attempt_id=$1 AND action='provider_destroy' AND state='observed' AND record ? 'original' AND record#>>'{provider_context,permit_origin}'='admitted_retirement_v1'`, a.ID).Scan(&originals); e != nil || originals != 1 {
				t.Fatal("separate immutable provider custody missing", e)
			}
			var providerEvents, memberEvents int
			if e = f.base.f.db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE type='aws.native_worker.destroyed'),count(*) FILTER(WHERE type='kubernetes.native_worker_pool_member.destroyed') FROM public.event_log WHERE aggregate_id IN(SELECT id::text FROM public.capacity_native_worker_member_plans WHERE attempt_id=$1 AND mode='admitted')`, a.ID).Scan(&providerEvents, &memberEvents); e != nil || providerEvents != 1 || memberEvents != 1 {
				t.Fatal("composed destroyed events missing or duplicated", e, providerEvents, memberEvents)
			}
			// Shutdown custody must recognize both provider families distinctly.
			f.base.store.Seal()
			if e = f.base.store.ReceivingOriginalsJoined(ctx); e != nil {
				t.Fatal("full chain left unjoined originals", e)
			}
		})
	}
}

func TestNativeMemberAdmittedRetirementPostgresAbsentRegistrationRequiresOwnObservedDelete(t *testing.T) {
	for _, fault := range []string{"premature-absence", "changed-admission"} {
		t.Run(fault, func(t *testing.T) {
			f := nativeAdmittedPGFixture(t)
			if fault == "premature-absence" {
				f.runtime.prematureAbsent.Store(true)
			} else {
				f.runtime.absentDrift.Store(true)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if _, err := f.base.store.RetireAdmitted(ctx, f.owner, f.runtime.assessment); err == nil {
				t.Fatal("unowned or substituted absent registration completed retirement")
			}
			if f.runtime.absentReads.Load() == 0 {
				t.Fatal("negative never reached an actual absent-registration observation")
			}
			providers, members := f.runtime.providerCalls.Load(), f.runtime.memberCalls.Load()
			if fault == "premature-absence" && (providers != 0 || members != 0) || fault == "changed-admission" && (providers != 1 || members != 3) {
				t.Fatal("negative did not stop at its causal effect boundary", providers, members, f.diagnostic(t))
			}
			f.runtime.mu.Lock()
			registryGone := f.runtime.registryGone
			f.runtime.mu.Unlock()
			if registryGone || f.runtime.network.calls.Load() != 1 {
				t.Fatal("registry/network cleanup advanced on unproven continuity")
			}
			a, err := f.base.store.state.workers.Read(t.Context(), f.base.f.policy, f.base.a.ID)
			if err != nil || a.State == "absent" {
				t.Fatal("incomplete continuity erased the retained Attempt", err)
			}
		})
	}
}

// The missing-original adversary starts only after real cordon/eviction custody
// has completed. Preparing the Node is a separate, existing positive 20-second
// scope; the provider invocation below still has its original four-second cap.
// A caller timeout before the provider boundary is never evidence of missing
// provider custody, and this fixture cannot proceed on only synthetic flags.
func (f nativeAdmittedPG) reachMissingOriginalProviderBoundary(t *testing.T) uuid.UUID {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var reached atomic.Bool
	boundary := errors.New("CI fixture reached the observed pre-provider boundary")
	counts := func(ctx context.Context) (int, int, int, int, string, error) {
		var plans, cordons, evictions, providers int
		var planID string
		err := f.base.f.db.QueryRowContext(ctx, `SELECT count(DISTINCT p.id),
 count(*) FILTER(WHERE c.action='cordon' AND c.state='observed'),
 count(*) FILTER(WHERE c.action='evict_pod' AND c.state='observed'),
 count(*) FILTER(WHERE c.action='provider_destroy'),COALESCE(min(p.id::text),'')
 FROM public.capacity_native_worker_member_plans p
 JOIN public.capacity_native_worker_member_permits c ON c.plan_id=p.id AND c.attempt_id=p.attempt_id AND c.policy_id=p.policy_id AND c.namespace=p.namespace
 WHERE p.attempt_id=$1 AND p.policy_id=$2 AND p.namespace=$3 AND p.kind='retirement' AND p.mode='admitted'
 AND p.identity#>>'{admitted_parent,dispatch_run_id}'=$4`, f.base.a.ID, f.base.f.policy.ID, f.base.f.policy.Metadata.Namespace, f.owner.OriginalRunID.String()).Scan(&plans, &cordons, &evictions, &providers, &planID)
		return plans, cordons, evictions, providers, planID, err
	}
	refresh := func(ctx context.Context) (model.CapacityAssessment, error) {
		plans, cordons, evictions, providers, _, err := counts(ctx)
		if err != nil {
			return model.CapacityAssessment{}, err
		}
		if plans == 1 && cordons == 1 && evictions == 1 && providers == 0 {
			reached.Store(true)
			return model.CapacityAssessment{}, boundary
		}
		return f.runtime.assessment(ctx)
	}
	_, err := f.base.store.RetireAdmitted(ctx, f.owner, refresh)
	if err == nil || !reached.Load() || ctx.Err() != nil {
		t.Fatal("missing-original preparation did not reach its real provider boundary", err, ctx.Err(), f.diagnostic(t))
	}
	plans, cordons, evictions, providers, rawPlanID, err := counts(ctx)
	planID, parseErr := nativeMemberUUID(rawPlanID)
	if err != nil || parseErr != nil || plans != 1 || cordons != 1 || evictions != 1 || providers != 0 || f.runtime.memberCalls.Load() != 2 || f.runtime.providerCalls.Load() != 0 {
		t.Fatal("missing-original boundary lacks exact observed child custody", err, parseErr, plans, cordons, evictions, providers, f.diagnostic(t))
	}
	f.runtime.mu.Lock()
	nodeGone, registryGone := f.runtime.nodeGone, f.runtime.registryGone
	f.runtime.mu.Unlock()
	if nodeGone || registryGone || f.runtime.network.calls.Load() != 1 {
		t.Fatal("pre-provider preparation advanced cleanup")
	}
	return planID
}

func TestNativeMemberAdmittedRetirementPostgresMissingOriginalReboundAndPDBHold(t *testing.T) {
	for _, fault := range []string{"missing-original", "rebound", "pdb", "node-label-birth", "node-label-profile", "node-label-physical", "node-label-policy"} {
		t.Run(fault, func(t *testing.T) {
			f := nativeAdmittedPGFixture(t)
			var missingOriginalPlan uuid.UUID
			switch fault {
			case "missing-original":
				f.runtime.noOriginal.Store(true)
				missingOriginalPlan = f.reachMissingOriginalProviderBoundary(t)
			case "rebound":
				f.runtime.pressure.Store(true)
			case "pdb":
				f.runtime.pdbDenied.Store(true)
			default:
				f.runtime.candidateLabelFault = fault
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			_, retireErr := f.base.store.RetireAdmitted(ctx, f.owner, f.runtime.assessment)
			callerErr := ctx.Err()
			originalDeadline, _ := ctx.Deadline()
			if retireErr == nil {
				t.Fatal("unsafe retirement completed")
			}
			calls := f.runtime.providerCalls.Load()
			if fault == "missing-original" && calls != 1 || fault != "missing-original" && calls != 0 {
				t.Fatalf("provider mutation crossed the safety gate: provider=%d retire=%v caller=%v original_deadline=%s states=%s", calls, retireErr, callerErr, originalDeadline.UTC().Format(time.RFC3339Nano), f.diagnostic(t))
			}
			if strings.HasPrefix(fault, "node-label-") && f.runtime.memberCalls.Load() != 0 {
				t.Fatal("incomplete admitted Node identity reached the first cordon send", f.diagnostic(t))
			}
			f.runtime.mu.Lock()
			nodeGone, registryGone := f.runtime.nodeGone, f.runtime.registryGone
			f.runtime.mu.Unlock()
			if nodeGone || registryGone || f.runtime.network.calls.Load() != 1 {
				t.Fatal("cleanup advanced before complete independent provider custody")
			}
			var aborts int
			if e := f.base.f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_abort_permits WHERE attempt_id=$1`, f.base.a.ID).Scan(&aborts); e != nil || aborts != 0 {
				t.Fatal("admitted flow borrowed Abort resource", e)
			}
			if fault == "missing-original" {
				var providers, originals int
				var memberEnd, providerEnd string
				if e := f.base.f.db.QueryRowContext(t.Context(), `SELECT count(*),count(*) FILTER(WHERE record ? 'original'),COALESCE(min(context->>'not_after'),''),COALESCE(min(record#>>'{provider_context,not_after}'),'') FROM public.capacity_native_worker_member_permits WHERE plan_id=$1 AND attempt_id=$2 AND action='provider_destroy'`, missingOriginalPlan, f.base.a.ID).Scan(&providers, &originals, &memberEnd, &providerEnd); e != nil || providers != 1 || originals != 0 {
					t.Fatal("missing-original invocation did not retain exactly one provider child without an original in its original plan", e, providers, originals)
				}
				end, e := time.Parse(time.RFC3339Nano, providerEnd)
				if e != nil || memberEnd != providerEnd || providerEnd != end.UTC().Format(time.RFC3339Nano) || !end.After(originalDeadline.Add(-4*time.Second)) || end.After(originalDeadline) {
					t.Fatal("missing-original provider child exceeded or changed its four-second caller cap", e)
				}
				f.base.store.Seal()
				if e := f.base.store.ReceivingOriginalsJoined(t.Context()); e == nil {
					t.Fatal("missing provider original released key/receiving ownership")
				}
			}
		})
	}
}

// The cut is fresh before the actual manifest lock wait. The original provider
// child lifetime expires while PostgreSQL is demonstrably blocked. No stale
// pre-lock clock may mint a token or authorize the sole provider send.
func TestNativeMemberAdmittedRetirementPostgresProviderWaitUsesFinalDatabaseClock(t *testing.T) {
	f := nativeAdmittedPGFixture(t)
	f.runtime.providerCutAge = 2 * time.Second
	f.runtime.ready, f.runtime.release = make(chan struct{}), make(chan struct{})
	f.runtime.providerResult = make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	finished := make(chan error, 1)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(f.runtime.release) }) }
	var locker *sql.Tx
	defer func() {
		cancel()
		release()
		if locker != nil {
			_ = locker.Rollback()
		}
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Error("retirement borrower did not join after cancellation")
		}
	}()
	go func() { _, err := f.base.store.RetireAdmitted(ctx, f.owner, f.runtime.assessment); finished <- err }()
	select {
	case <-f.runtime.ready:
	case err := <-finished:
		finished <- err
		t.Fatal("driver returned before provider recheck", err)
	case <-ctx.Done():
		t.Fatal("provider recheck did not enter", ctx.Err())
	}
	var err error
	locker, err = f.base.f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var lockerPID int
	if err = locker.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&lockerPID); err != nil {
		t.Fatal(err)
	}
	var policyID uuid.UUID
	if err = locker.QueryRowContext(ctx, `SELECT id FROM public.manifests WHERE id=$1 FOR UPDATE`, f.base.f.policy.ID).Scan(&policyID); err != nil {
		t.Fatal(err)
	}
	var end time.Time
	if err = f.base.f.db.QueryRowContext(ctx, `SELECT (context->>'not_after')::timestamptz FROM public.capacity_native_worker_member_permits WHERE attempt_id=$1 AND action='provider_destroy' AND state='issued'`, f.base.a.ID).Scan(&end); err != nil {
		t.Fatal(err)
	}
	release()
	blocked := false
	for !blocked {
		if err = f.base.f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%manifests%')`, lockerPID).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if !blocked {
			select {
			case err := <-f.runtime.providerResult:
				t.Fatal("provider returned before the actual lock wait", err)
			case <-time.After(5 * time.Millisecond):
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	for {
		var now time.Time
		if err = f.base.f.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal(err)
		}
		if !now.Before(end.Add(time.Millisecond)) {
			break
		}
		select {
		case <-time.After(5 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err = locker.Rollback(); err != nil {
		t.Fatal(err)
	}
	locker = nil
	select {
	case err = <-f.runtime.providerResult:
		if err == nil {
			t.Fatal("expired provider child redeemed after waiting")
		}
	case <-ctx.Done():
		t.Fatal("provider callback did not return", ctx.Err())
	}
	var state, token string
	if err = f.base.f.db.QueryRowContext(ctx, `SELECT state,COALESCE(record->>'settlement_token_sha256','') FROM public.capacity_native_worker_member_permits WHERE attempt_id=$1 AND action='provider_destroy'`, f.base.a.ID).Scan(&state, &token); err != nil || state != "issued" || token != "" || f.runtime.providerCalls.Load() != 0 {
		t.Fatal("final database clock failed to fence provider exposure", err, state)
	}
}

// These are real worker transactions and manifest lock waits. External
// observations remain the same explicit synthetic fixture; no test supplies an
// expiry to the issuer or turns a serialized snapshot into authority.
func TestNativeMemberAdmittedRetirementPostgresNetworkIssueUsesOriginalCutAndCaller(t *testing.T) {
	for _, mode := range []string{"expired_cut_after_lock", "no_caller_deadline", "caller_cancelled_after_lock"} {
		t.Run(mode, func(t *testing.T) {
			f := nativeAdmittedPGFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			if mode == "no_caller_deadline" {
				cancel()
				ctx, cancel = context.WithCancel(context.WithoutCancel(t.Context()))
				if _, present := ctx.Deadline(); present {
					t.Fatal("caller unexpectedly has a deadline")
				}
			} else {
				f.runtime.networkCutAge = 2 * time.Second
				f.runtime.networkCutReady = make(chan struct{})
				f.runtime.networkCutRelease = make(chan struct{})
			}
			finished := make(chan error, 1)
			var once sync.Once
			release := func() {
				if f.runtime.networkCutRelease != nil {
					once.Do(func() { close(f.runtime.networkCutRelease) })
				}
			}
			var locker *sql.Tx
			defer func() {
				cancel()
				release()
				if locker != nil {
					_ = locker.Rollback()
				}
				select {
				case <-finished:
				case <-time.After(2 * time.Second):
					t.Error("network issue borrower did not join after cancellation")
				}
			}()
			go func() {
				_, e := f.base.store.RetireAdmitted(ctx, f.owner, f.runtime.assessment)
				finished <- e
			}()
			if mode != "no_caller_deadline" {
				select {
				case <-f.runtime.networkCutReady:
				case e := <-finished:
					finished <- e
					t.Fatal("driver returned before the actual network issue cut", e, f.runtime.network.removeBoundary())
				case <-ctx.Done():
					t.Fatal("network issue cut did not enter", ctx.Err())
				}
				var e error
				locker, e = f.base.f.db.BeginTx(t.Context(), nil)
				if e != nil {
					t.Fatal(e)
				}
				var lockerPID int
				if e = locker.QueryRowContext(t.Context(), "SELECT pg_backend_pid()").Scan(&lockerPID); e != nil {
					t.Fatal(e)
				}
				var policyID uuid.UUID
				if e = locker.QueryRowContext(t.Context(), `SELECT id FROM public.manifests WHERE id=$1 FOR UPDATE`, f.base.f.policy.ID).Scan(&policyID); e != nil {
					t.Fatal(e)
				}
				release()
				blocked := false
				for !blocked {
					if e = f.base.f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%manifests%')`, lockerPID).Scan(&blocked); e != nil {
						t.Fatal(e)
					}
					if !blocked {
						select {
						case e := <-finished:
							finished <- e
							t.Fatal("driver returned before the actual network issue lock wait", e)
						case <-time.After(5 * time.Millisecond):
						case <-ctx.Done():
							t.Fatal(ctx.Err())
						}
					}
				}
				if mode == "caller_cancelled_after_lock" {
					cancel()
				} else {
					f.runtime.network.networkMu.Lock()
					end := f.runtime.network.issueCutEnd
					f.runtime.network.networkMu.Unlock()
					if end.IsZero() {
						t.Fatal("actual original network cut deadline missing")
					}
					for {
						var now time.Time
						if e = f.base.f.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); e != nil {
							t.Fatal(e)
						}
						if !now.Before(end.Add(time.Millisecond)) {
							break
						}
						select {
						case <-time.After(5 * time.Millisecond):
						case <-ctx.Done():
							t.Fatal(ctx.Err())
						}
					}
				}
				if e = locker.Rollback(); e != nil {
					t.Fatal(e)
				}
				locker = nil
			}
			select {
			case e := <-finished:
				finished <- e
				if e == nil {
					t.Fatal("network issue ignored its missing or expired original bound")
				}
			case <-time.After(20 * time.Second):
				t.Fatal("network issue did not return after its closed boundary")
			}
			var removeRows, issueSeals int
			if e := f.base.f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_network_permits WHERE attempt_id=$1 AND action='remove'`, f.base.a.ID).Scan(&removeRows); e != nil {
				t.Fatal(e)
			}
			if e := f.base.f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_member_events e JOIN public.capacity_native_worker_member_plans p ON p.id=e.plan_id WHERE p.attempt_id=$1 AND e.kind='current_authority_network_issue'`, f.base.a.ID).Scan(&issueSeals); e != nil {
				t.Fatal(e)
			}
			if removeRows != 0 || issueSeals != 0 || f.runtime.providerCalls.Load() != 1 || f.runtime.memberCalls.Load() != 4 || f.runtime.network.calls.Load() != 1 {
				t.Fatal("network issue exposed a grant, seal or mutation past its original bound", removeRows, issueSeals, f.runtime.network.removeBoundary())
			}
			if mode != "expired_cut_after_lock" {
				var planID uuid.UUID
				if e := f.base.f.db.QueryRowContext(t.Context(), `SELECT id FROM public.capacity_native_worker_member_plans WHERE attempt_id=$1 AND mode='admitted'`, f.base.a.ID).Scan(&planID); e != nil {
					t.Fatal(e)
				}
				if _, e := f.runtime.network.store.begin(ctx, f.base.f.policy, f.base.a.ID, "remove", planID); e == nil {
					t.Fatal("same invalid caller obtained a replacement network grant")
				}
				if e := f.base.f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM public.capacity_native_worker_network_permits WHERE attempt_id=$1 AND action='remove'`, f.base.a.ID).Scan(&removeRows); e != nil || removeRows != 0 {
					t.Fatal("invalid caller retry changed immutable network history", e)
				}
			}
		})
	}
}
