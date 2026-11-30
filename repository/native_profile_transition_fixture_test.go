package repository

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	manifestengine "github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Shared declarative CI data contains no operational IDs, credentials or
// qualification. Every live Source pin below comes from the clean test binary.
func nativeProfilePolicyFixture(t *testing.T) model.CapacityPolicySpec {
	t.Helper()
	raw, err := os.ReadFile("testdata/native_profile_transition_policy.json")
	var p model.CapacityPolicySpec
	if err != nil || capacity.DecodeNativeCapacity(json.RawMessage(raw), &p) != nil {
		t.Fatal("complete profile policy fixture framing", err)
	}
	source := capacity.CurrentGuestCoreSource()
	if !nativeRuntimeCommit(source) {
		t.Fatal("profile production constructor requires clean CI VCS and -buildvcs=true")
	}
	l := p.NativeWorkerLifecycleBinding
	l.SourceCommit = source
	l.ReadinessProducer.ProbeSourceCommit, l.ReadinessProducer.CoreWorkerSourceCommit = source, source
	l.Network.TemplateSHA256 = capacity.NativeWorkerNetworkTemplateSHA256(l.Network.Template)
	for i := range p.Profiles {
		p.Profiles[i].ValidationValidUntil = time.Now().UTC().Add(time.Hour)
	}
	if err = capacity.ValidatePolicy(p); err != nil {
		t.Fatal("complete profile fixture must satisfy the unchanged whole policy validator", err)
	}
	return p
}

type nativeProfilePGRuntime struct {
	*nativeAttemptRuntime
	p model.CapacityPolicySpec
}

func (r *nativeProfilePGRuntime) SourceCommit() string { return capacity.CurrentGuestCoreSource() }
func (r *nativeProfilePGRuntime) ObservePhaseAuthority(context.Context, model.Manifest) (*model.CapacityNativeWorkerPhaseReadObservation, error) {
	b, p := r.p.NativeWorkerLifecycleBinding.PhaseObserver, r.p.NativeWorkerPoolBinding
	o := r.pool
	return &model.CapacityNativeWorkerPhaseReadObservation{
		Schema: b.Mode, SourceCommit: b.SourceCommit, Adapter: b.Adapter, BindingName: b.Name, BindingScopeSHA256: b.ScopeSHA256,
		ObservedAt: time.Now().UTC(), Complete: true, FullCollectionComplete: true, CollectionResourceVersion: o.CollectionResourceVersion,
		RegistryRegistrationsComplete: true, EvidenceSHA256: strings.Repeat("f", 64),
		Registry: model.CapacityNativeWorkerPhaseRegistry{Ref: p.RegistryRef, RealmNamespace: b.RealmNamespace, RealmUID: p.RealmUID,
			PoolUID: p.PoolUID, Owner: p.Owner, Epoch: p.ExpectedPoolEpoch, CurrentProfile: o.CurrentProfile,
			ResourceVersion: o.OwnerResourceVersion, AnnotationSHA256: strings.Repeat("a", 64)},
		Registrations: []model.CapacityNativeWorkerRegistryEntry{}, Candidates: []model.CapacityNativeWorkerPhaseCandidate{},
	}, nil
}

type nativeProfilePG struct {
	t           *testing.T
	db          *sql.DB
	p           model.CapacityPolicySpec
	policy      model.Manifest
	owner       CapacityStore
	job         CapacityDispatchJob
	store       *CapacityNativeWorkerProfileTransitionStore
	run         *nativeProfilePGRuntime
	pool        model.CapacityNativeWorkerPoolObservation
	market      model.CapacityMarketAssessment
	value       float64
	sends       int
	registrySHA string
}

// Real isolated PostgreSQL, whole policy/catalog, actual Assess/Claim/dispatch
// and the PUBLIC protected Store constructor. SDK facts are controlled fixture
// ports; this does not qualify a cloud, Kubernetes or installer deployment.
func nativeProfileCatalogPolicy(t *testing.T, db *sql.DB, p model.CapacityPolicySpec, publish ...bool) (model.CapacityPolicySpec, model.Manifest, model.Manifest) {
	t.Helper()
	insert := func(kind, name string, value any) model.Manifest {
		t.Helper()
		raw := mustNativeProfileRecordJSON(t, value)
		m, err := CreateManifestVersion(t.Context(), db, model.ManifestDocument{APIVersion: "yggdrasil.io/v1alpha1", Kind: kind,
			Metadata: model.ManifestMetadataInput{Namespace: "infra", Name: name}, Spec: raw}, fmt.Sprintf("%x", sha256.Sum256(raw)))
		if err != nil {
			t.Fatal("actual fixture catalog", err)
		}
		return m
	}
	// Replace every synthetic five-tuple with real retained catalog rows. The
	// profile roles additionally exercise the actual HTTP capability contract.
	bind := func(name string) model.CapacityMarketAdapterBinding {
		contract := model.IntegrationTypeManifestSpec{
			Provider: "kubernetes",
			Domain:   "infrastructure",
			Adapter: model.IntegrationAdapterSpec{
				Transport:      "http_json",
				Version:        "1.29.0",
				TimeoutSeconds: 25,
				Endpoints:      model.IntegrationAdapterRoute{Describe: "/rpc/describe", Execute: "/rpc/execute", Health: "/healthz"},
			},
			Capabilities:     []string{"describe", "execute"},
			CredentialSchema: model.IntegrationSchemaSpec{Mode: "none"},
			InstanceSchema:   model.IntegrationSchemaSpec{Mode: "none"},
			ResourceTypes: []model.IntegrationResourceType{{
				Name: "native_worker_pool", CanonicalPrefix: "thirdparty.kubernetes.native_worker_pool",
				IdentityTemplate: "native_worker_pool.{namespace}.{name}",
				DefaultActions:   []string{"observe_native_worker_pool", "ensure_native_worker_pool"},
			}},
			ActionCatalog: []model.IntegrationActionDefinition{
				{Name: "observe_native_worker_pool", Category: "capability", Idempotent: true, ResourceTypes: []string{"native_worker_pool"}},
				{Name: "ensure_native_worker_pool", Category: "capability", ResourceTypes: []string{"native_worker_pool"}},
			},
			Discovery:     model.IntegrationDiscoverySpec{Mode: "push", Cursor: "none"},
			Normalization: model.IntegrationNormalizationSpec{ExternalIDPath: "metadata.uid", FallbackResourcePrefix: "thirdparty.kubernetes.custom"},
			Execution:     model.IntegrationExecutionSpec{IdempotentActions: []string{"observe_native_worker_pool"}},
		}
		if err := manifestengine.ValidateIntegrationTypeSpec(contract); err != nil {
			t.Fatalf("invalid fixture integration type %s: %v", name, err)
		}
		typ := insert("integration_type", name+"-type", contract)
		inst := insert("integration_instance", name, model.IntegrationInstanceManifestSpec{TypeRef: model.ManifestSelector{ManifestID: typ.ID.String()}, Status: "active"})
		return model.CapacityMarketAdapterBinding{ManifestID: inst.ID.String(), Version: inst.Version, Checksum: inst.Checksum, IntegrationTypeID: typ.ID.String(), TypeChecksum: typ.Checksum}
	}
	l, b := p.NativeWorkerLifecycleBinding, p.NativeWorkerPoolBinding
	b.Adapter = bind("profile-pool")
	for i := range p.MarketBinding.Profiles {
		p.MarketBinding.Profiles[i].Adapter = bind(fmt.Sprintf("profile-market-%d", i))
		l.Profiles[i].Adapter = bind(fmt.Sprintf("profile-creator-%d", i))
		l.PhysicalObservers[i].Adapter = bind(fmt.Sprintf("profile-physical-%d", i))
	}
	l.PhaseObserver.Adapter, l.AbortInventoryObserver.Adapter = bind("profile-phase"), bind("profile-abort")
	l.RegistryWriter.Adapter = bind("profile-registry")
	l.Members.Writer.Adapter, l.Members.Reader.Adapter, l.Members.AllocatorFenceReader.Adapter = bind("profile-member-write"), bind("profile-member-read"), bind("profile-fence")
	l.ReadinessProducer.ResourceWriter.Adapter, l.ReadinessProducer.ResourceReader.Adapter = bind("profile-probe-write"), bind("profile-probe-read")
	l.ProfileTransition.Reader.Adapter, l.ProfileTransition.Writer.Adapter = bind("profile-transition-read"), bind("profile-transition-write")
	metric := bind("profile-metric")
	b.Signals[0].Adapter = model.CapacityObservationAdapterBinding{IntegrationInstanceID: metric.ManifestID, InstanceChecksum: metric.Checksum, IntegrationTypeID: metric.IntegrationTypeID, TypeChecksum: metric.TypeChecksum}
	if err := capacity.ValidatePolicy(p); err != nil {
		t.Fatal("actual catalog tuple substitution changed the whole policy", err)
	}
	if len(publish) > 1 {
		t.Fatal("one fixture publication choice required")
	}
	if len(publish) == 1 && !publish[0] {
		return p, model.Manifest{}, model.Manifest{}
	}
	policy := insert("capacity_policy", "ci-native-profile", p)
	w := insert("workflow", p.Workflow.Name, map[string]any{"authorization": map[string]any{}})
	return p, policy, w
}

func nativeProfilePGFixture(t *testing.T) *nativeProfilePG {
	t.Helper()
	f := &nativeProfilePG{t: t, db: nativeAttemptDatabase(t), p: nativeProfilePolicyFixture(t), value: .9}
	var w model.Manifest
	f.p, f.policy, w = nativeProfileCatalogPolicy(t, f.db, f.p)
	b := f.p.NativeWorkerPoolBinding
	f.owner = CapacityStore{DB: f.db, ExecutionEnabled: true, ExecutorID: uuid.NewString(), WorkflowID: w.ID}
	f.pool = model.CapacityNativeWorkerPoolObservation{Schema: b.Mode, SourceCommit: b.SourceCommit, Adapter: b.Adapter, RealmUID: b.RealmUID,
		PoolUID: b.PoolUID, Owner: b.Owner, CurrentProfile: f.p.Profiles[0].Name, OwnerEpoch: b.ExpectedPoolEpoch, RegistryRef: b.RegistryRef,
		OwnerResourceUID: b.RegistryRef.UID, OwnerResourceVersion: "1", CollectionResourceVersion: "2", EvidenceSHA256: strings.Repeat("c", 64),
		Complete: true, Nodes: []model.CapacityNativeWorkerNode{}}
	if err := f.refreshMarket(t.Context()); err != nil {
		t.Fatal("empty fixture market", err)
	}
	f.owner.MarketObserver = func(ctx context.Context, _ model.Manifest) (*model.CapacityMarketAssessment, *model.CapacityNativeWorkerPoolObservation, error) {
		if err := f.refreshMarket(ctx); err != nil {
			return nil, nil, err
		}
		o := f.ordinary()
		return &f.market, &o, nil
	}
	f.run = &nativeProfilePGRuntime{nativeAttemptRuntime: &nativeAttemptRuntime{db: f.db, pool: &f.pool}, p: f.p}
	workers := CapacityNativeWorkerStore{Capacity: f.owner, Runtime: f.run, Enabled: true}
	ports := NativeWorkerProfileTransitionSDKPorts{Observe: func(context.Context, model.CapacityNativeWorkerMemberEndpoint) (model.CapacityNativeWorkerPoolObservation, error) {
		return f.profile(), nil
	},
		ObserveOrdinary: func(context.Context) (model.CapacityNativeWorkerPoolObservation, error) { return f.ordinary(), nil },
		Assess: func(ctx context.Context, _ model.Manifest) (model.CapacityAssessment, error) {
			return f.assessment(ctx)
		},
		Mutate: func(context.Context, model.CapacityNativeWorkerMemberEndpoint, model.CapacityNativeWorkerProfileTransitionSelectors) error {
			f.sends++
			return nil
		}}
	var err error
	f.store, err = NewCapacityNativeWorkerProfileTransitionStore(NativeWorkerProfileTransitionStoreConfig{DB: f.db, Policy: f.policy,
		Workers: workers, Ports: ports, Key: bytes.Repeat([]byte{67}, 32), ScopeSHA: strings.Repeat("d", 64), Enabled: true})
	if err != nil {
		t.Fatal("public profile Store constructor", err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	return f
}

func (f *nativeProfilePG) ordinary() model.CapacityNativeWorkerPoolObservation {
	o := f.pool
	o.ObservedAt = time.Now().UTC()
	return o
}
func (f *nativeProfilePG) profile() model.CapacityNativeWorkerPoolObservation {
	o := f.ordinary()
	r := f.p.NativeWorkerLifecycleBinding.ProfileTransition.Reader
	o.Adapter, o.SourceCommit = r.Adapter, r.SourceCommit
	if f.registrySHA == "" {
		f.registrySHA = strings.Repeat("a", 64)
	}
	o.ProfileInventory = &model.CapacityNativeWorkerProfileInventory{Schema: model.CapacityNativeWorkerProfileInventorySchema,
		RegistryAnnotationSHA256: f.registrySHA, UnregisteredNodes: []model.CapacityNativeWorkerUnregisteredProfileNode{}}
	return o
}
func (f *nativeProfilePG) assessment(ctx context.Context) (model.CapacityAssessment, error) {
	if err := f.refreshMarket(ctx); err != nil {
		return model.CapacityAssessment{}, err
	}
	o := f.ordinary()
	now := time.Now().UTC()
	snapshot, err := capacity.NativeWorkerPoolSnapshot(f.p, &o, now)
	if err != nil { // Mixed reads intentionally have no ordinary snapshot.
		snapshot = model.CapacitySnapshot{}
	}
	v := f.value
	return model.CapacityAssessment{Snapshot: snapshot, NativeWorkerPool: &o, Market: &f.market,
		Evidence: []model.CapacityEvidence{{Name: "pressure", SourceIdentity: "prom/api", Unit: "ratio", RequireData: true, Matched: true,
			DataState: "present", Value: &v, RangeMin: &v, RangeMax: &v, SourceSampledAt: now, WindowStart: now.Add(-time.Minute),
			WindowEnd: now, Samples: 10, CoverageComplete: true, MaxGapSeconds: 15}}}, nil
}

type nativeProfileFixtureQuotaScope struct {
	provider, region, scope, dimension string
}

// These synthetic quotes represent a shared provider account. Count the
// actual retained physical fixture Attempts, including before a newly created
// worker has a usable Node. The two quotes must agree on their shared Usage.
func (f *nativeProfilePG) physicalQuotaUsage(ctx context.Context) (map[nativeProfileFixtureQuotaScope]int64, error) {
	usage := map[nativeProfileFixtureQuotaScope]int64{}
	if f.policy.ID == uuid.Nil {
		// The overlap fixture creates its first quote before publishing the
		// policy or creating any Attempt.
		return usage, nil
	}
	rows, err := f.db.QueryContext(ctx, `SELECT attempt->>'profile'
 FROM public.capacity_native_worker_attempts
 WHERE policy_id=$1 AND namespace=$2 AND state IN ('acknowledged','registered','admitted','draining')`, f.policy.ID, f.policy.Metadata.Namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	profiles := map[string]model.CapacityMarketProfileBinding{}
	for _, profile := range f.p.MarketBinding.Profiles {
		profiles[profile.Profile] = profile
	}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		profile, found := profiles[name]
		if !found {
			return nil, fmt.Errorf("unbound fixture quota Attempt profile %q", name)
		}
		for _, dimension := range profile.QuotaDimensions {
			key := nativeProfileFixtureQuotaScope{profile.Provider, profile.Region, dimension.Scope, dimension.Dimension}
			usage[key] += dimension.PerUnit
		}
	}
	return usage, rows.Err()
}

func (f *nativeProfilePG) refreshMarket(ctx context.Context) error {
	usage, err := f.physicalQuotaUsage(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	f.market = model.CapacityMarketAssessment{Schema: capacity.CapacityMarketMode, Currency: f.p.Currency, HorizonSeconds: f.p.MarketBinding.HorizonSeconds,
		ObservedAt: now, ValidUntil: now.Add(60 * time.Second), Profiles: []model.CapacityMarketProfileQuote{}}
	for i, b := range f.p.MarketBinding.Profiles {
		q := model.CapacityMarketProfileQuote{Currency: f.p.Currency, Profile: b.Profile, Provider: b.Provider, Region: b.Region, Adapter: b.Adapter,
			PhysicalSpecSHA256: b.PhysicalSpecSHA256, WorkloadShapeSHA256: b.WorkloadShapeSHA256, Architecture: b.Architecture,
			BillingStopCondition: b.BillingStopCondition, WorkloadQualified: true, ValidationRef: f.p.Profiles[i].ValidationRef,
			ValidationValidUntil: f.p.Profiles[i].ValidationValidUntil, QualificationEvidenceSHA256: strings.Repeat("d", 64),
			SourceIdentity: b.QuoteSourceIdentity, EvidenceSHA256: strings.Repeat("e", 64), ObservedAt: now, ValidUntil: f.market.ValidUntil, AllInComplete: true}
		for _, name := range []string{"compute", "storage", "public_ip", "load_balancer", "nat", "egress", "backup", "control_plane", "overlap", "migration", "warmup", "teardown", "committed_remaining", "tax"} {
			q.Costs = append(q.Costs, model.CapacityMarketCostComponent{Name: name, Scope: "per_unit", State: "not_applicable", BillingUnit: "none"})
		}
		q.Costs[0] = model.CapacityMarketCostComponent{Name: "compute", Scope: "per_unit", State: "known", BillingUnit: "second", Quantity: 60,
			QuantumQuantity: 1, MinimumQuantity: 60, PriceMicros: int64(2 - i), PriceQuantity: 1, LowerBoundMicros: int64(120 - 60*i),
			Basis: "provider_rate", SourceIdentity: q.SourceIdentity, EvidenceSHA256: q.EvidenceSHA256, ValidUntil: q.ValidUntil}
		for _, d := range b.QuotaDimensions {
			key := nativeProfileFixtureQuotaScope{b.Provider, b.Region, d.Scope, d.Dimension}
			q.Quotas = append(q.Quotas, model.CapacityMarketQuota{Dimension: d.Dimension, Scope: d.Scope, State: "known", SourceIdentity: b.QuotaSourceIdentity,
				EvidenceSHA256: strings.Repeat("f", 64), Limit: 100, Used: usage[key], PerUnit: d.PerUnit, ObservedAt: now, ValidUntil: q.ValidUntil})
		}
		q.Stock = model.CapacityMarketEligibility{State: "offered_unreserved", MaxUnits: 10, BindingSHA256: b.PhysicalSpecSHA256, EvidenceSHA256: strings.Repeat("a", 64), ObservedAt: now, ValidUntil: q.ValidUntil}
		q.Registration = model.CapacityMarketEligibility{State: "eligible", MaxUnits: 10, BindingSHA256: b.RegistrationBindingSHA, EvidenceSHA256: strings.Repeat("b", 64), ObservedAt: now, ValidUntil: q.ValidUntil}
		q.Network = model.CapacityMarketEligibility{State: "eligible", MaxUnits: 10, BindingSHA256: b.NetworkBindingSHA, EvidenceSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: q.ValidUntil}
		f.market.Profiles = append(f.market.Profiles, q)
	}
	return nil
}

func (f *nativeProfilePG) begin(t *testing.T, ctx context.Context) uuid.UUID {
	t.Helper()
	assess := func() (model.CapacityIntent, error) {
		a, err := f.assessment(ctx)
		if err != nil {
			return model.CapacityIntent{}, err
		}
		return f.owner.Assess(ctx, f.policy, a)
	}
	proposed, err := assess()
	firstReason, lastReason := proposed.Decision.Reason, proposed.Decision.Reason
	for err == nil && proposed.Decision.Action != "prepare" && ctx.Err() == nil {
		select {
		case <-ctx.Done():
			t.Fatalf("real planner prepare prerequisite: first reason=%q, last reason=%q: %v", firstReason, lastReason, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
		proposed, err = assess()
		if err == nil && proposed.Decision.Action != "prepare" {
			lastReason = proposed.Decision.Reason
		}
	}
	if err != nil || proposed.Decision.Action != "prepare" {
		t.Fatalf("real planner prepare prerequisite: first reason=%q, last reason=%q, proposed=%+v: %v", firstReason, lastReason, proposed.Decision, err)
	}
	a, err := f.assessment(ctx)
	if err != nil {
		t.Fatal("fresh fixture assessment before Claim", err)
	}
	claimed, err := f.owner.Claim(ctx, f.policy, proposed.Generation, a)
	if err != nil || claimed.Phase != "preparing" {
		t.Fatal("real claimed prepare prerequisite", err)
	}
	f.job = nativeAdmittedPGDispatch(t, marketRepositoryFixture{db: f.db, policy: f.policy, p: f.p, store: f.owner})
	f.owner.OriginalRunID = f.job.RunID
	a, err = f.assessment(ctx)
	if err != nil {
		t.Fatal("fresh fixture assessment before parent creation", err)
	}
	id, err := f.store.begin(ctx, f.owner, a)
	if err != nil {
		t.Fatal("profile actual parent creation", err)
	}
	return id
}

// In a takeover fixture the previous controller's invocation really returns.
// Expiring only the separate profile-owner row leaves its scheduler job active
// in this dimension and would deduplicate every new scheduled wake.
func (f *nativeProfilePG) returnOriginalDispatch(t *testing.T, ctx context.Context) {
	t.Helper()
	if f.job.State != "started" || f.job.RunID != f.owner.OriginalRunID || f.job.JobID == uuid.Nil {
		t.Fatal("actual original fixture scheduler dispatch was not started")
	}
	returned := time.Now().UTC().Truncate(time.Microsecond)
	originalErr := errors.New("fixture invocation stopped before transition completion")
	err := FinishCapacityDispatch(ctx, f.db, f.job, capacityDispatchResponse(f.job.CapacityDispatchEnvelope, "failed"), returned, originalErr)
	if !errors.Is(err, originalErr) || errors.Is(err, ErrCapacityDispatchUnknown) || errors.Is(err, ErrCapacityDispatchFinalizationPending) {
		t.Fatal("original fixture dispatch did not return under its own live lease", err)
	}
	got, err := readCapacityDispatchJob(ctx, f.db, f.job.JobID, false)
	if err != nil || got.RunID != f.job.RunID || got.State != "returned" || got.ReturnedAt == nil ||
		!got.ReturnedAt.Equal(returned) || got.FinalizationAckAt == nil {
		t.Fatal("original fixture scheduler dispatch was not acknowledged", err)
	}
}
