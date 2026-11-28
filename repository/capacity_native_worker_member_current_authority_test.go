package repository

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// Synthetic Go-only authority vectors, not a semantic verifier, collector,
// installer, signature or operational authorization. Production has no factory.
func nativeMemberSyntheticCurrentPort(policy model.Manifest, spec model.CapacityPolicySpec, authority capacity.NativeWorkerMemberAuthority, projection func() nativeMemberFenceProjection) *NativeWorkerMemberCurrentAuthority {
	owner := &nativeMemberCurrentAuthorityState{closed: new(atomic.Bool), coreSource: spec.NativeWorkerLifecycleBinding.SourceCommit, systemSource: authority.SystemSourceCommit, policyID: policy.ID.String(), policyChecksum: policy.Checksum, observer: capacity.NativeWorkerMemberEndpoint(spec.NativeWorkerLifecycleBinding.Members.AllocatorFenceReader, "observe_native_worker_allocator_fence"), ownerScopeSHA256: strings.Repeat("7", 64)}
	owner.resolve = func(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
		p := nativeMemberCloneProjection(projection())
		if ctx.Err() != nil || nativeMemberProjectionSHA(p) != sha {
			return NativeWorkerMemberVerifiedFence{}, errNativeMember
		}
		age := time.Duration(spec.NativeWorkerLifecycleBinding.Members.MaxReadAgeSeconds) * time.Second
		end := p.ObservedAt.Add(age)
		for _, e := range p.Enforcement {
			end = nativeMemberMin(end, e.ObservedAt.Add(age))
		}
		return NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{Context: c, ContextSHA256: nativeMemberDigest(c), ProjectionSHA256: sha, OwnerScopeSHA256: owner.ownerScopeSHA256, SystemSourceCommit: owner.systemSource, CustodyReference: "synthetic-ci-not-operational/" + c.AttemptID, WorkloadSnapshotSHA256: nativeMemberWorkloadSnapshotSHA(authority), ValidUntil: end, Projection: p}}, nil
	}
	return &NativeWorkerMemberCurrentAuthority{state: owner}
}

type nativeMemberCurrentTestRuntime struct {
	source  string
	port    *NativeWorkerMemberCurrentAuthority
	context model.CapacityNativeWorkerAllocatorFenceContext
	fence   model.CapacityNativeWorkerAllocatorFenceObservation
	facts   capacity.NativeWorkerMemberFacts
	reads   int
}

func (s *nativeMemberCurrentTestRuntime) SourceCommit() string { return s.source }
func (s *nativeMemberCurrentTestRuntime) CurrentAuthorityProtocol() string {
	if s.port == nil || !s.port.state.usable() {
		return ""
	}
	return model.CapacityNativeWorkerVerifiedCurrentFenceProtocol
}
func (s *nativeMemberCurrentTestRuntime) currentAuthorityOwner() *nativeMemberCurrentAuthorityState {
	if s.port == nil {
		return nil
	}
	return s.port.state
}
func (s *nativeMemberCurrentTestRuntime) CurrentAuthority(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
	return s.port.CurrentAuthority(ctx, c, sha)
}
func (s *nativeMemberCurrentTestRuntime) Target(context.Context, model.CapacityNativeWorkerAttempt) (model.CapacityNativeWorkerPhaseReadObservation, error) {
	s.reads++
	return model.CapacityNativeWorkerPhaseReadObservation{}, errNativeMember
}
func (s *nativeMemberCurrentTestRuntime) Facts(context.Context, model.CapacityNativeWorkerAttempt, model.CapacityNativeWorkerMemberContext) (capacity.NativeWorkerMemberFacts, error) {
	s.reads++
	return s.facts, nil
}
func (s *nativeMemberCurrentTestRuntime) Observe(context.Context, model.CapacityNativeWorkerAttempt, model.CapacityNativeWorkerMemberContext) (model.CapacityNativeWorkerMemberObservation, error) {
	s.reads++
	return s.facts.Observation, nil
}
func (s *nativeMemberCurrentTestRuntime) AllocatorFence(context.Context, model.CapacityNativeWorkerAttempt) (model.CapacityNativeWorkerAllocatorFenceContext, model.CapacityNativeWorkerAllocatorFenceObservation, error) {
	s.reads++
	return s.context, s.fence, nil
}
func (s *nativeMemberCurrentTestRuntime) Send(context.Context, model.CapacityNativeWorkerMemberContext) error {
	s.reads++
	return errNativeMember
}

type nativeMemberCurrentTestFixture struct {
	st      *nativeMemberStoreState
	runtime *nativeMemberCurrentTestRuntime
	attempt model.CapacityNativeWorkerAttempt
	context model.CapacityNativeWorkerAllocatorFenceContext
	fence   model.CapacityNativeWorkerAllocatorFenceObservation
}

func nativeMemberCurrentFixture(t *testing.T) nativeMemberCurrentTestFixture {
	t.Helper()
	f := readinessConfigFixtureFor(t)
	binding := func(name, digit string, writer bool) model.CapacityNativeWorkerProbeResourceBinding {
		b := f.c.Binding.ResourceReader
		b.Name = name
		b.ScopeSHA256 = strings.Repeat(digit, 64)
		b.Adapter.ManifestID = uuid.NewString()
		b.Adapter.IntegrationTypeID = uuid.NewString()
		if writer {
			b.PrincipalID = "synthetic-current-writer"
		}
		return b
	}
	f.p.NativeWorkerLifecycleBinding.Members = &model.CapacityNativeWorkerMemberBinding{Mode: capacity.NativeWorkerMemberMode, Name: "current-members", Writer: binding("current-write", "1", true), Reader: binding("current-read", "2", false), AllocatorFenceReader: binding("current-fence", "3", false), BootstrapPolicySHA256: strings.Repeat("4", 64), MaxPermitSeconds: 30, MaxReadAgeSeconds: 30}
	f.p.NativeWorkerLifecycleBinding.PreAdmissionAbort = &model.CapacityNativeWorkerAbortBinding{Mode: model.CapacityNativeWorkerAbortSchema, Workflow: model.ManifestSelector{Namespace: "infra", Name: "member-recovery"}, MaxPermitSeconds: 30}
	f.repinPolicy(t)
	if _, e := parseCapacityPolicy(f.policy); e != nil {
		t.Fatal("full synthetic policy prerequisite", e)
	}
	now := time.Now().UTC()
	pool := f.p.NativeWorkerPoolBinding
	authority := capacity.NativeWorkerMemberAuthority{SystemSourceCommit: strings.Repeat("9", 40), FenceObjects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "v1", Kind: "ConfigMap", Namespace: "infra", Name: "synthetic-fence", UID: uuid.NewString(), ResourceVersion: "opaque/no-order", PublicContentSHA256: strings.Repeat("8", 64)}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{{APIServerID: "synthetic-api", PolicyUID: uuid.NewString(), Operation: "bind", ObservedAt: now, HTTPStatus: 403, Reason: "synthetic fixture, not enforcement"}}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, WorkloadContracts: []string{}, WorkloadLineage: map[string][]model.CapacityNativeWorkerMemberController{}}
	a := model.CapacityNativeWorkerAttempt{ID: uuid.New(), PolicyID: f.policy.ID, PolicyChecksum: f.policy.Checksum, Namespace: f.policy.Metadata.Namespace, SourceCommit: f.source, Generation: 1, FencingToken: 1, PoolUID: pool.PoolUID, PoolEpoch: pool.ExpectedPoolEpoch}
	c := model.CapacityNativeWorkerAllocatorFenceContext{Schema: model.CapacityNativeWorkerAllocatorFenceContextSchema, CreatorPermitID: a.ID.String(), AttemptID: a.ID.String(), CoreSourceCommit: a.SourceCommit, Observer: capacity.NativeWorkerMemberEndpoint(f.p.NativeWorkerLifecycleBinding.Members.AllocatorFenceReader, "observe_native_worker_allocator_fence"), PolicyID: a.PolicyID.String(), PolicyChecksum: a.PolicyChecksum, IntentGeneration: a.Generation, FencingToken: a.FencingToken, RealmUID: pool.RealmUID, PoolUID: pool.PoolUID, Owner: pool.Owner, Epoch: pool.ExpectedPoolEpoch, BootstrapPolicySHA256: f.p.NativeWorkerLifecycleBinding.Members.BootstrapPolicySHA256, NotAfter: now.Add(time.Minute)}
	o := model.CapacityNativeWorkerAllocatorFenceObservation{Schema: model.CapacityNativeWorkerAllocatorFenceObservationSchema, BindingName: c.Observer.BindingName, CreatorPermitID: c.CreatorPermitID, SourceCommit: c.Observer.SourceCommit, ScopeSHA256: c.Observer.ScopeSHA256, Adapter: c.Observer.Adapter, ContextSHA256: nativeMemberDigest(c), ObservedAt: now, Objects: authority.FenceObjects, Enforcement: authority.Enforcement, LegacyControllers: authority.LegacyControllers, ProducerInventoryComplete: true, Complete: true}
	runtime := &nativeMemberCurrentTestRuntime{source: a.SourceCommit, context: c, fence: o}
	runtime.port = nativeMemberSyntheticCurrentPort(f.policy, f.p, authority, func() nativeMemberFenceProjection { return nativeMemberProjection(runtime.fence) })
	st := &nativeMemberStoreState{policy: f.policy, runtime: runtime, authority: authority}
	return nativeMemberCurrentTestFixture{st: st, runtime: runtime, attempt: a, context: c, fence: o}
}

func TestNativeMemberCurrentAuthorityProjectionUsesExactIndependentSDKBytes(t *testing.T) {
	at, err := time.Parse(time.RFC3339Nano, "2026-01-02T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	p := nativeMemberFenceProjection{Objects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "v1", Kind: "ConfigMap", Namespace: "infra", Name: "guard", UID: "11111111-1111-4111-8111-111111111111", ResourceVersion: "rv/opaque", Generation: 1, PublicContentSHA256: strings.Repeat("a", 64)}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{{APIServerID: "api", PolicyUID: "22222222-2222-4222-8222-222222222222", ParameterUID: "33333333-3333-4333-8333-333333333333", ParameterResourceVersion: "param/rv", Operation: "bind", SubjectName: "nw-pod", Principal: "actor", ObservedAt: at, HTTPStatus: 403, Reason: "scope"}}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, ObservedAt: at}
	// Literal four-field SDK wire, independent of our projection serializer.
	want := []byte(`{"objects":[{"api_version":"v1","kind":"ConfigMap","namespace":"infra","name":"guard","uid":"11111111-1111-4111-8111-111111111111","resource_version":"rv/opaque","generation":1,"public_content_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"enforcement":[{"api_server_id":"api","policy_uid":"22222222-2222-4222-8222-222222222222","parameter_uid":"33333333-3333-4333-8333-333333333333","parameter_resource_version":"param/rv","operation":"bind","subject_name":"nw-pod","principal":"actor","observed_at":"2026-01-02T03:04:05Z","http_status":403,"reason":"scope"}],"legacy_controllers":[],"observed_at":"2026-01-02T03:04:05Z"}`)
	got, err := nativeMemberProjectionBytes(p)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("same SDK cut bytes changed", err)
	}
	sum := sha256.Sum256(want)
	if nativeMemberProjectionSHA(p) != hex.EncodeToString(sum[:]) {
		t.Fatal("projection hash includes another envelope or changes order")
	}
	for _, which := range []string{"objects", "enforcement", "legacy"} {
		copy := p
		switch which {
		case "objects":
			copy.Objects = nil
		case "enforcement":
			copy.Enforcement = nil
		case "legacy":
			copy.LegacyControllers = nil
		}
		if _, err := nativeMemberProjectionBytes(copy); err == nil {
			t.Fatal("null projection array accepted", which)
		}
	}
}

func TestNativeMemberCurrentAuthorityOwnsCutAndRefusesForeignExpiredFrames(t *testing.T) {
	f := nativeMemberCurrentFixture(t)
	cut, err := f.st.currentCut(t.Context(), f.attempt, f.context, f.fence)
	if err != nil {
		t.Fatal("explicit synthetic verified-cut prerequisite", err)
	}
	original := cut.verified.state.Projection.Objects[0].PublicContentSHA256
	f.runtime.fence.Objects[0].PublicContentSHA256 = strings.Repeat("b", 64)
	if cut.verified.state.Projection.Objects[0].PublicContentSHA256 != original || cut.fence.Objects[0].PublicContentSHA256 != original || f.st.currentCutValid(f.attempt, cut, time.Now().UTC()) != nil {
		t.Fatal("resolver/SDK alias changed owned authority")
	}
	faults := map[string]func(*nativeMemberCurrentCut){
		"expired":         func(c *nativeMemberCurrentCut) { c.verified.state.ValidUntil = time.Now().UTC().Add(-time.Nanosecond) },
		"scope":           func(c *nativeMemberCurrentCut) { c.verified.state.OwnerScopeSHA256 = strings.Repeat("e", 64) },
		"source":          func(c *nativeMemberCurrentCut) { c.verified.state.SystemSourceCommit = strings.Repeat("e", 40) },
		"missing-custody": func(c *nativeMemberCurrentCut) { c.verified.state.CustodyReference = "" },
		"coherent-attempt": func(c *nativeMemberCurrentCut) {
			c.context.AttemptID = uuid.NewString()
			c.context.CreatorPermitID = c.context.AttemptID
			c.verified.state.Context = c.context
			c.verified.state.ContextSHA256 = nativeMemberDigest(c.context)
		},
		"coherent-epoch": func(c *nativeMemberCurrentCut) {
			c.context.Epoch++
			c.verified.state.Context = c.context
			c.verified.state.ContextSHA256 = nativeMemberDigest(c.context)
		},
		"closed-factory": func(c *nativeMemberCurrentCut) { c.factory.closed.Store(true) },
		"foreign-owner": func(c *nativeMemberCurrentCut) {
			owner := *c.factory
			c.factory = &owner
			c.verified.state.owner = &owner
		},
	}
	for name, mutate := range faults {
		t.Run(name, func(t *testing.T) {
			f := nativeMemberCurrentFixture(t)
			c, err := f.st.currentCut(t.Context(), f.attempt, f.context, f.fence)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&c)
			if f.st.currentCutValid(f.attempt, c, time.Now().UTC()) == nil {
				t.Fatal("foreign/expired cut became authority")
			}
		})
	}
}

func TestNativeMemberCurrentAuthorityMissingPortCannotFreshenStartupCopy(t *testing.T) {
	for _, kind := range []string{"nil", "zero", "closed"} {
		t.Run(kind, func(t *testing.T) {
			f := nativeMemberCurrentFixture(t)
			switch kind {
			case "nil":
				f.runtime.port = nil
			case "zero":
				f.runtime.port = &NativeWorkerMemberCurrentAuthority{}
			case "closed":
				f.runtime.port.state.closed.Store(true)
			}
			// Updating the old declaration or timestamps must never become a verifier.
			f.st.authority.Enforcement[0].ObservedAt = time.Now().UTC()
			f.runtime.fence.ObservedAt = time.Now().UTC()
			f.st.key = bytes.Repeat([]byte{31}, 32)
			store := &CapacityNativeWorkerMemberStore{state: f.st}
			if _, err := store.allocatorPreflight(t.Context(), f.attempt); err == nil {
				t.Fatal("creator accepted absent factory")
			}
			if _, err := f.st.currentFacts(t.Context(), f.attempt, model.CapacityNativeWorkerMemberContext{}); err == nil {
				t.Fatal("Facts path accepted startup authority")
			}
			if _, err := f.st.currentObservation(t.Context(), f.attempt, model.CapacityNativeWorkerMemberContext{}); err == nil {
				t.Fatal("Observe path accepted startup authority")
			}
			if f.runtime.reads != 0 {
				t.Fatal("absent factory reached an SDK read")
			}
		})
	}
}

func TestNativeMemberCurrentAuthorityRedactsAllFormatterVerbsAndOrdinaryJSON(t *testing.T) {
	f := nativeMemberCurrentFixture(t)
	cut, err := f.st.currentCut(t.Context(), f.attempt, f.context, f.fence)
	if err != nil {
		t.Fatal(err)
	}
	payload := nativeMemberAuthoritySealPayload{OwnerScopeSHA256: cut.factory.ownerScopeSHA256, CustodyReference: cut.verified.state.CustodyReference}
	seal := nativeMemberAuthoritySeal{Schema: nativeMemberAuthoritySealSchema}
	values := []any{*f.runtime.port, f.runtime.port, *f.runtime.port.state, f.runtime.port.state, cut, &cut, cut.verified, &cut.verified, *cut.verified.state, cut.verified.state, cut.verified.state.Projection, &cut.verified.state.Projection, nativeMemberCurrentFacts{cut: cut}, nativeMemberAllocatorPreflight{cut: cut}, nativeMemberAbortPreflight{cut: cut}, nativeMemberNetworkPreflight{cut: cut}, payload, &payload, seal, &seal}
	for i, v := range values {
		for _, verb := range []string{"%+d", "%d", "%f", "%v", "%#v", "%s", "%q", "%x"} {
			if got := fmt.Sprintf(verb, v); got != nativeMemberCurrentPrivate {
				t.Fatalf("opaque formatter escaped index%d verb%s", i, verb)
			}
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("ordinary JSON exposed a private carrier", i)
		}
	}
	legacy := nativeMemberPreflight{SeedID: uuid.New(), EvidenceSHA256: strings.Repeat("6", 64), ObservedAt: time.Now().UTC(), ValidUntil: time.Now().UTC().Add(time.Minute), cut: cut}
	type oldPreflight struct {
		SeedID         uuid.UUID `json:"seed_id"`
		EvidenceSHA256 string    `json:"evidence_sha256"`
		ObservedAt     time.Time `json:"observed_at"`
		ValidUntil     time.Time `json:"valid_until"`
	}
	got, e := json.Marshal(legacy)
	want, _ := json.Marshal(oldPreflight{legacy.SeedID, legacy.EvidenceSHA256, legacy.ObservedAt, legacy.ValidUntil})
	if e != nil || !bytes.Equal(got, want) || bytes.Contains(got, []byte(cut.factory.ownerScopeSHA256)) {
		t.Fatal("legacy preflight wire gained private cut", e)
	}
	for _, v := range []any{legacy, &legacy} {
		for _, verb := range []string{"%+d", "%d", "%f", "%v", "%#v", "%s", "%q", "%x"} {
			if fmt.Sprintf(verb, v) != nativeMemberCurrentPrivate {
				t.Fatal("legacy carrier leaked its new cut")
			}
		}
	}
}

func TestNativeMemberCurrentAuthorityRuntimeJoinsBorrowedResolver(t *testing.T) {
	f := nativeMemberCurrentFixture(t)
	p, err := parseCapacityPolicy(f.st.policy)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	resolve := f.runtime.port.state.resolve
	f.runtime.port.state.resolve = func(_ context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, sha string) (NativeWorkerMemberVerifiedFence, error) {
		close(entered)
		<-release
		return resolve(context.Background(), c, sha)
	}
	root, cancel := context.WithCancel(context.Background())
	request, cancelRequest := context.WithCancel(t.Context())
	idle := make(chan struct{})
	close(idle)
	// Actual runtime enter/Stop/Close; nil DB/Workers are explicit ownership-only
	// vectors, not a public-constructor or operational verifier qualification.
	runtime := &NativeWorkerConcreteMemberRuntime{state: &nativeMemberRuntimeState{source: f.attempt.SourceCommit, policy: f.st.policy, spec: p, currentAuthority: f.runtime.port, root: root, cancel: cancel, idle: idle}}
	returned := make(chan error, 1)
	finished := make(chan struct{})
	var releaseOnce sync.Once
	defer func() {
		releaseOnce.Do(func() { close(release) })
		cancelRequest()
		cancel()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("resolver did not join after bounded fixture cleanup")
		}
	}()
	go func() {
		defer close(finished)
		_, e := runtime.CurrentAuthority(request, f.context, nativeMemberProjectionSHA(nativeMemberProjection(f.fence)))
		returned <- e
	}()
	select {
	case <-entered:
	case <-returned:
		t.Fatal("runtime returned before entering the borrowed resolver")
	case <-time.After(time.Second):
		t.Fatal("runtime did not enter the borrowed resolver")
	}
	short, stop := context.WithTimeout(t.Context(), 10*time.Millisecond)
	err = runtime.Stop(short)
	stop()
	if err == nil || runtime.CurrentAuthorityProtocol() != "" {
		t.Fatal("blocked resolver falsely joined or stayed available")
	}
	if f.runtime.port.state.closed.Load() {
		t.Fatal("consumer closed borrowed owner")
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case e := <-returned:
		if e == nil {
			t.Fatal("canceled resolver returned authority")
		}
	case <-time.After(time.Second):
		t.Fatal("released resolver did not return")
	}
	joined, stopJoined := context.WithTimeout(t.Context(), time.Second)
	defer stopJoined()
	if e := runtime.Stop(joined); e != nil {
		t.Fatal("released resolver failed join", e)
	}
	if e := runtime.Close(); e != nil {
		t.Fatal(e)
	}
	if f.runtime.port.state.closed.Load() {
		t.Fatal("runtime owns an independently supplied verifier")
	}
}

func TestNativeMemberCurrentAuthorityMarkerLeavesOriginalContextBytesUnchanged(t *testing.T) {
	f := nativeMemberCurrentFixture(t)
	p, err := parseCapacityPolicy(f.st.policy)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &NativeWorkerConcreteMemberRuntime{state: &nativeMemberRuntimeState{source: f.attempt.SourceCommit, policy: f.st.policy, spec: p}}
	if runtime.CurrentAuthorityProtocol() != "" {
		t.Fatal("nil production port advertised new protocol")
	}
	runtime.state.currentAuthority = f.runtime.port
	if runtime.CurrentAuthorityProtocol() != model.CapacityNativeWorkerVerifiedCurrentFenceProtocol {
		t.Fatal("explicit synthetic protected owner not recognized")
	}
	before := nativeMemberDigest(f.context)
	old := struct {
		Schema      string                                          `json:"schema"`
		BindingName string                                          `json:"binding_name"`
		Context     model.CapacityNativeWorkerAllocatorFenceContext `json:"context"`
	}{model.CapacityNativeWorkerAllocatorFenceReadSchema, f.context.Observer.BindingName, f.context}
	current := model.CapacityNativeWorkerAllocatorFenceRead{Schema: old.Schema, BindingName: old.BindingName, Context: old.Context}
	oldRaw, _ := json.Marshal(old)
	raw, _ := json.Marshal(current)
	if !bytes.Equal(oldRaw, raw) {
		t.Fatal("absent marker changed old private response")
	}
	current.AuthorityProtocol = model.CapacityNativeWorkerVerifiedCurrentFenceProtocol
	raw, _ = json.Marshal(current)
	if !bytes.Contains(raw, []byte(`"authority_protocol":"native_worker_verified_current_fence_v1"`)) || nativeMemberDigest(current.Context) != before {
		t.Fatal("marker changed ContextSHA or protocol literal")
	}
	f.runtime.port.state.closed.Store(true)
	if runtime.CurrentAuthorityProtocol() != "" {
		t.Fatal("closed factory remained advertised")
	}
}
