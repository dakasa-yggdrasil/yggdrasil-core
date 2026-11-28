package repository

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// NativeWorkerMemberCurrentAuthority is a protected borrowed port. The opt-in
// installer owns its fixed custody transport and independently verifies every
// native original before minting a cut. Neither startup Authority nor SDK JSON
// constructs this handle; an absent installer preserves nil/HOLD.
type NativeWorkerMemberCurrentAuthority struct {
	state *nativeMemberCurrentAuthorityState
}

// NativeWorkerMemberVerifiedFence owns a checked cut. Framing it is not semantic
// verification. Its private state may only be minted by that protected verifier;
// same-package CI fixtures are explicitly synthetic and non-operational.
type NativeWorkerMemberVerifiedFence struct {
	state *nativeMemberVerifiedFenceState
}

type nativeMemberCurrentAuthorityState struct {
	closed           *atomic.Bool
	coreSource       string
	systemSource     string
	policyID         string
	policyChecksum   string
	observer         model.CapacityNativeWorkerMemberEndpoint
	ownerScopeSHA256 string
	revisionBinding  *model.CapacityNativeWorkerRevisionBinding
	close            func()
	resolve          func(context.Context, model.CapacityNativeWorkerAllocatorFenceContext, string) (NativeWorkerMemberVerifiedFence, error)
}

// The order and element declarations are the SDK's private Projection ABI.
// Never add an envelope, sort a slice, include ValidUntil or re-read "latest"
// when computing this hash.
type nativeMemberFenceProjection struct {
	Objects           []model.CapacityNativeWorkerFenceObject      `json:"objects"`
	Enforcement       []model.CapacityNativeWorkerFenceEnforcement `json:"enforcement"`
	LegacyControllers []model.CapacityNativeWorkerLegacyController `json:"legacy_controllers"`
	ObservedAt        time.Time                                    `json:"observed_at"`
}

type nativeMemberVerifiedFenceState struct {
	owner                  *nativeMemberCurrentAuthorityState
	Context                model.CapacityNativeWorkerAllocatorFenceContext
	ContextSHA256          string
	ProjectionSHA256       string
	OwnerScopeSHA256       string
	SystemSourceCommit     string
	CustodyReference       string
	WorkloadSnapshotSHA256 string
	ValidUntil             time.Time
	Projection             nativeMemberFenceProjection
	revisions              *nativeMemberRevisionCut
}

type nativeMemberCurrentCut struct {
	store     *nativeMemberStoreState
	context   model.CapacityNativeWorkerAllocatorFenceContext
	fence     model.CapacityNativeWorkerAllocatorFenceObservation
	verified  NativeWorkerMemberVerifiedFence
	authority capacity.NativeWorkerMemberAuthority
	factory   *nativeMemberCurrentAuthorityState
}

type nativeMemberCurrentFacts struct {
	context model.CapacityNativeWorkerMemberContext
	facts   capacity.NativeWorkerMemberFacts
	cut     nativeMemberCurrentCut
}

const nativeMemberCurrentPrivate = "[private native member current authority]"

// Formatter is necessary even when String/GoString exist: numeric verbs and
// formatting-error paths otherwise inspect private struct fields recursively.
func (NativeWorkerMemberCurrentAuthority) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerMemberVerifiedFence) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCurrentAuthorityState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberVerifiedFenceState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberFenceProjection) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCurrentCut) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberCurrentFacts) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerMemberCurrentAuthority) String() string               { return nativeMemberCurrentPrivate }
func (NativeWorkerMemberCurrentAuthority) GoString() string             { return nativeMemberCurrentPrivate }
func (NativeWorkerMemberVerifiedFence) String() string                  { return nativeMemberCurrentPrivate }
func (NativeWorkerMemberVerifiedFence) GoString() string                { return nativeMemberCurrentPrivate }
func (nativeMemberCurrentAuthorityState) String() string                { return nativeMemberCurrentPrivate }
func (nativeMemberCurrentAuthorityState) GoString() string              { return nativeMemberCurrentPrivate }
func (nativeMemberVerifiedFenceState) String() string                   { return nativeMemberCurrentPrivate }
func (nativeMemberVerifiedFenceState) GoString() string                 { return nativeMemberCurrentPrivate }
func (nativeMemberFenceProjection) String() string                      { return nativeMemberCurrentPrivate }
func (nativeMemberFenceProjection) GoString() string                    { return nativeMemberCurrentPrivate }
func (nativeMemberCurrentCut) String() string                           { return nativeMemberCurrentPrivate }
func (nativeMemberCurrentCut) GoString() string                         { return nativeMemberCurrentPrivate }
func (nativeMemberCurrentFacts) String() string                         { return nativeMemberCurrentPrivate }
func (nativeMemberCurrentFacts) GoString() string                       { return nativeMemberCurrentPrivate }
func (NativeWorkerMemberCurrentAuthority) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (NativeWorkerMemberVerifiedFence) MarshalJSON() ([]byte, error)    { return nil, errNativeMember }
func (nativeMemberCurrentAuthorityState) MarshalJSON() ([]byte, error)  { return nil, errNativeMember }
func (nativeMemberVerifiedFenceState) MarshalJSON() ([]byte, error)     { return nil, errNativeMember }
func (nativeMemberFenceProjection) MarshalJSON() ([]byte, error)        { return nil, errNativeMember }
func (nativeMemberCurrentCut) MarshalJSON() ([]byte, error)             { return nil, errNativeMember }
func (nativeMemberCurrentFacts) MarshalJSON() ([]byte, error)           { return nil, errNativeMember }

func (nativeMemberAllocatorPreflight) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberPreflight) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberAbortPreflight) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberNetworkPreflight) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberAllocatorPreflight) String() string               { return nativeMemberCurrentPrivate }
func (nativeMemberAllocatorPreflight) GoString() string             { return nativeMemberCurrentPrivate }
func (nativeMemberPreflight) String() string                        { return nativeMemberCurrentPrivate }
func (nativeMemberPreflight) GoString() string                      { return nativeMemberCurrentPrivate }
func (nativeMemberAbortPreflight) String() string                   { return nativeMemberCurrentPrivate }
func (nativeMemberAbortPreflight) GoString() string                 { return nativeMemberCurrentPrivate }
func (nativeMemberNetworkPreflight) String() string                 { return nativeMemberCurrentPrivate }
func (nativeMemberNetworkPreflight) GoString() string               { return nativeMemberCurrentPrivate }
func (nativeMemberAllocatorPreflight) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

// This pre-existing private phase-record projection has four durable fields.
// Keep their exact encoding; the opaque cut itself is retained only as AEAD.
func (f nativeMemberPreflight) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		SeedID         uuid.UUID `json:"seed_id"`
		EvidenceSHA256 string    `json:"evidence_sha256"`
		ObservedAt     time.Time `json:"observed_at"`
		ValidUntil     time.Time `json:"valid_until"`
	}{f.SeedID, f.EvidenceSHA256, f.ObservedAt, f.ValidUntil})
}
func (nativeMemberAbortPreflight) MarshalJSON() ([]byte, error)   { return nil, errNativeMember }
func (nativeMemberNetworkPreflight) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func (NativeWorkerConcreteMemberRuntime) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (NativeWorkerMemberRuntimeConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}

func nativeMemberCurrentSource(s string) bool {
	if len(s) != 40 || strings.ToLower(s) != s || s == strings.Repeat("0", 40) {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}

// Local immutable dependency metadata only: no owner lookup, external read or
// verifier callback. It is safe to inspect this already installed handle under
// SQL locks when reopening an authenticated, retained cut.
func nativeMemberRuntimeAuthorityOwner(r NativeWorkerMemberRuntime) *nativeMemberCurrentAuthorityState {
	provider, ok := r.(interface {
		currentAuthorityOwner() *nativeMemberCurrentAuthorityState
	})
	if !ok {
		return nil
	}
	return provider.currentAuthorityOwner()
}

func (s *nativeMemberCurrentAuthorityState) usable() bool {
	return s != nil && s.closed != nil && !s.closed.Load() && s.resolve != nil && nativeMemberCurrentSource(s.coreSource) && nativeMemberCurrentSource(s.systemSource) && nativeReadinessSHA(s.policyChecksum) && nativeReadinessSHA(s.ownerScopeSHA256) && s.policyID != "" && s.observer.BindingName != ""
}

// The listener receives only this protected mode pin. It is neither a catalog
// response nor proof that a fresh cut is currently valid.
func (p *NativeWorkerMemberCurrentAuthority) RevisionBindingSHA256() string {
	if p == nil || !p.state.usable() || p.state.revisionBinding == nil || !NativeWorkerMemberRevisionBindingValid(*p.state.revisionBinding) {
		return ""
	}
	return nativeMemberRevisionSHA(*p.state.revisionBinding)
}

// The protected composition must first stop and join every borrower and its
// original-receiving tail. Copies share closure; no historical Go-string or
// TLS private-key memory erasure is promised by this handle.
func (p *NativeWorkerMemberCurrentAuthority) Close() error {
	if p != nil && p.state != nil && p.state.closed != nil && !p.state.closed.Swap(true) && p.state.close != nil {
		p.state.close()
	}
	return nil
}

func (p *NativeWorkerMemberCurrentAuthority) CurrentAuthority(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, projectionSHA string) (NativeWorkerMemberVerifiedFence, error) {
	var zero NativeWorkerMemberVerifiedFence
	if p == nil || !p.state.usable() || ctx == nil || ctx.Err() != nil || !nativeReadinessSHA(projectionSHA) {
		return zero, ErrCapacityDisabled
	}
	s := p.state
	if c.CoreSourceCommit != s.coreSource || c.PolicyID != s.policyID || c.PolicyChecksum != s.policyChecksum || c.Observer != s.observer {
		return zero, errNativeMember
	}
	f, e := s.resolve(ctx, c, projectionSHA)
	if e != nil || ctx.Err() != nil || !s.usable() {
		return zero, errNativeMember
	}
	owned := nativeMemberCloneVerifiedFence(f)
	if !nativeMemberVerifiedFrame(owned, c, projectionSHA, s, time.Now().UTC()) {
		return zero, errNativeMember
	}
	owned.state.owner = s
	return owned, nil
}

func nativeMemberCloneProjection(p nativeMemberFenceProjection) nativeMemberFenceProjection {
	if p.Objects != nil {
		p.Objects = append(make([]model.CapacityNativeWorkerFenceObject, 0, len(p.Objects)), p.Objects...)
	}
	if p.Enforcement != nil {
		p.Enforcement = append(make([]model.CapacityNativeWorkerFenceEnforcement, 0, len(p.Enforcement)), p.Enforcement...)
	}
	if p.LegacyControllers != nil {
		p.LegacyControllers = append(make([]model.CapacityNativeWorkerLegacyController, 0, len(p.LegacyControllers)), p.LegacyControllers...)
		for i := range p.LegacyControllers {
			if p.LegacyControllers[i].LivePodUIDs != nil {
				p.LegacyControllers[i].LivePodUIDs = append(make([]string, 0, len(p.LegacyControllers[i].LivePodUIDs)), p.LegacyControllers[i].LivePodUIDs...)
			}
		}
	}
	return p
}

func nativeMemberCloneVerifiedFence(f NativeWorkerMemberVerifiedFence) NativeWorkerMemberVerifiedFence {
	if f.state == nil {
		return NativeWorkerMemberVerifiedFence{}
	}
	s := *f.state
	s.Projection = nativeMemberCloneProjection(s.Projection)
	var e error
	s.revisions, e = nativeMemberRevisionCutClone(s.revisions)
	if e != nil {
		return NativeWorkerMemberVerifiedFence{}
	}
	return NativeWorkerMemberVerifiedFence{state: &s}
}

func nativeMemberProjection(o model.CapacityNativeWorkerAllocatorFenceObservation) nativeMemberFenceProjection {
	return nativeMemberCloneProjection(nativeMemberFenceProjection{Objects: o.Objects, Enforcement: o.Enforcement, LegacyControllers: o.LegacyControllers, ObservedAt: o.ObservedAt})
}

func nativeMemberProjectionBytes(p nativeMemberFenceProjection) ([]byte, error) {
	if p.Objects == nil || p.Enforcement == nil || p.LegacyControllers == nil || p.ObservedAt.IsZero() {
		return nil, errNativeMember
	}
	type privateProjection nativeMemberFenceProjection
	return json.Marshal(privateProjection(p))
}

func nativeMemberProjectionSHA(p nativeMemberFenceProjection) string {
	raw, e := nativeMemberProjectionBytes(p)
	if e != nil {
		return ""
	}
	return nativeMemberRawSHA(raw)
}

func nativeMemberVerifiedFrame(f NativeWorkerMemberVerifiedFence, c model.CapacityNativeWorkerAllocatorFenceContext, projectionSHA string, owner *nativeMemberCurrentAuthorityState, now time.Time) bool {
	if f.state == nil || !owner.usable() {
		return false
	}
	s := f.state
	if c.CoreSourceCommit != owner.coreSource || c.PolicyID != owner.policyID || c.PolicyChecksum != owner.policyChecksum || c.Observer != owner.observer || !reflect.DeepEqual(s.Context, c) || s.ContextSHA256 != nativeMemberDigest(c) || s.ProjectionSHA256 != projectionSHA || nativeMemberProjectionSHA(s.Projection) != projectionSHA || s.OwnerScopeSHA256 != owner.ownerScopeSHA256 || s.SystemSourceCommit != owner.systemSource || !nativeReadinessSHA(s.WorkloadSnapshotSHA256) || !s.ValidUntil.After(now) || s.Projection.ObservedAt.After(now) || s.CustodyReference == "" || len(s.CustodyReference) > 1024 || strings.TrimSpace(s.CustodyReference) != s.CustodyReference {
		return false
	}
	for _, c := range s.CustodyReference {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	if !nativeMemberCurrentRevisionFrame(owner, s, now) {
		return false
	}
	return true
}

func nativeMemberWorkloadSnapshotSHA(a capacity.NativeWorkerMemberAuthority) string {
	return nativeMemberDigest(struct {
		Contracts []string                                                `json:"contracts"`
		Lineage   map[string][]model.CapacityNativeWorkerMemberController `json:"lineage"`
	}{a.WorkloadContracts, a.WorkloadLineage})
}

// This helper performs independent work only after callers release their store
// and Workers locks. The fence argument is the ONE SDK cut already obtained.
func (st *nativeMemberStoreState) currentCut(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerAllocatorFenceContext, fence model.CapacityNativeWorkerAllocatorFenceObservation) (nativeMemberCurrentCut, error) {
	var out nativeMemberCurrentCut
	if st == nil || st.runtime == nil || st.sealed.Load() || ctx == nil || ctx.Err() != nil || st.runtime.CurrentAuthorityProtocol() != model.CapacityNativeWorkerVerifiedCurrentFenceProtocol {
		return out, errNativeMember
	}
	sha := nativeMemberProjectionSHA(nativeMemberProjection(fence))
	verified, e := st.runtime.CurrentAuthority(ctx, c, sha)
	if e != nil || ctx.Err() != nil || verified.state == nil || !verified.state.owner.usable() {
		return out, errNativeMember
	}
	startupRaw, e := json.Marshal(st.authority)
	var authority capacity.NativeWorkerMemberAuthority
	if e != nil || json.Unmarshal(startupRaw, &authority) != nil {
		return out, errNativeMember
	}
	projection := nativeMemberCloneProjection(verified.state.Projection)
	authority.FenceObjects, authority.Enforcement, authority.LegacyControllers = projection.Objects, projection.Enforcement, projection.LegacyControllers
	if nativeMemberCurrentRevisionAuthority(&authority, verified.state.revisions) != nil {
		return out, errNativeMember
	}
	ownedFence := nativeMemberProjection(fence)
	fence.Objects, fence.Enforcement, fence.LegacyControllers = ownedFence.Objects, ownedFence.Enforcement, ownedFence.LegacyControllers
	out = nativeMemberCurrentCut{store: st, context: c, fence: fence, verified: nativeMemberCloneVerifiedFence(verified), authority: authority, factory: verified.state.owner}
	if st.currentCutValid(a, out, time.Now().UTC()) != nil {
		return nativeMemberCurrentCut{}, errNativeMember
	}
	return out, nil
}

// Pure original-cut validation. No factory call, network, new timestamp or
// context replacement is allowed here, including when called under SQL locks.
func (st *nativeMemberStoreState) currentCutValid(a model.CapacityNativeWorkerAttempt, cut nativeMemberCurrentCut, now time.Time) error {
	if st == nil || st.runtime == nil {
		return errNativeMember
	}
	p, e := parseCapacityPolicy(st.policy)
	if e != nil || st.sealed.Load() || cut.store != st || cut.factory != nativeMemberRuntimeAuthorityOwner(st.runtime) || cut.context.AttemptID != a.ID.String() || cut.context.CreatorPermitID != a.ID.String() || cut.context.PolicyID != a.PolicyID.String() || cut.context.PolicyChecksum != a.PolicyChecksum || cut.context.CoreSourceCommit != a.SourceCommit || cut.context.IntentGeneration != a.Generation || cut.context.FencingToken != a.FencingToken || !nativeMemberVerifiedFrame(cut.verified, cut.context, nativeMemberProjectionSHA(nativeMemberProjection(cut.fence)), cut.factory, now) {
		return errNativeMember
	}
	if cut.verified.state.SystemSourceCommit != st.authority.SystemSourceCommit || cut.verified.state.revisions == nil && cut.verified.state.WorkloadSnapshotSHA256 != nativeMemberWorkloadSnapshotSHA(st.authority) || !capacity.NativeWorkerMemberCurrentFenceValid(p, cut.context, cut.fence, cut.authority, now) {
		return errNativeMember
	}
	if revisions := cut.verified.state.revisions; revisions != nil {
		if !nativeMemberRevisionLineageMatches(revisions, cut.authority.RevisionLineage) {
			return errNativeMember
		}
		contracts := make([]string, 0, len(revisions.Binding.StableContracts))
		for _, contract := range revisions.Binding.StableContracts {
			contracts = append(contracts, contract.ID)
		}
		if !reflect.DeepEqual(contracts, cut.authority.WorkloadContracts) {
			return errNativeMember
		}
	}
	return nil
}

func nativeMemberCurrentFactsEnd(p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, f nativeMemberCurrentFacts) time.Time {
	if f.cut.verified.state == nil {
		return time.Time{}
	}
	return nativeMemberMin(nativeMemberEffectiveFactsEnd(p, a, f.facts), f.cut.verified.state.ValidUntil, nativeMemberCurrentRevisionFactsEnd(f))
}

func (st *nativeMemberStoreState) currentFacts(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext) (nativeMemberCurrentFacts, error) {
	var out nativeMemberCurrentFacts
	if st == nil || st.runtime == nil || ctx == nil || ctx.Err() != nil || st.sealed.Load() || st.runtime.CurrentAuthorityProtocol() != model.CapacityNativeWorkerVerifiedCurrentFenceProtocol {
		return out, ErrCapacityDisabled
	}
	facts, e := st.collectFacts(ctx, a, c)
	if e != nil || ctx.Err() != nil {
		return out, errNativeMember
	}
	facts, e = nativeMemberOwnedFacts(facts)
	if e != nil {
		return out, e
	}
	p, e := parseCapacityPolicy(st.policy)
	if e != nil {
		return out, errNativeMember
	}
	fc, e := nativeMemberFenceContext(ctx, st.workers.Capacity.DB, st.policy, p, a)
	if e != nil {
		return out, errNativeMember
	}
	cut, e := st.currentCut(ctx, a, fc, facts.Fence)
	if e != nil {
		return out, e
	}
	out = nativeMemberCurrentFacts{context: c, facts: facts, cut: cut}
	out.facts.ValidUntil = nativeMemberCurrentFactsEnd(p, a, out)
	return out, nil
}

// Reconcile and absent-member settlement do not need to re-read a dead guest.
// They still obtain a fence cut and independently qualify exactly that cut.
func (st *nativeMemberStoreState) currentObservation(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext) (nativeMemberCurrentFacts, error) {
	var out nativeMemberCurrentFacts
	if st == nil || st.runtime == nil || ctx == nil || ctx.Err() != nil || st.sealed.Load() || st.runtime.CurrentAuthorityProtocol() != model.CapacityNativeWorkerVerifiedCurrentFenceProtocol {
		return out, ErrCapacityDisabled
	}
	o, e := st.runtime.Observe(ctx, a, c)
	if e != nil || ctx.Err() != nil {
		return out, errNativeMember
	}
	owned, e := nativeMemberOwnedFacts(capacity.NativeWorkerMemberFacts{Observation: o})
	if e != nil {
		return out, e
	}
	o = owned.Observation
	fc, fence, e := st.runtime.AllocatorFence(ctx, a)
	if e != nil || ctx.Err() != nil {
		return out, errNativeMember
	}
	cut, e := st.currentCut(ctx, a, fc, fence)
	if e != nil {
		return out, e
	}
	out = nativeMemberCurrentFacts{context: c, facts: capacity.NativeWorkerMemberFacts{Observation: o, Fence: fence}, cut: cut}
	p, e := parseCapacityPolicy(st.policy)
	if e != nil {
		return nativeMemberCurrentFacts{}, errNativeMember
	}
	out.facts.ValidUntil = nativeMemberCurrentObservationEnd(p, out)
	return out, nil
}

func nativeMemberCurrentObservationEnd(p model.CapacityPolicySpec, f nativeMemberCurrentFacts) time.Time {
	if f.cut.verified.state == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil {
		return time.Time{}
	}
	age := time.Duration(p.NativeWorkerLifecycleBinding.Members.MaxReadAgeSeconds) * time.Second
	end := f.cut.verified.state.ValidUntil
	ats := []time.Time{f.facts.Observation.ObservedAt, f.facts.Observation.Inventory.ObservedAt, f.facts.Observation.Inventory.Phase.ObservedAt, f.facts.Fence.ObservedAt}
	if c := f.facts.Observation.Configuration; c != nil {
		ats = append(ats, c.ObservedAt)
	}
	for _, n := range f.facts.Observation.Inventory.Phase.Candidates {
		ats = append(ats, n.Heartbeat.ObservedAt)
	}
	for _, e := range f.facts.Fence.Enforcement {
		ats = append(ats, e.ObservedAt)
	}
	for _, at := range ats {
		if at.IsZero() {
			return time.Time{}
		}
		end = nativeMemberMin(end, at.Add(age))
	}
	return nativeMemberMin(end, nativeMemberCurrentRevisionFactsEnd(f))
}

func nativeMemberOwnedFacts(f capacity.NativeWorkerMemberFacts) (capacity.NativeWorkerMemberFacts, error) {
	var out capacity.NativeWorkerMemberFacts
	raw, e := nativeMemberRecordBytes(f)
	if e != nil || json.Unmarshal(raw, &out) != nil {
		return out, errNativeMember
	}
	return out, nil
}

func (st *nativeMemberStoreState) currentFactsValidAt(p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext, q nativeMemberCurrentFacts, seed, after bool, now time.Time) error {
	f := q.facts
	if st.currentCutValid(a, q.cut, now) != nil || !nativeMemberCurrentFactsEnd(p, a, q).After(now) {
		return errNativeMember
	}
	var e error
	if after {
		e = capacity.NativeWorkerMemberCurrentObservationValid(p, a, c, f.Observation, q.cut.authority, now)
	} else {
		e = capacity.NativeWorkerMemberObservationValid(p, a, c, f.Observation, q.cut.authority, now, seed)
	}
	if e != nil {
		return errNativeMember
	}
	if f.Absence != nil {
		if !nativeMemberPhysicalAbsent(*f.Absence) || !capacity.NativeWorkerAbortObservationValid(p, a, *f.Absence, now) {
			return errNativeMember
		}
	} else if !capacity.NativeWorkerPlacementBootstrapValid(p, a, c, f.Bootstrap, q.cut.authority, now) || !capacity.NativeWorkerMemberPhysicalFactValid(p, a, f.Physical, now) {
		return errNativeMember
	}
	return nil
}

// The snapshot is checked again against locked database identities, the active
// policy and the ORIGINAL command. This helper never invokes the provider.
// Its returned clock is read after its last lock, and is used by the caller.
func (st *nativeMemberStoreState) currentCutTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, cut nativeMemberCurrentCut, caps ...time.Time) (time.Time, error) {
	var now time.Time
	var checksum string
	var active bool
	if e := tx.QueryRowContext(ctx, `SELECT checksum,active FROM public.manifests WHERE id=$1 AND kind='capacity_policy' AND namespace=$2 FOR SHARE`, st.policy.ID, st.policy.Metadata.Namespace).Scan(&checksum, &active); e != nil || !active || checksum != st.policy.Checksum || checksum != a.PolicyChecksum {
		return now, errNativeMember
	}
	var raw []byte
	var parent nativeWorkerCommandContext
	if e := tx.QueryRowContext(ctx, `SELECT record FROM public.capacity_native_worker_command_contexts WHERE attempt_id=$1`, a.ID).Scan(&raw); e != nil || json.Unmarshal(raw, &parent) != nil || parent.AttemptID != a.ID || parent.PolicyID != a.PolicyID || parent.PolicyChecksum != a.PolicyChecksum || parent.Namespace != a.Namespace || parent.Generation != a.Generation || parent.FencingToken != a.FencingToken || !capacity.NativeWorkerSameExecution(parent.Execution, a.Execution) || !parent.ExpiresAt.Equal(cut.context.NotAfter) {
		return now, errNativeMember
	}
	if cut.verified.state == nil || !cut.factory.usable() || nativeMemberRevisionCutLocksTx(ctx, tx, st.policy, cut.factory.ownerScopeSHA256, cut.verified.state.revisions) != nil {
		return now, errNativeMember
	}
	if e := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil || st.currentCutValid(a, cut, now) != nil {
		return now, errNativeMember
	}
	if p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil || p.NativeWorkerPoolBinding == nil || a.PoolUID != p.NativeWorkerPoolBinding.PoolUID || a.PoolEpoch != p.NativeWorkerPoolBinding.ExpectedPoolEpoch {
		return now, errNativeMember
	}
	for _, end := range caps {
		if !end.After(now) {
			return now, errNativeMember
		}
	}
	return now, nil
}
