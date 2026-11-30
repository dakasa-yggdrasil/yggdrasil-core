package repository

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func TestNativeProfileRetirementCapturesActualClaimWithoutRewritingOriginalPrepare(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := nativeProfileTransitionRecord{
		Identity: nativeProfileTransitionIdentity{ID: uuid.New(), OriginalPrepare: model.CapacityNativeWorkerProfileTransitionOriginal{
			IntentGeneration: 7, IntentFencingToken: 11, LeaseOwner: "original-owner", LeaseExpiresAt: now.Add(-time.Hour), DecisionSHA256: strings.Repeat("a", 64),
		}},
		ControllerClaim: model.CapacityNativeWorkerProfileTransitionClaim{
			ControllerGeneration: 13, ControllerFencingToken: 17, LeaseOwner: "current-owner", LeaseExecutorID: uuid.NewString(), LeaseExpiresAt: now.Add(time.Second),
			WorkflowID: uuid.NewString(), WorkflowChecksum: strings.Repeat("b", 64), DispatchJobID: uuid.NewString(), DispatchRunID: uuid.NewString(),
			DispatchFencingToken: 19, DispatchEnvelopeSHA256: strings.Repeat("c", 64),
		},
	}
	p := nativeProfileRetirementParentFor(r)
	before := p
	wire := p.admittedParent()
	if wire.Schema != model.CapacityNativeWorkerAdmittedRetirementParentSchema || wire.IntentGeneration != 13 || wire.IntentFencingToken != 17 ||
		wire.LeaseOwner != r.ControllerClaim.LeaseOwner || wire.LeaseExecutorID != r.ControllerClaim.LeaseExecutorID ||
		wire.WorkflowID != r.ControllerClaim.WorkflowID || wire.WorkflowChecksum != r.ControllerClaim.WorkflowChecksum ||
		wire.DispatchJobID != r.ControllerClaim.DispatchJobID || wire.DispatchRunID != r.ControllerClaim.DispatchRunID ||
		wire.DispatchFencingToken != 19 || wire.DispatchEnvelopeSHA256 != r.ControllerClaim.DispatchEnvelopeSHA256 ||
		!wire.LeaseExpiresAt.Equal(r.ControllerClaim.LeaseExpiresAt) || wire.LeaseExpiresAt.Location() != time.UTC ||
		wire.DecisionSHA256 != r.Identity.OriginalPrepare.DecisionSHA256 || !reflect.DeepEqual(p, before) {
		t.Fatal("provider parent did not retain the real current claim and original decision independently")
	}
	// A later renewal changes the parent availability, never this captured child.
	r.ControllerClaim.LeaseExpiresAt = now.Add(time.Minute)
	r.ControllerClaim.ControllerFencingToken++
	if !reflect.DeepEqual(p, before) || !p.admittedParent().LeaseExpiresAt.Equal(now.Add(time.Second)) ||
		p.OriginalPrepare.IntentGeneration != 7 || p.OriginalPrepare.IntentFencingToken != 11 || !p.OriginalPrepare.LeaseExpiresAt.Before(now) {
		t.Fatal("renewal rewrote immutable original or child claim")
	}
	captured := before.ControllerClaim
	captured.LeaseExpiresAt = now.Add(2 * time.Second)
	child, ok := p.admittedChildParent(captured)
	if !ok || !child.LeaseExpiresAt.Equal(captured.LeaseExpiresAt) || !reflect.DeepEqual(p, before) {
		t.Fatal("new child failed to capture the exact renewed claim separately")
	}
	// Its exact retained child carrier, not a <= current expiry supplied later,
	// determines provider Parent bytes. A later current renewal cannot alter it.
	current := captured
	current.LeaseExpiresAt = now.Add(time.Minute)
	if !nativeProfileCapturedClaimMatches(captured, current) || child == p.admittedParent() ||
		child == (nativeProfileRetirementParent{ControllerClaim: current, OriginalPrepare: p.OriginalPrepare}).admittedParent() {
		t.Fatal("captured child was replaced by a plan header or current lease")
	}
	wrong := captured
	wrong.DispatchRunID = uuid.NewString()
	if _, ok = p.admittedChildParent(wrong); ok {
		t.Fatal("another real dispatch identity adopted the old plan")
	}
}

// Pure private provider framing, not a takeover/grant qualification. Real
// monotone owner/claim journal, all-family closure and current cut remain
// mandatory in the Store's separately exercised PostgreSQL integration.
func TestNativeProfileRetirementProviderParentMatchesExactChildCaptureAcrossTakeover(t *testing.T) {
	p, a, plan, r, _ := nativeAdmittedProviderFramingFixture(t, "aws")
	old := *plan.Identity.AdmittedParent
	header := nativeProfileRetirementParent{Schema: nativeProfileRetirementParentSchema, TransitionID: uuid.New(),
		OriginalPrepare: model.CapacityNativeWorkerProfileTransitionOriginal{DecisionSHA256: old.DecisionSHA256},
		ControllerClaim: model.CapacityNativeWorkerProfileTransitionClaim{ControllerGeneration: old.IntentGeneration, ControllerFencingToken: old.IntentFencingToken,
			LeaseOwner: old.LeaseOwner, LeaseExecutorID: old.LeaseExecutorID, LeaseExpiresAt: old.LeaseExpiresAt,
			WorkflowID: old.WorkflowID, WorkflowChecksum: old.WorkflowChecksum, DispatchJobID: old.DispatchJobID, DispatchRunID: old.DispatchRunID,
			DispatchFencingToken: old.DispatchFencingToken, DispatchEnvelopeSHA256: old.DispatchEnvelopeSHA256}}
	plan.Identity.ParentKind, plan.Identity.ProfileParent = model.CapacityNativeWorkerProfileTransitionOrigin, &header
	plan.Identity.Generation, plan.Identity.Fence = old.IntentGeneration, old.IntentFencingToken
	plan.Identity.ExecutorID = old.LeaseExecutorID
	plan.Identity.WorkflowID = uuid.MustParse(old.WorkflowID)
	planParent := header.admittedParent()
	plan.Identity.AdmittedParent = &planParent
	captured := header.ControllerClaim
	captured.ControllerGeneration++
	captured.ControllerFencingToken++
	captured.LeaseOwner, captured.LeaseExecutorID = "new-real-owner", uuid.NewString()
	captured.DispatchJobID, captured.DispatchRunID = uuid.NewString(), uuid.NewString()
	captured.DispatchFencingToken++
	captured.LeaseExpiresAt = captured.LeaseExpiresAt.Add(time.Second)
	parent, ok := header.admittedChildParent(captured)
	if !ok {
		t.Fatal("monotone distinct claim shape was refused")
	}
	r.ProfileClaim = &captured
	pc := nativeMemberAdmittedProviderContext(r.Context, parent, *r.RetirementEvidence, r.Facts.Observation)
	r.ProviderContext = &pc
	if !nativeMemberAdmittedProviderBound(p, a, plan, r) {
		t.Fatal("exact separately captured provider parent failed framing")
	}
	for _, fault := range []string{"historical-header", "caller-expiry", "missing-private-capture", "copied-old-claim"} {
		bad, badPC := r, *r.ProviderContext
		bad.ProviderContext = &badPC
		switch fault {
		case "historical-header":
			badPC.Parent = header.admittedParent()
		case "caller-expiry":
			badPC.Parent.LeaseExpiresAt = badPC.Parent.LeaseExpiresAt.Add(time.Nanosecond)
		case "missing-private-capture":
			bad.ProfileClaim = nil
		case "copied-old-claim":
			copy := header.ControllerClaim
			bad.ProfileClaim = &copy
		}
		if nativeMemberAdmittedProviderBound(p, a, plan, bad) {
			t.Fatal("provider parent ignored its exact retained child carrier", fault)
		}
	}
	if nativeProfileCapturedClaimMatches(header.ControllerClaim, captured) || plan.Identity.ProfileParent != &header || *plan.Identity.AdmittedParent != planParent {
		t.Fatal("old child adopted a new holder/fence or plan header was rewritten")
	}
}
