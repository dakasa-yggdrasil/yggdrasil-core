package repository

import (
	"fmt"
	"io"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

const nativeProfileRetirementParentSchema = "native_worker_profile_retirement_parent_v1"

// This is private Member plan identity, not an SDK Input or a new provider
// permit. Its original decision is retained separately from the current real
// transition claim. A child captures the claim once; no heartbeat edits it.
type nativeProfileRetirementParent struct {
	Schema          string                                              `json:"schema"`
	TransitionID    uuid.UUID                                           `json:"transition_id"`
	OriginalPrepare model.CapacityNativeWorkerProfileTransitionOriginal `json:"original_prepare"`
	ControllerClaim model.CapacityNativeWorkerProfileTransitionClaim    `json:"controller_claim"`
}

func (nativeProfileRetirementParent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile retirement parent]")
}

// Keep the admitted provider protocol unchanged. The provider sees a current
// controller claim and the immutable original prepare decision SHA, never a
// fabricated drain intent, Attempt or borrowed pre-admission Abort right.
func (p nativeProfileRetirementParent) admittedParent() model.CapacityNativeWorkerAdmittedRetirementParent {
	c := p.ControllerClaim
	return model.CapacityNativeWorkerAdmittedRetirementParent{
		Schema:           model.CapacityNativeWorkerAdmittedRetirementParentSchema,
		IntentGeneration: c.ControllerGeneration, IntentFencingToken: c.ControllerFencingToken,
		LeaseOwner: c.LeaseOwner, LeaseExecutorID: c.LeaseExecutorID, LeaseExpiresAt: c.LeaseExpiresAt,
		WorkflowID: c.WorkflowID, WorkflowChecksum: c.WorkflowChecksum,
		DispatchJobID: c.DispatchJobID, DispatchRunID: c.DispatchRunID,
		DispatchFencingToken: c.DispatchFencingToken, DispatchEnvelopeSHA256: c.DispatchEnvelopeSHA256,
		DecisionSHA256: p.OriginalPrepare.DecisionSHA256,
	}
}

func nativeProfileRetirementParentFor(r nativeProfileTransitionRecord) nativeProfileRetirementParent {
	return nativeProfileRetirementParent{Schema: nativeProfileRetirementParentSchema, TransitionID: r.Identity.ID,
		OriginalPrepare: r.Identity.OriginalPrepare, ControllerClaim: r.ControllerClaim}
}

// Exact child carrier, independently retained in the Member journal at issue.
// A plan's historical header does not authorize a caller-selected lease value.
// Renewals can support a new child only under the identical claim identity;
// each already-written child and its public parent keep their captured times.
func (p nativeProfileRetirementParent) admittedChildParent(captured model.CapacityNativeWorkerProfileTransitionClaim) (model.CapacityNativeWorkerAdmittedRetirementParent, bool) {
	if p.Schema != nativeProfileRetirementParentSchema || p.TransitionID == uuid.Nil ||
		!nativeProfileClaimCanFollow(p.ControllerClaim, captured) {
		return model.CapacityNativeWorkerAdmittedRetirementParent{}, false
	}
	p.ControllerClaim = captured
	return p.admittedParent(), true
}

// Shape/ordering only. A different holder is NOT authorized by this predicate:
// the Store must additionally prove its actual monotone owner CAS, complete
// prior-rights closure and exact retained claim_change chain in the same Tx.
func nativeProfileClaimCanFollow(header, captured model.CapacityNativeWorkerProfileTransitionClaim) bool {
	if nativeProfileCapturedClaimMatches(header, captured) {
		return true
	}
	return captured.ControllerGeneration > header.ControllerGeneration && captured.ControllerFencingToken > header.ControllerFencingToken &&
		captured.ControllerGeneration <= maxCapacityGeneration && captured.ControllerFencingToken <= maxCapacityGeneration &&
		nativeMemberRevisionText(captured.LeaseOwner) && nativeMemberRevisionUUID(captured.LeaseExecutorID) && nativeMemberRevisionUTC(captured.LeaseExpiresAt) &&
		nativeMemberRevisionUUID(captured.WorkflowID) && nativeMemberRevisionHash(captured.WorkflowChecksum) &&
		nativeMemberRevisionUUID(captured.DispatchJobID) && nativeMemberRevisionUUID(captured.DispatchRunID) &&
		captured.DispatchFencingToken > 0 && nativeMemberRevisionHash(captured.DispatchEnvelopeSHA256)
}
