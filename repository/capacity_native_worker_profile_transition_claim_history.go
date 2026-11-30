package repository

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Native Source-only journal, written atomically with owner+parent claim CAS.
// It is immutable custody of an actual takeover, never standalone authority.
type nativeProfileClaimChange struct {
	Schema                 string                                           `json:"schema"`
	TransitionID           string                                           `json:"transition_id"`
	OriginalDecisionSHA256 string                                           `json:"original_decision_sha256"`
	PreviousClaim          model.CapacityNativeWorkerProfileTransitionClaim `json:"previous_claim"`
	CurrentClaim           model.CapacityNativeWorkerProfileTransitionClaim `json:"current_claim"`
	ParentRevision         int64                                            `json:"parent_revision"`
	OwnerRevision          int64                                            `json:"owner_revision"`
	CurrentInputsSHA256    string                                           `json:"current_inputs_sha256"`
	CurrentInputs          nativeMemberCipher                               `json:"current_inputs"`
}

// A historical PLAN header may precede a legitimately replaced controller.
// Each new child still captures only the exact current claim. All transitions
// between these two are required; neither a larger fence nor an event alone
// supplies a claim. The caller independently holds/validates actual owner,
// parent, current dispatch/catalog and the final clock.
func (st *nativeProfileStoreState) claimChainTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord, header model.CapacityNativeWorkerProfileTransitionClaim) error {
	if nativeProfileCapturedClaimMatches(header, r.ControllerClaim) {
		return nil
	}
	if !nativeProfileClaimCanFollow(header, r.ControllerClaim) {
		return ErrCapacityLease
	}
	rows, err := tx.QueryContext(ctx, `SELECT CASE WHEN octet_length(payload::text)<=8388608 THEN payload END
 FROM public.capacity_native_worker_profile_events
 WHERE transition_id=$1 AND policy_id=$2 AND namespace=$3 AND action='claim_change' ORDER BY id LIMIT 100001`,
		r.Identity.ID, r.Identity.PolicyID, r.Identity.Namespace)
	if err != nil {
		return err
	}
	defer rows.Close()
	cursor, count := header, 0
	for rows.Next() {
		count++
		var raw []byte
		var change nativeProfileClaimChange
		if count > 100000 || rows.Scan(&raw) != nil || model.DecodeNativeWorkerProfileTransitionJournalJSON(raw, &change) != nil ||
			change.Schema != "native_worker_profile_claim_change_v1" || change.TransitionID != r.Identity.ID.String() ||
			change.OriginalDecisionSHA256 != r.Identity.OriginalPrepare.DecisionSHA256 ||
			change.ParentRevision < 1 || change.ParentRevision > r.Revision || change.OwnerRevision < 1 ||
			!nativeMemberRevisionHash(change.CurrentInputsSHA256) ||
			change.CurrentClaim.ControllerGeneration != change.PreviousClaim.ControllerGeneration+1 ||
			change.CurrentClaim.ControllerFencingToken != change.PreviousClaim.ControllerFencingToken+1 {
			return ErrCapacityLease
		}
		if change.CurrentClaim.ControllerGeneration <= header.ControllerGeneration {
			continue
		}
		_, plain, decryptErr := st.crypt(r.Identity.ID, nativeMemberDigest(r.Identity), "current-inputs", &change.CurrentInputs, nil)
		var inputs nativeProfileCurrentInputs
		decodeErr := json.Unmarshal(plain, &inputs)
		clear(plain)
		if decryptErr != nil || decodeErr != nil || inputs.Schema != "native_worker_profile_current_inputs_v1" ||
			inputs.TransitionID != r.Identity.ID.String() || inputs.OriginalDecisionSHA256 != r.Identity.OriginalPrepare.DecisionSHA256 ||
			inputs.ControllerClaim != change.CurrentClaim || nativeMemberDigest(inputs) != change.CurrentInputsSHA256 {
			return ErrCapacityLease
		}
		if !nativeProfileCapturedClaimMatches(cursor, change.PreviousClaim) || !nativeProfileClaimCanFollow(change.PreviousClaim, change.CurrentClaim) {
			return ErrCapacityLease
		}
		cursor = change.CurrentClaim
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if !nativeProfileCapturedClaimMatches(cursor, r.ControllerClaim) {
		return ErrCapacityLease
	}
	return nil
}
