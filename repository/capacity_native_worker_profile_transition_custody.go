package repository

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func nativeProfileReceiveShape(v model.CapacityNativeWorkerProfileTransitionReceive, now time.Time) bool {
	if v.Schema != model.CapacityNativeWorkerProfileTransitionReceiveSchema || v.OriginalReturn == nil ||
		len(v.OriginalReturn) > model.CapacityNativeWorkerMemberMaxOriginalBytes || !nativeMemberRevisionUTC(v.CompletedAt) ||
		v.CompletedAt.After(now.Add(5*time.Second)) {
		return false
	}
	switch v.ErrorClass {
	case "":
		return v.HTTPStatus >= 100 && v.HTTPStatus <= 599 && v.CaptureComplete && v.TransportCompleted
	case "request_not_sent":
		return v.HTTPStatus == 0 && len(v.OriginalReturn) == 0 && !v.CaptureComplete && !v.TransportCompleted
	case "transport", "body_read", "body_close", "context", "oversize":
		return v.HTTPStatus >= 0 && v.HTTPStatus <= 599 && !v.CaptureComplete && !v.TransportCompleted
	default:
		return false
	}
}

// Exact raw response bytes (including a partial prefix after lost ACK/EOF) are
// retained before interpretation. HTTP success is not independent observation
// of the Lease CAS; even a complete 200 remains UNKNOWN here.
func (s *CapacityNativeWorkerProfileTransitionStore) Receive(ctx context.Context, v model.CapacityNativeWorkerProfileTransitionReceive, caller NativeWorkerProfileTransitionCaller) error {
	id, err := nativeMemberUUID(v.PermitID)
	tokenSHA, tokenOK := nativeReadinessTokenSHA(v.SettlementToken)
	if err != nil || !tokenOK || v.BindingName != caller.Binding.BindingName || !nativeProfileReceiveShape(v, time.Now().UTC()) {
		return ErrCapacityMutationAuthorization
	}
	raw, err := v.PrivateJSON()
	if err != nil || len(raw) > model.CapacityNativeWorkerMemberMaxReceiveBytes {
		return ErrCapacityMutationAuthorization
	}
	defer clear(raw)
	st, release, err := s.borrow(false)
	if err != nil {
		return err
	}
	defer release()
	return st.custodyTx(ctx, func(tx *sql.Tx) error {
		// Keep the historical parent->child order used by reconciliation and
		// the event FK. This is identity only: no current owner/lease/TTL gate.
		var parentID uuid.UUID
		if err := tx.QueryRowContext(ctx, "SELECT transition_id FROM public.capacity_native_worker_profile_permits WHERE id=$1 AND policy_id=$2 AND namespace=$3", id, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&parentID); err != nil {
			return err
		}
		if _, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, parentID); err != nil {
			return err
		}
		r, err := nativeProfilePermitLoadTx(ctx, tx, st.life.policy, id)
		if err != nil || r.Context.TransitionID != parentID.String() || !nativeProfileCaller(r.Context, caller) || r.RedeemedAt == nil ||
			v.CompletedAt.Before(*r.RedeemedAt) || subtle.ConstantTimeCompare([]byte(tokenSHA), []byte(r.SettlementTokenSHA256)) != 1 {
			return ErrCapacityMutationAuthorization
		}
		if r.Original != nil {
			_, before, e := st.crypt(id, nativeMemberDigest(r.Context), "original-return", r.Original, nil)
			defer clear(before)
			if e != nil || !bytes.Equal(before, raw) {
				return ErrCapacityConflict
			}
			return nil
		}
		if r.State != "redeemed" && r.State != "unknown" {
			return ErrCapacityConflict
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileReceiveShape(v, now) {
			return ErrCapacityMutationAuthorization
		}
		sealed, _, err := st.crypt(id, nativeMemberDigest(r.Context), "original-return", nil, raw)
		if err != nil {
			return err
		}
		r.Original = sealed
		r.State = "unknown"
		r.Revision++
		if err = nativeProfilePermitWriteTx(ctx, tx, st.life.policy, r, false, now); err != nil {
			return err
		}
		return st.eventTx(ctx, tx, parentID, id, "original_return_retained", r)
	})
}
