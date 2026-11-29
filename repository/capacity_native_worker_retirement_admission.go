package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Admitted retirement preserves the real completed admission/release lineage.
// The old Abort fence deliberately rejects that lineage and is not reused as
// permission here. Only never-redeemed phase rights may become no_effect.
func nativeMemberAdmittedPhaseFenceTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, now time.Time) error {
	mode, receipt, e := nativeMemberModeTx(ctx, tx, a)
	if e != nil || mode != "admitted" || nativeMemberReleasedTx(ctx, tx, a, receipt) != nil {
		return errNativeMember
	}
	rows, e := tx.QueryContext(ctx, `SELECT record FROM public.capacity_native_worker_phase_permits WHERE attempt_id=$1 ORDER BY id FOR UPDATE`, a.ID)
	if e != nil {
		return e
	}
	var issued []nativeWorkerPhaseRecord
	for rows.Next() {
		var raw []byte
		var r nativeWorkerPhaseRecord
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &r) != nil || r.Context.AttemptID != a.ID {
			rows.Close()
			return errNativeMember
		}
		switch r.Context.PhaseState {
		case "no_effect", "observed":
			if r.Context.PhaseState == "observed" || r.SettlementTokenSHA256 != "" {
				if r.Original == nil || !r.Original.TransportCompleted || r.Original.HTTPStatus < 100 || r.Original.HTTPStatus > 599 || r.Original.PermitID != r.Context.PermitID || r.Original.BindingName != r.Context.BindingName || r.Original.CompletedAt.IsZero() || r.Original.CompletedAt.After(now) {
					rows.Close()
					return ErrCapacityNativeReturnPending
				}
				hash, ok := nativeReadinessTokenSHA(r.Original.SettlementToken)
				if !ok || hash != r.SettlementTokenSHA256 {
					rows.Close()
					return ErrCapacityNativeReturnPending
				}
			}
		case "issued":
			if r.SettlementTokenSHA256 != "" || r.Original != nil {
				rows.Close()
				return ErrCapacityConflict
			}
			issued = append(issued, r)
		default:
			rows.Close()
			return ErrCapacityConflict
		}
	}
	e = rows.Err()
	closeErr := rows.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	for _, r := range issued {
		var dispatched bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_execution_dispatches WHERE target_id=$1 AND attempt_id=$2 AND operation='registry_phase')`, r.Context.PermitID, a.ID).Scan(&dispatched); e != nil {
			return e
		}
		if dispatched {
			return ErrCapacityConflict
		}
		r.Context.PhaseState, r.NoEffectReason = "no_effect", "admitted_retirement_unredeemed"
		r.Revision++
		if e = nativePhaseWriteTx(ctx, tx, r, now); e != nil {
			return e
		}
	}
	return nil
}
