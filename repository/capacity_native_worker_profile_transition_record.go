package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type nativeProfileTransitionIdentity struct {
	Schema                    string                                              `json:"schema"`
	ID                        uuid.UUID                                           `json:"id"`
	PolicyID                  uuid.UUID                                           `json:"policy_id"`
	Namespace                 string                                              `json:"namespace"`
	PolicyChecksum            string                                              `json:"policy_checksum"`
	SourceCommit              string                                              `json:"source_commit"`
	OwnerScopeSHA256          string                                              `json:"owner_scope_sha256"`
	RealmUID                  string                                              `json:"realm_uid"`
	PoolUID                   string                                              `json:"pool_uid"`
	Epoch                     int64                                               `json:"epoch"`
	Owner                     string                                              `json:"owner"`
	Registry                  model.CapacityNativePoolRegistryRef                 `json:"registry"`
	Reader                    model.CapacityNativeWorkerMemberEndpoint            `json:"reader"`
	Writer                    model.CapacityNativeWorkerMemberEndpoint            `json:"writer"`
	FromProfile               string                                              `json:"from_profile"`
	ToProfile                 string                                              `json:"to_profile"`
	TargetUnits               int                                                 `json:"target_units"`
	ReplacementUnits          int                                                 `json:"replacement_units"`
	Reservation               model.CapacityMarketReservation                     `json:"reservation"`
	OriginalReservationSHA256 string                                              `json:"original_reservation_sha256"`
	OriginalPrepare           model.CapacityNativeWorkerProfileTransitionOriginal `json:"original_prepare"`
	OriginalCohort            []model.CapacityNativeWorkerProfileTransitionMember `json:"original_cohort"`
	OriginalCohortSHA256      string                                              `json:"original_cohort_sha256"`
	OriginalAssessmentSHA256  string                                              `json:"original_assessment_sha256"`
}

type nativeProfileTransitionRecord struct {
	Identity        nativeProfileTransitionIdentity                  `json:"identity"`
	State           string                                           `json:"state"`
	Revision        int64                                            `json:"revision"`
	ControllerClaim model.CapacityNativeWorkerProfileTransitionClaim `json:"controller_claim"`
	Original        *nativeMemberCipher                              `json:"original"`
	Current         *nativeMemberCipher                              `json:"current,omitempty"`
}

type nativeProfilePermitRecord struct {
	Context               model.CapacityNativeWorkerProfileTransitionContext `json:"context"`
	State                 string                                             `json:"state"`
	Revision              int64                                              `json:"revision"`
	SettlementTokenSHA256 string                                             `json:"settlement_token_sha256,omitempty"`
	DispatchStartedAt     *time.Time                                         `json:"dispatch_started_at,omitempty"`
	RedeemedAt            *time.Time                                         `json:"redeemed_at,omitempty"`
	Original              *nativeMemberCipher                                `json:"original,omitempty"`
	Observed              *nativeMemberCipher                                `json:"observed,omitempty"`
	Pool                  *nativeMemberCipher                                `json:"pool"`
}

// SQL126 appends this native capture on each introduction/redeem of a mapped
// physical child right. It is audit/custody, not a public or reusable grant.
// JSONB object order is irrelevant; canonical typed hashing never hashes a
// PostgreSQL textual re-encoding of Right.
type nativeProfileRightCapture struct {
	Schema           string                                           `json:"schema"`
	TransitionID     string                                           `json:"transition_id"`
	EntityKind       string                                           `json:"entity_kind"`
	EntityID         string                                           `json:"entity_id"`
	AttemptID        string                                           `json:"attempt_id"`
	State            string                                           `json:"state"`
	CoreSourceCommit string                                           `json:"core_source_commit"`
	ControllerClaim  model.CapacityNativeWorkerProfileTransitionClaim `json:"controller_claim"`
	Right            json.RawMessage                                  `json:"right"`
}

func (nativeProfileTransitionIdentity) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile identity]")
}
func (nativeProfileTransitionRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile journal]")
}
func (nativeProfilePermitRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile permit journal]")
}

func nativeProfileTransitionLoadTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, id uuid.UUID) (nativeProfileTransitionRecord, error) {
	var r nativeProfileTransitionRecord
	var raw []byte
	err := tx.QueryRowContext(ctx, "SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END FROM public.capacity_native_worker_profile_transitions WHERE id=$1 AND policy_id=$2 AND namespace=$3 FOR UPDATE", id, policy.ID, policy.Metadata.Namespace).Scan(&raw)
	if err != nil || len(raw) > model.CapacityNativeWorkerMemberMaxPrivateRecordBytes || json.Unmarshal(raw, &r) != nil ||
		r.Identity.ID != id || r.Identity.PolicyID != policy.ID || r.Identity.Namespace != policy.Metadata.Namespace || r.Revision < 1 {
		return r, ErrCapacityConflict
	}
	return r, nil
}

func nativeProfilePermitLoadTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, id uuid.UUID) (nativeProfilePermitRecord, error) {
	var r nativeProfilePermitRecord
	var raw []byte
	err := tx.QueryRowContext(ctx, "SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END FROM public.capacity_native_worker_profile_permits WHERE id=$1 AND policy_id=$2 AND namespace=$3 FOR UPDATE", id, policy.ID, policy.Metadata.Namespace).Scan(&raw)
	if err != nil || len(raw) > model.CapacityNativeWorkerMemberMaxPrivateRecordBytes || json.Unmarshal(raw, &r) != nil ||
		r.Context.PermitID != id.String() || r.Context.PolicyID != policy.ID.String() || r.Revision < 1 {
		return r, ErrCapacityConflict
	}
	return r, nil
}

func nativeProfileTransitionWriteTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, r nativeProfileTransitionRecord, insert bool, now time.Time) error {
	raw, err := nativeMemberRecordBytes(r)
	if err != nil {
		return err
	}
	identity, err := nativeMemberRecordBytes(r.Identity)
	if err != nil {
		return err
	}
	if insert {
		_, err = tx.ExecContext(ctx, "INSERT INTO public.capacity_native_worker_profile_transitions(id,policy_id,namespace,source_commit,owner_scope_sha256,generation,fencing_token,state,revision,identity,record,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
			r.Identity.ID, policy.ID, policy.Metadata.Namespace, r.Identity.SourceCommit, r.Identity.OwnerScopeSHA256,
			r.Identity.OriginalPrepare.IntentGeneration, r.Identity.OriginalPrepare.IntentFencingToken, r.State, r.Revision, identity, raw, now)
	} else {
		var result sql.Result
		result, err = tx.ExecContext(ctx, "UPDATE public.capacity_native_worker_profile_transitions SET state=$1,revision=$2,record=$3,updated_at=$4 WHERE id=$5 AND policy_id=$6 AND namespace=$7 AND revision=$8",
			r.State, r.Revision, raw, now, r.Identity.ID, policy.ID, policy.Metadata.Namespace, r.Revision-1)
		if err == nil {
			count, e := result.RowsAffected()
			if e != nil || count != 1 {
				return ErrCapacityConflict
			}
		}
	}
	return err
}

func nativeProfilePermitWriteTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, r nativeProfilePermitRecord, insert bool, now time.Time) error {
	raw, err := nativeMemberRecordBytes(r)
	if err != nil {
		return err
	}
	c, err := nativeMemberRecordBytes(r.Context)
	if err != nil {
		return err
	}
	if insert {
		_, err = tx.ExecContext(ctx, "INSERT INTO public.capacity_native_worker_profile_permits(id,transition_id,policy_id,namespace,state,revision,context,record,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)",
			r.Context.PermitID, r.Context.TransitionID, policy.ID, policy.Metadata.Namespace, r.State, r.Revision, c, raw, now)
	} else {
		var result sql.Result
		result, err = tx.ExecContext(ctx, "UPDATE public.capacity_native_worker_profile_permits SET state=$1,revision=$2,record=$3,updated_at=$4 WHERE id=$5 AND policy_id=$6 AND namespace=$7 AND revision=$8",
			r.State, r.Revision, raw, now, r.Context.PermitID, policy.ID, policy.Metadata.Namespace, r.Revision-1)
		if err == nil {
			count, e := result.RowsAffected()
			if e != nil || count != 1 {
				return ErrCapacityConflict
			}
		}
	}
	return err
}
