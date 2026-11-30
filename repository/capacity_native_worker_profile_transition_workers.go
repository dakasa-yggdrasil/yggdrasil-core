package repository

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Per-call Go-only state restored from real126 child/capture rows. No public
// authority, SDK selector, CapacityIntent or actor Context has this field.
type nativeProfileWorkerUse struct {
	store                   *CapacityNativeWorkerProfileTransitionStore
	transitionID, attemptID uuid.UUID
	entityKind              string
	entityID                uuid.UUID
	introducing             bool
	captured                model.CapacityNativeWorkerProfileTransitionClaim
	assessment              model.CapacityAssessment
	pool                    model.CapacityNativeWorkerPoolObservation
	physicalBudget          int
	validUntil              time.Time
}

// Only the protected actual transition invocation can prepare a NEW right.
// Callback selectors always restore an existing entity through profileRight.
func (s *CapacityNativeWorkerProfileTransitionStore) newWorkerRight(workers CapacityNativeWorkerStore, owner CapacityStore, transition, attempt uuid.UUID) (CapacityNativeWorkerStore, error) {
	if s == nil || s.state == nil || s.state.life == nil || transition == uuid.Nil || attempt == uuid.Nil ||
		workers.Capacity.DB != s.state.life.db || owner.DB != s.state.life.db || owner.OriginalRunID == uuid.Nil ||
		!owner.ExecutionEnabled || !nativeMemberRevisionUUID(owner.ExecutorID) || owner.WorkflowID == uuid.Nil {
		return CapacityNativeWorkerStore{}, ErrCapacityMutationAuthorization
	}
	workers.Capacity.ExecutorID, workers.Capacity.WorkflowID, workers.Capacity.OriginalRunID = owner.ExecutorID, owner.WorkflowID, owner.OriginalRunID
	workers.profileTransitions = s
	workers.profileUse = &nativeProfileWorkerUse{store: s, transitionID: transition, attemptID: attempt, introducing: true}
	return workers, nil
}

func (nativeProfileWorkerUse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[private Native profile worker use]")
}
func (nativeProfileWorkerUse) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

// Protected process composition, not a mutation grant. Every use still restores
// its own exact immutable right capture and rechecks owner/dispatch/finalclock.
func (s CapacityNativeWorkerStore) WithProfileTransitions(profiles *CapacityNativeWorkerProfileTransitionStore) (CapacityNativeWorkerStore, error) {
	if profiles == nil || profiles.state == nil || profiles.state.life == nil || s.Capacity.DB == nil || s.Runtime == nil ||
		profiles.state.life.db != s.Capacity.DB || profiles.state.life.source != s.Runtime.SourceCommit() {
		return CapacityNativeWorkerStore{}, ErrCapacityDisabled
	}
	s.profileTransitions = profiles
	s.profileUse = nil
	return s, nil
}

func (s CapacityNativeWorkerStore) profileRight(ctx context.Context, policy model.Manifest, attempt uuid.UUID, kind string, id uuid.UUID) (CapacityNativeWorkerStore, error) {
	if s.profileTransitions == nil {
		return s, nil
	}
	if s.Runtime == nil || s.Capacity.DB == nil {
		return s, ErrCapacityDisabled
	}
	switch kind {
	case "capacity_native_worker_attempts", "capacity_native_worker_phase_permits", "capacity_native_worker_network_permits":
	default:
		return s, ErrCapacityDisabled
	}
	var transition uuid.UUID
	err := s.Capacity.DB.QueryRowContext(ctx, `SELECT c.transition_id FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_profile_transitions p ON p.id=c.transition_id
 WHERE c.attempt_id=$1 AND c.kind='replacement' AND c.policy_id=$2 AND c.namespace=$3`, attempt, policy.ID, policy.Metadata.Namespace).Scan(&transition)
	if err == sql.ErrNoRows {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	state := "issued"
	if kind == "capacity_native_worker_attempts" {
		state = "reserved"
	}
	rows, err := s.Capacity.DB.QueryContext(ctx, `SELECT CASE WHEN octet_length(payload::text)<=8388608 THEN payload END
 FROM public.capacity_native_worker_profile_events WHERE transition_id=$1 AND policy_id=$2 AND namespace=$3 AND action='right_captured'
 AND payload->>'entity_kind'=$4 AND payload->>'entity_id'=$5 AND payload->>'state'=$6 ORDER BY id LIMIT 2`,
		transition, policy.ID, policy.Metadata.Namespace, kind, id.String(), state)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	var capture nativeProfileRightCapture
	count := 0
	for rows.Next() {
		count++
		var raw []byte
		if count != 1 || rows.Scan(&raw) != nil || capacity.DecodeNativeWorkerMemberJournalJSON(raw, &capture) != nil ||
			capture.Schema != "native_worker_profile_right_capture_v1" || capture.TransitionID != transition.String() ||
			capture.EntityKind != kind || capture.EntityID != id.String() || capture.AttemptID != attempt.String() || capture.CoreSourceCommit != s.Runtime.SourceCommit() {
			return s, ErrCapacityMutationAuthorization
		}
	}
	if err = rows.Err(); err != nil || count != 1 {
		return s, ErrCapacityMutationAuthorization
	}
	if err = rows.Close(); err != nil {
		return s, err
	}
	s.profileUse = &nativeProfileWorkerUse{store: s.profileTransitions, transitionID: transition, attemptID: attempt,
		entityKind: kind, entityID: id, captured: capture.ControllerClaim}
	return s, nil
}

func (s CapacityNativeWorkerStore) freshProfileUse(ctx context.Context) (CapacityNativeWorkerStore, error) {
	if s.profileUse == nil {
		return s, nil
	}
	use := *s.profileUse
	profile, release, err := use.store.borrow(true)
	if err != nil {
		return s, err
	}
	defer release()
	use.assessment, err = profile.assess(ctx)
	if err != nil {
		return s, err
	}
	use.pool, err = profile.observe(ctx)
	if err != nil {
		return s, err
	}
	s.profileUse = &use // Own the per-call mutable budget/freshness carrier.
	return s, nil
}

func (s CapacityNativeWorkerStore) profilePhaseRight(ctx context.Context, policy model.Manifest, id uuid.UUID) (CapacityNativeWorkerStore, error) {
	if s.profileTransitions == nil {
		return s, nil
	}
	var attempt uuid.UUID
	if err := s.Capacity.DB.QueryRowContext(ctx, "SELECT attempt_id FROM public.capacity_native_worker_phase_permits WHERE id=$1 AND policy_id=$2 AND namespace=$3", id, policy.ID, policy.Metadata.Namespace).Scan(&attempt); err != nil {
		return s, err
	}
	return s.profileRight(ctx, policy, attempt, "capacity_native_worker_phase_permits", id)
}

func (s CapacityNativeWorkerStore) profileNetworkRight(ctx context.Context, policy model.Manifest, attempt, id uuid.UUID) (CapacityNativeWorkerStore, error) {
	return s.profileRight(ctx, policy, attempt, "capacity_native_worker_network_permits", id)
}

// Returns the UNCHANGED real original intent for birth identity. Current
// availability/economics and the physical budget are separate private values;
// a prepare is never relabelled as a legacy expand or drain.
func (s CapacityNativeWorkerStore) currentProfileTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, authority model.CapacityNativeWorkerAuthority, now time.Time) (model.CapacityIntent, error) {
	var empty model.CapacityIntent
	u := s.profileUse
	if u == nil || u.store == nil || u.attemptID == uuid.Nil || !u.introducing && u.entityID == uuid.Nil {
		return empty, ErrCapacityDisabled
	}
	st, release, err := u.store.borrow(true)
	if err != nil {
		return empty, err
	}
	defer release()
	if err = st.policyCatalogTx(ctx, tx); err != nil {
		return empty, err
	}
	for _, execution := range st.life.spec.NativeWorkerLifecycleBinding.Profiles {
		binding := model.CapacityMutationBinding{IntegrationInstanceID: execution.Adapter.ManifestID, IntegrationChecksum: execution.Adapter.Checksum,
			IntegrationTypeID: execution.Adapter.IntegrationTypeID, IntegrationTypeChecksum: execution.Adapter.TypeChecksum}
		if err = checkMutationIntegration(ctx, tx, binding); err != nil {
			return empty, err
		}
		var version int
		if err = tx.QueryRowContext(ctx, "SELECT version FROM public.manifests WHERE id=$1", execution.Adapter.ManifestID).Scan(&version); err != nil || version != execution.Adapter.Version {
			return empty, ErrCapacityMutationAuthorization
		}
	}
	o, err := st.ownerTx(ctx, tx)
	if err != nil {
		return empty, err
	}
	r, err := nativeProfileTransitionLoadTx(ctx, tx, policy, u.transitionID)
	if err != nil || r.State != "creating" && r.State != "warming" ||
		authority.Generation != r.Identity.OriginalPrepare.IntentGeneration || authority.FencingToken != r.Identity.OriginalPrepare.IntentFencingToken ||
		!u.introducing && !nativeProfileCapturedClaimMatches(u.captured, r.ControllerClaim) || s.Capacity.ExecutorID != r.ControllerClaim.LeaseExecutorID || s.Capacity.WorkflowID.String() != r.ControllerClaim.WorkflowID {
		return empty, ErrCapacityLease
	}
	job, err := st.currentClaimTx(ctx, tx, r, o)
	if err != nil {
		return empty, err
	}
	if u.introducing {
		if s.Capacity.OriginalRunID.String() != r.ControllerClaim.DispatchRunID {
			return empty, ErrCapacityMutationAuthorization
		}
		u.captured = r.ControllerClaim
	}
	var mapped bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children
 WHERE transition_id=$1 AND attempt_id=$2 AND kind='replacement' AND policy_id=$3 AND namespace=$4)`, r.Identity.ID, u.attemptID, policy.ID, policy.Metadata.Namespace).Scan(&mapped); err != nil || !mapped {
		return empty, ErrCapacityConflict
	}
	inputs, err := st.currentInputsTx(ctx, tx, r, u.assessment, u.pool, "growth", now)
	if err != nil {
		return empty, err
	}
	now, err = nativeProfileClockTx(ctx, tx)
	if err != nil || !nativeProfileClaimAt(r, o, job, now) || !inputs.ValidUntil.After(now) || !u.captured.LeaseExpiresAt.After(now) {
		return empty, ErrCapacityLease
	}
	original, err := st.original(r)
	if err != nil {
		return empty, err
	}
	u.physicalBudget = r.Identity.ReplacementUnits
	u.validUntil = nativeMemberMin(u.captured.LeaseExpiresAt, inputs.ValidUntil)
	return original.Intent, nil
}

func (s CapacityNativeWorkerStore) currentAvailability(parent model.CapacityIntent) time.Time {
	if s.profileUse != nil {
		return s.profileUse.validUntil
	}
	if parent.LeaseExpiresAt == nil {
		return time.Time{}
	}
	return *parent.LeaseExpiresAt
}

func (s CapacityNativeWorkerStore) creationBudget(parent model.CapacityIntent, now time.Time) (int, error) {
	if s.profileUse == nil {
		return nativeAttemptCreationBudget(parent, now)
	}
	if s.profileUse.physicalBudget < 1 || s.profileUse.physicalBudget > 100000 {
		return 0, ErrCapacityMutationAuthorization
	}
	return s.profileUse.physicalBudget, nil
}
