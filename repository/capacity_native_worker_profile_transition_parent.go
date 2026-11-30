package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"sort"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type nativeProfileOriginal struct {
	Intent     model.CapacityIntent                      `json:"intent"`
	Assessment model.CapacityAssessment                  `json:"assessment"`
	Pool       model.CapacityNativeWorkerPoolObservation `json:"pool"`
}

// The dedicated observation is copied before any lock. Its producer is kept
// distinct from the ordinary pool reader: no source identity is rewritten to
// make a mixed pool pass the ordinary allocation snapshot validator.
func (st *nativeProfileStoreState) observe(ctx context.Context) (model.CapacityNativeWorkerPoolObservation, error) {
	var own model.CapacityNativeWorkerPoolObservation
	o, err := st.life.ports.Observe(ctx, st.life.reader)
	if err != nil || ctx.Err() != nil {
		return own, ErrCapacityConflict
	}
	raw, err := json.Marshal(o)
	if err != nil || json.Unmarshal(raw, &own) != nil {
		return own, ErrCapacityConflict
	}
	_, err = capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &own, time.Now().UTC())
	return own, err
}

// Used only for the initial/final unmixed allocation boundary. Mixed phases
// use the dedicated full inventory and never relabel it as this old producer.
func (st *nativeProfileStoreState) ordinaryPool(ctx context.Context) (model.CapacityNativeWorkerPoolObservation, error) {
	var own model.CapacityNativeWorkerPoolObservation
	o, err := st.life.ports.ObserveOrdinary(ctx)
	if err != nil || ctx.Err() != nil {
		return own, ErrCapacityConflict
	}
	raw, err := json.Marshal(o)
	if err != nil || json.Unmarshal(raw, &own) != nil {
		return own, ErrCapacityConflict
	}
	if _, err = capacity.NativeWorkerPoolSnapshot(st.life.spec, &own, time.Now().UTC()); err != nil {
		return own, err
	}
	return own, nil
}

// This is the actual running workflow dispatch, not a selector from the public
// callback. Historical originals are decrypted separately and are never
// required to own the current lease again.
func (st *nativeProfileStoreState) dispatchTx(ctx context.Context, tx *sql.Tx, owner CapacityStore) (CapacityDispatchJob, error) {
	var empty CapacityDispatchJob
	if owner.DB != st.life.db || !owner.ExecutionEnabled || owner.OriginalRunID == uuid.Nil ||
		owner.WorkflowID == uuid.Nil || !validCapacityExecutor(owner.ExecutorID) {
		return empty, ErrCapacityMutationAuthorization
	}
	var id uuid.UUID
	if err := tx.QueryRowContext(ctx, "SELECT id FROM public.capacity_dispatch_jobs WHERE run_id=$1", owner.OriginalRunID).Scan(&id); err != nil {
		return empty, ErrCapacityMutationAuthorization
	}
	job, err := readCapacityDispatchJob(ctx, tx, id, true)
	workflow := nativeCapacityWorkflow(st.life.spec, false)
	if err != nil || job.State != "started" || job.StartedAt == nil || job.ReturnedAt != nil ||
		job.Policy.ID != st.life.policy.ID || job.Policy.Checksum != st.life.policy.Checksum ||
		job.Workflow.ID != owner.WorkflowID || job.Workflow.Namespace != workflow.Namespace || job.Workflow.Name != workflow.Name ||
		job.Environment != st.life.spec.Environment || job.Domain != st.life.spec.Domain || job.Dimension != st.life.spec.Dimension ||
		job.LeaseOwner == uuid.Nil || job.LeaseExpiresAt == nil || checkCapacityDispatchOriginal(ctx, tx, job) != nil {
		return empty, ErrCapacityMutationAuthorization
	}
	if err = nativeProfileDispatchPinsTx(ctx, tx, job); err != nil {
		return empty, err
	}
	return job, nil
}

func nativeProfileDispatchPinsTx(ctx context.Context, tx *sql.Tx, job CapacityDispatchJob) error {
	pins := []struct {
		kind string
		pin  CapacityDispatchManifestPin
	}{{"capacity_policy", job.Policy}, {"workflow", job.Workflow}, {"rbac", job.RBAC}}
	if job.AuthorizationPolicy != nil {
		pins = append(pins, struct {
			kind string
			pin  CapacityDispatchManifestPin
		}{"policy", *job.AuthorizationPolicy})
	}
	for _, entry := range pins {
		var active bool
		var version int
		var checksum string
		if err := tx.QueryRowContext(ctx, `SELECT active,version,checksum FROM public.manifests
 WHERE id=$1 AND kind=$2 AND namespace=$3 AND name=$4 FOR SHARE`, entry.pin.ID, entry.kind, entry.pin.Namespace, entry.pin.Name).Scan(&active, &version, &checksum); err != nil || !active || version != entry.pin.Version || checksum != entry.pin.Checksum {
			return ErrCapacityMutationAuthorization
		}
	}
	return nil
}

type nativeProfileOwner struct {
	ID, Executor                uuid.UUID
	LeaseOwner                  string
	Source, Scope               string
	Generation, Fence, Revision int64
	ExpiresAt                   time.Time
}

func (st *nativeProfileStoreState) ownerTx(ctx context.Context, tx *sql.Tx) (nativeProfileOwner, error) {
	var o nativeProfileOwner
	err := tx.QueryRowContext(ctx, "SELECT owner_id,lease_executor_id,lease_owner,source_commit,scope_sha256,generation,fencing_token,revision,expires_at FROM public.capacity_native_worker_profile_owners WHERE policy_id=$1 AND namespace=$2 FOR UPDATE", st.life.policy.ID, st.life.policy.Metadata.Namespace).
		Scan(&o.ID, &o.Executor, &o.LeaseOwner, &o.Source, &o.Scope, &o.Generation, &o.Fence, &o.Revision, &o.ExpiresAt)
	o.ExpiresAt = o.ExpiresAt.UTC()
	return o, err
}

func (st *nativeProfileStoreState) claimTx(ctx context.Context, tx *sql.Tx, old nativeProfileOwner, exists bool, owner CapacityStore, job CapacityDispatchJob, now time.Time) (model.CapacityNativeWorkerProfileTransitionClaim, error) {
	var out model.CapacityNativeWorkerProfileTransitionClaim
	executor, err := nativeMemberUUID(owner.ExecutorID)
	if err != nil || !liveCapacityDispatchClaim(job, now, true) {
		return out, ErrCapacityLease
	}
	same := exists && old.ID == st.life.owner && old.Executor == executor && old.LeaseOwner == job.LeaseOwner.String() &&
		old.Source == st.life.source && old.Scope == st.life.scope
	if exists && !same {
		if old.ExpiresAt.After(now) {
			return out, ErrCapacityLease
		}
		var pending bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_permits WHERE policy_id=$1 AND namespace=$2 AND state NOT IN('observed','no_effect'))", st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&pending); err != nil || pending {
			return out, ErrCapacityNativeReturnPending
		}
	}
	end := nativeMemberMin(job.LeaseExpiresAt.UTC(), now.Add(time.Duration(st.life.spec.LeaseSeconds)*time.Second))
	if deadline, ok := ctx.Deadline(); ok {
		end = nativeMemberMin(end, deadline.UTC())
	}
	// The owner column is PostgreSQL timestamptz (microsecond precision).
	// Round downward before retaining the JSON claim too: no nanosecond tail
	// may make a valid same claim appear later than its stored owner lease.
	end = end.UTC().Truncate(time.Microsecond)
	if same && old.ExpiresAt.After(end) {
		// A shorter caller caps only its NEW children. It cannot shrink the
		// retained same-holder availability and make older captures cease to
		// match. The actual dispatch lease is still an independent ceiling.
		if old.ExpiresAt.After(*job.LeaseExpiresAt) {
			return out, ErrCapacityLease
		}
		end = old.ExpiresAt.UTC()
	}
	if !end.After(now) {
		return out, ErrCapacityLease
	}
	generation, fence, revision := int64(1), int64(1), int64(1)
	if exists {
		generation, fence, revision = old.Generation, old.Fence, old.Revision+1
		if !same {
			generation++
			fence++
		}
		if generation > maxCapacityGeneration || fence > maxCapacityGeneration || revision < 1 {
			return out, ErrCapacityConflict
		}
		_, err = tx.ExecContext(ctx, "UPDATE public.capacity_native_worker_profile_owners SET owner_id=$1,lease_executor_id=$2,lease_owner=$3,source_commit=$4,scope_sha256=$5,generation=$6,fencing_token=$7,revision=$8,expires_at=$9,updated_at=$10 WHERE policy_id=$11 AND namespace=$12", st.life.owner, executor, job.LeaseOwner.String(), st.life.source, st.life.scope, generation, fence, revision, end, now, st.life.policy.ID, st.life.policy.Metadata.Namespace)
	} else {
		_, err = tx.ExecContext(ctx, "INSERT INTO public.capacity_native_worker_profile_owners(policy_id,namespace,owner_id,lease_executor_id,lease_owner,source_commit,scope_sha256,generation,fencing_token,revision,expires_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,1,$8,$9)", st.life.policy.ID, st.life.policy.Metadata.Namespace, st.life.owner, executor, job.LeaseOwner.String(), st.life.source, st.life.scope, end, now)
	}
	if err != nil {
		return out, err
	}
	return model.CapacityNativeWorkerProfileTransitionClaim{
		ControllerGeneration: generation, ControllerFencingToken: fence, LeaseOwner: job.LeaseOwner.String(),
		LeaseExecutorID: owner.ExecutorID, LeaseExpiresAt: end, WorkflowID: job.Workflow.ID.String(), WorkflowChecksum: job.Workflow.Checksum,
		DispatchJobID: job.JobID.String(), DispatchRunID: job.RunID.String(), DispatchFencingToken: job.FencingToken, DispatchEnvelopeSHA256: job.EnvelopeSHA256,
	}, nil
}

// The first parent comes only from an already claimed planner prepare. Empty
// CAS is not a free-standing administrative write and mixed profiles do not
// retroactively qualify as an ordinary claimed allocation snapshot.
func (s *CapacityNativeWorkerProfileTransitionStore) begin(ctx context.Context, owner CapacityStore, assessment model.CapacityAssessment) (uuid.UUID, error) {
	st, release, err := s.borrow(true)
	if err != nil {
		return uuid.Nil, err
	}
	defer release()
	pool, err := st.observe(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	err = st.tx(ctx, func(tx *sql.Tx) error {
		oldOwner, ownerErr := st.ownerTx(ctx, tx)
		if ownerErr != nil && ownerErr != sql.ErrNoRows {
			return ownerErr
		}
		job, err := st.dispatchTx(ctx, tx, owner)
		if err != nil {
			return err
		}
		intent, err := loadCapacityIntent(ctx, tx, st.life.policy.Metadata.Namespace, st.life.spec, true)
		if err != nil {
			return err
		}
		var active bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_transitions WHERE (identity->>'pool_uid'=$1 OR identity#>>'{registry,uid}'=$2) AND state NOT IN('observed','cancelled'))", st.life.spec.NativeWorkerPoolBinding.PoolUID, st.life.spec.NativeWorkerPoolBinding.RegistryRef.UID).Scan(&active); err != nil || active {
			return ErrCapacityConflict
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		view, err := capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now)
		if err != nil || len(view.Absent) != 0 || len(view.Unregistered) != 0 ||
			intent.Phase != "preparing" || intent.Decision.Action != "prepare" || !intent.Decision.ExecutionPermitted ||
			intent.Decision.Profile == view.CurrentProfile || intent.BaselineSnapshot.Profile != view.CurrentProfile ||
			owner.checkLease(st.life.spec, st.life.policy, &intent, intent.Generation, intent.FencingToken, intent.LeaseOwner, now) != nil ||
			capacity.ValidateAssessment(st.life.spec, assessment, now) != nil || assessment.NativeWorkerPool == nil ||
			!nativeProfileSameObservedNodes(assessment.NativeWorkerPool.Nodes, pool.Nodes) || assessment.NativeWorkerPool.CurrentProfile != pool.CurrentProfile {
			return ErrCapacityConflict
		}
		ledger, err := owner.marketLedgerTx(ctx, tx, st.life.policy, st.life.spec, assessment, now)
		if err != nil {
			return err
		}
		ledger, err = nativeProfileLedgerWithoutOriginalReservation(ledger, intent.MarketReservation)
		if err != nil {
			return err
		}
		profiles, err := capacity.EffectiveProfiles(st.life.spec, assessment.Market, ledger, now)
		if err != nil {
			return err
		}
		var destination model.CapacityNativeWorkerProfileBinding
		for _, p := range st.life.spec.NativeWorkerPoolBinding.Profiles {
			if p.Profile == intent.Decision.Profile {
				destination = p
			}
		}
		cohort, err := st.originalCohortTx(ctx, tx, view)
		if err != nil {
			return err
		}
		replacement, err := capacity.NativeWorkerProfileReplacementUnits(cohort, intent.Decision.Units, destination)
		if err != nil {
			return err
		}
		// A heterogeneous replacement group has its OWN explicit full reservation.
		// The immutable original target/reservation remain separately retained.
		// EffectiveProfiles includes all incumbent and foreign/UNKNOWN costs;
		// only this exact prepare's previous provisional charge was removed.
		eligible := false
		var reservation model.CapacityMarketReservation
		for _, p := range profiles {
			if p.Profile.Name == intent.Decision.Profile && intent.MarketReservation != nil {
				reservation, err = capacity.MarketReservationFor(p, replacement, now)
				eligible = err == nil && intent.MarketReservation.Units == replacement &&
					nativeProfileReservationCovered(*intent.MarketReservation, reservation) && nativeProfileEconomicReplacement(st.life.spec, intent.Decision, cohort, profiles, replacement)
			}
		}
		if !eligible {
			return ErrCapacityConflict
		}
		// Cohort queries may wait for rows. Revalidate all time-sensitive facts
		// at the database clock after the last lock, before committing a parent.
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !liveCapacityDispatchClaim(job, now, true) ||
			owner.checkLease(st.life.spec, st.life.policy, &intent, intent.Generation, intent.FencingToken, intent.LeaseOwner, now) != nil {
			return ErrCapacityLease
		}
		if _, err = capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now); err != nil {
			return err
		}
		claim, err := st.claimTx(ctx, tx, oldOwner, ownerErr == nil, owner, job, now)
		if err != nil {
			return err
		}
		id = uuid.New()
		original := model.CapacityNativeWorkerProfileTransitionOriginal{
			IntentGeneration: intent.Generation, IntentFencingToken: intent.FencingToken, LeaseOwner: intent.LeaseOwner,
			LeaseExecutorID: intent.LeaseExecutorID, LeaseExpiresAt: intent.LeaseExpiresAt.UTC(), WorkflowID: job.Workflow.ID.String(),
			WorkflowChecksum: job.Workflow.Checksum, DispatchJobID: job.JobID.String(), DispatchRunID: job.RunID.String(),
			DispatchFencingToken: job.FencingToken, DispatchEnvelopeSHA256: job.EnvelopeSHA256, DecisionSHA256: nativeMemberDigest(intent.Decision),
		}
		b := st.life.spec.NativeWorkerPoolBinding
		identity := nativeProfileTransitionIdentity{Schema: "native_worker_profile_transition_identity_v1", ID: id, PolicyID: st.life.policy.ID,
			Namespace: st.life.policy.Metadata.Namespace, PolicyChecksum: st.life.policy.Checksum, SourceCommit: st.life.source, OwnerScopeSHA256: st.life.scope,
			RealmUID: b.RealmUID, PoolUID: b.PoolUID, Epoch: b.ExpectedPoolEpoch, Owner: b.Owner, Registry: b.RegistryRef, Reader: st.life.reader, Writer: st.life.writer,
			FromProfile: view.CurrentProfile, ToProfile: intent.Decision.Profile, TargetUnits: intent.Decision.Units, ReplacementUnits: replacement,
			Reservation: reservation, OriginalReservationSHA256: nativeMemberDigest(intent.MarketReservation),
			OriginalPrepare: original, OriginalCohort: cohort, OriginalCohortSHA256: nativeMemberDigest(cohort), OriginalAssessmentSHA256: nativeMemberDigest(assessment)}
		raw, err := nativeMemberRecordBytes(nativeProfileOriginal{Intent: intent, Assessment: assessment, Pool: pool})
		if err != nil {
			return err
		}
		defer clear(raw)
		sealed, _, err := st.crypt(id, nativeMemberDigest(identity), "original-parent", nil, raw)
		if err != nil {
			return err
		}
		r := nativeProfileTransitionRecord{Identity: identity, State: "preparing", Revision: 1, ControllerClaim: claim, Original: sealed}
		if err = nativeProfileTransitionWriteTx(ctx, tx, st.life.policy, r, true, now); err != nil {
			return err
		}
		return st.eventTx(ctx, tx, id, uuid.Nil, "original_prepare_retained", r)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// marketLedgerTx just counted the locked current intent's reservation. A
// revalidation must replace that one charge rather than reserve it twice.
// Every foreign/UNKNOWN reservation and every unrelated quota entry remains.
func nativeProfileLedgerWithoutOriginalReservation(ledger capacity.MarketLedgerObservation, own *model.CapacityMarketReservation) (capacity.MarketLedgerObservation, error) {
	if own == nil || own.Schema != capacity.CapacityMarketMode || !ledger.Complete || ledger.UnknownReservations ||
		own.BudgetScope != ledger.BudgetScope || own.CostMicros < 0 || ledger.ReservedCostMicros < own.CostMicros || len(own.Quotas) == 0 {
		return ledger, ErrCapacityConflict
	}
	out := ledger
	out.QuotaReservations = append([]model.CapacityMarketQuotaReservation{}, ledger.QuotaReservations...)
	out.ReservedCostMicros -= own.CostMicros
	for _, q := range own.Quotas {
		index := -1
		for i, held := range out.QuotaReservations {
			if held == q {
				index = i
				break
			}
		}
		if index < 0 {
			return ledger, ErrCapacityConflict
		}
		out.QuotaReservations = append(out.QuotaReservations[:index], out.QuotaReservations[index+1:]...)
	}
	return out, nil
}

// A later independent quote has its own observation/evidence hash. It must fit
// every original reserved dimension; equality of those clocks is not a grant.
func nativeProfileReservationCovered(reserved, current model.CapacityMarketReservation) bool {
	if reserved.Schema != current.Schema || reserved.Profile != current.Profile || reserved.Provider != current.Provider ||
		reserved.Region != current.Region || reserved.Currency != current.Currency || reserved.BudgetScope != current.BudgetScope ||
		reserved.HorizonSeconds != current.HorizonSeconds || current.Units < 0 || current.Units > reserved.Units ||
		current.CostMicros < 0 || current.CostMicros > reserved.CostMicros || len(current.Quotas) != len(reserved.Quotas) {
		return false
	}
	type key struct{ provider, region, scope, dimension string }
	quotas := map[key]int64{}
	for _, q := range reserved.Quotas {
		k := key{q.Provider, q.Region, q.Scope, q.Dimension}
		if _, exists := quotas[k]; exists || q.Amount < 0 {
			return false
		}
		quotas[k] = q.Amount
	}
	seen := map[key]bool{}
	for _, q := range current.Quotas {
		k := key{q.Provider, q.Region, q.Scope, q.Dimension}
		amount, exists := quotas[k]
		if !exists || seen[k] || q.Amount < 0 || q.Amount > amount {
			return false
		}
		seen[k] = true
	}
	return true
}

func (st *nativeProfileStoreState) originalCohortTx(ctx context.Context, tx *sql.Tx, view capacity.NativeWorkerProfileTransitionPool) ([]model.CapacityNativeWorkerProfileTransitionMember, error) {
	cohort := []model.CapacityNativeWorkerProfileTransitionMember{}
	for _, n := range view.Nodes {
		if n.Profile != view.CurrentProfile || !n.Ready || !n.SchedulingAdmitted || n.Deleting || n.Unschedulable {
			return nil, ErrCapacityConflict
		}
		var raw []byte
		err := tx.QueryRowContext(ctx, "SELECT attempt FROM public.capacity_native_worker_attempts WHERE policy_id=$1 AND namespace=$2 AND attempt->>'node_uid'=$3 AND state='admitted' FOR UPDATE", st.life.policy.ID, st.life.policy.Metadata.Namespace, n.NodeUID).Scan(&raw)
		var a model.CapacityNativeWorkerAttempt
		if err != nil || json.Unmarshal(raw, &a) != nil || a.Physical == nil || a.SourceCommit != st.life.source ||
			a.PolicyChecksum != st.life.policy.Checksum || a.Profile != n.Profile || a.Physical.ProviderID != n.ProviderID ||
			a.BirthSHA256 != n.RegistrationReceiptSHA256 || a.PoolUID != st.life.spec.NativeWorkerPoolBinding.PoolUID ||
			a.PoolEpoch != st.life.spec.NativeWorkerPoolBinding.ExpectedPoolEpoch {
			return nil, ErrCapacityConflict
		}
		mode, receipt, err := nativeMemberModeTx(ctx, tx, a)
		if err != nil || mode != "admitted" || receipt != n.AdmissionReceiptSHA256 || nativeMemberReleasedTx(ctx, tx, a, receipt) != nil {
			return nil, ErrCapacityConflict
		}
		cohort = append(cohort, model.CapacityNativeWorkerProfileTransitionMember{AttemptID: a.ID.String(), NodeUID: n.NodeUID, ProviderID: n.ProviderID,
			Profile: n.Profile, BirthSHA256: a.BirthSHA256, AdmissionReceiptSHA256: receipt, PhysicalSpecSHA256: n.PhysicalSpecSHA256,
			RegistrationBindingSHA256: n.RegistrationBindingSHA256, AllocatableMilliCPU: n.AllocatableMilliCPU, AllocatableMemoryBytes: n.AllocatableMemoryBytes})
	}
	sort.Slice(cohort, func(i, j int) bool { return cohort[i].NodeUID < cohort[j].NodeUID })
	return cohort, nil
}
