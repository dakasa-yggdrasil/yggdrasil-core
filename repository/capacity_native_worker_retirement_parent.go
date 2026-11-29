package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Lock the actual retained dispatch and every current manifest pin. No HTTP
// header, SDK selector or expired grow command can supply this shrink parent.
// Caller holds the existing dimension lock before Attempt/plan/parent locks.
func nativeMemberAdmittedParentTx(ctx context.Context, tx *sql.Tx, policy model.Manifest, p model.CapacityPolicySpec, parent model.CapacityNativeWorkerAdmittedRetirementParent, now time.Time) (model.CapacityIntent, time.Time, error) {
	var empty model.CapacityIntent
	jobID, e := nativeMemberUUID(parent.DispatchJobID)
	if e != nil || parent.Schema != model.CapacityNativeWorkerAdmittedRetirementParentSchema || parent.IntentGeneration < 1 || parent.IntentFencingToken < 1 || !nativeMemberRevisionText(parent.LeaseOwner) || !nativeMemberRevisionUUID(parent.LeaseExecutorID) || !nativeMemberRevisionHash(parent.DecisionSHA256) || !nativeMemberRevisionUTC(parent.LeaseExpiresAt) {
		return empty, time.Time{}, errNativeMember
	}
	job, e := readCapacityDispatchJob(ctx, tx, jobID, true)
	if e != nil || job.State != "started" || job.StartedAt == nil || job.ReturnedAt != nil || job.RunID.String() != parent.DispatchRunID || job.FencingToken != parent.DispatchFencingToken || job.EnvelopeSHA256 != parent.DispatchEnvelopeSHA256 || job.Workflow.ID.String() != parent.WorkflowID || job.Workflow.Checksum != parent.WorkflowChecksum || job.Policy.ID != policy.ID || job.Policy.Checksum != policy.Checksum || job.Environment != p.Environment || job.Domain != p.Domain || job.Dimension != p.Dimension || checkCapacityDispatchOriginal(ctx, tx, job) != nil {
		return empty, time.Time{}, ErrCapacityLease
	}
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
		if e = tx.QueryRowContext(ctx, `SELECT active,version,checksum FROM public.manifests WHERE id=$1 AND kind=$2 AND namespace=$3 AND name=$4 FOR SHARE`, entry.pin.ID, entry.kind, entry.pin.Namespace, entry.pin.Name).Scan(&active, &version, &checksum); e != nil || !active || version != entry.pin.Version || checksum != entry.pin.Checksum {
			return empty, time.Time{}, ErrCapacityMutationAuthorization
		}
	}
	intent, e := loadCapacityIntent(ctx, tx, policy.Metadata.Namespace, p, true)
	owner := CapacityStore{ExecutionEnabled: true, ExecutorID: parent.LeaseExecutorID, WorkflowID: job.Workflow.ID, OriginalRunID: job.RunID}
	if e != nil || owner.checkLease(p, policy, &intent, parent.IntentGeneration, parent.IntentFencingToken, parent.LeaseOwner, now) != nil || intent.Phase != "draining" || intent.Decision.Action != "drain" || intent.Decision.Reason != "sustained_surplus_retirement_only" || !intent.Decision.ExecutionPermitted || nativeMemberDigest(intent.Decision) != parent.DecisionSHA256 || intent.LeaseExpiresAt == nil || parent.LeaseExpiresAt.After(*intent.LeaseExpiresAt) || job.LeaseExpiresAt == nil {
		return empty, time.Time{}, ErrCapacityLease
	}
	end := nativeMemberMin(*intent.LeaseExpiresAt, *job.LeaseExpiresAt)
	if !end.After(now) {
		return empty, time.Time{}, ErrCapacityLease
	}
	return intent, end, nil
}

func (st *nativeMemberStoreState) admittedPlanCurrentTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, now time.Time) (bool, error) {
	var raw []byte
	e := tx.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END FROM public.capacity_native_worker_member_plans WHERE attempt_id=$1 AND policy_id=$2 AND namespace=$3 AND kind='retirement' AND mode='admitted' AND state NOT IN('settled','cancelled') FOR UPDATE`, a.ID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&raw)
	if e == sql.ErrNoRows {
		return false, nil
	}
	var plan nativeMemberPlanRecord
	if e != nil || nativeMemberDecode(raw, &plan) != nil || plan.Identity.AdmittedParent == nil || plan.Identity.ParentKind != model.CapacityNativeWorkerAdmittedRetirementOrigin || plan.Identity.AttemptID != a.ID || plan.Identity.SubjectUID != a.NodeUID || plan.Identity.BirthSHA256 != a.BirthSHA256 || plan.Identity.SourceCommit != a.SourceCommit || a.State != "draining" {
		return true, errNativeMember
	}
	_, _, e = nativeMemberAdmittedParentTx(ctx, tx, st.policy, p, *plan.Identity.AdmittedParent, now)
	return true, e
}

// Create only a read seed and durable shrink reservation. No mutation permit
// is issued here. Selection is deterministic over actual admitted history; no
// external caller supplies the Node, provider target or expected observation.
func (st *nativeMemberStoreState) beginAdmittedRetirement(ctx context.Context, owner CapacityStore, assessment model.CapacityAssessment) (model.CapacityNativeWorkerMemberContext, error) {
	var out model.CapacityNativeWorkerMemberContext
	if st == nil || ctx == nil || ctx.Err() != nil || st.sealed.Load() || st.prepareAdmittedProvider == nil || st.retirementReader == nil || st.network == nil || owner.DB != st.workers.Capacity.DB || owner.OriginalRunID == uuid.Nil || owner.WorkflowID == uuid.Nil || !owner.ExecutionEnabled || !nativeMemberRevisionUUID(owner.ExecutorID) || st.runtime.CurrentAuthorityProtocol() != model.CapacityNativeWorkerVerifiedCurrentFenceProtocol {
		return out, ErrCapacityDisabled
	}
	e := st.workers.tx(ctx, st.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		intent, e := loadCapacityIntent(ctx, tx, st.policy.Metadata.Namespace, p, true)
		if e != nil {
			return e
		}
		continuity, e := st.admittedPoolContinuity(ctx, tx, p, intent, owner.OriginalRunID, assessment.NativeWorkerPool)
		if e != nil {
			return e
		}
		if intent.LeaseExpiresAt == nil || owner.checkLease(p, st.policy, &intent, intent.Generation, intent.FencingToken, intent.LeaseOwner, now) != nil || !continuity.valid(p, intent, assessment, now) {
			return errNativeMember
		}
		var jobID uuid.UUID
		if e = tx.QueryRowContext(ctx, `SELECT id FROM public.capacity_dispatch_jobs WHERE run_id=$1`, owner.OriginalRunID).Scan(&jobID); e != nil {
			return e
		}
		job, e := readCapacityDispatchJob(ctx, tx, jobID, true)
		if e != nil || job.Workflow.ID != owner.WorkflowID {
			return ErrCapacityLease
		}
		parent := model.CapacityNativeWorkerAdmittedRetirementParent{Schema: model.CapacityNativeWorkerAdmittedRetirementParentSchema, IntentGeneration: intent.Generation, IntentFencingToken: intent.FencingToken, LeaseOwner: intent.LeaseOwner, LeaseExecutorID: intent.LeaseExecutorID, LeaseExpiresAt: intent.LeaseExpiresAt.UTC(), WorkflowID: owner.WorkflowID.String(), WorkflowChecksum: job.Workflow.Checksum, DispatchJobID: job.JobID.String(), DispatchRunID: job.RunID.String(), DispatchFencingToken: job.FencingToken, DispatchEnvelopeSHA256: job.EnvelopeSHA256, DecisionSHA256: nativeMemberDigest(intent.Decision)}
		_, end, e := nativeMemberAdmittedParentTx(ctx, tx, st.policy, p, parent, now)
		if e != nil {
			return e
		}
		var active bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans WHERE policy_id=$1 AND namespace=$2 AND kind='retirement' AND mode='admitted' AND state NOT IN('settled','cancelled'))`, st.policy.ID, st.policy.Metadata.Namespace).Scan(&active); e != nil {
			return e
		}
		if active {
			return ErrCapacityConflict
		}
		var count int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM public.capacity_native_worker_member_plans WHERE policy_id=$1 AND namespace=$2 AND kind='retirement' AND mode='admitted' AND state<>'cancelled' AND identity#>'{admitted_parent,intent_generation}'=to_jsonb($3::bigint) AND identity#>'{admitted_parent,intent_fencing_token}'=to_jsonb($4::bigint)`, st.policy.ID, st.policy.Metadata.Namespace, parent.IntentGeneration, parent.IntentFencingToken).Scan(&count); e != nil {
			return e
		}
		if count >= intent.BaselineSnapshot.Units-intent.Decision.Units {
			return sql.ErrNoRows
		}
		useful := []string{}
		for _, n := range assessment.NativeWorkerPool.Nodes {
			if n.Ready && n.SchedulingAdmitted && n.CurrentRegistration && n.CapacityPolicyID == st.policy.ID.String() && n.PoolUID == p.NativeWorkerPoolBinding.PoolUID && n.RegistrationEpoch == p.NativeWorkerPoolBinding.ExpectedPoolEpoch {
				useful = append(useful, n.NodeUID)
			}
		}
		if len(useful) == 0 {
			return ErrCapacityConflict
		}
		var attemptID uuid.UUID
		if e = tx.QueryRowContext(ctx, `SELECT id FROM public.capacity_native_worker_attempts a WHERE policy_id=$1 AND namespace=$2 AND state='admitted' AND attempt->>'profile'=$3 AND attempt->>'pool_uid'=$4 AND attempt->'pool_epoch'=to_jsonb($5::bigint) AND attempt->>'node_uid'=ANY($6::text[]) AND NOT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_plans m WHERE m.attempt_id=a.id AND m.kind='retirement' AND m.state NOT IN('settled','cancelled')) ORDER BY (a.attempt->>'created_at')::timestamptz,a.id LIMIT 1`, st.policy.ID, st.policy.Metadata.Namespace, intent.Decision.Profile, p.NativeWorkerPoolBinding.PoolUID, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, pq.Array(useful)).Scan(&attemptID); e != nil {
			return e
		}
		a, _, e := nativeAttemptLoadTx(ctx, tx, st.policy, attemptID)
		if e != nil || a.State != "admitted" || a.SourceCommit != p.NativeWorkerLifecycleBinding.SourceCommit || a.PolicyChecksum != st.policy.Checksum || a.Physical == nil {
			return errNativeMember
		}
		mode, receipt, e := nativeMemberModeTx(ctx, tx, a)
		if e != nil || mode != "admitted" || nativeMemberReleasedTx(ctx, tx, a, receipt) != nil {
			return errNativeMember
		}
		if e = nativeMemberRetirementFenceTx(ctx, tx, st.policy, a, now); e != nil {
			return e
		}
		if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil || !end.After(now) || !continuity.valid(p, intent, assessment, now) {
			return errNativeMember
		}
		name, e := capacity.NativeWorkerBootstrapNodeName(a)
		if e != nil {
			return e
		}
		planID, permitID := uuid.New(), uuid.New()
		pool, b := p.NativeWorkerPoolBinding, p.NativeWorkerLifecycleBinding.Members
		c := model.CapacityNativeWorkerMemberContext{Schema: model.CapacityNativeWorkerMemberContextSchema, PlanID: planID.String(), PermitID: permitID.String(), AttemptID: a.ID.String(), CoreSourceCommit: a.SourceCommit, Mode: "admitted", Action: "cordon", Actor: capacity.NativeWorkerMemberEndpoint(b.Writer, "ensure_native_worker_pool_member"), Observer: capacity.NativeWorkerMemberEndpoint(b.Reader, "observe_native_worker_pool_member"), PolicyID: a.PolicyID.String(), PolicyChecksum: a.PolicyChecksum, IntentGeneration: a.Generation, FencingToken: a.FencingToken, RealmNamespace: pool.RegistryRef.Namespace, RealmUID: pool.RealmUID, PoolUID: a.PoolUID, Owner: pool.Owner, Epoch: a.PoolEpoch, Profile: a.Profile, BirthSHA256: a.BirthSHA256, Physical: *a.Physical, OverlayIPv4: a.OverlayIPv4, Node: &model.CapacityNativeWorkerMemberNode{Name: name, UID: a.NodeUID, ProviderID: a.Physical.ProviderID}, Registry: a.Registry, BootstrapPolicySHA256: b.BootstrapPolicySHA256, AdmissionReceiptSHA256: receipt, NotAfter: nativeMemberMin(end, now.Add(time.Duration(b.MaxPermitSeconds)*time.Second))}
		if deadline, ok := ctx.Deadline(); ok {
			c.NotAfter = nativeMemberMin(c.NotAfter, deadline.UTC())
		}
		if capacity.NativeWorkerMemberContextValid(p, a, c, now, true) != nil {
			return errNativeMember
		}
		identity := nativeMemberPlanIdentity{Schema: "native_worker_member_plan_v1", PlanID: planID, AttemptID: a.ID, PolicyID: st.policy.ID, PolicyChecksum: st.policy.Checksum, Namespace: st.policy.Metadata.Namespace, Kind: "retirement", Mode: "admitted", SubjectUID: a.NodeUID, SourceCommit: a.SourceCommit, BirthSHA256: a.BirthSHA256, Generation: parent.IntentGeneration, Fence: parent.IntentFencingToken, ParentNotAfter: end, ParentKind: model.CapacityNativeWorkerAdmittedRetirementOrigin, RealmUID: pool.RealmUID, PoolUID: a.PoolUID, Epoch: a.PoolEpoch, ExecutorID: parent.LeaseExecutorID, WorkflowID: owner.WorkflowID, AdmittedParent: &parent}
		if e = nativeMemberPlanWriteTx(ctx, tx, st.policy, nativeMemberPlanRecord{Identity: identity, State: "preparing", Revision: 1}, true, now); e != nil {
			return e
		}
		if e = nativeMemberWriteTx(ctx, tx, st.policy, nativeMemberRecord{Context: c, State: "preparing", Revision: 1}, true, now); e != nil {
			return e
		}
		a.State = "draining"
		a.Revision++
		a.UpdatedAt = now
		if e = nativeAttemptWriteTx(ctx, tx, a, nil, false, nil); e != nil {
			return e
		}
		out = c
		return nil
	})
	return out, e
}
