package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Only the SAME claimed shrink/dispatch can explain a non-useful Node. The
// immutable plan/Attempt/cordon Context joins below never infer ownership from
// a taint, TTL, provider ACK, or a caller's target. Cordon must already have an
// independently observed goal; missing original custody remains separately
// fenced by the existing effect/receiving barriers.
//
// Callers hold the existing policy/intent/parent locks before using this read
// in a transaction. Read it before the final DB clock, then recheck the pure
// demand validator at that clock without another query or external read.
func (st *nativeMemberStoreState) admittedObservedCordons(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, intent model.CapacityIntent, run uuid.UUID) ([]string, error) {
	if st == nil || st.workers.Capacity.DB == nil || run == uuid.Nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerPoolBinding == nil {
		return nil, errNativeMember
	}
	var q interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	} = st.workers.Capacity.DB
	if tx != nil {
		q = tx
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT m.subject_uid
		FROM public.capacity_native_worker_member_plans m
		JOIN public.capacity_native_worker_attempts a ON a.id=m.attempt_id
		JOIN public.capacity_native_worker_member_permits c ON c.plan_id=m.id
		WHERE m.policy_id=$1 AND m.namespace=$2 AND m.kind='retirement' AND m.mode='admitted'
		AND m.state NOT IN('settled','cancelled') AND a.state='draining'
		AND m.identity->>'parent_kind'='admitted_retirement_v1'
		AND m.identity->>'policy_checksum'=$3 AND m.identity->>'source_commit'=$4
		AND m.identity->>'pool_uid'=$5 AND m.identity->>'epoch'=$6::text
		AND m.identity#>>'{admitted_parent,dispatch_run_id}'=$7
		AND m.identity#>>'{admitted_parent,intent_generation}'=$8::text
		AND m.identity#>>'{admitted_parent,intent_fencing_token}'=$9::text
		AND m.identity#>>'{admitted_parent,lease_owner}'=$10
		AND m.identity#>>'{admitted_parent,lease_executor_id}'=$11
		AND m.identity#>>'{admitted_parent,decision_sha256}'=$12
		AND a.policy_id=m.policy_id AND a.namespace=m.namespace
		AND a.attempt->>'node_uid'=m.subject_uid::text AND a.attempt->>'policy_checksum'=$3
		AND a.attempt->>'source_commit'=$4 AND a.attempt->>'pool_uid'=$5
		AND a.attempt->>'pool_epoch'=$6::text
		AND c.action='cordon' AND c.state='observed'
		AND c.context->>'mode'='admitted' AND c.context->>'policy_id'=$1::text
		AND c.context->>'policy_checksum'=$3 AND c.context->>'core_source_commit'=$4
		AND c.context->>'attempt_id'=a.id::text AND c.context->>'plan_id'=m.id::text
		AND c.context#>>'{node,uid}'=m.subject_uid::text
		AND c.context#>>'{physical,provider_id}'=a.attempt#>>'{physical,provider_id}'
		AND c.record#>>'{observed,inventory,phase,candidates,0,node_uid}'=m.subject_uid::text
		AND c.record#>'{observed,inventory,phase,candidates,0,unschedulable}'='true'::jsonb
		AND jsonb_array_length(c.record#>'{observed,inventory,phase,candidates}')=1
		ORDER BY m.subject_uid`, st.policy.ID, st.policy.Metadata.Namespace, st.policy.Checksum, p.NativeWorkerLifecycleBinding.SourceCommit, p.NativeWorkerPoolBinding.PoolUID, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, run.String(), intent.Generation, intent.FencingToken, intent.LeaseOwner, intent.LeaseExecutorID, nativeMemberDigest(intent.Decision))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owned := []string{}
	for rows.Next() {
		var uid string
		if err = rows.Scan(&uid); err != nil || !nativeMemberRevisionUUID(uid) || len(owned) >= 100000 {
			return nil, errNativeMember
		}
		owned = append(owned, uid)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	return owned, nil
}

// This owned Go value is used only after the same-parent database read and
// again after the final clock. It cannot be decoded from an SDK observation.
type nativeMemberAdmittedPoolContinuity struct {
	cordons []string
	absent  []model.CapacityNativeWorkerRegistryEntry
}

func (v nativeMemberAdmittedPoolContinuity) valid(p model.CapacityPolicySpec, intent model.CapacityIntent, current model.CapacityAssessment, now time.Time) bool {
	return capacity.NativeWorkerAdmittedRetirementDemandValidWithAbsences(p, intent, current, now, v.cordons, v.absent)
}

func (st *nativeMemberStoreState) admittedPoolContinuity(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, intent model.CapacityIntent, run uuid.UUID, observation *model.CapacityNativeWorkerPoolObservation) (nativeMemberAdmittedPoolContinuity, error) {
	var out nativeMemberAdmittedPoolContinuity
	cordons, err := st.admittedObservedCordons(ctx, tx, p, intent, run)
	if err != nil || observation == nil {
		return out, errNativeMember
	}
	out.cordons = cordons
	if len(observation.AbsentRegistrations) == 0 {
		return out, nil
	}
	if _, err = capacity.SummarizeNativeWorkerPoolReadOnly(*p.NativeWorkerPoolBinding, observation, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, observation.ObservedAt); err != nil {
		return out, err
	}
	want, ids := map[string]model.CapacityNativeWorkerRegistryEntry{}, []string{}
	for _, entry := range observation.AbsentRegistrations {
		want[entry.NodeUID] = entry
		ids = append(ids, entry.NodeUID)
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return out, errNativeMember
	}
	var q interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	} = st.workers.Capacity.DB
	if tx != nil {
		q = tx
	}
	// One bounded streaming read, no latest/TTL/filter-based absence. Every
	// requested registry entry must have its own observed delete and original
	// provider custody on the SAME immutable shrink/dispatch/physical Attempt.
	rows, err := q.QueryContext(ctx, `SELECT
		CASE WHEN octet_length(m.record::text)<=8388608 THEN m.record END,
		CASE WHEN octet_length(a.attempt::text)<=8388608 THEN a.attempt END,
		CASE WHEN octet_length(n.record::text)<=8388608 THEN n.record END,
		CASE WHEN octet_length(d.record::text)<=8388608 THEN d.record END
		FROM public.capacity_native_worker_member_plans m
		JOIN public.capacity_native_worker_attempts a ON a.id=m.attempt_id
		JOIN public.capacity_native_worker_member_permits n ON n.plan_id=m.id
		JOIN public.capacity_native_worker_member_permits d ON d.plan_id=m.id AND d.id::text=m.record->>'provider_permit_id'
		WHERE m.policy_id=$1 AND m.namespace=$2 AND m.kind='retirement' AND m.mode='admitted'
		AND m.state='active' AND a.state='draining'
		AND m.identity->>'parent_kind'='admitted_retirement_v1'
		AND m.identity->>'policy_checksum'=$3 AND m.identity->>'source_commit'=$4
		AND m.identity->>'pool_uid'=$5 AND m.identity->>'epoch'=$6::text
		AND m.identity#>>'{admitted_parent,dispatch_run_id}'=$7
		AND m.identity#>>'{admitted_parent,intent_generation}'=$8::text
		AND m.identity#>>'{admitted_parent,intent_fencing_token}'=$9::text
		AND m.identity#>>'{admitted_parent,lease_owner}'=$10
		AND m.identity#>>'{admitted_parent,lease_executor_id}'=$11
		AND m.identity#>>'{admitted_parent,decision_sha256}'=$12
		AND a.policy_id=m.policy_id AND a.namespace=m.namespace
		AND a.attempt->>'node_uid'=m.subject_uid::text AND a.attempt->>'policy_checksum'=$3
		AND a.attempt->>'source_commit'=$4 AND a.attempt->>'pool_uid'=$5
		AND a.attempt->>'pool_epoch'=$6::text
		AND n.action='delete_node' AND n.state='observed'
		AND d.action='provider_destroy' AND d.state='observed'
		AND m.record->'identity'=m.identity AND m.identity->>'plan_id'=m.id::text
		AND m.identity->>'attempt_id'=a.id::text AND a.attempt->>'id'=a.id::text
		AND m.record->>'state'=m.state AND a.attempt->>'state'=a.state
		AND n.record->'context'=n.context AND n.context->>'permit_id'=n.id::text
		AND n.context->>'plan_id'=m.id::text AND n.context->>'attempt_id'=a.id::text
		AND n.record->>'state'=n.state
		AND d.record->'context'=d.context AND d.context->>'permit_id'=d.id::text
		AND d.context->>'plan_id'=m.id::text AND d.context->>'attempt_id'=a.id::text
		AND d.record->>'state'=d.state
		AND m.subject_uid::text IN(SELECT jsonb_array_elements_text($13::jsonb))
		ORDER BY m.subject_uid,n.id`, st.policy.ID, st.policy.Metadata.Namespace, st.policy.Checksum, p.NativeWorkerLifecycleBinding.SourceCommit, p.NativeWorkerPoolBinding.PoolUID, p.NativeWorkerPoolBinding.ExpectedPoolEpoch, run.String(), intent.Generation, intent.FencingToken, intent.LeaseOwner, intent.LeaseExecutorID, nativeMemberDigest(intent.Decision), string(encoded))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var planRaw, attemptRaw, childRaw, providerRaw []byte
		if err = rows.Scan(&planRaw, &attemptRaw, &childRaw, &providerRaw); err != nil {
			return out, err
		}
		var plan nativeMemberPlanRecord
		var attempt model.CapacityNativeWorkerAttempt
		var child, provider nativeMemberRecord
		pe, ae := nativeMemberDecode(planRaw, &plan), nativeMemberDecode(attemptRaw, &attempt)
		ce, de := nativeMemberDecode(childRaw, &child), nativeMemberDecode(providerRaw, &provider)
		clear(planRaw)
		clear(attemptRaw)
		clear(childRaw)
		clear(providerRaw)
		if pe != nil || ae != nil || ce != nil || de != nil || len(seen) >= len(want) {
			return out, errNativeMember
		}
		entry, ok := want[attempt.NodeUID]
		if !ok || seen[attempt.NodeUID] || !st.admittedAbsentRegistrationBound(p, intent, run, observation, entry, attempt, plan, child, provider) {
			return out, errNativeMember
		}
		seen[attempt.NodeUID] = true
		out.absent = append(out.absent, entry)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if err = rows.Close(); err != nil {
		return out, err
	}
	if len(seen) != len(want) {
		return out, errNativeMember
	}
	return out, nil
}

func (st *nativeMemberStoreState) admittedAbsentRegistrationBound(p model.CapacityPolicySpec, intent model.CapacityIntent, run uuid.UUID, observation *model.CapacityNativeWorkerPoolObservation, entry model.CapacityNativeWorkerRegistryEntry, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, child, provider nativeMemberRecord) bool {
	parent := plan.Identity.AdmittedParent
	if st == nil || observation == nil || p.NativeWorkerPoolBinding == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil {
		return false
	}
	if parent == nil || plan.Identity.ProfileParent != nil || parent.DispatchRunID != run.String() || parent.IntentGeneration != intent.Generation || parent.IntentFencingToken != intent.FencingToken || parent.LeaseOwner != intent.LeaseOwner || parent.LeaseExecutorID != intent.LeaseExecutorID || parent.DecisionSHA256 != nativeMemberDigest(intent.Decision) {
		return false
	}
	return st.admittedAbsentRegistrationBodyBound(p, observation, entry, a, plan, child, provider)
}

// Parent authorization is checked separately by each closed origin. The
// actual provider, billing, delete-Node and exact registry-entry custody is
// identical and never substitutes an absent registration for a useful Node.
func (st *nativeMemberStoreState) admittedAbsentRegistrationBodyBound(p model.CapacityPolicySpec, observation *model.CapacityNativeWorkerPoolObservation, entry model.CapacityNativeWorkerRegistryEntry, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, child, provider nativeMemberRecord) bool {
	c, observed := child.Context, child.Observed
	if st == nil || observation == nil || p.NativeWorkerPoolBinding == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil {
		return false
	}
	if plan.Identity.PolicyID != st.policy.ID || plan.Identity.Namespace != st.policy.Metadata.Namespace || plan.Identity.PolicyChecksum != st.policy.Checksum || plan.Identity.SourceCommit != p.NativeWorkerLifecycleBinding.SourceCommit || plan.Identity.AttemptID != a.ID || plan.Identity.SubjectUID != a.NodeUID || plan.Identity.PoolUID != p.NativeWorkerPoolBinding.PoolUID || plan.Identity.Epoch != p.NativeWorkerPoolBinding.ExpectedPoolEpoch || plan.State != "active" || a.State != "draining" || a.PolicyID != st.policy.ID || a.Namespace != st.policy.Metadata.Namespace || a.PolicyChecksum != st.policy.Checksum || a.SourceCommit != p.NativeWorkerLifecycleBinding.SourceCommit || a.PoolUID != p.NativeWorkerPoolBinding.PoolUID || a.PoolEpoch != p.NativeWorkerPoolBinding.ExpectedPoolEpoch || a.Registry != p.NativeWorkerPoolBinding.RegistryRef || a.Physical == nil || plan.PhysicalAbsence == nil || !nativeMemberPhysicalAbsent(*plan.PhysicalAbsence) || plan.PhysicalAbsence.ObservedAt.IsZero() || plan.PhysicalAbsence.ObservedAt.After(observation.ObservedAt) || plan.ProviderDispatchStartedAt == nil || provider.DispatchStartedAt == nil || plan.ProviderPermitID == uuid.Nil || provider.State != "observed" || provider.Context.PermitID != plan.ProviderPermitID.String() {
		return false
	}
	b, pool := p.NativeWorkerLifecycleBinding.Members, p.NativeWorkerPoolBinding
	if c.Schema != model.CapacityNativeWorkerMemberContextSchema || c.Actor != capacity.NativeWorkerMemberEndpoint(b.Writer, capacity.NativeWorkerMemberCapability("delete_node", "retirement")) || c.Observer != capacity.NativeWorkerMemberEndpoint(b.Reader, capacity.NativeWorkerMemberReadCapability("delete_node")) || c.Registry != a.Registry || c.RealmUID != pool.RealmUID || c.PoolUID != pool.PoolUID || c.Epoch != pool.ExpectedPoolEpoch || c.Owner != pool.Owner || c.Profile != a.Profile || c.NotAfter.IsZero() {
		return false
	}
	if !nativeMemberAdmittedProviderBound(p, a, plan, provider) || !st.admittedOriginalComplete(a, provider) || child.State != "observed" || c.Action != "delete_node" || c.Mode != "admitted" || c.Node == nil || c.PlanID != plan.Identity.PlanID.String() || c.AttemptID != a.ID.String() || c.PolicyID != a.PolicyID.String() || c.PolicyChecksum != a.PolicyChecksum || c.CoreSourceCommit != a.SourceCommit || c.BirthSHA256 != a.BirthSHA256 || c.IntentGeneration != a.Generation || c.FencingToken != a.FencingToken || c.Node.UID != a.NodeUID || c.Node.ProviderID != a.Physical.ProviderID || !nativeMemberProviderPhysicalMatches(a, c.Physical) || observed == nil || observed.ObservedAt.IsZero() || observed.ObservedAt.After(observation.ObservedAt) || !nativeMemberEffectObserved(c, *observed) {
		return false
	}
	phase, inventory := observed.Inventory.Phase, observed.Inventory
	if !inventory.Complete || !inventory.PodsComplete || !inventory.PodsAllNamespaces || !phase.Complete || !phase.FullCollectionComplete || !phase.RegistryRegistrationsComplete || !phase.CandidateSelected || !phase.CandidateAbsenceProven || phase.RequestedProviderID != a.Physical.ProviderID || phase.RequestedCreationProofSHA256 != a.BirthSHA256 || len(phase.Candidates) != 0 || len(observed.Pods) != 0 || phase.Registry.Ref != a.Registry || phase.Registry.RealmUID != observation.RealmUID || phase.Registry.PoolUID != observation.PoolUID || phase.Registry.Epoch != observation.OwnerEpoch || entry.NodeUID != a.NodeUID || entry.ProviderID != a.Physical.ProviderID || entry.Profile != a.Profile || entry.PhysicalSpecSHA256 != a.PhysicalSpecSHA256 || entry.CapacityPolicyID != a.PolicyID.String() || entry.IntentGeneration != a.Generation || entry.FencingToken != a.FencingToken || entry.CreationProofSHA256 != a.BirthSHA256 || entry.Admission.State != "admitted" || entry.Admission.ReceiptSHA256 != c.AdmissionReceiptSHA256 || entry.Admission.NetworkBindingSHA256 != a.NetworkBindingSHA256 || entry.Admission.PhysicalQualificationSHA256 != a.QualificationEvidenceSHA256 {
		return false
	}
	matches := 0
	for _, historical := range phase.Registrations {
		if historical == entry {
			matches++
		}
	}
	return matches == 1
}
