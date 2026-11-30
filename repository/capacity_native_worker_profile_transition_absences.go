package repository

import (
	"context"
	"database/sql"
	"reflect"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// This exception explains only actual registry entries whose own old Node was
// already deleted by this transition. It never invents a Node, useful capacity
// or an empty registry; after retire_registry the observed absent list may be
// empty again and the final migration predicate checks all original children.
func (st *nativeProfileStoreState) retirementAbsencesTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord, pool model.CapacityNativeWorkerPoolObservation) error {
	if len(pool.AbsentRegistrations) == 0 {
		return nil
	}
	if r.State != "retiring" || st.life.workers.Members == nil {
		return ErrCapacityConflict
	}
	member, err := st.life.workers.Members.acquire()
	if err != nil {
		return err
	}
	defer member.mu.RUnlock()
	originals := make(map[string]model.CapacityNativeWorkerProfileTransitionMember, len(r.Identity.OriginalCohort))
	for _, original := range r.Identity.OriginalCohort {
		originals[original.AttemptID] = original
	}
	want := make(map[string]model.CapacityNativeWorkerRegistryEntry, len(pool.AbsentRegistrations))
	for _, entry := range pool.AbsentRegistrations {
		if _, exists := want[entry.NodeUID]; exists {
			return ErrCapacityConflict
		}
		want[entry.NodeUID] = entry
	}
	rows, err := tx.QueryContext(ctx, `SELECT
 CASE WHEN octet_length(m.record::text)<=8388608 THEN m.record END,
 CASE WHEN octet_length(a.attempt::text)<=8388608 THEN a.attempt END,
 CASE WHEN octet_length(n.record::text)<=8388608 THEN n.record END,
 CASE WHEN octet_length(d.record::text)<=8388608 THEN d.record END
 FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_member_plans m ON m.id=c.member_plan_id AND m.attempt_id=c.attempt_id
 JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id
 JOIN public.capacity_native_worker_member_permits n ON n.plan_id=m.id AND n.action='delete_node' AND n.state='observed'
 JOIN public.capacity_native_worker_member_permits d ON d.plan_id=m.id AND d.action='provider_destroy' AND d.state='observed'
   AND d.id::text=m.record->>'provider_permit_id'
 WHERE c.transition_id=$1 AND c.policy_id=$2 AND c.namespace=$3 AND c.kind='retirement'
 AND m.policy_id=c.policy_id AND m.namespace=c.namespace AND a.policy_id=c.policy_id AND a.namespace=c.namespace
 AND m.kind='retirement' AND m.mode='admitted' AND m.state='active' AND a.state='draining'
 AND m.identity->>'parent_kind'='profile_transition_v1'
 AND m.identity#>>'{profile_parent,transition_id}'=$1::text
 AND m.record->'identity'=m.identity AND m.record->>'state'=m.state
 AND m.identity->>'plan_id'=m.id::text AND m.identity->>'attempt_id'=a.id::text
 AND a.attempt->>'id'=a.id::text AND a.attempt->>'state'=a.state
 AND n.record->'context'=n.context AND n.record->>'state'=n.state
 AND n.context->>'permit_id'=n.id::text AND n.context->>'plan_id'=m.id::text AND n.context->>'attempt_id'=a.id::text
 AND d.record->'context'=d.context AND d.record->>'state'=d.state
 AND d.context->>'permit_id'=d.id::text AND d.context->>'plan_id'=m.id::text AND d.context->>'attempt_id'=a.id::text
 ORDER BY m.subject_uid,n.id`, r.Identity.ID, st.life.policy.ID, st.life.policy.Metadata.Namespace)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	headers := map[string]model.CapacityNativeWorkerProfileTransitionClaim{}
	for rows.Next() {
		var planRaw, attemptRaw, nodeRaw, providerRaw []byte
		if err = rows.Scan(&planRaw, &attemptRaw, &nodeRaw, &providerRaw); err != nil {
			return err
		}
		var plan nativeMemberPlanRecord
		var a model.CapacityNativeWorkerAttempt
		var node, provider nativeMemberRecord
		pe, ae := nativeMemberDecode(planRaw, &plan), nativeMemberDecode(attemptRaw, &a)
		ne, de := nativeMemberDecode(nodeRaw, &node), nativeMemberDecode(providerRaw, &provider)
		clear(planRaw)
		clear(attemptRaw)
		clear(nodeRaw)
		clear(providerRaw)
		if pe != nil || ae != nil || ne != nil || de != nil {
			return ErrCapacityConflict
		}
		entry, requested := want[a.NodeUID]
		if !requested {
			// A previously retired old entry may already be removed. It is
			// not a required current absence and cannot explain another UID.
			continue
		}
		p := plan.Identity.ProfileParent
		original, old := originals[a.ID.String()]
		if seen[a.NodeUID] || p == nil || p.TransitionID != r.Identity.ID ||
			!old || original.NodeUID != a.NodeUID || original.ProviderID != entry.ProviderID ||
			original.Profile != a.Profile || original.BirthSHA256 != a.BirthSHA256 ||
			original.PhysicalSpecSHA256 != a.PhysicalSpecSHA256 || original.AdmissionReceiptSHA256 != entry.Admission.ReceiptSHA256 ||
			!reflect.DeepEqual(p.OriginalPrepare, r.Identity.OriginalPrepare) ||
			!nativeProfileClaimCanFollow(p.ControllerClaim, r.ControllerClaim) ||
			!nativeMemberAdmittedPlanParentValid(plan) ||
			!member.admittedAbsentRegistrationBodyBound(st.life.spec, &pool, entry, a, plan, node, provider) {
			return ErrCapacityConflict
		}
		headers[nativeMemberDigest(p.ControllerClaim)] = p.ControllerClaim
		seen[a.NodeUID] = true
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if len(seen) != len(want) {
		return ErrCapacityConflict
	}
	// Finish the streaming cursor before another read on the same Tx. This
	// validates historical claim succession, not a currently live old lease.
	for _, header := range headers {
		if err = st.claimChainTx(ctx, tx, r, header); err != nil {
			return err
		}
	}
	return nil
}
