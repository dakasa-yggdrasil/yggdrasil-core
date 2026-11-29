package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Reuse only the exact independent absence/billing predicate, never an Abort
// permit, parent, state transition or callback. Node deletion, registry CAS,
// network process custody and live IPAM release must all join this one commit.
func (s *CapacityNativeWorkerMemberStore) finishAdmittedRetirement(ctx context.Context, planID uuid.UUID, last nativeMemberRecord) error {
	st, e := s.acquire()
	if e != nil {
		return e
	}
	reader, policy := st.retirementReader, st.policy
	attemptID, e := nativeMemberUUID(last.Context.AttemptID)
	st.mu.RUnlock()
	if e != nil || reader == nil {
		return ErrCapacityDisabled
	}
	a, e := st.workers.Read(ctx, policy, attemptID)
	if e != nil {
		return e
	}
	o, e := reader.ObserveAdmittedRetirement(ctx, policy, a)
	if e != nil || !capacity.NativeWorkerAbortSettled(o) {
		return errNativeMember
	}
	q, e := st.currentObservation(ctx, a, last.Context)
	if e != nil {
		return e
	}
	st, e = s.acquire()
	if e != nil {
		return e
	}
	defer st.mu.RUnlock()
	return st.workers.tx(ctx, policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		actual, _, e := nativeAttemptLoadTx(ctx, tx, policy, attemptID)
		if e != nil {
			return e
		}
		plan, e := nativeMemberPlanLoadTx(ctx, tx, policy, planID)
		if e != nil {
			return e
		}
		if plan.State == "settled" {
			return nil
		}
		if st.sealed.Load() || actual.Revision != a.Revision || actual.State != "draining" || plan.State != "active" || plan.Identity.Mode != "admitted" || plan.Identity.Kind != "retirement" || plan.Identity.AdmittedParent == nil || plan.PhysicalAbsence == nil || plan.NodeAbsence == nil || plan.ProviderPermitID == uuid.Nil {
			return errNativeMember
		}
		_, parentEnd, e := nativeMemberAdmittedParentTx(ctx, tx, policy, p, *plan.Identity.AdmittedParent, now)
		if e != nil {
			return e
		}
		if e = nativeMemberRetirementFenceTx(ctx, tx, policy, actual, now); e != nil {
			return e
		}
		if e = st.joinedMemberEffectsTx(ctx, tx, planID, actual, now); e != nil {
			return e
		}
		provider, e := nativeMemberLoadTx(ctx, tx, policy, plan.ProviderPermitID)
		if e != nil || provider.State != "observed" || !nativeMemberAdmittedProviderBound(p, actual, plan, provider) || !st.admittedOriginalComplete(actual, provider) {
			return errNativeMember
		}
		if plan.NetworkDispatchStartedAt != nil {
			var raw []byte
			var n nativeWorkerNetworkRecord
			if e = tx.QueryRowContext(ctx, `SELECT record FROM public.capacity_native_worker_network_permits WHERE id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4 FOR UPDATE`, plan.NetworkPermitID, actual.ID, policy.ID, policy.Metadata.Namespace).Scan(&raw); e != nil || nativeMemberDecode(raw, &n) != nil || n.AdmittedPlanID != planID.String() || n.Context.State != "observed" || n.Original == nil || !n.Original.CaptureComplete || n.Original.ErrorClass != "" || !n.OriginalCallerClosed || !nativeNetworkOriginalCallerClosed(n.Context, *n.Original, now) {
				return errNativeMember
			}
		}
		now, e = st.currentCutTx(ctx, tx, p, actual, q.cut, parentEnd, nativeMemberCurrentObservationEnd(p, q))
		if e != nil || !capacity.NativeWorkerAbortObservationValid(p, actual, o, now) || !capacity.NativeWorkerAbortSettled(o) || capacity.NativeWorkerMemberCurrentObservationValid(p, actual, last.Context, q.facts.Observation, q.cut.authority, now) != nil || !nativeMemberEffectObserved(last.Context, q.facts.Observation) {
			return errNativeMember
		}
		if e = st.sealCurrentCutTx(ctx, tx, actual, last.Context, q.cut, "settlement", now); e != nil {
			return e
		}
		actual.State, actual.UpdatedAt = "absent", now
		actual.Revision++
		if e = nativeAttemptWriteTx(ctx, tx, actual, nil, false, nil); e != nil {
			return e
		}
		plan.State = "settled"
		plan.Revision++
		if e = nativeMemberPlanWriteTx(ctx, tx, policy, plan, false, now); e != nil {
			return e
		}
		for _, event := range []struct {
			provider, resource, id string
			adapter                model.CapacityMarketAdapterBinding
		}{{actual.Provider, "native_worker", actual.Physical.ResourceID, actual.Execution.Adapter}, {"kubernetes", "native_worker_pool_member", actual.NodeUID, last.Context.Actor.Adapter}} {
			_, e = EmitEvent(ctx, tx, model.EmitEventRequest{Type: event.provider + "." + event.resource + ".destroyed", SchemaVersion: "v1", AggregateType: event.resource, AggregateID: planID.String(), IdempotencyKey: planID.String() + "/" + event.id + "/admitted_composed_destroyed", Payload: map[string]any{"provider": event.provider, "resource": event.resource, "verb": "destroyed", "resource_id": event.id, "instance_id": event.adapter.ManifestID, "observed": map[string]any{"plan_id": planID.String(), "attempt_id": actual.ID.String(), "node_uid": actual.NodeUID, "birth_sha256": actual.BirthSHA256, "state": "member_absent", "basis": "complete_independent_provider_node_registry_network_and_original_custody", "observed_at": o.ObservedAt, "automatic_retry_permitted": false}}})
			if e != nil {
				return e
			}
		}
		return nil
	})
}
