package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func (s *CapacityNativeWorkerMemberStore) admittedNetworkCurrentTx(ctx context.Context, tx *sql.Tx, p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, r nativeWorkerNetworkRecord, now time.Time) error {
	st, e := s.acquire()
	if e != nil {
		return e
	}
	defer st.mu.RUnlock()
	id, e := nativeMemberUUID(r.AdmittedPlanID)
	if e != nil {
		return e
	}
	plan, e := nativeMemberPlanLoadTx(ctx, tx, st.policy, id)
	if e != nil || st.sealed.Load() || a.State != "draining" || plan.State != "active" || plan.Identity.Mode != "admitted" || plan.Identity.Kind != "retirement" || plan.Identity.AttemptID != a.ID || plan.Identity.AdmittedParent == nil || plan.Identity.ProfileParent == nil && (plan.Identity.ExecutorID != r.ExecutorID || plan.Identity.WorkflowID != r.WorkflowID) || r.Context.Action != "remove" || plan.PhysicalAbsence == nil || plan.NodeAbsence == nil || !nativeMemberPhysicalAbsent(*plan.PhysicalAbsence) || plan.ProviderDispatchStartedAt == nil || plan.ProviderPermitID == uuid.Nil {
		return errNativeMember
	}
	provider, e := nativeMemberLoadTx(ctx, tx, st.policy, plan.ProviderPermitID)
	if e != nil || !st.admittedOriginalComplete(a, provider) {
		return errNativeMember
	}
	var retired bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits WHERE plan_id=$1 AND action='retire_registry' AND state='observed')`, id).Scan(&retired); e != nil || !retired {
		return errNativeMember
	}
	var end time.Time
	if plan.Identity.ProfileParent == nil {
		end, e = st.admittedParentCurrentTx(ctx, tx, p, a, plan, now)
	} else {
		end, e = st.profileNetworkCurrentTx(ctx, tx, a, plan, r, now)
	}
	if e != nil || end.Before(r.Context.ExpiresAt) {
		return errNativeMember
	}
	return nil
}

func (s *CapacityNativeWorkerMemberStore) removeAdmittedNetwork(ctx context.Context, planID uuid.UUID, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext) error {
	st, e := s.acquire()
	if e != nil {
		return e
	}
	reader, runtime, policy, workers := st.retirementReader, st.network, st.policy, st.workers
	st.mu.RUnlock()
	if reader == nil || runtime == nil {
		return ErrCapacityDisabled
	}
	o, e := reader.ObserveAdmittedRetirement(ctx, policy, a)
	if e != nil {
		return e
	}
	plan, e := st.plan(ctx, planID)
	if e != nil {
		return e
	}
	if o.NetworkPeerAbsent && o.IPAMEntryAbsent && plan.NetworkDispatchStartedAt == nil {
		return nil
	}
	p, e := parseCapacityPolicy(policy)
	if e != nil {
		return e
	}
	store := CapacityNativeWorkerNetworkStore{Workers: workers, Runtime: runtime, Enabled: true}
	var grant model.CapacityNativeWorkerNetworkGrant
	if plan.NetworkPermitID == uuid.Nil {
		grant, e = store.begin(ctx, policy, a.ID, "remove", planID)
		if e != nil {
			return e
		}
	} else {
		r, e := store.load(ctx, policy, plan.NetworkPermitID)
		if e != nil || r.AdmittedPlanID != planID.String() {
			return errNativeMember
		}
		grant = nativeNetworkContext(r)
	}
	id, e := nativeMemberUUID(grant.PermitID)
	if e != nil {
		return e
	}
	if plan.NetworkDispatchStartedAt == nil && grant.State == "issued" {
		q, e := st.currentFacts(ctx, a, c)
		if e != nil {
			return e
		}
		end := nativeMemberMin(grant.ExpiresAt, nativeMemberCurrentFactsEnd(p, a, q))
		claimed, e := s.claimRetirementRPC(ctx, planID, "network", id, end, q)
		if e != nil {
			return e
		}
		if claimed {
			bounded, cancel := context.WithDeadline(ctx, end)
			_, _ = runtime.RequestNetworkMutation(bounded, policy, "remove", id)
			cancel()
		}
	}
	w := p.NativeWorkerLifecycleBinding.Network.Writer
	caller := CapacityNativeWorkerNetworkCaller{PrincipalID: w.PrincipalID, InstanceID: w.AdapterID, SystemSourceCommit: w.SystemSourceCommit, BindingName: w.BindingName, Capability: capacity.NativeWorkerNetworkRemove}
	read, e := store.Reconcile(ctx, policy, id, caller)
	if e != nil || read.State != "observed" {
		return errNativeMember
	}
	return nil
}
