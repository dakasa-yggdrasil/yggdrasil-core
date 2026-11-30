package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// A seed is read-only and has a new immutable lifetime. It can replace only an
// unexposed no_effect seed, never a redeemed/UNKNOWN child or provider send.
func (s *CapacityNativeWorkerMemberStore) nextAdmittedSeed(ctx context.Context, planID uuid.UUID, action string, pod *model.CapacityNativeWorkerMemberPod) (model.CapacityNativeWorkerMemberContext, error) {
	var out model.CapacityNativeWorkerMemberContext
	st, e := s.acquire()
	if e != nil {
		return out, e
	}
	defer st.mu.RUnlock()
	e = st.workers.tx(ctx, st.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		var attemptID uuid.UUID
		if e := tx.QueryRowContext(ctx, `SELECT attempt_id FROM public.capacity_native_worker_member_plans WHERE id=$1 AND policy_id=$2 AND namespace=$3`, planID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&attemptID); e != nil {
			return e
		}
		a, _, e := nativeAttemptLoadTx(ctx, tx, st.policy, attemptID)
		if e != nil {
			return e
		}
		plan, e := nativeMemberPlanLoadTx(ctx, tx, st.policy, planID)
		if e != nil || st.sealed.Load() || plan.Identity.Kind != "retirement" || plan.Identity.Mode != "admitted" || plan.Identity.AdmittedParent == nil || plan.State != "active" && plan.State != "preparing" {
			return errNativeMember
		}
		end, e := st.admittedParentCurrentTx(ctx, tx, p, a, plan, now)
		if e != nil {
			return e
		}
		var profileClaim *model.CapacityNativeWorkerProfileTransitionClaim
		if plan.Identity.ProfileParent != nil {
			captured, _, err := st.profileRetirementParentCurrentTx(ctx, tx, a, plan, now)
			if err != nil {
				return err
			}
			profileClaim = &captured
		}
		capability := capacity.NativeWorkerMemberCapability(action, "retirement")
		if capability == "" || action == "bind_pod" || action == "evict_pod" && pod == nil || action != "evict_pod" && pod != nil {
			return errNativeMember
		}
		var unresolved bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits WHERE plan_id=$1 AND action<>'provider_destroy' AND state NOT IN('no_effect','observed','member_absent'))`, planID).Scan(&unresolved); e != nil || unresolved {
			return ErrCapacityConflict
		}
		var raw []byte
		var previous nativeMemberRecord
		if e = tx.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END FROM public.capacity_native_worker_member_permits WHERE plan_id=$1 AND action<>'provider_destroy' AND state IN('no_effect','observed') ORDER BY created_at DESC,id DESC LIMIT 1`, planID).Scan(&raw); e != nil || nativeMemberDecode(raw, &previous) != nil {
			return errNativeMember
		}
		c := previous.Context
		c.PermitID, c.Action = uuid.NewString(), action
		c.Actor = capacity.NativeWorkerMemberEndpoint(p.NativeWorkerLifecycleBinding.Members.Writer, capability)
		c.Observer = capacity.NativeWorkerMemberEndpoint(p.NativeWorkerLifecycleBinding.Members.Reader, capacity.NativeWorkerMemberReadCapability(action))
		c.PlacementFenceSHA256, c.RegistryResourceVersion, c.RegistrySHA256, c.PhysicalAbsenceEvidenceSHA256, c.NodeAbsenceEvidenceSHA256, c.UsefulCapacityEvidenceSHA256 = "", "", "", "", "", ""
		c.Pod, c.WorkloadRevision, c.WorkloadDownProof = nil, nil, nil
		if pod != nil {
			owned := *pod
			c.Pod = &owned
		}
		if action == "cordon" && plan.State != "preparing" {
			return errNativeMember
		}
		if action == "delete_node" || action == "retire_registry" {
			if plan.PhysicalAbsence == nil || !nativeMemberPhysicalAbsent(*plan.PhysicalAbsence) || plan.ProviderPermitID == uuid.Nil {
				return errNativeMember
			}
			provider, e := nativeMemberLoadTx(ctx, tx, st.policy, plan.ProviderPermitID)
			if e != nil || !st.admittedOriginalComplete(a, provider) {
				return errNativeMember
			}
			c.PhysicalAbsenceEvidenceSHA256 = nativeMemberDigest(*plan.PhysicalAbsence)
		}
		if action == "retire_registry" {
			if plan.NodeAbsence == nil || !plan.NodeAbsence.Inventory.Phase.CandidateAbsenceProven || len(plan.NodeAbsence.Pods) != 0 {
				return errNativeMember
			}
			c.NodeAbsenceEvidenceSHA256 = nativeMemberDigest(*plan.NodeAbsence)
			c.RegistryResourceVersion, c.RegistrySHA256 = plan.NodeAbsence.Inventory.Phase.Registry.ResourceVersion, plan.NodeAbsence.Inventory.Phase.Registry.AnnotationSHA256
		}
		if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
			return e
		}
		c.NotAfter = nativeMemberMin(end, now.Add(time.Duration(p.NativeWorkerLifecycleBinding.Members.MaxPermitSeconds)*time.Second))
		if deadline, ok := ctx.Deadline(); ok {
			c.NotAfter = nativeMemberMin(c.NotAfter, deadline.UTC())
		}
		if capacity.NativeWorkerMemberContextValid(p, a, c, now, true) != nil {
			return errNativeMember
		}
		if e = nativeMemberWriteTx(ctx, tx, st.policy, nativeMemberRecord{Context: c, State: "preparing", Revision: 1, ProfileClaim: profileClaim}, true, now); e != nil {
			return e
		}
		out = c
		return nil
	})
	return out, e
}
