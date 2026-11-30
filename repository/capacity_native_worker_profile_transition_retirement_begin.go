package repository

import (
	"context"
	"database/sql"
	"sort"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// This seeds only the independent read for one actual old admitted member.
// It consumes no pre-admission Abort right and fabricates no drain intent.
func (s *CapacityNativeWorkerProfileTransitionStore) beginProfileRetirement(ctx context.Context, owner CapacityStore, transition uuid.UUID) (uuid.UUID, error) {
	st, release, err := s.borrow(true)
	if err != nil {
		return uuid.Nil, err
	}
	defer release()
	if st.life.workers.Members == nil {
		return uuid.Nil, ErrCapacityDisabled
	}
	member, err := st.life.workers.Members.acquire()
	if err != nil {
		return uuid.Nil, err
	}
	sealed := member.sealed.Load()
	member.mu.RUnlock()
	if sealed {
		return uuid.Nil, ErrCapacityDisabled
	}
	assessment, err := st.assess(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	pool, err := st.observe(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	var out uuid.UUID
	err = st.tx(ctx, func(tx *sql.Tx) error {
		o, err := st.ownerTx(ctx, tx)
		if err != nil {
			return err
		}
		r, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, transition)
		if err != nil || r.State != "retiring" || len(r.Identity.OriginalCohort) == 0 {
			return ErrCapacityConflict
		}
		job, err := st.currentClaimTx(ctx, tx, r, o)
		if err != nil || owner.DB != st.life.db || owner.ExecutorID != r.ControllerClaim.LeaseExecutorID ||
			owner.WorkflowID.String() != r.ControllerClaim.WorkflowID || owner.OriginalRunID.String() != r.ControllerClaim.DispatchRunID {
			return ErrCapacityLease
		}
		// An old plan remains the exact same historical plan after a takeover;
		// a new child must capture the new claim and cannot reuse its old UUID.
		err = tx.QueryRowContext(ctx, `SELECT m.id FROM public.capacity_native_worker_profile_children c
 JOIN public.capacity_native_worker_member_plans m ON m.id=c.member_plan_id AND m.attempt_id=c.attempt_id
 WHERE c.transition_id=$1 AND c.policy_id=$2 AND c.namespace=$3 AND c.kind='retirement'
 AND m.state NOT IN('settled','cancelled') ORDER BY m.id LIMIT 1`, transition, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&out)
		if err == nil {
			return nil
		}
		if err != sql.ErrNoRows {
			return err
		}
		originals := append([]model.CapacityNativeWorkerProfileTransitionMember(nil), r.Identity.OriginalCohort...)
		sort.Slice(originals, func(i, j int) bool { return originals[i].AttemptID < originals[j].AttemptID })
		var selected model.CapacityNativeWorkerAttempt
		for _, original := range originals {
			var exists bool
			if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children
 WHERE transition_id=$1 AND attempt_id=$2 AND kind='retirement')`, transition, original.AttemptID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				continue
			}
			attemptID, err := nativeMemberUUID(original.AttemptID)
			if err != nil {
				return err
			}
			selected, _, err = nativeAttemptLoadTx(ctx, tx, st.life.policy, attemptID)
			if err != nil || selected.State != "admitted" || selected.Physical == nil || selected.NodeUID != original.NodeUID ||
				selected.Physical.ProviderID != original.ProviderID || selected.Profile != r.Identity.FromProfile ||
				selected.SourceCommit != st.life.source || selected.PolicyChecksum != st.life.policy.Checksum ||
				selected.BirthSHA256 != original.BirthSHA256 || selected.PhysicalSpecSHA256 != original.PhysicalSpecSHA256 {
				return ErrCapacityConflict
			}
			break
		}
		if selected.ID == uuid.Nil {
			return sql.ErrNoRows
		}
		mode, receipt, err := nativeMemberModeTx(ctx, tx, selected)
		if err != nil || mode != "admitted" || nativeMemberReleasedTx(ctx, tx, selected, receipt) != nil {
			return errNativeMember
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		if err = nativeMemberRetirementFenceTx(ctx, tx, st.life.policy, selected, now); err != nil {
			return err
		}
		inputs, err := st.currentInputsTx(ctx, tx, r, assessment, pool, "retirement", now)
		if err != nil || !nativeProfileReplacementUsefulFloor(r.Identity, pool.Nodes) {
			return ErrCapacityConflict
		}
		now, err = nativeProfileClockTx(ctx, tx)
		if err != nil || !nativeProfileClaimAt(r, o, job, now) || !inputs.ValidUntil.After(now) ||
			capacity.NativeWorkerProfileTransitionDemandValid(st.life.spec, assessment.Evidence, now) != nil {
			return ErrCapacityLease
		}
		if _, err = capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now); err != nil {
			return err
		}
		end := nativeMemberMin(r.ControllerClaim.LeaseExpiresAt, inputs.ValidUntil)
		if deadline, ok := ctx.Deadline(); ok {
			end = nativeMemberMin(end, deadline.UTC())
		}
		if !end.After(now) {
			return ErrCapacityLease
		}
		name, err := capacity.NativeWorkerBootstrapNodeName(selected)
		if err != nil {
			return err
		}
		planID, permitID := uuid.New(), uuid.New()
		p, a := st.life.spec, selected
		b, binding := p.NativeWorkerPoolBinding, p.NativeWorkerLifecycleBinding.Members
		parent := nativeProfileRetirementParentFor(r)
		admitted := parent.admittedParent()
		c := model.CapacityNativeWorkerMemberContext{Schema: model.CapacityNativeWorkerMemberContextSchema,
			PlanID: planID.String(), PermitID: permitID.String(), AttemptID: a.ID.String(), CoreSourceCommit: a.SourceCommit,
			Mode: "admitted", Action: "cordon", Actor: capacity.NativeWorkerMemberEndpoint(binding.Writer, "ensure_native_worker_pool_member"),
			Observer: capacity.NativeWorkerMemberEndpoint(binding.Reader, "observe_native_worker_pool_member"), PolicyID: a.PolicyID.String(),
			PolicyChecksum: a.PolicyChecksum, IntentGeneration: a.Generation, FencingToken: a.FencingToken,
			RealmNamespace: b.RegistryRef.Namespace, RealmUID: b.RealmUID, PoolUID: a.PoolUID, Owner: b.Owner, Epoch: a.PoolEpoch,
			Profile: a.Profile, BirthSHA256: a.BirthSHA256, Physical: *a.Physical, OverlayIPv4: a.OverlayIPv4,
			Node: &model.CapacityNativeWorkerMemberNode{Name: name, UID: a.NodeUID, ProviderID: a.Physical.ProviderID}, Registry: a.Registry,
			BootstrapPolicySHA256: binding.BootstrapPolicySHA256, AdmissionReceiptSHA256: receipt,
			NotAfter: nativeMemberMin(end, now.Add(time.Duration(binding.MaxPermitSeconds)*time.Second))}
		if capacity.NativeWorkerMemberContextValid(p, a, c, now, true) != nil {
			return errNativeMember
		}
		identity := nativeMemberPlanIdentity{Schema: "native_worker_member_plan_v1", PlanID: planID, AttemptID: a.ID, PolicyID: a.PolicyID,
			PolicyChecksum: a.PolicyChecksum, Namespace: a.Namespace, Kind: "retirement", Mode: "admitted", SubjectUID: a.NodeUID,
			SourceCommit: a.SourceCommit, BirthSHA256: a.BirthSHA256, Generation: r.ControllerClaim.ControllerGeneration,
			Fence: r.ControllerClaim.ControllerFencingToken, ParentNotAfter: end, ParentKind: model.CapacityNativeWorkerProfileTransitionOrigin,
			RealmUID: b.RealmUID, PoolUID: a.PoolUID, Epoch: a.PoolEpoch, ExecutorID: r.ControllerClaim.LeaseExecutorID,
			WorkflowID: owner.WorkflowID, AdmittedParent: &admitted, ProfileParent: &parent}
		if err = nativeMemberPlanWriteTx(ctx, tx, st.life.policy, nativeMemberPlanRecord{Identity: identity, State: "preparing", Revision: 1}, true, now); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_profile_children(transition_id,policy_id,namespace,attempt_id,member_plan_id,kind)
 VALUES($1,$2,$3,$4,$5,'retirement')`, transition, a.PolicyID, a.Namespace, a.ID, planID); err != nil {
			return err
		}
		claim := r.ControllerClaim
		if err = nativeMemberWriteTx(ctx, tx, st.life.policy, nativeMemberRecord{Context: c, State: "preparing", Revision: 1, ProfileClaim: &claim}, true, now); err != nil {
			return err
		}
		a.State, a.Revision, a.UpdatedAt = "draining", a.Revision+1, now
		if err = nativeAttemptWriteTx(ctx, tx, a, nil, false, nil); err != nil {
			return err
		}
		out = planID
		return st.eventTx(ctx, tx, transition, uuid.Nil, "retirement_seed_retained", identity)
	})
	return out, err
}
