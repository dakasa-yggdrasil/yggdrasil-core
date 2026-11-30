package repository

import (
	"context"
	"database/sql"
	"sort"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// The only entry is the already authenticated real Planner/Claim/Dispatch
// invocation. Its protected read closure is borrowed until all callbacks join;
// no HTTP selector can seed an admitted plan or install this observation port.
func (s *CapacityNativeWorkerMemberStore) RetireAdmitted(ctx context.Context, owner CapacityStore, refresh NativeWorkerAdmittedRetirementAssessmentFunc) (out model.CapacityIntent, err error) {
	st, e := s.acquire()
	if e != nil {
		return out, e
	}
	loan, e := st.lendRetirement(ctx, owner, refresh)
	st.mu.RUnlock()
	if e != nil {
		return out, e
	}
	defer func() {
		joined, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if e := st.releaseRetirement(joined, loan); e != nil {
			err = e
		}
	}()
	for ctx.Err() == nil {
		assessment, e := refresh(ctx)
		if e != nil {
			return out, e
		}
		out, e = s.renewAdmittedRetirement(ctx, owner, assessment)
		if e != nil {
			return out, e
		}
		planID, e := st.admittedCurrentPlan(ctx, owner.OriginalRunID)
		if e == sql.ErrNoRows {
			seed, beginErr := st.beginAdmittedRetirement(ctx, owner, assessment)
			if beginErr == sql.ErrNoRows {
				return s.completeAdmittedRetirement(ctx, owner, assessment)
			}
			if beginErr != nil {
				return out, beginErr
			}
			planID, e = nativeMemberUUID(seed.PlanID)
		}
		if e != nil {
			return out, e
		}
		advanced, e := s.stepAdmittedRetirement(ctx, planID)
		if e != nil {
			return out, e
		}
		if !advanced {
			// GET-only reconciliation of the same IDs, never retry a mutation.
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return out, ErrCapacityNativeReturnPending
			case <-timer.C:
			}
		}
	}
	return out, ErrCapacityNativeReturnPending
}

func (st *nativeMemberStoreState) admittedCurrentPlan(ctx context.Context, run uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	e := st.workers.Capacity.DB.QueryRowContext(ctx, `SELECT id FROM public.capacity_native_worker_member_plans WHERE policy_id=$1 AND namespace=$2 AND kind='retirement' AND mode='admitted' AND state NOT IN('settled','cancelled') AND identity#>>'{admitted_parent,dispatch_run_id}'=$3 ORDER BY created_at,id LIMIT 1`, st.policy.ID, st.policy.Metadata.Namespace, run.String()).Scan(&id)
	return id, e
}

func (s *CapacityNativeWorkerMemberStore) renewAdmittedRetirement(ctx context.Context, owner CapacityStore, assessment model.CapacityAssessment) (model.CapacityIntent, error) {
	st, e := s.acquire()
	if e != nil {
		return model.CapacityIntent{}, e
	}
	defer st.mu.RUnlock()
	return owner.transactionWithTx(ctx, st.policy, func(p model.CapacityPolicySpec, old *model.CapacityIntent, now time.Time, tx *sql.Tx) (model.CapacityIntent, string, error) {
		var continuity nativeMemberAdmittedPoolContinuity
		if old != nil {
			var err error
			continuity, err = st.admittedPoolContinuity(ctx, tx, p, *old, owner.OriginalRunID, assessment.NativeWorkerPool)
			if err != nil {
				return model.CapacityIntent{}, "", err
			}
		}
		if old == nil || st.sealed.Load() || owner.OriginalRunID == uuid.Nil || owner.checkLease(p, st.policy, old, old.Generation, old.FencingToken, old.LeaseOwner, now) != nil || !continuity.valid(p, *old, assessment, now) {
			return model.CapacityIntent{}, "", errNativeMember
		}
		var jobID uuid.UUID
		if e := tx.QueryRowContext(ctx, `SELECT id FROM public.capacity_dispatch_jobs WHERE run_id=$1`, owner.OriginalRunID).Scan(&jobID); e != nil {
			return model.CapacityIntent{}, "", e
		}
		job, e := readCapacityDispatchJob(ctx, tx, jobID, true)
		if e != nil || job.State != "started" || job.RunID != owner.OriginalRunID || job.Workflow.ID != owner.WorkflowID || job.Policy.ID != st.policy.ID || job.Policy.Checksum != st.policy.Checksum || job.LeaseExpiresAt == nil || checkCapacityDispatchOriginal(ctx, tx, job) != nil {
			return model.CapacityIntent{}, "", ErrCapacityLease
		}
		if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil || !job.LeaseExpiresAt.After(now) || !old.LeaseExpiresAt.After(now) || !continuity.valid(p, *old, assessment, now) {
			return model.CapacityIntent{}, "", ErrCapacityLease
		}
		next := *old
		end := nativeMemberMin(now.Add(time.Duration(p.LeaseSeconds)*time.Second), *job.LeaseExpiresAt)
		next.LeaseExpiresAt, next.UpdatedAt = &end, now
		// Keep original Decision/DownSince/target/assessment byte identities.
		return next, "", nil
	})
}

func (s *CapacityNativeWorkerMemberStore) completeAdmittedRetirement(ctx context.Context, owner CapacityStore, assessment model.CapacityAssessment) (model.CapacityIntent, error) {
	st, e := s.acquire()
	if e != nil {
		return model.CapacityIntent{}, e
	}
	defer st.mu.RUnlock()
	return owner.transactionWithTx(ctx, st.policy, func(p model.CapacityPolicySpec, old *model.CapacityIntent, now time.Time, tx *sql.Tx) (model.CapacityIntent, string, error) {
		var continuity nativeMemberAdmittedPoolContinuity
		if old != nil {
			var err error
			continuity, err = st.admittedPoolContinuity(ctx, tx, p, *old, owner.OriginalRunID, assessment.NativeWorkerPool)
			if err != nil {
				return model.CapacityIntent{}, "", err
			}
		}
		if old == nil || owner.checkLease(p, st.policy, old, old.Generation, old.FencingToken, old.LeaseOwner, now) != nil || !continuity.valid(p, *old, assessment, now) || assessment.Snapshot.Units != old.Decision.Units {
			return model.CapacityIntent{}, "", errNativeMember
		}
		var complete, unsafe int
		if e := tx.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE p.state='settled' AND a.state='absent'),count(*) FILTER(WHERE p.state<>'settled' OR a.state<>'absent') FROM public.capacity_native_worker_member_plans p JOIN public.capacity_native_worker_attempts a ON a.id=p.attempt_id WHERE p.policy_id=$1 AND p.namespace=$2 AND p.mode='admitted' AND p.kind='retirement' AND p.identity#>>'{admitted_parent,dispatch_run_id}'=$3`, st.policy.ID, st.policy.Metadata.Namespace, owner.OriginalRunID.String()).Scan(&complete, &unsafe); e != nil || unsafe != 0 || complete != old.BaselineSnapshot.Units-old.Decision.Units {
			return model.CapacityIntent{}, "", errNativeMember
		}
		if e := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil || owner.checkLease(p, st.policy, old, old.Generation, old.FencingToken, old.LeaseOwner, now) != nil || !continuity.valid(p, *old, assessment, now) {
			return model.CapacityIntent{}, "", ErrCapacityLease
		}
		next := *old
		next.Phase, next.Assessment, next.UpdatedAt = "promoted", assessment, now
		next.LeaseOwner, next.LeaseExecutorID, next.LeaseExpiresAt = "", "", nil
		next.Decision.ExecutionPermitted = false
		next.Decision.Clock.LastActionAt = now
		next.Decision.Clock.UpSince, next.Decision.Clock.DownSince = time.Time{}, time.Time{}
		return next, "", nil
	})
}

func (s *CapacityNativeWorkerMemberStore) stepAdmittedRetirement(ctx context.Context, planID uuid.UUID) (bool, error) {
	st, e := s.acquire()
	if e != nil {
		return false, e
	}
	plan, e := st.plan(ctx, planID)
	if e != nil {
		st.mu.RUnlock()
		return false, e
	}
	var r nativeMemberRecord
	if plan.Identity.ProfileParent == nil {
		r, e = st.latestPlanEffect(ctx, planID)
	} else {
		r, e = st.latestProfilePlanEffect(ctx, planID)
	}
	a, ae := st.workers.Read(ctx, st.policy, plan.Identity.AttemptID)
	st.mu.RUnlock()
	if e != nil || ae != nil {
		return false, errNativeMember
	}
	if plan.State == "settled" {
		return true, nil
	}
	if plan.Identity.ProfileParent != nil && r.State == "preparing" && r.ProfileClaim != nil {
		// A new holder may close an old read selector, never adopt its UUID
		// or extend its authority-bearing context. The next pass seeds anew.
		st, err := s.acquire()
		if err != nil {
			return false, err
		}
		profile := st.profileTransitions
		st.mu.RUnlock()
		if profile == nil {
			return false, errNativeMember
		}
		current, err := profile.state.activeTransition(ctx)
		if err != nil || current.Identity.ID != plan.Identity.ProfileParent.TransitionID {
			return false, errNativeMember
		}
		if !r.Context.NotAfter.After(time.Now().UTC()) || !nativeProfileCapturedClaimMatches(*r.ProfileClaim, current.ControllerClaim) {
			return true, s.closeProfileReadSeed(ctx, r)
		}
	}
	if plan.ProviderDispatchStartedAt != nil && plan.PhysicalAbsence == nil {
		absent, e := s.observeAdmittedProvider(ctx, planID, a)
		return absent, e
	}
	if r.ProviderContext != nil {
		if plan.PhysicalAbsence != nil {
			seed, e := s.nextAdmittedSeed(ctx, planID, "delete_node", nil)
			if e != nil {
				return false, e
			}
			_, e = s.driveEffect(ctx, seed)
			return true, e
		}
		if r.DispatchStartedAt == nil && r.State == "issued" && !r.Context.NotAfter.After(time.Now().UTC()) {
			return true, s.cancelAdmittedProviderUnexposed(ctx, r)
		}
		q, e := s.retirementCurrent(ctx, a, planID)
		if e != nil {
			return false, e
		}
		return true, s.dispatchAdmittedProvider(ctx, r, a, q)
	}
	if r.State == "no_effect" {
		seed, e := s.nextAdmittedSeed(ctx, planID, r.Context.Action, r.Context.Pod)
		if e != nil {
			return false, e
		}
		_, e = s.driveEffect(ctx, seed)
		return true, e
	}
	if r.State != "observed" {
		read, e := s.driveEffect(ctx, r.Context)
		return read.State == "observed" || read.State == "no_effect", e
	}
	switch r.Context.Action {
	case "cordon", "evict_pod":
		q, e := s.retirementCurrent(ctx, a, planID)
		if e != nil {
			return false, e
		}
		if len(q.facts.Observation.Pods) != 0 {
			pods := append([]model.CapacityNativeWorkerMemberPodFact(nil), q.facts.Observation.Pods...)
			sort.Slice(pods, func(i, j int) bool { return pods[i].Identity.UID < pods[j].Identity.UID })
			seed, e := s.nextAdmittedSeed(ctx, planID, "evict_pod", &pods[0].Identity)
			if e != nil {
				return false, e
			}
			_, e = s.driveEffect(ctx, seed)
			return true, e
		}
		provider, e := s.issueAdmittedProvider(ctx, planID, a, q)
		if e != nil {
			return false, e
		}
		return true, s.dispatchAdmittedProvider(ctx, provider, a, q)
	case "delete_node":
		if e = s.retainNodeAbsence(ctx, planID, r); e != nil {
			return false, e
		}
		seed, e := s.nextAdmittedSeed(ctx, planID, "retire_registry", nil)
		if e != nil {
			return false, e
		}
		_, e = s.driveEffect(ctx, seed)
		return true, e
	case "retire_registry":
		if e = s.removeAdmittedNetwork(ctx, planID, a, r.Context); e != nil {
			return false, e
		}
		return true, s.finishAdmittedRetirement(ctx, planID, r)
	}
	return false, errNativeMember
}
