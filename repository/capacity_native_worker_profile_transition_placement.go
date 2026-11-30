package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Keep the ordinary placement clock for an admitted incumbent in the captured
// cohort. A mapped replacement also needs the live profile claim cap. The
// caller holds the common mutation-scope lock and the existing per-Attempt
// retirement arbiter still applies to both paths.
func (st *nativeMemberStoreState) profilePlacementCapTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, receipt string, end time.Time) (time.Time, error) {
	if st.profileTransitions == nil {
		return end, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM public.capacity_native_worker_profile_transitions
 WHERE state NOT IN('observed','cancelled') AND (identity->>'pool_uid'=$1 OR identity#>>'{registry,uid}'=$2) ORDER BY id LIMIT 2`, a.PoolUID, a.Registry.UID)
	if err != nil {
		return time.Time{}, err
	}
	var id uuid.UUID
	count := 0
	for rows.Next() {
		count++
		if count > 1 || rows.Scan(&id) != nil {
			_ = rows.Close()
			return time.Time{}, errNativeMember
		}
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil || closeErr != nil {
		return time.Time{}, errNativeMember
	}
	if count == 0 {
		return end, nil // No active transition: preserve the legacy deadline.
	}
	profile, release, err := st.profileTransitions.borrow(true)
	if err != nil {
		return time.Time{}, err
	}
	defer release()
	o, err := profile.ownerTx(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	r, err := nativeProfileTransitionLoadTx(ctx, tx, st.policy, id)
	i := r.Identity
	pool := profile.life.spec.NativeWorkerPoolBinding
	if err != nil || pool == nil || a.State != "admitted" || a.Physical == nil ||
		i.SourceCommit != a.SourceCommit || i.PolicyID != a.PolicyID || i.PolicyChecksum != a.PolicyChecksum ||
		i.Namespace != a.Namespace || i.PoolUID != a.PoolUID || i.Registry != a.Registry || i.Epoch != a.PoolEpoch ||
		i.RealmUID != pool.RealmUID || i.Owner != pool.Owner {
		return time.Time{}, errNativeMember
	}
	if a.Profile == i.FromProfile {
		switch r.State {
		case "preparing", "creating", "warming", "retiring":
			if nativeProfilePlacementIncumbent(i, pool, a, receipt) {
				return end, nil
			}
		}
		return time.Time{}, errNativeMember
	}
	if a.Profile != i.ToProfile {
		return time.Time{}, errNativeMember
	}
	var mapped bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_profile_children
 WHERE transition_id=$1 AND attempt_id=$2 AND policy_id=$3 AND namespace=$4 AND kind='replacement')`,
		id, a.ID, st.policy.ID, st.policy.Metadata.Namespace).Scan(&mapped); err != nil || !mapped {
		return time.Time{}, errNativeMember
	}
	job, err := profile.currentClaimTx(ctx, tx, r, o)
	if err != nil {
		return time.Time{}, err
	}
	now, err := nativeProfileClockTx(ctx, tx)
	if err != nil || !nativeProfileClaimAt(r, o, job, now) {
		return time.Time{}, ErrCapacityLease
	}
	end = nativeMemberMin(end.UTC(), r.ControllerClaim.LeaseExpiresAt, o.ExpiresAt.UTC(), job.LeaseExpiresAt.UTC())
	if deadline, ok := ctx.Deadline(); ok {
		end = nativeMemberMin(end, deadline.UTC())
	}
	if !end.After(now) {
		return time.Time{}, ErrCapacityLease
	}
	return end, nil
}

// Only a member of the actual immutable admitted cohort retains ordinary
// placement during overlap. Allocation counts are historical capacity facts;
// the binding and admission receipt are the applicable worker identities.
func nativeProfilePlacementIncumbent(i nativeProfileTransitionIdentity, pool *model.CapacityNativeWorkerPoolBinding, a model.CapacityNativeWorkerAttempt, receipt string) bool {
	if i.OriginalCohortSHA256 != nativeMemberDigest(i.OriginalCohort) || !nativeMemberRevisionHash(receipt) {
		return false
	}
	var registration string
	for _, binding := range pool.Profiles {
		if binding.Profile == a.Profile {
			registration = binding.RegistrationBindingSHA
			break
		}
	}
	if registration == "" {
		return false
	}
	found := false
	for _, m := range i.OriginalCohort {
		if m.AttemptID != a.ID.String() {
			continue
		}
		if found || m.NodeUID != a.NodeUID || m.ProviderID != a.Physical.ProviderID || m.Profile != a.Profile ||
			m.BirthSHA256 != a.BirthSHA256 || m.PhysicalSpecSHA256 != a.PhysicalSpecSHA256 ||
			m.AdmissionReceiptSHA256 != receipt || m.RegistrationBindingSHA256 != registration {
			return false
		}
		found = true
	}
	return found
}
