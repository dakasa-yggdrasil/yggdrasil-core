package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Separate authenticated readers may straddle the same Node Lease's renewal.
// Keep BOTH original timestamps in their retained observations and validate
// both freshness bounds. Every actual Node/registration field, including RVs,
// still agrees; only that independently fresh heartbeat clock may differ.
func nativeProfileSameObservedNodes(a, b []model.CapacityNativeWorkerNode) bool {
	if a == nil || b == nil || len(a) != len(b) {
		return false
	}
	byUID := make(map[string]model.CapacityNativeWorkerNode, len(a))
	for _, n := range a {
		if _, exists := byUID[n.NodeUID]; exists || n.NodeUID == "" {
			return false
		}
		n.ReadyObservedAt = time.Time{}
		byUID[n.NodeUID] = n
	}
	for _, n := range b {
		other, exists := byUID[n.NodeUID]
		n.ReadyObservedAt = time.Time{}
		if !exists || !reflect.DeepEqual(other, n) {
			return false
		}
		delete(byUID, n.NodeUID)
	}
	return len(byUID) == 0
}

// This is physical/quota reuse, not useful capacity. Only a real mapped child
// with an independently qualified retained birth can be present in Used quota.
// Reserved, missing-ACK and UNKNOWN children retain their reserved charge;
// none becomes reusable merely because a send or command deadline expired.
func (st *nativeProfileStoreState) replacementHistoryTx(ctx context.Context, tx *sql.Tx, r nativeProfileTransitionRecord) ([]model.CapacityNativeWorkerAttempt, int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT CASE WHEN octet_length(a.attempt::text)<=8388608 THEN a.attempt END
 FROM public.capacity_native_worker_profile_children c JOIN public.capacity_native_worker_attempts a ON a.id=c.attempt_id
 WHERE c.transition_id=$1 AND c.policy_id=$2 AND c.namespace=$3 AND c.kind='replacement' ORDER BY a.id`, r.Identity.ID, st.life.policy.ID, st.life.policy.Metadata.Namespace)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, physical := []model.CapacityNativeWorkerAttempt{}, 0
	for rows.Next() {
		var raw []byte
		var a model.CapacityNativeWorkerAttempt
		if len(out) >= r.Identity.ReplacementUnits || rows.Scan(&raw) != nil || json.Unmarshal(raw, &a) != nil ||
			a.PolicyID != r.Identity.PolicyID || a.PolicyChecksum != r.Identity.PolicyChecksum || a.Namespace != r.Identity.Namespace ||
			a.SourceCommit != r.Identity.SourceCommit || a.Profile != r.Identity.ToProfile || a.PoolUID != r.Identity.PoolUID ||
			a.PoolEpoch != r.Identity.Epoch || a.Registry != r.Identity.Registry ||
			a.Generation != r.Identity.OriginalPrepare.IntentGeneration || a.FencingToken != r.Identity.OriginalPrepare.IntentFencingToken {
			return nil, 0, ErrCapacityConflict
		}
		out = append(out, a)
		if a.State == "acknowledged" || a.State == "registered" || a.State == "admitted" || a.State == "draining" {
			if a.Physical == nil || !capacity.NativeWorkerPhysicalValid(a, *a.Physical) || !nativeMemberRevisionHash(a.BirthSHA256) {
				return nil, 0, ErrCapacityConflict
			}
			physical++
		}
	}
	if err = rows.Err(); err != nil {
		return nil, 0, err
	}
	if err = rows.Close(); err != nil {
		return nil, 0, err
	}
	return out, physical, nil
}

// A complete Node view cannot silently acquire an unrelated policy, epoch,
// creation or foreign child while a transition is active. Missing old Nodes
// are separately checked by retirement continuation/final-CAS proofs; this
// join does not infer their absence from the list alone.
func nativeProfileCurrentNodesBound(r nativeProfileTransitionRecord, nodes []model.CapacityNativeWorkerNode, replacement []model.CapacityNativeWorkerAttempt) bool {
	old := map[string]model.CapacityNativeWorkerProfileTransitionMember{}
	for _, m := range r.Identity.OriginalCohort {
		old[m.NodeUID] = m
	}
	newNodes := map[string]model.CapacityNativeWorkerAttempt{}
	for _, a := range replacement {
		if a.NodeUID != "" {
			if _, duplicate := newNodes[a.NodeUID]; duplicate {
				return false
			}
			newNodes[a.NodeUID] = a
		}
	}
	for _, n := range nodes {
		if n.Profile == r.Identity.FromProfile {
			m, ok := old[n.NodeUID]
			if !ok || n.ProviderID != m.ProviderID || n.CapacityPolicyID != r.Identity.PolicyID.String() ||
				n.RegistrationReceiptSHA256 != m.BirthSHA256 || n.PhysicalSpecSHA256 != m.PhysicalSpecSHA256 ||
				n.RegistrationBindingSHA256 != m.RegistrationBindingSHA256 || n.AdmissionReceiptSHA256 != m.AdmissionReceiptSHA256 {
				return false
			}
		} else if n.Profile == r.Identity.ToProfile {
			a, ok := newNodes[n.NodeUID]
			if !ok || a.Physical == nil || n.ProviderID != a.Physical.ProviderID || n.CapacityPolicyID != a.PolicyID.String() ||
				n.IntentGeneration != a.Generation || n.FencingToken != a.FencingToken || n.RegistrationReceiptSHA256 != a.BirthSHA256 {
				return false
			}
		} else {
			return false
		}
	}
	return true
}
