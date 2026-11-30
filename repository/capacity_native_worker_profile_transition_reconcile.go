package repository

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const nativeProfileRegistryAnnotation = "yggdrasil.io/native-worker-pool-v1"

type nativeProfileRegistry struct {
	Schema         string                                    `json:"schema"`
	RealmUID       string                                    `json:"realm_uid"`
	PoolUID        string                                    `json:"pool_uid"`
	Owner          string                                    `json:"owner"`
	Epoch          int64                                     `json:"epoch"`
	CurrentProfile string                                    `json:"current_profile"`
	Registrations  []model.CapacityNativeWorkerRegistryEntry `json:"registrations"`
}

func nativeProfileNativeRefusal(v model.CapacityNativeWorkerProfileTransitionReceive) bool {
	if !v.CaptureComplete || !v.TransportCompleted || v.ErrorClass != "" || !utf8.Valid(v.OriginalReturn) || v.HTTPStatus != 403 && v.HTTPStatus != 409 && v.HTTPStatus != 422 {
		return false
	}
	var status metav1.Status
	if capacity.DecodeNativeProbeResourceJSON(v.OriginalReturn, &status) != nil || status.APIVersion != "v1" || status.Kind != "Status" ||
		status.Status != "Failure" || int(status.Code) != v.HTTPStatus {
		return false
	}
	return v.HTTPStatus == 403 && status.Reason == metav1.StatusReasonForbidden ||
		v.HTTPStatus == 409 && status.Reason == metav1.StatusReasonConflict || v.HTTPStatus == 422 && status.Reason == metav1.StatusReasonInvalid
}

// A complete 200 body must be the exact patched Lease, and its actual raw
// annotation digest must join the independent subsequent complete read.
// A partial/empty/lost ACK never becomes an observed effect merely by time.
func nativeProfilePatchedLease(c model.CapacityNativeWorkerProfileTransitionContext, v model.CapacityNativeWorkerProfileTransitionReceive, pool model.CapacityNativeWorkerPoolObservation) bool {
	if !v.CaptureComplete || !v.TransportCompleted || v.ErrorClass != "" || !utf8.Valid(v.OriginalReturn) || v.HTTPStatus != 200 || pool.ProfileInventory == nil || pool.CurrentProfile != c.ToProfile {
		return false
	}
	var lease coordinationv1.Lease
	if capacity.DecodeNativeProbeResourceJSON(v.OriginalReturn, &lease) != nil || lease.APIVersion != "coordination.k8s.io/v1" || lease.Kind != "Lease" ||
		lease.Namespace != c.Registry.Namespace || lease.Name != c.Registry.Name || string(lease.UID) != c.Registry.UID || lease.DeletionTimestamp != nil ||
		lease.ResourceVersion == "" || lease.ResourceVersion == c.RegistryResourceVersion || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != c.Owner ||
		lease.Spec.LeaseTransitions == nil || int64(*lease.Spec.LeaseTransitions) != c.Epoch {
		return false
	}
	annotation := lease.Annotations[nativeProfileRegistryAnnotation]
	digest := sha256.Sum256([]byte(annotation))
	if hex.EncodeToString(digest[:]) != pool.ProfileInventory.RegistryAnnotationSHA256 {
		return false
	}
	var registry nativeProfileRegistry
	if capacity.DecodeNativeProbeResourceJSON([]byte(annotation), &registry) != nil || registry.Schema != "native_worker_pool_registry_v1" ||
		registry.RealmUID != c.RealmUID || registry.PoolUID != c.PoolUID || registry.Owner != c.Owner || registry.Epoch != c.Epoch ||
		registry.CurrentProfile != c.ToProfile || registry.Registrations == nil || len(registry.Registrations) != len(pool.Nodes) || len(pool.AbsentRegistrations) != 0 {
		return false
	}
	nodes := map[string]model.CapacityNativeWorkerNode{}
	for _, n := range pool.Nodes {
		nodes[n.NodeUID] = n
	}
	seen := map[string]bool{}
	for _, e := range registry.Registrations {
		n, ok := nodes[e.NodeUID]
		if !ok || seen[e.NodeUID] || e.ProviderID != n.ProviderID || e.Profile != n.Profile || e.PhysicalSpecSHA256 != n.PhysicalSpecSHA256 ||
			e.RegistrationBindingSHA256 != n.RegistrationBindingSHA256 || e.CapacityPolicyID != n.CapacityPolicyID || e.IntentGeneration != n.IntentGeneration ||
			e.FencingToken != n.FencingToken || e.CreationProofSHA256 != n.RegistrationReceiptSHA256 || e.Admission.State != "admitted" ||
			e.Admission.ReceiptSHA256 != n.AdmissionReceiptSHA256 || !nativeMemberRevisionHash(e.Admission.NetworkBindingSHA256) ||
			!nativeMemberRevisionHash(e.Admission.WarmupEvidenceSHA256) || !nativeMemberRevisionHash(e.Admission.PhysicalQualificationSHA256) {
			return false
		}
		seen[e.NodeUID] = true
	}
	return true
}

type nativeProfileIndependentObservation struct {
	Schema        string                                    `json:"schema"`
	ContextSHA256 string                                    `json:"context_sha256"`
	Pool          model.CapacityNativeWorkerPoolObservation `json:"pool"`
	State         string                                    `json:"state"`
}

// Go-only, GET-only reconciliation. It never invokes Mutate, changes the
// captured context, renews its deadline or returns a send-enabled wire object.
func (s *CapacityNativeWorkerProfileTransitionStore) reconcileCAS(ctx context.Context, id uuid.UUID) (string, error) {
	st, release, err := s.borrow(false)
	if err != nil {
		return "", err
	}
	defer release()
	pool, err := st.observe(ctx)
	if err != nil {
		return "", err
	}
	state := ""
	err = st.custodyTx(ctx, func(tx *sql.Tx) error {
		var parentID uuid.UUID
		if err := tx.QueryRowContext(ctx, "SELECT transition_id FROM public.capacity_native_worker_profile_permits WHERE id=$1 AND policy_id=$2 AND namespace=$3", id, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&parentID); err != nil {
			return err
		}
		parent, err := nativeProfileTransitionLoadTx(ctx, tx, st.life.policy, parentID)
		if err != nil {
			return err
		}
		r, err := nativeProfilePermitLoadTx(ctx, tx, st.life.policy, id)
		if err != nil {
			return err
		}
		state = r.State
		if state == "observed" || state == "no_effect" {
			return nil
		}
		if state != "unknown" || r.Original == nil {
			return ErrCapacityNativeReturnPending
		}
		_, raw, err := st.crypt(id, nativeMemberDigest(r.Context), "original-return", r.Original, nil)
		defer clear(raw)
		var original model.CapacityNativeWorkerProfileTransitionReceive
		if err != nil || json.Unmarshal(raw, &original) != nil || original.PermitID != r.Context.PermitID {
			return ErrCapacityConflict
		}
		now, err := nativeProfileClockTx(ctx, tx)
		if err != nil {
			return err
		}
		view, err := capacity.NativeWorkerProfileTransitionPoolView(st.life.spec, &pool, now)
		if err != nil || len(view.Absent) != 0 || len(view.Unregistered) != 0 || !pool.ObservedAt.After(original.CompletedAt) {
			return ErrCapacityConflict
		}
		if view.CurrentProfile == r.Context.ToProfile && nativeProfilePatchedLease(r.Context, original, pool) {
			state = "observed"
		} else if view.CurrentProfile == r.Context.FromProfile && view.RegistrySHA256 == r.Context.RegistrySHA256 &&
			(original.ErrorClass == "request_not_sent" && !original.CaptureComplete && !original.TransportCompleted && original.HTTPStatus == 0 && len(original.OriginalReturn) == 0 || nativeProfileNativeRefusal(original)) {
			state = "no_effect"
		} else {
			return ErrCapacityNativeReturnPending
		}
		observation := nativeProfileIndependentObservation{Schema: "native_worker_profile_independent_observation_v1", ContextSHA256: nativeMemberDigest(r.Context), Pool: pool, State: state}
		body, err := nativeMemberRecordBytes(observation)
		if err != nil {
			return err
		}
		defer clear(body)
		sealed, _, err := st.crypt(id, nativeMemberDigest(r.Context), "independent-observation", nil, body)
		if err != nil {
			return err
		}
		r.Observed = sealed
		r.State = state
		r.Revision++
		if err = nativeProfilePermitWriteTx(ctx, tx, st.life.policy, r, false, now); err != nil {
			return err
		}
		if state == "observed" {
			if r.Context.Phase == "empty" {
				parent.State = "creating"
			} else {
				parent.State = "promoting"
			}
			parent.Revision++
			if err = nativeProfileTransitionWriteTx(ctx, tx, st.life.policy, parent, false, now); err != nil {
				return err
			}
		}
		return st.eventTx(ctx, tx, parentID, id, "profile_cas_"+state, r)
	})
	return state, err
}
