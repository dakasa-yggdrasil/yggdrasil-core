package repository

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// This value is composed by the protected callback authenticator. It is not
// decoded from the query/body or inferred from possession of a permit UUID.
type NativeWorkerProfileTransitionCaller struct {
	Role    string
	Binding model.CapacityNativeWorkerProfileTransitionWriter
}

func (s *CapacityNativeWorkerProfileTransitionStore) ResolveCaller(principal, source, binding string) (NativeWorkerProfileTransitionCaller, error) {
	st, release, err := s.borrow(false)
	if err != nil {
		return NativeWorkerProfileTransitionCaller{}, err
	}
	defer release()
	b := st.life.spec.NativeWorkerLifecycleBinding.ProfileTransition.Writer
	if principal != b.PrincipalID || source != b.SourceCommit || binding != b.BindingName {
		return NativeWorkerProfileTransitionCaller{}, ErrCapacityMutationAuthorization
	}
	return NativeWorkerProfileTransitionCaller{Role: model.CapacityNativeWorkerProfileTransitionWriterClass, Binding: b}, nil
}

// The instance/capability originate in the server's authenticated principal
// inventory, never from a request body or an SDK Describe boolean.
func (s *CapacityNativeWorkerProfileTransitionStore) ResolveMachineCaller(principal, instance, source, binding string, capabilities map[string]bool) (NativeWorkerProfileTransitionCaller, error) {
	caller, err := s.ResolveCaller(principal, source, binding)
	if err != nil || caller.Binding.Adapter.ManifestID != instance || !capabilities["ensure_native_worker_pool"] {
		return NativeWorkerProfileTransitionCaller{}, ErrCapacityMutationAuthorization
	}
	return caller, nil
}

func nativeProfileCaller(c model.CapacityNativeWorkerProfileTransitionContext, caller NativeWorkerProfileTransitionCaller) bool {
	b := caller.Binding
	return caller.Role == model.CapacityNativeWorkerProfileTransitionWriterClass && b.PrincipalID != "" &&
		b.Adapter == c.Actor.Adapter && b.BindingName == c.Actor.BindingName && b.SourceCommit == c.Actor.SourceCommit &&
		b.ScopeSHA256 == c.Actor.ScopeSHA256 && c.Actor.Capability == "ensure_native_worker_pool"
}

// Historical reads retain the original deadline and never say redeemable.
// Neither current policy activation nor a replacement controller claim can
// turn this retained context into new authority.
func (s *CapacityNativeWorkerProfileTransitionStore) Read(ctx context.Context, in model.CapacityNativeWorkerMemberSelectors, caller NativeWorkerProfileTransitionCaller) (model.CapacityNativeWorkerProfileTransitionRead, error) {
	var out model.CapacityNativeWorkerProfileTransitionRead
	id, err := nativeMemberUUID(in.PermitID)
	if err != nil || in.BindingName != caller.Binding.BindingName {
		return out, ErrCapacityMutationAuthorization
	}
	st, release, err := s.borrow(false)
	if err != nil {
		return out, err
	}
	defer release()
	var raw []byte
	err = st.life.db.QueryRowContext(ctx, "SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END FROM public.capacity_native_worker_profile_permits WHERE id=$1 AND policy_id=$2 AND namespace=$3", id, st.life.policy.ID, st.life.policy.Metadata.Namespace).Scan(&raw)
	var r nativeProfilePermitRecord
	if err != nil || json.Unmarshal(raw, &r) != nil || r.Context.PermitID != in.PermitID || !nativeProfileCaller(r.Context, caller) {
		return out, ErrCapacityMutationAuthorization
	}
	switch r.State {
	case "issued", "redeemed", "unknown", "observed", "no_effect":
	default:
		return out, ErrCapacityConflict
	}
	return model.CapacityNativeWorkerProfileTransitionRead{Schema: model.CapacityNativeWorkerProfileTransitionReadSchema,
		BindingName: in.BindingName, Context: r.Context, State: r.State, Redeemable: false, MutationPermitted: false}, nil
}

// Custody deliberately has no current-policy/lease/TTL authorization gate.
// Its only write is to the exact already redeemed child and token hash.
func (st *nativeProfileStoreState) custodyTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := st.life.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
