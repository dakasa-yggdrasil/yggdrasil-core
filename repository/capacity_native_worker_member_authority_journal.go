package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

const nativeMemberAuthoritySealSchema = "native_worker_current_authority_seal_v1"

type nativeMemberAuthoritySeal struct {
	Schema string              `json:"schema"`
	Cipher *nativeMemberCipher `json:"cipher"`
}

type nativeMemberAuthoritySealPayload struct {
	Schema                 string                                              `json:"schema"`
	Lane                   string                                              `json:"lane"`
	MemberContextSHA256    string                                              `json:"member_context_sha256"`
	FenceContext           model.CapacityNativeWorkerAllocatorFenceContext     `json:"fence_context"`
	FenceContextSHA256     string                                              `json:"fence_context_sha256"`
	Fence                  model.CapacityNativeWorkerAllocatorFenceObservation `json:"fence"`
	Projection             json.RawMessage                                     `json:"projection"`
	ProjectionSHA256       string                                              `json:"projection_sha256"`
	OwnerScopeSHA256       string                                              `json:"owner_scope_sha256"`
	SystemSourceCommit     string                                              `json:"system_source_commit"`
	CustodyReference       string                                              `json:"custody_reference"`
	WorkloadSnapshotSHA256 string                                              `json:"workload_snapshot_sha256"`
	ValidUntil             time.Time                                           `json:"valid_until"`
	Revisions              json.RawMessage                                     `json:"revisions,omitempty"`
}

func (nativeMemberAuthoritySeal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberAuthoritySealPayload) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberAuthoritySeal) String() string                      { return nativeMemberCurrentPrivate }
func (nativeMemberAuthoritySeal) GoString() string                    { return nativeMemberCurrentPrivate }
func (nativeMemberAuthoritySealPayload) String() string               { return nativeMemberCurrentPrivate }
func (nativeMemberAuthoritySealPayload) GoString() string             { return nativeMemberCurrentPrivate }
func (nativeMemberAuthoritySeal) MarshalJSON() ([]byte, error)        { return nil, errNativeMember }
func (nativeMemberAuthoritySealPayload) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func nativeMemberAuthorityLane(lane string) bool {
	switch lane {
	case "issue", "redeem", "phase_preflight", "reconcile", "recovery", "provider_redeem", "network_issue", "network_redeem", "retirement", "settlement":
		return true
	}
	return false
}

// Existing Members events are append-only. These rows are encrypted authority
// audit, not writer/read/provider/network original records, and must not enter
// ReceivingOriginalsJoined's unchanged custody-family queries.
func (st *nativeMemberStoreState) sealCurrentCutTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext, cut nativeMemberCurrentCut, lane string, now time.Time) error {
	if !nativeMemberAuthorityLane(lane) || st.currentCutValid(a, cut, now) != nil {
		return errNativeMember
	}
	planID, e := nativeMemberUUID(c.PlanID)
	if e != nil {
		return e
	}
	permitID, e := nativeMemberUUID(c.PermitID)
	if e != nil {
		return e
	}
	projection, e := nativeMemberProjectionBytes(cut.verified.state.Projection)
	if e != nil {
		return e
	}
	v := cut.verified.state
	revisions, e := nativeMemberCurrentRevisionBytes(v.revisions)
	if e != nil {
		return e
	}
	defer clear(revisions)
	payload := nativeMemberAuthoritySealPayload{Schema: nativeMemberAuthoritySealSchema, Lane: lane, MemberContextSHA256: nativeMemberDigest(c), FenceContext: cut.context, FenceContextSHA256: v.ContextSHA256, Fence: cut.fence, Projection: projection, ProjectionSHA256: v.ProjectionSHA256, OwnerScopeSHA256: v.OwnerScopeSHA256, SystemSourceCommit: v.SystemSourceCommit, CustodyReference: v.CustodyReference, WorkloadSnapshotSHA256: v.WorkloadSnapshotSHA256, ValidUntil: v.ValidUntil}
	payload.Revisions = revisions
	type privatePayload nativeMemberAuthoritySealPayload
	plain, e := nativeMemberRecordBytes(privatePayload(payload))
	if e != nil {
		return e
	}
	defer clear(plain)
	cipher, _, e := st.crypt(c, "current-authority/"+lane, nil, plain)
	if e != nil {
		return e
	}
	type privateSeal nativeMemberAuthoritySeal
	// This explicit private alias writes only the encrypted envelope. The opaque
	// payload and its private hashes never reach an ordinary marshal or event.
	return nativeMemberEventTx(ctx, tx, st.policy, planID, permitID, uuid.Nil, "current_authority_"+lane, privateSeal{Schema: nativeMemberAuthoritySealSchema, Cipher: cipher}, now)
}

// Reload only authenticated material previously sealed by this consumer. This
// is not a new verifier/minting path: the original frame, time and cut must match
// the currently installed protected factory and are never refreshed here.
func (st *nativeMemberStoreState) loadRetainedCurrentCutTx(ctx context.Context, tx *sql.Tx, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerMemberContext, lane string, now time.Time) (nativeMemberCurrentCut, error) {
	var zero nativeMemberCurrentCut
	owner := nativeMemberRuntimeAuthorityOwner(st.runtime)
	if !nativeMemberAuthorityLane(lane) || !owner.usable() {
		return zero, errNativeMember
	}
	id, e := nativeMemberUUID(c.PermitID)
	if e != nil {
		return zero, e
	}
	rows, e := tx.QueryContext(ctx, `SELECT CASE WHEN octet_length(record::text)<=8388608 THEN record END FROM public.capacity_native_worker_member_events WHERE permit_id=$1 AND kind=$2 ORDER BY id LIMIT 2`, id, "current_authority_"+lane)
	if e != nil {
		return zero, e
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, errNativeMember
	}
	var raw []byte
	var sealed nativeMemberAuthoritySeal
	if rows.Scan(&raw) != nil || nativeMemberDecode(raw, &sealed) != nil || sealed.Schema != nativeMemberAuthoritySealSchema || sealed.Cipher == nil {
		return zero, errNativeMember
	}
	if rows.Next() || rows.Err() != nil || rows.Close() != nil {
		return zero, errNativeMember
	}
	_, plain, e := st.crypt(c, "current-authority/"+lane, sealed.Cipher, nil)
	defer clear(plain)
	var payload nativeMemberAuthoritySealPayload
	if e != nil || nativeMemberDecode(plain, &payload) != nil || payload.Schema != nativeMemberAuthoritySealSchema || payload.Lane != lane || payload.MemberContextSHA256 != nativeMemberDigest(c) {
		return zero, errNativeMember
	}
	var projection nativeMemberFenceProjection
	if nativeMemberDecode(payload.Projection, &projection) != nil || nativeMemberRawSHA(payload.Projection) != payload.ProjectionSHA256 || nativeMemberProjectionSHA(projection) != payload.ProjectionSHA256 {
		return zero, errNativeMember
	}
	revisions, e := nativeMemberCurrentRevisionLoad(payload.Revisions, owner, payload.FenceContext, now)
	if e != nil {
		return zero, e
	}
	verified := NativeWorkerMemberVerifiedFence{state: &nativeMemberVerifiedFenceState{owner: owner, Context: payload.FenceContext, ContextSHA256: payload.FenceContextSHA256, ProjectionSHA256: payload.ProjectionSHA256, OwnerScopeSHA256: payload.OwnerScopeSHA256, SystemSourceCommit: payload.SystemSourceCommit, CustodyReference: payload.CustodyReference, WorkloadSnapshotSHA256: payload.WorkloadSnapshotSHA256, ValidUntil: payload.ValidUntil, Projection: nativeMemberCloneProjection(projection)}}
	verified.state.revisions = revisions
	startup, e := json.Marshal(st.authority)
	var authority capacity.NativeWorkerMemberAuthority
	if e != nil || json.Unmarshal(startup, &authority) != nil {
		return zero, errNativeMember
	}
	authority.FenceObjects, authority.Enforcement, authority.LegacyControllers = projection.Objects, projection.Enforcement, projection.LegacyControllers
	if nativeMemberCurrentRevisionAuthority(&authority, revisions) != nil {
		return zero, errNativeMember
	}
	cut := nativeMemberCurrentCut{store: st, context: payload.FenceContext, fence: payload.Fence, verified: verified, authority: authority, factory: owner}
	if st.currentCutValid(a, cut, now) != nil {
		return zero, errNativeMember
	}
	return cut, nil
}
