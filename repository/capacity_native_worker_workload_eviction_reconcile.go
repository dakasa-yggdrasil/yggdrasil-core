package repository

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func nativeWorkloadCutAt(q nativeWorkloadVerifiedSnapshot, c model.CapacityNativeWorkerWorkloadObserveContext, st *nativeWorkloadStoreState, now time.Time) bool {
	return st.authority.snapshotValid(q, c) && q.ContextSHA256 == capacity.NativeWorkerWorkloadObserveContextSHA(c) && q.SourceCommit == st.source && q.ScopeSHA256 == st.scope && q.DownProof.ContractID == c.ContractID && q.DownProof.Namespace == c.Namespace && q.DownProof.DeploymentUID == c.DeploymentUID &&
		!q.ObservedAt.IsZero() && !q.ObservedAt.After(now) && q.DownProof.ObservedAt.Equal(q.ObservedAt) && q.ValidUntil.After(now) && !q.ValidUntil.After(c.NotAfter) && !q.ValidUntil.After(q.ObservedAt.Add(30*time.Second))
}

// Retaining a read does not issue a right. In particular an actual desired>0
// cut remains useful for UID absence, while every mutation still requires zero.
func (s *CapacityNativeWorkerWorkloadEvictionStore) RetainCut(ctx context.Context, c model.CapacityNativeWorkerWorkloadObserveContext, cut *VerifiedWorkloadCut) error {
	st, err := s.usable(true)
	if err != nil {
		return err
	}
	q, err := st.authority.cutSnapshot(cut)
	if err != nil || !nativeWorkloadCutAt(q, c, st, time.Now().UTC()) {
		return ErrCapacityMutationAuthorization
	}
	type snapshotWire nativeWorkloadVerifiedSnapshot
	raw, err := json.Marshal(snapshotWire(q))
	if err != nil {
		return err
	}
	defer clear(raw)
	_, encrypted, err := st.crypt(c.RequestID, "verified-snapshot", raw, nil)
	if err != nil {
		return err
	}
	contract, err := st.contract(c.ContractID)
	if err != nil {
		return err
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.sealed || !st.enabled {
		return ErrCapacityDisabled
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = st.policyCatalogTx(ctx, tx); err != nil {
		return err
	}
	lease, err := st.ownerTx(ctx, tx, contract, false)
	if err != nil {
		return err
	}
	r, requestLease, err := st.request(ctx, tx, uuid.MustParse(c.RequestID), true)
	if err != nil || r.Context != c || r.OriginalObservation == nil || lease.Generation != requestLease.Generation || lease.Fence != requestLease.Fence {
		return ErrCapacityMutationAuthorization
	}
	if r.State == "observed" && r.Snapshot != nil {
		return tx.Commit()
	}
	if r.State != "preparing" || r.Snapshot != nil {
		return ErrCapacityConflict
	}
	// Authority has already accepted this complete signed catalog outside SQL.
	if err = st.revisionTx(ctx, tx, q); err != nil {
		return err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	if !nativeWorkloadCutAt(q, c, st, now) {
		return ErrCapacityMutationAuthorization
	}
	r.Snapshot = encrypted
	r.State = "observed"
	r.Revision++
	if err = st.writeRequestTx(ctx, tx, r); err != nil {
		return err
	}
	return tx.Commit()
}

func (st *nativeWorkloadStoreState) original(r nativeWorkloadPermitRecord) (model.CapacityNativeWorkerWorkloadEvictionReceive, error) {
	var out model.CapacityNativeWorkerWorkloadEvictionReceive
	if r.Original == nil || r.SettlementTokenSHA256 == "" {
		return out, ErrCapacityNativeReturnPending
	}
	raw, _, err := st.crypt(r.Context.PermitID, "original/"+r.SettlementTokenSHA256, nil, r.Original)
	defer clear(raw)
	var packed struct {
		Wire       json.RawMessage `json:"wire"`
		BodySHA256 string          `json:"body_sha256"`
	}
	if err != nil || capacity.DecodeNativeProbeResourceJSON(raw, &packed) != nil || capacity.DecodeNativeProbeResourceJSON(packed.Wire, &out) != nil || packed.BodySHA256 != nativeMemberRawSHA(out.OriginalReturn) || out.Schema != model.CapacityNativeWorkerWorkloadEvictionReceiveSchema || out.PermitID != r.Context.PermitID || out.BindingName != r.Context.Actor.BindingName {
		return out, ErrCapacityNativeReturnPending
	}
	hash, ok := nativeWorkloadTokenHash(out.SettlementToken)
	if !ok || hash != r.SettlementTokenSHA256 {
		return out, ErrCapacityNativeReturnPending
	}
	return out, nil
}

func nativeWorkloadOriginalJoined(r nativeWorkloadPermitRecord, o model.CapacityNativeWorkerWorkloadEvictionReceive, now time.Time) bool {
	if r.RedeemedAt == nil || o.CompletedAt.IsZero() || o.CompletedAt.Location() != time.UTC || o.CompletedAt.Before(*r.RedeemedAt) || o.CompletedAt.After(now) {
		return false
	}
	if o.ErrorClass == "request_not_sent" {
		return o.HTTPStatus == 0 && o.RequestID == "" && len(o.OriginalReturn) == 0 && !o.CaptureComplete && !o.TransportCompleted
	}
	return o.CaptureComplete && o.TransportCompleted && o.HTTPStatus >= 100 && o.HTTPStatus <= 599
}

// A successful HTTP reply never proves absence. Only a new complete signed
// namespace read can close the immutable old UID; a rebound cannot create a
// fresh Eviction right. UNKNOWN is retained forever if that proof is missing.
func (s *CapacityNativeWorkerWorkloadEvictionStore) Reconcile(ctx context.Context, id uuid.UUID, c model.CapacityNativeWorkerWorkloadObserveContext, cut *VerifiedWorkloadCut) error {
	st, err := s.usable(true)
	if err != nil {
		return err
	}
	fresh, err := st.authority.cutSnapshot(cut)
	if err != nil || !nativeWorkloadCutAt(fresh, c, st, time.Now().UTC()) {
		return ErrCapacityMutationAuthorization
	}
	r, err := st.permit(ctx, nil, id, false)
	if err != nil {
		return err
	}
	if r.Context.WorkloadDownProof.ContractID != c.ContractID || r.Context.Pod.Namespace != c.Namespace || r.Context.RealmUID != c.RealmUID || r.Context.PoolUID != c.PoolUID || r.Context.Owner != c.Owner || r.Context.Epoch != c.Epoch {
		return ErrCapacityMutationAuthorization
	}
	if r.State == "observed" || r.State == "no_effect" {
		return nil
	}
	read, _, err := st.request(ctx, nil, uuid.MustParse(c.RequestID), false)
	if err != nil || read.Context != c || read.State != "observed" || read.Snapshot == nil {
		return ErrCapacityMutationAuthorization
	}
	retained, err := st.requestSnapshot(read)
	if err != nil {
		return err
	}
	type snapshotWire nativeWorkloadVerifiedSnapshot
	retainedRaw, err := json.Marshal(snapshotWire(retained))
	if err != nil {
		return err
	}
	defer clear(retainedRaw)
	freshRaw, err := json.Marshal(snapshotWire(fresh))
	if err != nil {
		return err
	}
	defer clear(freshRaw)
	if !nativeWorkloadJSONEqual(retainedRaw, freshRaw) {
		return ErrCapacityMutationAuthorization
	}
	absent := !slices.Contains(fresh.AllPodUIDs, r.Context.Pod.UID)
	next := ""
	reason := ""
	if r.State == "issued" && r.SettlementTokenSHA256 == "" && r.Original == nil {
		// Explicit issuer cancellation under the same Pod arbiter and a new
		// actual sealed cut. The final row CAS proves no token was ever exposed;
		// racing Redeem either wins first or cannot send. No TTL releases a row.
		if fresh.ObservedAt.After(r.Context.WorkloadDownProof.ObservedAt) {
			next = "no_effect"
			reason = "issuer_cancelled_before_redemption"
		}
	} else {
		if r.RedeemedAt == nil || !fresh.ObservedAt.After(*r.RedeemedAt) {
			return ErrCapacityConflict
		}
		if r.Original != nil {
			o, e := st.original(r)
			defer clear(o.OriginalReturn)
			if e != nil {
				return e
			}
			if nativeWorkloadOriginalJoined(r, o, time.Now().UTC()) && o.ErrorClass == "request_not_sent" {
				next = "no_effect"
				reason = "original_request_not_sent"
			}
		}
		if next == "" && absent {
			next = "observed"
			reason = "independent_namespace_uid_absence"
		}
	}
	if next == "" {
		return ErrCapacityNativeReturnPending
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.sealed || !st.enabled {
		return ErrCapacityDisabled
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	lockedRead, _, err := st.request(ctx, tx, uuid.MustParse(c.RequestID), true)
	if err != nil || lockedRead.Context != c || lockedRead.State != "observed" || !reflect.DeepEqual(lockedRead.Snapshot, read.Snapshot) {
		return ErrCapacityConflict
	}
	current, err := st.permit(ctx, tx, id, true)
	if err != nil || current.Revision != r.Revision || current.State != r.State || current.Context != r.Context {
		return ErrCapacityConflict
	}
	// Same Pod arbiter as Member Bind/Evict; no foreign-family row locks.
	if err = nativeWorkloadEvictionPodLockTx(ctx, tx, r.Context.RealmUID, r.Context.Pod.UID); err != nil {
		return err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	now = now.UTC()
	if !nativeWorkloadCutAt(fresh, c, st, now) {
		return ErrCapacityMutationAuthorization
	}
	if current.State == "redeemed" {
		current.State = "unknown"
		current.Revision++
		if err = st.writePermitTx(ctx, tx, current); err != nil {
			return err
		}
	}
	current.State = next
	current.Closure = &nativeWorkloadClosureRecord{RequestID: c.RequestID, ContextSHA256: fresh.ContextSHA256, SnapshotSHA256: nativeMemberRawSHA(freshRaw), Reason: reason, ObservedAt: fresh.ObservedAt}
	current.Revision++
	if err = st.writePermitTx(ctx, tx, current); err != nil {
		return err
	}
	return tx.Commit()
}

// The lifecycle owner calls this after stopping the controller and before
// closing the receiving listeners, authority, keys or borrowed RPC clients.
func (s *CapacityNativeWorkerWorkloadEvictionStore) ReceivingOriginalsJoined(ctx context.Context) error {
	st, err := s.usable(false)
	if err != nil {
		return err
	}
	st.mu.RLock()
	sealed := st.sealed
	st.mu.RUnlock()
	if !sealed {
		return ErrCapacityNativeReturnPending
	}
	rows, err := st.db.QueryContext(ctx, `SELECT id FROM public.capacity_native_worker_workload_permits
		WHERE policy_id=$1 AND (record ? 'dispatch_started_at' OR COALESCE(record->>'settlement_token_sha256','')<>'')
		AND NOT(state='no_effect' AND COALESCE(record->>'settlement_token_sha256','')='') ORDER BY id LIMIT 100001`, st.policy.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
		if len(ids) > 100000 {
			return ErrCapacityNativeReturnPending
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		r, e := st.permit(ctx, nil, id, false)
		if e != nil {
			return e
		}
		o, e := st.original(r)
		if e != nil {
			return ErrCapacityNativeReturnPending
		}
		complete := nativeWorkloadOriginalJoined(r, o, time.Now().UTC())
		clear(o.OriginalReturn)
		if !complete {
			return ErrCapacityNativeReturnPending
		}
	}
	return nil
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) Close() error {
	if s == nil || s.state == nil || s.state.nativeWorkloadStoreLife == nil {
		return nil
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sealed = true
	st.closed = true
	clear(st.key)
	st.key = nil
	return nil
}
