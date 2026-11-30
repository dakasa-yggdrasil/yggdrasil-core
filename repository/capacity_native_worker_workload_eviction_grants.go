package repository

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Observe is outside every SQL transaction. The first SDK projection is put in
// private durable custody before its interpretation; System separately retains
// the signed raw HTTP/host originals which the authority independently verifies.
func (s *CapacityNativeWorkerWorkloadEvictionStore) Observe(ctx context.Context, c model.CapacityNativeWorkerWorkloadObserveContext) (*VerifiedWorkloadCut, error) {
	st, err := s.usable(true)
	if err != nil {
		return nil, err
	}
	if capacity.NativeWorkerWorkloadObserveContextValid(c, time.Now().UTC(), true) != nil {
		return nil, ErrCapacityMutationAuthorization
	}
	r, _, err := st.request(ctx, nil, uuid.MustParse(c.RequestID), false)
	if err != nil || r.Context != c || capacity.NativeWorkerWorkloadObserveContextValid(c, time.Now().UTC(), true) != nil {
		return nil, ErrCapacityMutationAuthorization
	}
	o, err := st.ports.Observe(ctx, st.reader, model.CapacityNativeWorkerWorkloadObserveSelectors{BindingName: st.reader.BindingName, RequestID: c.RequestID})
	if err != nil || ctx.Err() != nil {
		return nil, ErrCapacityMutationAuthorization
	}
	raw, err := json.Marshal(o)
	if err != nil || len(raw) > model.CapacityNativeWorkerMemberMaxReceiveBytes {
		return nil, ErrCapacityMutationAuthorization
	}
	defer clear(raw)
	_, encrypted, err := st.crypt(c.RequestID, "original-observation", raw, nil)
	if err != nil {
		return nil, err
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	current, _, err := st.request(ctx, tx, uuid.MustParse(c.RequestID), true)
	if err != nil || current.Context != c {
		return nil, ErrCapacityMutationAuthorization
	}
	if current.OriginalObservation == nil {
		current.OriginalObservation = encrypted
		current.Revision++
		if err := st.writeRequestTx(ctx, tx, current); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return st.authority.VerifyWorkload(ctx, c, o)
}

func (st *nativeWorkloadStoreState) requestSnapshot(r nativeWorkloadRequestRecord) (nativeWorkloadVerifiedSnapshot, error) {
	var out nativeWorkloadVerifiedSnapshot
	if r.Snapshot == nil {
		return out, ErrCapacityMutationAuthorization
	}
	raw, _, err := st.crypt(r.Context.RequestID, "verified-snapshot", nil, r.Snapshot)
	defer clear(raw)
	if err != nil || capacity.DecodeNativeProbeResourceJSON(raw, &out) != nil || !st.authority.snapshotValid(out, r.Context) || out.ContextSHA256 != capacity.NativeWorkerWorkloadObserveContextSHA(r.Context) || out.SourceCommit != st.source || out.ScopeSHA256 != st.scope {
		return out, ErrCapacityMutationAuthorization
	}
	return out, nil
}

// Lock the selected signed head and retained original only. Other independent
// contracts are outside this schema, rather than being fabricated empty facts.
func (st *nativeWorkloadStoreState) revisionTx(ctx context.Context, tx *sql.Tx, q nativeWorkloadVerifiedSnapshot) error {
	b := st.authority.binding()
	if len(q.WorkloadApprovals) != 1 || q.OriginalApproval.Catalog.ContractID != q.DownProof.ContractID {
		return ErrCapacityMutationAuthorization
	}
	c := q.WorkloadApprovals[0]
	raw, err := c.MarshalPrivateJSON()
	if err != nil {
		return err
	}
	v, err := NativeWorkerMemberVerifyRevisionCatalog(raw, b, st.spec.NativeWorkerPoolBinding.RealmUID, st.spec.NativeWorkerPoolBinding.PoolUID, time.Now().UTC())
	if err != nil {
		return err
	}
	var seq int64
	var sha, binding, scope, checksum string
	err = tx.QueryRowContext(ctx, `SELECT h.sequence,h.snapshot_sha256,s.binding_sha256,s.owner_scope_sha256,s.policy_checksum
		FROM public.capacity_native_worker_revision_heads h JOIN public.capacity_native_worker_revision_snapshots s USING(policy_id,catalog_id,contract_id,sequence)
		WHERE h.policy_id=$1 AND h.catalog_id=$2 AND h.contract_id=$3 FOR SHARE OF h,s`,
		st.policy.ID, c.Catalog.CatalogID, c.Catalog.ContractID).Scan(&seq, &sha, &binding, &scope, &checksum)
	if err != nil || seq != c.Catalog.Sequence || sha != v.sha || binding != nativeMemberRevisionSHA(b) || scope != st.scope || checksum != st.policy.Checksum {
		return ErrCapacityMutationAuthorization
	}
	var original []byte
	err = tx.QueryRowContext(ctx, `SELECT record FROM public.capacity_native_worker_revision_snapshots
		WHERE policy_id=$1 AND catalog_id=$2 AND contract_id=$3 AND sequence=$4 AND snapshot_sha256=$5 AND binding_sha256=$6 AND owner_scope_sha256=$7 AND policy_checksum=$8 FOR SHARE`,
		st.policy.ID, q.Revision.CatalogID, q.DownProof.ContractID, q.Revision.Sequence, q.Revision.SnapshotSHA256, binding, scope, checksum).Scan(&original)
	originalWire, marshalErr := q.OriginalApproval.MarshalPrivateJSON()
	if err != nil || marshalErr != nil || !nativeWorkloadJSONEqual(original, originalWire) {
		return ErrCapacityMutationAuthorization
	}
	return nil
}

func nativeWorkloadSnapshotAt(q nativeWorkloadVerifiedSnapshot, c model.CapacityNativeWorkerWorkloadObserveContext, st *nativeWorkloadStoreState, now time.Time) bool {
	return st.authority.snapshotValid(q, c) && q.ContextSHA256 == capacity.NativeWorkerWorkloadObserveContextSHA(c) && q.SourceCommit == st.source && q.ScopeSHA256 == st.scope &&
		q.DownProof.ContractID == c.ContractID && q.DownProof.Namespace == c.Namespace && q.DownProof.DeploymentUID == c.DeploymentUID &&
		q.DownProof.DesiredReplicas == 0 && q.DownProof.ObservedAt.Equal(q.ObservedAt) && !q.ObservedAt.After(now) &&
		q.ValidUntil.After(now) && !q.ValidUntil.After(c.NotAfter) && !q.ValidUntil.After(q.ObservedAt.Add(30*time.Second))
}

// A completed Member Bind after an old unbound cut cannot be hidden merely by
// terminalizing its row. The reciprocal arbiter above still fences every open
// issued/redeemed/UNKNOWN right, regardless of expiry.
func nativeWorkloadMemberCutCurrentTx(ctx context.Context, tx *sql.Tx, realm, pod string, observed time.Time) error {
	if err := nativeWorkloadEvictionMemberFreeTx(ctx, tx, realm, pod); err != nil {
		return err
	}
	var stale bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.capacity_native_worker_member_permits
		WHERE context->>'realm_uid'=$1 AND subject_uid=$2::uuid AND action IN ('bind_pod','evict_pod')
		AND state IN ('observed','member_absent') AND updated_at >= $3)`, realm, pod, observed).Scan(&stale)
	if err != nil {
		return err
	}
	if stale {
		return ErrCapacityConflict
	}
	return nil
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) Issue(ctx context.Context, c model.CapacityNativeWorkerWorkloadObserveContext, cut *VerifiedWorkloadCut, pod model.CapacityNativeWorkerMemberPod) (model.CapacityNativeWorkerWorkloadEvictionContext, error) {
	var out model.CapacityNativeWorkerWorkloadEvictionContext
	st, err := s.usable(true)
	if err != nil {
		return out, err
	}
	q, err := st.authority.cutSnapshot(cut)
	if err != nil {
		return out, err
	}
	if !nativeWorkloadSnapshotAt(q, c, st, time.Now().UTC()) {
		return out, ErrCapacityMutationAuthorization
	}
	found := 0
	for _, p := range q.Candidates {
		if p == pod {
			found++
		}
	}
	if found != 1 {
		return out, ErrCapacityMutationAuthorization
	}
	seal, ok := q.CandidateRevisions[pod.UID]
	if !ok {
		return out, ErrCapacityMutationAuthorization
	}
	q.Revision = seal
	type snapshotWire nativeWorkloadVerifiedSnapshot
	raw, err := json.Marshal(snapshotWire(q))
	if err != nil {
		return out, err
	}
	defer clear(raw)
	_, encrypted, err := st.crypt(c.RequestID, "verified-snapshot", raw, nil)
	if err != nil {
		return out, err
	}
	contract, err := st.contract(c.ContractID)
	if err != nil {
		return out, err
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.sealed || !st.enabled {
		return out, ErrCapacityDisabled
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err = st.policyCatalogTx(ctx, tx); err != nil {
		return out, err
	}
	lease, err := st.ownerTx(ctx, tx, contract, false)
	if err != nil {
		return out, err
	}
	r, requestLease, err := st.request(ctx, tx, uuid.MustParse(c.RequestID), true)
	if err != nil || r.Context != c || r.State != "preparing" || r.Snapshot != nil || r.OriginalObservation == nil || lease.Generation != requestLease.Generation || lease.Fence != requestLease.Fence {
		return out, ErrCapacityMutationAuthorization
	}
	if err = st.revisionTx(ctx, tx, q); err != nil {
		return out, err
	}
	if err = nativeWorkloadMemberCutCurrentTx(ctx, tx, c.RealmUID, pod.UID, q.ObservedAt); err != nil {
		return out, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return out, err
	}
	now = now.UTC()
	if !nativeWorkloadSnapshotAt(q, c, st, now) || !lease.ExpiresAt.After(now) {
		return out, ErrCapacityMutationAuthorization
	}
	out = model.CapacityNativeWorkerWorkloadEvictionContext{Schema: model.CapacityNativeWorkerWorkloadEvictionContextSchema, PermitOrigin: model.CapacityNativeWorkerWorkloadZeroIdleOrigin,
		PermitID: uuid.NewString(), RequestID: c.RequestID, CoreSourceCommit: st.source, Actor: st.writer, Observer: st.reader, PolicyID: c.PolicyID, PolicyChecksum: c.PolicyChecksum,
		RealmNamespace: c.RealmNamespace, RealmUID: c.RealmUID, PoolUID: c.PoolUID, Owner: c.Owner, Epoch: c.Epoch, ControllerGeneration: lease.Generation, ControllerFencingToken: lease.Fence,
		Pod: pod, WorkloadRevision: q.Revision, WorkloadDownProof: q.DownProof, NotAfter: nativeMemberMin(c.NotAfter, q.ValidUntil, lease.ExpiresAt)}
	if capacity.NativeWorkerWorkloadEvictionContextValid(out, now, true) != nil {
		return model.CapacityNativeWorkerWorkloadEvictionContext{}, ErrCapacityMutationAuthorization
	}
	r.State = "observed"
	r.Snapshot = encrypted
	r.Revision++
	if err = st.writeRequestTx(ctx, tx, r); err != nil {
		return out, err
	}
	permit := nativeWorkloadPermitRecord{Context: out, State: "issued", Revision: 1}
	contextRaw, _ := json.Marshal(out)
	recordRaw, e := json.Marshal(permit)
	if e != nil {
		return out, e
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO public.capacity_native_worker_workload_permits
		(id,request_id,policy_id,namespace,contract_id,realm_uid,pod_uid,state,revision,context,record,expires_at,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,'issued',1,$8,$9,$10,$11,$11)`, out.PermitID, c.RequestID, st.policy.ID, pod.Namespace, c.ContractID, c.RealmUID, pod.UID, string(contextRaw), string(recordRaw), out.NotAfter, now)
	if err != nil {
		return out, err
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

func (st *nativeWorkloadStoreState) permit(ctx context.Context, tx *sql.Tx, id uuid.UUID, lock bool) (nativeWorkloadPermitRecord, error) {
	var r nativeWorkloadPermitRecord
	var raw []byte
	query := `SELECT record FROM public.capacity_native_worker_workload_permits WHERE id=$1 AND policy_id=$2`
	if lock {
		query += " FOR UPDATE"
	}
	var err error
	if tx == nil {
		err = st.db.QueryRowContext(ctx, query, id, st.policy.ID).Scan(&raw)
	} else {
		err = tx.QueryRowContext(ctx, query, id, st.policy.ID).Scan(&raw)
	}
	if err != nil || capacity.DecodeNativeProbeResourceJSON(raw, &r) != nil || r.Context.PermitID != id.String() || capacity.NativeWorkerWorkloadEvictionContextValid(r.Context, time.Now().UTC(), false) != nil {
		return r, ErrCapacityMutationAuthorization
	}
	return r, nil
}
func (st *nativeWorkloadStoreState) writePermitTx(ctx context.Context, tx *sql.Tx, r nativeWorkloadPermitRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE public.capacity_native_worker_workload_permits SET state=$3,revision=$4,record=$5,updated_at=clock_timestamp() WHERE id=$1 AND policy_id=$2 AND revision=$4-1`, r.Context.PermitID, st.policy.ID, r.State, r.Revision, string(raw))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return ErrCapacityConflict
	}
	return nil
}

func (st *nativeWorkloadStoreState) caller(c NativeWorkerWorkloadEvictionCaller, binding string, write bool) bool {
	if write {
		return c.Role == NativeMemberWriterRole && c.Endpoint == st.writer && binding == st.writer.BindingName
	}
	return c.Role == NativeMemberReaderRole && c.Endpoint == st.reader && binding == st.reader.BindingName
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) Read(ctx context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors, caller NativeWorkerWorkloadEvictionCaller) (model.CapacityNativeWorkerWorkloadEvictionRead, error) {
	var out model.CapacityNativeWorkerWorkloadEvictionRead
	st, err := s.usable(false)
	if err != nil || !nativeMemberRevisionUUID(in.PermitID) {
		return out, ErrCapacityMutationAuthorization
	}
	r, err := st.permit(ctx, nil, uuid.MustParse(in.PermitID), false)
	if err != nil || !st.caller(caller, in.BindingName, true) && !st.caller(caller, in.BindingName, false) {
		return out, ErrCapacityMutationAuthorization
	}
	request, _, err := st.request(ctx, nil, uuid.MustParse(r.Context.RequestID), false)
	if err != nil {
		return out, err
	}
	q, err := st.requestSnapshot(request)
	if err != nil {
		return out, err
	}
	out = model.CapacityNativeWorkerWorkloadEvictionRead{Schema: model.CapacityNativeWorkerWorkloadEvictionReadSchema, BindingName: in.BindingName, Context: r.Context, State: r.State, Redeemable: false, MutationPermitted: false,
		ApprovalBindingSHA256: nativeMemberRevisionSHA(st.authority.binding()), OriginalWorkloadApproval: q.OriginalApproval, WorkloadApprovals: q.WorkloadApprovals}
	return out, nil
}

// A separate actual read precedes the final SQL CAS. It cannot renew the
// original Context, signed approval, raw roster, token or parent lifetime.
func (s *CapacityNativeWorkerWorkloadEvictionStore) Redeem(ctx context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors, caller NativeWorkerWorkloadEvictionCaller) (model.CapacityNativeWorkerWorkloadEvictionPermit, error) {
	var out model.CapacityNativeWorkerWorkloadEvictionPermit
	st, err := s.usable(true)
	if err != nil || !nativeMemberRevisionUUID(in.PermitID) || !st.caller(caller, in.BindingName, true) {
		return out, ErrCapacityMutationAuthorization
	}
	r, err := st.permit(ctx, nil, uuid.MustParse(in.PermitID), false)
	if err != nil || r.State != "issued" || r.DispatchStartedAt == nil || r.Original != nil || r.SettlementTokenSHA256 != "" {
		return out, ErrCapacityMutationAuthorization
	}
	request, _, err := st.request(ctx, nil, uuid.MustParse(r.Context.RequestID), false)
	if err != nil {
		return out, err
	}
	original, err := st.requestSnapshot(request)
	if err != nil {
		return out, err
	}
	cut, err := s.Observe(ctx, request.Context)
	if err != nil {
		return out, err
	}
	defer cut.Close()
	fresh, err := st.authority.cutSnapshot(cut)
	if err != nil || !nativeWorkloadSnapshotAt(fresh, request.Context, st, time.Now().UTC()) {
		return out, ErrCapacityMutationAuthorization
	}
	seal, ok := fresh.CandidateRevisions[r.Context.Pod.UID]
	if !ok {
		return out, ErrCapacityMutationAuthorization
	}
	fresh.Revision = seal
	a, b := original.DownProof, fresh.DownProof
	a.ObservedAt = time.Time{}
	b.ObservedAt = time.Time{}
	if a != b || original.Revision != fresh.Revision || !reflect.DeepEqual(original.WorkloadApprovals, fresh.WorkloadApprovals) {
		return out, ErrCapacityMutationAuthorization
	}
	found := 0
	for _, p := range fresh.Candidates {
		if p == r.Context.Pod {
			found++
		}
	}
	if found != 1 {
		return out, ErrCapacityMutationAuthorization
	}
	random := make([]byte, 32)
	defer clear(random)
	if _, err = rand.Read(random); err != nil {
		return out, err
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	hash, ok := nativeWorkloadTokenHash(token)
	if !ok {
		return out, ErrCapacityMutationAuthorization
	}
	contract, err := st.contract(request.Context.ContractID)
	if err != nil {
		return out, err
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.closed || st.sealed || !st.enabled {
		return out, ErrCapacityDisabled
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err = st.policyCatalogTx(ctx, tx); err != nil {
		return out, err
	}
	lease, err := st.ownerTx(ctx, tx, contract, false)
	if err != nil {
		return out, err
	}
	current, err := st.permit(ctx, tx, uuid.MustParse(in.PermitID), true)
	if err != nil || current.Revision != r.Revision || current.State != "issued" || current.Context != r.Context || lease.Generation != current.Context.ControllerGeneration || lease.Fence != current.Context.ControllerFencingToken {
		return out, ErrCapacityConflict
	}
	if err = st.revisionTx(ctx, tx, fresh); err != nil {
		return out, err
	}
	if err = nativeWorkloadMemberCutCurrentTx(ctx, tx, r.Context.RealmUID, r.Context.Pod.UID, fresh.ObservedAt); err != nil {
		return out, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return out, err
	}
	now = now.UTC()
	if !nativeWorkloadSnapshotAt(fresh, request.Context, st, now) || capacity.NativeWorkerWorkloadEvictionContextValid(current.Context, now, true) != nil || lease.ExpiresAt.Before(current.Context.NotAfter) {
		return out, ErrCapacityMutationAuthorization
	}
	current.State = "redeemed"
	current.SettlementTokenSHA256 = hash
	current.RedeemedAt = &now
	current.Revision++
	if err = st.writePermitTx(ctx, tx, current); err != nil {
		return out, err
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	return model.NewCapacityNativeWorkerWorkloadEvictionPermit(current.Context, token)
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) Receive(ctx context.Context, o model.CapacityNativeWorkerWorkloadEvictionReceive, caller NativeWorkerWorkloadEvictionCaller) error {
	st, err := s.usable(false)
	if err != nil || o.Schema != model.CapacityNativeWorkerWorkloadEvictionReceiveSchema || !nativeMemberRevisionUUID(o.PermitID) || !st.caller(caller, o.BindingName, true) || len(o.OriginalReturn) > model.CapacityNativeWorkerMemberMaxOriginalBytes {
		return ErrCapacityMutationAuthorization
	}
	hash, ok := nativeWorkloadTokenHash(o.SettlementToken)
	if !ok {
		return ErrCapacityMutationAuthorization
	}
	raw, err := o.PrivateJSON()
	if err != nil || len(raw) > model.CapacityNativeWorkerMemberMaxReceiveBytes {
		return ErrCapacityMutationAuthorization
	}
	defer clear(raw)
	packed, err := nativeMemberPackOriginal(raw, o.OriginalReturn)
	if err != nil {
		return err
	}
	defer clear(packed)
	_, encrypted, err := st.crypt(o.PermitID, "original/"+hash, packed, nil)
	if err != nil {
		return err
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := st.permit(ctx, tx, uuid.MustParse(o.PermitID), true)
	if err != nil || r.State == "issued" || subtle.ConstantTimeCompare([]byte(hash), []byte(r.SettlementTokenSHA256)) != 1 {
		return ErrCapacityMutationAuthorization
	}
	if r.Original != nil {
		previous, _, e := st.crypt(o.PermitID, "original/"+hash, nil, r.Original)
		defer clear(previous)
		if e != nil || !bytes.Equal(previous, packed) {
			return ErrCapacityConflict
		}
		return tx.Commit()
	}
	r.Original = encrypted
	if r.State == "redeemed" {
		r.State = "unknown"
	}
	r.Revision++
	if err = st.writePermitTx(ctx, tx, r); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *CapacityNativeWorkerWorkloadEvictionStore) Dispatch(ctx context.Context, id uuid.UUID) error {
	st, err := s.usable(true)
	if err != nil {
		return err
	}
	r, err := st.permit(ctx, nil, id, false)
	if err != nil {
		return err
	}
	contract, err := st.contract(r.Context.WorkloadDownProof.ContractID)
	if err != nil {
		return err
	}
	st.mu.RLock()
	if st.closed || st.sealed || !st.enabled {
		st.mu.RUnlock()
		return ErrCapacityDisabled
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		st.mu.RUnlock()
		return err
	}
	defer tx.Rollback()
	if err = st.policyCatalogTx(ctx, tx); err == nil {
		_, err = st.ownerTx(ctx, tx, contract, false)
	}
	if err != nil {
		st.mu.RUnlock()
		return err
	}
	current, err := st.permit(ctx, tx, id, true)
	if err != nil {
		st.mu.RUnlock()
		return err
	}
	if current.DispatchStartedAt != nil || current.State != "issued" {
		st.mu.RUnlock()
		return nil
	}
	var now time.Time
	err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now)
	now = now.UTC()
	if err != nil || capacity.NativeWorkerWorkloadEvictionContextValid(current.Context, now, true) != nil {
		st.mu.RUnlock()
		return ErrCapacityMutationAuthorization
	}
	current.DispatchStartedAt = &now
	current.Revision++
	if err = st.writePermitTx(ctx, tx, current); err == nil {
		err = tx.Commit()
	}
	st.mu.RUnlock()
	if err != nil {
		return err
	}
	bounded, cancel := context.WithDeadline(ctx, current.Context.NotAfter)
	defer cancel()
	return st.ports.Mutate(bounded, st.writer, model.CapacityNativeWorkerWorkloadEvictionSelectors{BindingName: st.writer.BindingName, PermitID: id.String()})
}
