package repository

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"reflect"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func nativeMemberAdmittedProviderContext(c model.CapacityNativeWorkerMemberContext, parent model.CapacityNativeWorkerAdmittedRetirementParent, evidence nativeMemberAdmittedRetirementEvidence, observation model.CapacityNativeWorkerMemberObservation) model.CapacityNativeWorkerAdmittedRetirementContext {
	return model.CapacityNativeWorkerAdmittedRetirementContext{Schema: model.CapacityNativeWorkerAdmittedRetirementContextSchema, PermitOrigin: model.CapacityNativeWorkerAdmittedRetirementOrigin, PlanID: c.PlanID, PermitID: c.PermitID, AttemptID: c.AttemptID, CoreSourceCommit: c.CoreSourceCommit, Actor: c.Actor, PolicyID: c.PolicyID, PolicyChecksum: c.PolicyChecksum, RealmNamespace: c.RealmNamespace, RealmUID: c.RealmUID, PoolUID: c.PoolUID, Owner: c.Owner, Epoch: c.Epoch, Profile: c.Profile, BirthSHA256: c.BirthSHA256, Physical: c.Physical, Node: *c.Node, Registry: c.Registry, RegistryResourceVersion: c.RegistryResourceVersion, RegistrySHA256: c.RegistrySHA256, AdmissionReceiptSHA256: c.AdmissionReceiptSHA256, DrainEvidenceSHA256: nativeMemberDigest(observation), ZeroPodRosterSHA256: nativeMemberDigest(observation.Pods), CapacityEvidenceSHA256: nativeMemberDigest(evidence), Parent: parent, NotAfter: c.NotAfter}
}

// The birth wrapper stays immutable, while its distinct parent is the actual
// claimed down intent. This check never casts it to an AbortPermit or grants a
// provider right from an HTTP selector, startup authority or an absence ACK.
func nativeMemberAdmittedProviderBound(p model.CapacityPolicySpec, a model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, r nativeMemberRecord) bool {
	c, pc := r.Context, r.ProviderContext
	if pc == nil || r.RetirementEvidence == nil || r.Facts == nil || c.Node == nil || c.Pod != nil || c.WorkloadRevision != nil || c.WorkloadDownProof != nil || plan.Identity.AdmittedParent == nil || p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.Members == nil || p.NativeWorkerPoolBinding == nil || a.Physical == nil {
		return false
	}
	b, pool := p.NativeWorkerLifecycleBinding.Members, p.NativeWorkerPoolBinding
	if !nativeMemberAdmittedPlanParentValid(plan) {
		return false
	}
	if plan.Identity.ProfileParent != nil {
		if r.ProfileClaim == nil {
			return false
		}
		exact, ok := plan.Identity.ProfileParent.admittedChildParent(*r.ProfileClaim)
		if !ok || pc.Parent != exact || c.NotAfter.After(r.ProfileClaim.LeaseExpiresAt) {
			return false
		}
	} else if r.ProfileClaim != nil {
		return false
	}
	actor := model.CapacityNativeWorkerMemberEndpoint{Adapter: a.Execution.Adapter, BindingName: a.Execution.BindingName, SourceCommit: a.Execution.SDKSourceCommit, ScopeSHA256: a.Execution.ScopeSHA256, Capability: a.Execution.DestroyCapability}
	if c.Schema != model.CapacityNativeWorkerMemberContextSchema || c.Mode != "admitted" || c.Action != "provider_destroy" || c.Actor != actor || actor.Capability != "destroy_native_worker" || c.Observer != capacity.NativeWorkerMemberEndpoint(b.Reader, "observe_native_worker_pool_member") || c.PermitID != pc.PermitID || !nativeMemberRevisionUUID(c.PermitID) || c.PlanID != plan.Identity.PlanID.String() || c.AttemptID != a.ID.String() || c.PolicyID != a.PolicyID.String() || c.PolicyChecksum != a.PolicyChecksum || c.IntentGeneration != a.Generation || c.FencingToken != a.FencingToken || c.CoreSourceCommit != a.SourceCommit || c.Profile != a.Profile || c.BirthSHA256 != a.BirthSHA256 || c.Node.UID != a.NodeUID || c.Node.ProviderID != a.Physical.ProviderID || c.Registry != a.Registry || c.RealmUID != pool.RealmUID || c.PoolUID != a.PoolUID || c.Epoch != a.PoolEpoch || c.Owner != pool.Owner || !nativeMemberProviderPhysicalMatches(a, c.Physical) || !nativeMemberRevisionHash(c.AdmissionReceiptSHA256) || c.DrainEvidenceSHA256 != pc.DrainEvidenceSHA256 || !nativeMemberRevisionHash(c.PlacementFenceSHA256) || !nativeMemberRevisionText(c.RegistryResourceVersion) || !nativeMemberRevisionHash(c.RegistrySHA256) || !nativeMemberRevisionUTC(c.NotAfter) || plan.Identity.Kind != "retirement" || plan.Identity.Mode != "admitted" || plan.Identity.AttemptID != a.ID || plan.Identity.SubjectUID != a.NodeUID || plan.Identity.BirthSHA256 != a.BirthSHA256 {
		return false
	}
	parent, original := pc.Parent, *plan.Identity.AdmittedParent
	parent.LeaseExpiresAt, original.LeaseExpiresAt = time.Time{}, time.Time{}
	if plan.Identity.ProfileParent == nil && parent != original || pc.Parent.LeaseExpiresAt.Before(pc.NotAfter) || r.RetirementEvidence.OriginalDecisionSHA256 != pc.Parent.DecisionSHA256 || !nativeMemberRevisionHash(r.RetirementEvidence.WorkloadSnapshotSHA256) || r.Facts.Observation.Pods == nil || len(r.Facts.Observation.Pods) != 0 {
		return false
	}
	expected := nativeMemberAdmittedProviderContext(c, pc.Parent, *r.RetirementEvidence, r.Facts.Observation)
	return reflect.DeepEqual(*pc, expected)
}

func (st *nativeMemberStoreState) admittedProviderEffect(ctx context.Context, id uuid.UUID, change func(*sql.Tx, model.CapacityPolicySpec, model.CapacityNativeWorkerAttempt, nativeMemberPlanRecord, *nativeMemberRecord, time.Time) error) error {
	seed, e := st.snapshot(ctx, id)
	if e != nil || seed.ProviderContext == nil {
		return errNativeMember
	}
	attemptID, e := nativeMemberUUID(seed.Context.AttemptID)
	if e != nil {
		return e
	}
	planID, e := nativeMemberUUID(seed.Context.PlanID)
	if e != nil {
		return e
	}
	return st.workers.tx(ctx, st.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		a, _, e := nativeAttemptLoadTx(ctx, tx, st.policy, attemptID)
		if e != nil {
			return e
		}
		plan, e := nativeMemberPlanLoadTx(ctx, tx, st.policy, planID)
		if e != nil {
			return e
		}
		r, e := nativeMemberLoadTx(ctx, tx, st.policy, id)
		if e != nil || !nativeMemberAdmittedProviderBound(p, a, plan, r) {
			return errNativeMember
		}
		return change(tx, p, a, plan, &r, now)
	})
}

func (s *CapacityNativeWorkerMemberStore) issueAdmittedProvider(ctx context.Context, planID uuid.UUID, a model.CapacityNativeWorkerAttempt, q nativeMemberCurrentFacts) (nativeMemberRecord, error) {
	var out nativeMemberRecord
	st, e := s.acquire()
	if e != nil {
		return out, e
	}
	evidence, evidenceEnd, e := st.admittedEvidenceFor(ctx, planID, q)
	st.mu.RUnlock()
	if e != nil || evidence == nil {
		return out, errNativeMember
	}
	st, e = s.acquire()
	if e != nil {
		return out, e
	}
	defer st.mu.RUnlock()
	e = st.workers.tx(ctx, st.policy, func(tx *sql.Tx, p model.CapacityPolicySpec, now time.Time) error {
		actual, _, e := nativeAttemptLoadTx(ctx, tx, st.policy, a.ID)
		if e != nil {
			return e
		}
		plan, e := nativeMemberPlanLoadTx(ctx, tx, st.policy, planID)
		if e != nil || plan.State != "active" || plan.Identity.AdmittedParent == nil || plan.ProviderDispatchStartedAt != nil || actual.Revision != a.Revision {
			return errNativeMember
		}
		if plan.ProviderPermitID != uuid.Nil {
			old, e := nativeMemberLoadTx(ctx, tx, st.policy, plan.ProviderPermitID)
			if e != nil || old.State != "no_effect" || old.DispatchStartedAt != nil || old.SettlementTokenSHA256 != "" || old.Original != nil {
				return ErrCapacityConflict
			}
		}
		end, e := st.admittedEvidenceTx(ctx, tx, p, actual, plan, evidence, q, now)
		if e != nil {
			return e
		}
		parentEnd, e := st.admittedParentCurrentTx(ctx, tx, p, actual, plan, now)
		if e != nil {
			return e
		}
		end = nativeMemberMin(end, evidenceEnd, parentEnd, nativeMemberCurrentFactsEnd(p, actual, q), now.Add(30*time.Second))
		var profileClaim *model.CapacityNativeWorkerProfileTransitionClaim
		if plan.Identity.ProfileParent != nil {
			captured, _, err := st.profileRetirementParentCurrentTx(ctx, tx, actual, plan, now)
			if err != nil {
				return err
			}
			profileClaim = &captured
			end = nativeMemberMin(end, captured.LeaseExpiresAt)
		}
		if deadline, ok := ctx.Deadline(); ok {
			// Keep the original instant/cap in the canonical private wire form.
			// Context deadlines may retain Local or a caller's fixed zone.
			end = nativeMemberMin(end, deadline.UTC())
		}
		if now, e = st.currentCutTx(ctx, tx, p, actual, q.cut, end); e != nil || st.validateCurrentLiveFacts(ctx, p, actual, q.context, q.facts, q.cut, now) != nil || q.facts.Observation.Pods == nil || len(q.facts.Observation.Pods) != 0 || q.context.Node == nil || !nativeMemberAdmittedTargetWorkloadsEmpty(q.cut, q.context.Node.Name) || len(q.facts.Observation.Inventory.Phase.Candidates) != 1 || !q.facts.Observation.Inventory.Phase.Candidates[0].Unschedulable {
			return errNativeMember
		}
		c := q.context
		c.PermitID, c.Action = uuid.NewString(), "provider_destroy"
		c.Pod, c.WorkloadRevision, c.WorkloadDownProof = nil, nil, nil
		c.Actor = model.CapacityNativeWorkerMemberEndpoint{Adapter: actual.Execution.Adapter, BindingName: actual.Execution.BindingName, SourceCommit: actual.Execution.SDKSourceCommit, ScopeSHA256: actual.Execution.ScopeSHA256, Capability: actual.Execution.DestroyCapability}
		n := q.facts.Observation.Inventory.Phase.Candidates[0]
		c.Node = &model.CapacityNativeWorkerMemberNode{Name: n.NodeName, UID: n.NodeUID, ResourceVersion: n.NodeResourceVersion, ProviderID: n.ProviderID}
		c.PlacementFenceSHA256 = nativeMemberDigest(q.facts.Fence)
		c.DrainEvidenceSHA256 = nativeMemberDigest(q.facts.Observation)
		c.RegistryResourceVersion, c.RegistrySHA256 = q.facts.Observation.Inventory.Phase.Registry.ResourceVersion, q.facts.Observation.Inventory.Phase.Registry.AnnotationSHA256
		c.NotAfter = end
		parent := *plan.Identity.AdmittedParent
		parent.LeaseExpiresAt = parentEnd
		if profileClaim != nil {
			var ok bool
			parent, ok = plan.Identity.ProfileParent.admittedChildParent(*profileClaim)
			if !ok {
				return errNativeMember
			}
		}
		pc := nativeMemberAdmittedProviderContext(c, parent, *evidence, q.facts.Observation)
		facts := q.facts
		out = nativeMemberRecord{Context: c, State: "issued", Revision: 1, Facts: &facts, ProviderContext: &pc, RetirementEvidence: evidence, ProfileClaim: profileClaim}
		if !nativeMemberAdmittedProviderBound(p, actual, plan, out) {
			return errNativeMember
		}
		st.receivingJoined.Store(false)
		if e = nativeMemberWriteTx(ctx, tx, st.policy, out, true, now); e != nil {
			return e
		}
		if e = st.sealCurrentCutTx(ctx, tx, actual, c, q.cut, "issue", now); e != nil {
			return e
		}
		plan.ProviderPermitID = uuid.MustParse(c.PermitID)
		plan.Revision++
		return nativeMemberPlanWriteTx(ctx, tx, st.policy, plan, false, now)
	})
	return out, e
}

// Resolve only the issued Source context against the authenticated existing
// machine principal. No policy, target, executor or parent comes from input.
func (s *CapacityNativeWorkerMemberStore) ResolveAdmittedRetirementCaller(ctx context.Context, in model.CapacityNativeWorkerMemberSelectors, instance, source string, caps map[string]bool) (model.CapacityNativeWorkerCommandCaller, error) {
	var caller model.CapacityNativeWorkerCommandCaller
	id, e := nativeMemberUUID(in.PermitID)
	if e != nil {
		return caller, e
	}
	st, e := s.acquire()
	if e != nil {
		return caller, e
	}
	defer st.mu.RUnlock()
	r, e := st.snapshot(ctx, id)
	if e != nil || r.ProviderContext == nil || r.ProviderContext.Actor.Adapter.ManifestID != instance || r.ProviderContext.Actor.SourceCommit != source || r.ProviderContext.Actor.BindingName != in.BindingName || !caps["destroy_native_worker"] {
		return caller, ErrCapacityMutationAuthorization
	}
	return model.CapacityNativeWorkerCommandCaller{BindingName: in.BindingName, InstanceID: instance, SDKSourceCommit: source, Capability: "destroy_native_worker"}, nil
}

func nativeMemberAdmittedCaller(c model.CapacityNativeWorkerAdmittedRetirementContext, caller model.CapacityNativeWorkerCommandCaller) bool {
	return caller.BindingName == c.Actor.BindingName && caller.InstanceID == c.Actor.Adapter.ManifestID && caller.SDKSourceCommit == c.Actor.SourceCommit && caller.Capability == "destroy_native_worker" && c.Actor.Capability == caller.Capability
}

func (s *CapacityNativeWorkerMemberStore) ReadAdmittedRetirement(ctx context.Context, in model.CapacityNativeWorkerMemberSelectors, caller model.CapacityNativeWorkerCommandCaller) (model.CapacityNativeWorkerAdmittedRetirementRead, error) {
	var out model.CapacityNativeWorkerAdmittedRetirementRead
	id, e := nativeMemberUUID(in.PermitID)
	if e != nil {
		return out, e
	}
	st, e := s.acquire()
	if e != nil {
		return out, e
	}
	defer st.mu.RUnlock()
	e = st.admittedProviderEffect(ctx, id, func(_ *sql.Tx, _ model.CapacityPolicySpec, _ model.CapacityNativeWorkerAttempt, _ nativeMemberPlanRecord, r *nativeMemberRecord, _ time.Time) error {
		if in.BindingName != caller.BindingName || !nativeMemberAdmittedCaller(*r.ProviderContext, caller) {
			return ErrCapacityMutationAuthorization
		}
		out = model.CapacityNativeWorkerAdmittedRetirementRead{Schema: model.CapacityNativeWorkerAdmittedRetirementReadSchema, Context: *r.ProviderContext, State: r.State}
		return nil
	})
	return out, e
}

func (s *CapacityNativeWorkerMemberStore) RedeemAdmittedRetirement(ctx context.Context, in model.CapacityNativeWorkerMemberSelectors, caller model.CapacityNativeWorkerCommandCaller) (model.CapacityNativeWorkerAdmittedRetirementPermit, error) {
	var empty model.CapacityNativeWorkerAdmittedRetirementPermit
	id, e := nativeMemberUUID(in.PermitID)
	if e != nil {
		return empty, e
	}
	st, e := s.acquire()
	if e != nil {
		return empty, e
	}
	r, e := st.snapshot(ctx, id)
	if e != nil || r.ProviderContext == nil || !nativeMemberAdmittedCaller(*r.ProviderContext, caller) || in.BindingName != caller.BindingName || r.State != "issued" || r.DispatchStartedAt == nil {
		st.mu.RUnlock()
		return empty, errNativeMember
	}
	attemptID, e := nativeMemberUUID(r.Context.AttemptID)
	if e != nil {
		st.mu.RUnlock()
		return empty, e
	}
	a, e := st.workers.Read(ctx, st.policy, attemptID)
	st.mu.RUnlock()
	if e != nil {
		return empty, e
	}
	planID, e := nativeMemberUUID(r.Context.PlanID)
	if e != nil {
		return empty, e
	}
	q, e := s.retirementCurrent(ctx, a, planID)
	if e != nil {
		return empty, e
	}
	evidence, evidenceEnd, e := st.admittedEvidenceFor(ctx, planID, q)
	if e != nil || evidence == nil {
		return empty, errNativeMember
	}
	random := make([]byte, 32)
	defer clear(random)
	if _, e = rand.Read(random); e != nil {
		return empty, e
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	tokenSHA, ok := nativeReadinessTokenSHA(token)
	if !ok {
		return empty, errNativeMember
	}
	st, e = s.acquire()
	if e != nil {
		return empty, e
	}
	defer st.mu.RUnlock()
	var out model.CapacityNativeWorkerAdmittedRetirementPermit
	e = st.admittedProviderEffect(ctx, id, func(tx *sql.Tx, p model.CapacityPolicySpec, actual model.CapacityNativeWorkerAttempt, plan nativeMemberPlanRecord, current *nativeMemberRecord, now time.Time) error {
		if st.sealed.Load() || current.Revision != r.Revision || current.State != "issued" || current.SettlementTokenSHA256 != "" || current.Original != nil || current.DispatchStartedAt == nil || plan.ProviderDispatchStartedAt == nil || plan.ProviderPermitID != id || !nativeMemberAdmittedCaller(*current.ProviderContext, caller) {
			return errNativeMember
		}
		end, e := st.admittedEvidenceTx(ctx, tx, p, actual, plan, evidence, q, now)
		if e != nil || nativeMemberMin(end, evidenceEnd, nativeMemberCurrentFactsEnd(p, actual, q)).Before(current.Context.NotAfter) {
			return errNativeMember
		}
		if now, e = st.currentCutTx(ctx, tx, p, actual, q.cut, current.Context.NotAfter, end, evidenceEnd); e != nil || st.validateCurrentLiveFacts(ctx, p, actual, q.context, q.facts, q.cut, now) != nil || q.facts.Observation.Pods == nil || len(q.facts.Observation.Pods) != 0 || q.context.Node == nil || !nativeMemberAdmittedTargetWorkloadsEmpty(q.cut, q.context.Node.Name) || len(q.facts.Observation.Inventory.Phase.Candidates) != 1 || !q.facts.Observation.Inventory.Phase.Candidates[0].Unschedulable {
			return errNativeMember
		}
		if e = st.sealCurrentCutTx(ctx, tx, actual, current.Context, q.cut, "provider_redeem", now); e != nil {
			return e
		}
		current.State, current.SettlementTokenSHA256, current.RedeemedAt = "redeemed", tokenSHA, &now
		current.Revision++
		st.receivingJoined.Store(false)
		if e = nativeMemberWriteTx(ctx, tx, st.policy, *current, false, now); e != nil {
			return e
		}
		out, e = model.NewCapacityNativeWorkerAdmittedRetirementPermit(*current.ProviderContext, token)
		return e
	})
	return out, e
}

func (s *CapacityNativeWorkerMemberStore) ReceiveAdmittedRetirement(ctx context.Context, in model.CapacityNativeWorkerAdmittedRetirementReceive, caller model.CapacityNativeWorkerCommandCaller) error {
	id, e := nativeMemberUUID(in.PermitID)
	if e != nil || in.Schema != model.CapacityNativeWorkerAdmittedRetirementReceiveSchema || in.OriginalReturn == nil || len(in.OriginalReturn) > 1<<20 || in.ErrorClass != "" && in.CaptureComplete {
		return errNativeMember
	}
	switch in.ErrorClass {
	case "", "ORIGINAL_TRANSPORT_UNCERTAIN", "ORIGINAL_CAPTURE_BOUND_EXCEEDED":
	default:
		return errNativeMember
	}
	tokenSHA, ok := nativeReadinessTokenSHA(in.SettlementToken)
	if !ok {
		return errNativeMember
	}
	raw, e := in.PrivateJSON()
	defer clear(raw)
	if e != nil || len(raw) > 2<<20 {
		return errNativeMember
	}
	packed, e := nativeMemberPackOriginal(raw, in.OriginalReturn)
	defer clear(packed)
	if e != nil {
		return e
	}
	st, e := s.acquire()
	if e != nil {
		return e
	}
	defer st.mu.RUnlock()
	return st.admittedProviderEffect(ctx, id, func(tx *sql.Tx, _ model.CapacityPolicySpec, _ model.CapacityNativeWorkerAttempt, _ nativeMemberPlanRecord, r *nativeMemberRecord, now time.Time) error {
		if !nativeMemberAdmittedCaller(*r.ProviderContext, caller) || in.BindingName != caller.BindingName || subtle.ConstantTimeCompare([]byte(tokenSHA), []byte(r.SettlementTokenSHA256)) != 1 || r.RedeemedAt == nil || r.State == "issued" {
			return ErrCapacityMutationAuthorization
		}
		old := r.Original
		sealed, e := st.capture(r.Context, "admitted-provider-original/"+tokenSHA, old, packed)
		if e != nil || old != nil {
			return e
		}
		r.Original = sealed
		if r.State == "redeemed" {
			r.State = "received"
		}
		r.Revision++
		return nativeMemberWriteTx(ctx, tx, st.policy, *r, false, now)
	})
}

func (st *nativeMemberStoreState) admittedOriginal(r nativeMemberRecord) (model.CapacityNativeWorkerAdmittedRetirementReceive, error) {
	var out model.CapacityNativeWorkerAdmittedRetirementReceive
	if r.ProviderContext == nil || r.Original == nil || r.SettlementTokenSHA256 == "" {
		return out, errNativeMember
	}
	_, raw, e := st.crypt(r.Context, "admitted-provider-original/"+r.SettlementTokenSHA256, r.Original, nil)
	defer clear(raw)
	var envelope nativeMemberPrivateOriginal
	if e != nil || nativeMemberDecode(raw, &envelope) != nil || nativeMemberDecode(envelope.Wire, &out) != nil || envelope.BodySHA256 != nativeMemberRawSHA(out.OriginalReturn) {
		return out, errNativeMember
	}
	return out, nil
}

func (st *nativeMemberStoreState) admittedOriginalComplete(a model.CapacityNativeWorkerAttempt, r nativeMemberRecord) bool {
	pc := r.ProviderContext
	if pc == nil || r.Facts == nil || r.RetirementEvidence == nil || r.Context.Node == nil || pc.Schema != model.CapacityNativeWorkerAdmittedRetirementContextSchema || pc.PermitOrigin != model.CapacityNativeWorkerAdmittedRetirementOrigin || pc.Parent.Schema != model.CapacityNativeWorkerAdmittedRetirementParentSchema || pc.AttemptID != a.ID.String() || pc.CoreSourceCommit != a.SourceCommit || pc.Actor.Adapter != a.Execution.Adapter || pc.Actor.BindingName != a.Execution.BindingName || pc.Actor.SourceCommit != a.Execution.SDKSourceCommit || pc.Actor.ScopeSHA256 != a.Execution.ScopeSHA256 || pc.Actor.Capability != "destroy_native_worker" || pc.PolicyID != a.PolicyID.String() || pc.PolicyChecksum != a.PolicyChecksum || pc.BirthSHA256 != a.BirthSHA256 || pc.Node.UID != a.NodeUID || pc.Registry != a.Registry || pc.PoolUID != a.PoolUID || pc.Epoch != a.PoolEpoch || !nativeMemberProviderPhysicalMatches(a, pc.Physical) || r.RetirementEvidence.OriginalDecisionSHA256 != pc.Parent.DecisionSHA256 || !reflect.DeepEqual(*pc, nativeMemberAdmittedProviderContext(r.Context, pc.Parent, *r.RetirementEvidence, r.Facts.Observation)) {
		return false
	}
	o, e := st.admittedOriginal(r)
	defer clear(o.OriginalReturn)
	hash, ok := nativeReadinessTokenSHA(o.SettlementToken)
	return e == nil && ok && subtle.ConstantTimeCompare([]byte(hash), []byte(r.SettlementTokenSHA256)) == 1 && r.ProviderContext != nil && r.RedeemedAt != nil && o.Schema == model.CapacityNativeWorkerAdmittedRetirementReceiveSchema && o.BindingName == r.ProviderContext.Actor.BindingName && o.PermitID == r.Context.PermitID && o.CaptureComplete && o.ErrorClass == "" && nativeMemberProviderPayloadComplete(a.Provider, a.ID.String(), r.Context.PermitID, o.OriginalReturn)
}
