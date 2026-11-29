package repository

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Framing fixture only. It deliberately does not construct CurrentAuthority,
// a live shrink lease, a DB grant or a provider absence/billing observation.
func nativeAdmittedProviderFramingFixture(t *testing.T, provider string) (model.CapacityPolicySpec, model.CapacityNativeWorkerAttempt, nativeMemberPlanRecord, nativeMemberRecord, []byte) {
	t.Helper()
	old, _ := nativeMemberProviderFixture(t, provider)
	a := old.Attempt
	a.PolicyID, a.NodeUID, a.Namespace, a.Profile, a.State = uuid.New(), uuid.NewString(), "infra", "ci-provider", "draining"
	a.PolicyChecksum = strings.Repeat("1", 64)
	a.Execution.Adapter = model.CapacityMarketAdapterBinding{ManifestID: uuid.NewString(), Version: 1, Checksum: strings.Repeat("2", 64), IntegrationTypeID: uuid.NewString(), TypeChecksum: strings.Repeat("3", 64)}
	now := time.Now().UTC()
	parent := model.CapacityNativeWorkerAdmittedRetirementParent{Schema: model.CapacityNativeWorkerAdmittedRetirementParentSchema, IntentGeneration: 7, IntentFencingToken: 19, LeaseOwner: "ci-own-shrink-lease", LeaseExecutorID: uuid.NewString(), LeaseExpiresAt: now.Add(30 * time.Second), WorkflowID: uuid.NewString(), WorkflowChecksum: strings.Repeat("4", 64), DispatchJobID: uuid.NewString(), DispatchRunID: uuid.NewString(), DispatchFencingToken: 23, DispatchEnvelopeSHA256: strings.Repeat("5", 64), DecisionSHA256: strings.Repeat("6", 64)}
	reader := model.CapacityNativeWorkerProbeResourceBinding{Name: "ci-member-reader", Adapter: model.CapacityMarketAdapterBinding{ManifestID: uuid.NewString(), Version: 1, Checksum: strings.Repeat("7", 64), IntegrationTypeID: uuid.NewString(), TypeChecksum: strings.Repeat("8", 64)}, SourceCommit: strings.Repeat("9", 40), ScopeSHA256: strings.Repeat("a", 64)}
	pool := &model.CapacityNativeWorkerPoolBinding{RealmUID: uuid.NewString(), PoolUID: a.PoolUID, Owner: "ci-owner", ExpectedPoolEpoch: a.PoolEpoch, RegistryRef: a.Registry}
	p := model.CapacityPolicySpec{NativeWorkerPoolBinding: pool, NativeWorkerLifecycleBinding: &model.CapacityNativeWorkerLifecycleBinding{Members: &model.CapacityNativeWorkerMemberBinding{Reader: reader}}}
	planID := uuid.New()
	plan := nativeMemberPlanRecord{Identity: nativeMemberPlanIdentity{PlanID: planID, AttemptID: a.ID, Kind: "retirement", Mode: "admitted", ParentKind: model.CapacityNativeWorkerAdmittedRetirementOrigin, AdmittedParent: &parent, SubjectUID: a.NodeUID, BirthSHA256: a.BirthSHA256}, State: "active", Revision: 1}
	c := model.CapacityNativeWorkerMemberContext{Schema: model.CapacityNativeWorkerMemberContextSchema, PlanID: planID.String(), PermitID: old.Context.PermitID.String(), AttemptID: a.ID.String(), CoreSourceCommit: a.SourceCommit, Mode: "admitted", Action: "provider_destroy", Actor: model.CapacityNativeWorkerMemberEndpoint{Adapter: a.Execution.Adapter, BindingName: a.Execution.BindingName, SourceCommit: a.Execution.SDKSourceCommit, ScopeSHA256: a.Execution.ScopeSHA256, Capability: "destroy_native_worker"}, Observer: capacity.NativeWorkerMemberEndpoint(reader, "observe_native_worker_pool_member"), PolicyID: a.PolicyID.String(), PolicyChecksum: a.PolicyChecksum, IntentGeneration: a.Generation, FencingToken: a.FencingToken, RealmNamespace: a.Registry.Namespace, RealmUID: pool.RealmUID, PoolUID: a.PoolUID, Owner: pool.Owner, Epoch: a.PoolEpoch, Profile: a.Profile, BirthSHA256: a.BirthSHA256, Physical: *a.Physical, Node: &model.CapacityNativeWorkerMemberNode{Name: "nw-ci-provider", UID: a.NodeUID, ResourceVersion: "node-rv", ProviderID: a.Physical.ProviderID}, Registry: a.Registry, RegistryResourceVersion: "registry-rv", RegistrySHA256: strings.Repeat("b", 64), AdmissionReceiptSHA256: strings.Repeat("c", 64), PlacementFenceSHA256: strings.Repeat("d", 64), NotAfter: now.Add(20 * time.Second)}
	evidence := nativeMemberAdmittedRetirementEvidence{OriginalDecisionSHA256: parent.DecisionSHA256, WorkloadSnapshotSHA256: strings.Repeat("e", 64)}
	facts := capacity.NativeWorkerMemberFacts{Observation: model.CapacityNativeWorkerMemberObservation{Pods: []model.CapacityNativeWorkerMemberPodFact{}}}
	c.DrainEvidenceSHA256 = nativeMemberDigest(facts.Observation)
	pc := nativeMemberAdmittedProviderContext(c, parent, evidence, facts.Observation)
	r := nativeMemberRecord{Context: c, ProviderContext: &pc, RetirementEvidence: &evidence, Facts: &facts, State: "issued", Revision: 1}
	return p, a, plan, r, append([]byte(nil), old.Original.OriginalReturn...)
}

func TestNativeMemberAdmittedProviderContextCannotBorrowAbortOrAnotherParent(t *testing.T) {
	p, a, plan, r, _ := nativeAdmittedProviderFramingFixture(t, "aws")
	if !nativeMemberAdmittedProviderBound(p, a, plan, r) {
		t.Fatal("exact separate framing held")
	}
	for _, fault := range []string{"origin", "abort-schema", "actor-source", "actor-scope", "birth", "node", "physical", "parent-run", "parent-decision", "evidence-decision", "evidence-hash", "pod", "roster-null", "roster-not-zero", "wrapper-action", "wrapper-generation", "wrapper-drain", "deadline-extension"} {
		t.Run(fault, func(t *testing.T) {
			p, a, plan, r, _ := nativeAdmittedProviderFramingFixture(t, "aws")
			switch fault {
			case "origin":
				r.ProviderContext.PermitOrigin = ""
			case "abort-schema":
				r.ProviderContext.Schema = model.CapacityNativeWorkerAbortSchema
			case "actor-source":
				r.ProviderContext.Actor.SourceCommit = strings.Repeat("f", 40)
			case "actor-scope":
				r.ProviderContext.Actor.ScopeSHA256 = strings.Repeat("f", 64)
			case "birth":
				r.ProviderContext.BirthSHA256 = strings.Repeat("f", 64)
			case "node":
				r.ProviderContext.Node.UID = uuid.NewString()
			case "physical":
				r.ProviderContext.Physical.ResourceID = "i-00000000000000000"
			case "parent-run":
				r.ProviderContext.Parent.DispatchRunID = uuid.NewString()
			case "parent-decision":
				r.ProviderContext.Parent.DecisionSHA256 = strings.Repeat("f", 64)
			case "evidence-decision":
				r.RetirementEvidence.OriginalDecisionSHA256 = strings.Repeat("f", 64)
			case "evidence-hash":
				r.RetirementEvidence.WorkloadSnapshotSHA256 = strings.Repeat("f", 64)
			case "pod":
				r.Context.Pod = &model.CapacityNativeWorkerMemberPod{UID: uuid.NewString()}
			case "roster-null":
				r.Facts.Observation.Pods = nil
			case "roster-not-zero":
				r.Facts.Observation.Pods = []model.CapacityNativeWorkerMemberPodFact{{Identity: model.CapacityNativeWorkerMemberPod{UID: uuid.NewString()}, Phase: "Succeeded"}}
			case "wrapper-action":
				r.Context.Action = "cordon"
			case "wrapper-generation":
				r.Context.IntentGeneration++
			case "wrapper-drain":
				r.Context.DrainEvidenceSHA256 = strings.Repeat("f", 64)
			case "deadline-extension":
				r.ProviderContext.NotAfter = r.ProviderContext.Parent.LeaseExpiresAt.Add(time.Second)
			}
			if nativeMemberAdmittedProviderBound(p, a, plan, r) {
				t.Fatal("foreign or incomplete provider framing accepted")
			}
		})
	}
}

func TestNativeMemberAdmittedProviderOriginalOwnsDistinctAEADAndLateFraming(t *testing.T) {
	for _, provider := range []string{"aws", "hetzner"} {
		t.Run(provider, func(t *testing.T) {
			_, a, _, r, body := nativeAdmittedProviderFramingFixture(t, provider)
			st := &nativeMemberStoreState{key: bytes.Repeat([]byte{51}, 32)}
			defer clear(st.key)
			token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{41}, 32))
			r.SettlementTokenSHA256, _ = nativeReadinessTokenSHA(token)
			redeemed := time.Now().UTC().Add(-time.Hour)
			r.RedeemedAt, r.State = &redeemed, "unknown"
			// Late custody preserves the exact old context/expiry. It has no send right.
			r.Context.NotAfter = redeemed.Add(20 * time.Second)
			r.ProviderContext.NotAfter = r.Context.NotAfter
			in := model.CapacityNativeWorkerAdmittedRetirementReceive{Schema: model.CapacityNativeWorkerAdmittedRetirementReceiveSchema, BindingName: r.ProviderContext.Actor.BindingName, PermitID: r.Context.PermitID, SettlementToken: token, OriginalReturn: body, CaptureComplete: true}
			raw, e := in.PrivateJSON()
			if e != nil {
				t.Fatal(e)
			}
			defer clear(raw)
			packed, e := nativeMemberPackOriginal(raw, body)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(packed)
			r.Original, e = st.capture(r.Context, "admitted-provider-original/"+r.SettlementTokenSHA256, nil, packed)
			if e != nil || !st.admittedOriginalComplete(a, r) {
				t.Fatal("exact late admitted original held", e)
			}
			original, e := st.admittedOriginal(r)
			if e != nil || !bytes.Equal(original.OriginalReturn, body) || !reflect.DeepEqual(original, in) {
				t.Fatal("private original bytes changed", e)
			}
			clear(original.OriginalReturn)
			borrowed := r
			borrowed.Original, _, e = st.crypt(r.Context, "writer-original/"+r.SettlementTokenSHA256, nil, packed)
			if e != nil {
				t.Fatal(e)
			}
			if st.admittedOriginalComplete(a, borrowed) {
				t.Fatal("member/Abort-family ciphertext borrowed by admitted custody")
			}
			r.ProviderContext.PermitOrigin = "pre_admission_abort_v1"
			if st.admittedOriginalComplete(a, r) {
				t.Fatal("correct bytes promoted across authority families")
			}
		})
	}
}
