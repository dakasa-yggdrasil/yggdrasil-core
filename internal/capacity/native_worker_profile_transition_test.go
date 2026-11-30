package capacity

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

func nativeProfileContractFixture() (model.CapacityPolicySpec, model.CapacityNativeWorkerProfileTransitionContext, time.Time) {
	id := func(n int) string { return fmt.Sprintf("10000000-0000-4000-8000-%012d", n) }
	hash := strings.Repeat("a", 64)
	adapter := func(n int) model.CapacityMarketAdapterBinding {
		return model.CapacityMarketAdapterBinding{ManifestID: id(n), Version: 1, Checksum: hash, IntegrationTypeID: id(n + 100), TypeChecksum: hash}
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	p := model.CapacityPolicySpec{
		NativeWorkerPoolBinding: &model.CapacityNativeWorkerPoolBinding{
			Adapter: adapter(1), RealmUID: id(2), PoolUID: id(3), Owner: "owner", ExpectedPoolEpoch: 1,
			RegistryRef: model.CapacityNativePoolRegistryRef{Kind: "Lease", Namespace: "native", Name: "pool", UID: id(4)},
		},
		NativeWorkerLifecycleBinding: &model.CapacityNativeWorkerLifecycleBinding{
			SourceCommit: strings.Repeat("b", 40), MaxReadAgeSeconds: 30,
			Profiles:       []model.CapacityNativeWorkerExecutionProfile{{Profile: "aws"}, {Profile: "hcloud"}},
			RegistryWriter: &model.CapacityNativeWorkerRegistryWriterBinding{Adapter: adapter(5), PrincipalID: "old-registry"},
			Members: &model.CapacityNativeWorkerMemberBinding{
				Writer:               model.CapacityNativeWorkerProbeResourceBinding{Adapter: adapter(6), PrincipalID: "old-member"},
				Reader:               model.CapacityNativeWorkerProbeResourceBinding{Adapter: adapter(7)},
				AllocatorFenceReader: model.CapacityNativeWorkerProbeResourceBinding{Adapter: adapter(8)},
			},
			ReadinessProducer: &model.CapacityNativeWorkerReadinessBinding{
				ResourceWriter: model.CapacityNativeWorkerProbeResourceBinding{Adapter: adapter(9), PrincipalID: "old-probe"},
				ResourceReader: model.CapacityNativeWorkerProbeResourceBinding{Adapter: adapter(10)},
			},
			ProfileTransition: &model.CapacityNativeWorkerProfileTransitionBinding{
				Mode:   model.CapacityNativeWorkerProfileTransitionMode,
				Reader: model.CapacityNativeWorkerProfileTransitionReader{Adapter: adapter(11), BindingName: "transition-read", SourceCommit: strings.Repeat("c", 40), ScopeSHA256: hash, MaxAgeSeconds: 30},
				Writer: model.CapacityNativeWorkerProfileTransitionWriter{Adapter: adapter(12), BindingName: "transition-write", PrincipalID: "transition-writer", SourceCommit: strings.Repeat("c", 40), ScopeSHA256: strings.Repeat("d", 64), MaxPermitSeconds: 30},
			},
		},
	}
	b := p.NativeWorkerLifecycleBinding.ProfileTransition
	c := model.CapacityNativeWorkerProfileTransitionContext{
		Schema: model.CapacityNativeWorkerProfileTransitionContextSchema, PermitOrigin: model.CapacityNativeWorkerProfileTransitionOrigin,
		TransitionID: id(13), PermitID: id(14), CoreSourceCommit: p.NativeWorkerLifecycleBinding.SourceCommit,
		Actor:    model.CapacityNativeWorkerMemberEndpoint{Adapter: b.Writer.Adapter, BindingName: b.Writer.BindingName, SourceCommit: b.Writer.SourceCommit, ScopeSHA256: b.Writer.ScopeSHA256, Capability: "ensure_native_worker_pool"},
		PolicyID: id(15), PolicyChecksum: hash, RealmNamespace: "native", RealmUID: id(2), PoolUID: id(3), Owner: "owner", Epoch: 1,
		FromProfile: "aws", ToProfile: "hcloud", Registry: p.NativeWorkerPoolBinding.RegistryRef,
		RegistryResourceVersion: "123", RegistrySHA256: hash, Phase: "empty", PoolEvidenceSHA256: hash,
		NotAfter: now.Add(5 * time.Second),
	}
	c.Parent = model.CapacityNativeWorkerProfileTransitionParent{
		Schema: model.CapacityNativeWorkerProfileTransitionParentSchema, TransitionID: c.TransitionID,
		OriginalPrepare: model.CapacityNativeWorkerProfileTransitionOriginal{
			IntentGeneration: 1, IntentFencingToken: 1, LeaseOwner: "original", LeaseExecutorID: id(16),
			LeaseExpiresAt: now.Add(-time.Hour), WorkflowID: id(17), WorkflowChecksum: hash,
			DispatchJobID: id(18), DispatchRunID: id(19), DispatchFencingToken: 1, DispatchEnvelopeSHA256: hash, DecisionSHA256: hash,
		},
		ControllerClaim: model.CapacityNativeWorkerProfileTransitionClaim{
			ControllerGeneration: 2, ControllerFencingToken: 2, LeaseOwner: "current", LeaseExecutorID: id(20),
			LeaseExpiresAt: now.Add(10 * time.Second), WorkflowID: id(17), WorkflowChecksum: hash,
			DispatchJobID: id(21), DispatchRunID: id(22), DispatchFencingToken: 3, DispatchEnvelopeSHA256: hash,
		},
	}
	return p, c, now
}

func TestNativeProfileTransitionKeepsOriginalPrepareAndBoundsEveryCurrentClaim(t *testing.T) {
	p, c, now := nativeProfileContractFixture()
	if err := NativeWorkerProfileTransitionContextValid(p, c, now); err != nil {
		t.Fatal("valid current claim could not retain expired ORIGINAL prepare lease", err)
	}
	original := c.Parent.OriginalPrepare
	for _, fault := range []string{"child-offset", "old-lease-offset", "current-lease-offset", "child-past-claim", "expired-current", "missing-claim-fence", "wrong-origin", "wrong-actor", "same-profile"} {
		bad := c
		switch fault {
		case "child-offset":
			bad.NotAfter = bad.NotAfter.In(time.FixedZone("offset", 3600))
		case "old-lease-offset":
			bad.Parent.OriginalPrepare.LeaseExpiresAt = original.LeaseExpiresAt.In(time.FixedZone("offset", 3600))
		case "current-lease-offset":
			bad.Parent.ControllerClaim.LeaseExpiresAt = bad.Parent.ControllerClaim.LeaseExpiresAt.In(time.FixedZone("offset", 3600))
		case "child-past-claim":
			bad.NotAfter = bad.Parent.ControllerClaim.LeaseExpiresAt.Add(time.Nanosecond)
		case "expired-current":
			bad.Parent.ControllerClaim.LeaseExpiresAt = now
		case "missing-claim-fence":
			bad.Parent.ControllerClaim.ControllerFencingToken = 0
		case "wrong-origin":
			bad.PermitOrigin = "admitted_retirement_v1"
		case "wrong-actor":
			bad.Actor.Adapter = p.NativeWorkerLifecycleBinding.RegistryWriter.Adapter
		case "same-profile":
			bad.ToProfile = bad.FromProfile
		}
		if NativeWorkerProfileTransitionContextValid(p, bad, now) == nil {
			t.Fatal("invalid profile claim/context accepted", fault)
		}
	}
	if c.Parent.OriginalPrepare != original || !c.NotAfter.Equal(now.Add(5*time.Second)) {
		t.Fatal("validation mutated original identity or child deadline")
	}
}

func TestNativeProfileTransitionDedicatedRolesCannotAliasStagedActors(t *testing.T) {
	p, _, _ := nativeProfileContractFixture()
	if ValidateNativeWorkerProfileTransitionBinding(p) != nil {
		t.Fatal("independent roles refused")
	}
	feature := p.NativeWorkerLifecycleBinding.ProfileTransition
	reader, writer := feature.Reader, feature.Writer
	old := []model.CapacityMarketAdapterBinding{
		p.NativeWorkerPoolBinding.Adapter, p.NativeWorkerLifecycleBinding.RegistryWriter.Adapter,
		p.NativeWorkerLifecycleBinding.Members.Reader.Adapter, p.NativeWorkerLifecycleBinding.Members.Writer.Adapter,
		p.NativeWorkerLifecycleBinding.Members.AllocatorFenceReader.Adapter,
		p.NativeWorkerLifecycleBinding.ReadinessProducer.ResourceWriter.Adapter, p.NativeWorkerLifecycleBinding.ReadinessProducer.ResourceReader.Adapter,
	}
	for _, a := range old {
		for _, role := range []string{"reader", "writer"} {
			feature.Reader, feature.Writer = reader, writer
			if role == "reader" {
				feature.Reader.Adapter = a
			} else {
				feature.Writer.Adapter = a
			}
			if ValidateNativeWorkerProfileTransitionBinding(p) == nil {
				t.Fatal("staged actor reused by new role", role)
			}
		}
	}
	for _, principal := range []string{"old-registry", "old-member", "old-probe"} {
		feature.Reader, feature.Writer = reader, writer
		feature.Writer.PrincipalID = principal
		if ValidateNativeWorkerProfileTransitionBinding(p) == nil {
			t.Fatal("old mutation principal reused", principal)
		}
	}
}
