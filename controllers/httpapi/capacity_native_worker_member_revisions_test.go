package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
)

// Transport-only response fixture. These catalogs are deliberately NOT
// signature/semantic evidence; the SDK/factory verifiers have separate tests.
type memberRevisionWireFixture struct {
	*memberListenerBackendFixture
	pin           string
	padding       int
	foreignSource bool
	historical    bool
}

func (b *memberRevisionWireFixture) Read(ctx context.Context, in model.CapacityNativeWorkerMemberSelectors) (model.CapacityNativeWorkerMemberRead, error) {
	out, e := b.memberListenerBackendFixture.Read(ctx, in)
	out.Schema = model.CapacityNativeWorkerMemberRevisionReadSchema
	out.ApprovalBindingSHA256 = b.pin
	out.WorkloadApprovals = make([]model.CapacityNativeWorkerSignedRevisionCatalog, 64)
	for i := range out.WorkloadApprovals {
		out.WorkloadApprovals[i].Catalog.Revisions = []model.CapacityNativeWorkerRevisionApproval{{Identity: model.CapacityNativeWorkerRevisionIdentity{PodContract: model.CapacityNativeWorkerMemberPodContract{Environment: []corev1.EnvVar{{Name: "PUBLIC_TRANSPORT_FIXTURE", Value: strings.Repeat("x", b.padding)}}}}}}
	}
	if b.historical {
		out.State, out.Redeemable = "unknown", false
		out.Context.NotAfter = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		out.Context.Pod = &model.CapacityNativeWorkerMemberPod{Namespace: "ci", Name: "nw-wire-history", UID: "ci-transport-only"}
		out.Context.WorkloadRevision = &model.CapacityNativeWorkerRevisionSeal{Schema: model.CapacityNativeWorkerRevisionSealSchema, CatalogID: "ci-transport-only", SnapshotSHA256: strings.Repeat("a", 64), Sequence: 1, RevisionSHA256: strings.Repeat("b", 64)}
		out.WorkloadApprovals = nil
		out.OriginalWorkloadApproval = &model.CapacityNativeWorkerSignedRevisionCatalog{}
	}
	if b.foreignSource {
		out.Context.CoreSourceCommit = strings.Repeat("f", 40)
	}
	return out, e
}

func TestNativeMemberListenerRevisionReadModeDigestAndResponseBoundaryRealTLS(t *testing.T) {
	f := nativeProbeListenerTLS(t)
	f.config.BindingName = "source-owned-member"
	config := NativeWorkerMemberListenerConfig{Role: "kube_member_reader", Transport: f.config, ApprovedRevisionBindingSHA256: strings.Repeat("7", 64)}
	base := &memberListenerBackendFixture{config: config, calls: map[string]int{}}
	backend := &memberRevisionWireFixture{memberListenerBackendFixture: base, pin: config.ApprovedRevisionBindingSHA256, padding: 32 << 10}
	listener, e := newNativeWorkerMemberListener(config, backend, nativeProbeListenerTestSource)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := listener.Close(); e != nil {
			t.Error(e)
		}
	})
	if e = listener.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	client := nativeProbeListenerClient(t, f, &f.client)
	request := func() *http.Request { return memberListenerRequest(t, listener.Address(), base, "read", nil) }
	status, raw := memberListenerResponse(t, client, request())
	if status != 200 || len(raw) <= model.CapacityNativeWorkerMemberMaxReceiveBytes || len(raw) > model.CapacityNativeWorkerMemberRevisionReadMaxBytes {
		t.Fatal("64-contract transport response boundary", status, len(raw))
	}
	backend.historical = true
	status, raw = memberListenerResponse(t, client, request())
	var historical model.CapacityNativeWorkerMemberRead
	if status != 200 || json.Unmarshal(raw, &historical) != nil || historical.Schema != model.CapacityNativeWorkerMemberRevisionReadSchema || historical.Redeemable || historical.OriginalWorkloadApproval == nil || len(historical.WorkloadApprovals) != 0 || !historical.Context.NotAfter.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("pinned read-v2 historical transport lost its original or renewed rights", status)
	}
	backend.historical = false
	backend.pin = strings.Repeat("8", 64)
	if status, _ := memberListenerResponse(t, client, request()); status != 503 {
		t.Fatal("foreign returned binding digest accepted", status)
	}
	backend.pin = config.ApprovedRevisionBindingSHA256
	backend.foreignSource = true
	if status, _ := memberListenerResponse(t, client, request()); status != 503 {
		t.Fatal("foreign context Source accepted", status)
	}
	backend.foreignSource = false
	before := base.count()
	r := request()
	r.Header.Set(nativeWorkerPhaseAdapterSourceHeader, strings.Repeat("f", 40))
	if status, _ := memberListenerResponse(t, client, r); status != 403 || base.count() != before {
		t.Fatal("wrong Source reached backend", status)
	}
	backend.padding = 48 << 10
	if status, _ := memberListenerResponse(t, client, request()); status != 503 {
		t.Fatal("oversized private response accepted", status)
	}
	// Config roles are Source-owned; a caller cannot select the larger shape.
	foreign := config
	foreign.Role = "kube_allocator_fence_reader"
	if l, e := newNativeWorkerMemberListener(foreign, backend, nativeProbeListenerTestSource); e == nil {
		_ = l.Close()
		t.Fatal("fence principal obtained member read-v2 mode")
	}
}
