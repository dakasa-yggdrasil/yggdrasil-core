package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// Transport fixtures, not signed cuts, database rights or Kubernetes effects.
type workloadListenerFixture struct {
	config        NativeWorkerMemberListenerConfig
	calls         atomic.Int64
	redeemFailure atomic.Bool
	lastPermit    atomic.Pointer[model.CapacityNativeWorkerWorkloadEvictionPermit]
}

func (b *workloadListenerFixture) observer() model.CapacityNativeWorkerMemberEndpoint {
	t := b.config.Transport
	return model.CapacityNativeWorkerMemberEndpoint{BindingName: b.config.Workload.BindingName, SourceCommit: t.SDKSourceCommit, ScopeSHA256: t.SDKScopeSHA256, Capability: "observe_native_worker_pod_placement", Adapter: model.CapacityMarketAdapterBinding{ManifestID: memberListenerTestPermitID, Version: 1, Checksum: strings.Repeat("1", 64), IntegrationTypeID: memberListenerTestReadID, TypeChecksum: strings.Repeat("2", 64)}}
}
func (b *workloadListenerFixture) observe(id string) model.CapacityNativeWorkerWorkloadObserveContext {
	return model.CapacityNativeWorkerWorkloadObserveContext{Schema: model.CapacityNativeWorkerWorkloadObserveContextSchema, RequestID: id, CoreSourceCommit: b.config.Transport.CoreSourceCommit, Observer: b.observer(), PolicyID: memberListenerTestPermitID, PolicyChecksum: strings.Repeat("3", 64), RealmNamespace: "ci", RealmUID: memberListenerTestReadID, PoolUID: memberListenerTestPermitID, Owner: "ci-owner", Epoch: 1, ContractID: "ci-console", Namespace: "ci", DeploymentName: "nw-console", DeploymentUID: memberListenerTestPermitID, ApprovalBindingSHA256: b.config.ApprovedRevisionBindingSHA256, NotAfter: time.Now().UTC().Add(20 * time.Second)}
}
func (b *workloadListenerFixture) eviction(id string) model.CapacityNativeWorkerWorkloadEvictionContext {
	r := b.observe(memberListenerTestReadID)
	actor := b.observer()
	actor.Capability = "destroy_native_worker_pod_placement"
	return model.CapacityNativeWorkerWorkloadEvictionContext{Schema: model.CapacityNativeWorkerWorkloadEvictionContextSchema, PermitOrigin: model.CapacityNativeWorkerWorkloadZeroIdleOrigin, PermitID: id, RequestID: r.RequestID, CoreSourceCommit: r.CoreSourceCommit, Actor: actor, Observer: r.Observer, PolicyID: r.PolicyID, PolicyChecksum: r.PolicyChecksum, RealmNamespace: r.RealmNamespace, RealmUID: r.RealmUID, PoolUID: r.PoolUID, Owner: r.Owner, Epoch: r.Epoch, ControllerGeneration: 1, ControllerFencingToken: 1, Pod: model.CapacityNativeWorkerMemberPod{Namespace: "ci", Name: "nw-console-fixture", UID: memberListenerTestPermitID, ResourceVersion: "12"}, WorkloadRevision: model.CapacityNativeWorkerRevisionSeal{Schema: model.CapacityNativeWorkerRevisionSealSchema, CatalogID: "ci-revisions", SnapshotSHA256: strings.Repeat("4", 64), Sequence: 1, RevisionSHA256: strings.Repeat("5", 64)}, WorkloadDownProof: model.CapacityNativeWorkerWorkloadDownProof{Schema: model.CapacityNativeWorkerWorkloadDownProofSchema, Namespace: "ci", ContractID: "ci-console", DeploymentName: "nw-console", DeploymentUID: r.DeploymentUID, ResourceVersion: "13", Generation: 1, ObservedGeneration: 1, DesiredReplicas: 0, ActiveRevisionSHA256: strings.Repeat("5", 64), RosterSHA256: strings.Repeat("6", 64), ObservedAt: time.Now().UTC()}, NotAfter: r.NotAfter}
}
func (b *workloadListenerFixture) ReadRequest(_ context.Context, in model.CapacityNativeWorkerWorkloadObserveSelectors) (model.CapacityNativeWorkerWorkloadObserveRead, error) {
	b.calls.Add(1)
	return model.CapacityNativeWorkerWorkloadObserveRead{Schema: model.CapacityNativeWorkerWorkloadObserveReadSchema, BindingName: in.BindingName, Context: b.observe(in.RequestID), State: "preparing", AuthorityProtocol: model.CapacityNativeWorkerVerifiedWorkloadProtocol}, nil
}
func (b *workloadListenerFixture) Read(_ context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionRead, error) {
	b.calls.Add(1)
	return model.CapacityNativeWorkerWorkloadEvictionRead{Schema: model.CapacityNativeWorkerWorkloadEvictionReadSchema, BindingName: in.BindingName, Context: b.eviction(in.PermitID), State: "unknown", ApprovalBindingSHA256: b.config.ApprovedRevisionBindingSHA256}, nil
}
func (b *workloadListenerFixture) Redeem(_ context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionPermit, error) {
	b.calls.Add(1)
	permit, err := model.NewCapacityNativeWorkerWorkloadEvictionPermit(b.eviction(in.PermitID), base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		return permit, err
	}
	b.lastPermit.Store(&permit)
	if b.redeemFailure.Load() {
		return permit, errors.New("CI-only workload backend refused redemption")
	}
	return permit, nil
}
func (b *workloadListenerFixture) Receive(_ context.Context, _ model.CapacityNativeWorkerWorkloadEvictionReceive) error {
	b.calls.Add(1)
	return nil
}

func TestNativeWorkloadListenerSharesActualTLSButKeepsSelectorAndRoleIsolation(t *testing.T) {
	for _, role := range []string{"kube_member_reader", "kube_member_writer"} {
		t.Run(role, func(t *testing.T) {
			f := nativeProbeListenerTLS(t)
			f.config.BindingName = "source-owned-member"
			config := NativeWorkerMemberListenerConfig{Role: role, Transport: f.config, ApprovedRevisionBindingSHA256: strings.Repeat("7", 64)}
			base := &memberListenerBackendFixture{config: config, calls: map[string]int{}}
			work := &workloadListenerFixture{}
			config.Workload = &NativeWorkerWorkloadListenerBinding{BindingName: "source-owned-workload", Backend: work}
			work.config = config
			listener, err := newNativeWorkerMemberListener(config, base, nativeProbeListenerTestSource)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err = listener.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			client := nativeProbeListenerClient(t, f, &f.client)
			request := func(action string, query url.Values, body []byte) *http.Request {
				r := memberListenerRequest(t, listener.Address(), base, "read", nil)
				r.URL.Path = model.CapacityNativeWorkerWorkloadEvictionCallbackBase + action
				r.URL.RawQuery = query.Encode()
				if body != nil {
					r.Method = http.MethodPost
					r.Body = io.NopCloser(bytes.NewReader(body))
					r.ContentLength = int64(len(body))
				}
				return r
			}
			q := url.Values{"binding_name": {"source-owned-workload"}, "permit_id": {memberListenerTestPermitID}}
			status, raw := memberListenerResponse(t, client, request("read", q, nil))
			var read model.CapacityNativeWorkerWorkloadEvictionRead
			if status != 200 || json.Unmarshal(raw, &read) != nil || read.Schema != model.CapacityNativeWorkerWorkloadEvictionReadSchema || read.BindingName != "source-owned-workload" || read.Context.PermitID != memberListenerTestPermitID || read.MutationPermitted || read.Redeemable {
				t.Fatal("historical read exposed a grant", status)
			}
			before := work.calls.Load()
			old := url.Values{"binding_name": {"source-owned-member"}, "permit_id": {memberListenerTestPermitID}}
			if status, _ = memberListenerResponse(t, client, request("read", old, nil)); status != 400 || work.calls.Load() != before {
				t.Fatal("old selector selected workerless rights", status)
			}
			unauth := request("read", q, nil)
			unauth.Header.Del("Authorization")
			if status, _ = memberListenerResponse(t, client, unauth); status != 403 || work.calls.Load() != before {
				t.Fatal("unauthenticated workload backend call", status)
			}
			observe := url.Values{"binding_name": {"source-owned-workload"}, "request_id": {memberListenerTestReadID}}
			status, raw = memberListenerResponse(t, client, request("read", observe, nil))
			if role == "kube_member_reader" {
				var out model.CapacityNativeWorkerWorkloadObserveRead
				if status != 200 || json.Unmarshal(raw, &out) != nil || out.Schema != model.CapacityNativeWorkerWorkloadObserveReadSchema || out.BindingName != "source-owned-workload" || out.Redeemable || out.MutationPermitted || out.Context.RequestID != memberListenerTestReadID {
					t.Fatal("reader request identity/flags", status)
				}
			} else if status != 400 {
				t.Fatal("writer acquired observe request route", status)
			}
			selector := []byte(`{"binding_name":"source-owned-workload","permit_id":"` + memberListenerTestPermitID + `"}`)
			before = work.calls.Load()
			status, raw = memberListenerResponse(t, client, request("redeem", nil, selector))
			if role == "kube_member_reader" {
				if status != 404 || work.calls.Load() != before {
					t.Fatal("reader redeemed", status)
				}
			} else if status != 200 || !bytes.Contains(raw, []byte(`"settlement_token"`)) {
				t.Fatal("original writer carrier unavailable", status)
			}
			if role == "kube_member_writer" {
				work.redeemFailure.Store(true)
				before = work.calls.Load()
				status, raw = memberListenerResponse(t, client, request("redeem", nil, selector))
				lastPermit := work.lastPermit.Load()
				if lastPermit == nil {
					t.Fatal("failed redemption did not exercise its private grant")
				}
				_, grantErr := lastPermit.PublicContext()
				if status != http.StatusServiceUnavailable || work.calls.Load() != before+1 || grantErr == nil || bytes.Contains(raw, []byte(`"settlement_token"`)) {
					t.Fatal("failed redemption retained or exposed a private grant", status)
				}
				work.redeemFailure.Store(false)
			}
			before = work.calls.Load()
			mixed := []byte(`{"binding_name":"source-owned-workload","permit_id":"` + memberListenerTestPermitID + `","request_id":"` + memberListenerTestReadID + `"}`)
			status, _ = memberListenerResponse(t, client, request("redeem", nil, mixed))
			if role == "kube_member_writer" && (status != 400 || work.calls.Load() != before) {
				t.Fatal("mixed protocol selectors reached backend", status)
			}
			if base.count() != 0 {
				t.Fatal("workload route fell through to VM Member backend")
			}
		})
	}
}
