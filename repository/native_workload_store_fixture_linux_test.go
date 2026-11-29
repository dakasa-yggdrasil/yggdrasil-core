package repository

import (
	"bytes"
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

type nativeWorkloadStorePG struct {
	p                   nativeWorkloadPGPolicy
	f                   *nativeWorkloadAuthorityTestFixture
	store               *CapacityNativeWorkerWorkloadEvictionStore
	dispatches, effects atomic.Int32
	mutate              func(context.Context, model.CapacityNativeWorkerMemberEndpoint, model.CapacityNativeWorkerWorkloadEvictionSelectors) error
}

// Actual production Store, protected authority factory, SQL, signed14 and
// loopback mTLS custody. The SDK/provider/Kubernetes effects are controlled
// fixture ports, not live infrastructure or an end-to-end qualification.
func nativeWorkloadStorePGFixture(t *testing.T) *nativeWorkloadStorePG {
	t.Helper()
	p := nativeWorkloadPGPolicyFixture(t)
	f := newNativeWorkloadAuthorityFixture(t, p.db, p.policy, p.reader, p.scope)
	b := &nativeWorkloadStorePG{p: p, f: f}
	ports := NativeWorkerWorkloadSDKPorts{
		Observe: func(ctx context.Context, e model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerWorkloadObserveSelectors) (model.CapacityNativeWorkerWorkloadObservation, error) {
			caller, err := b.store.CallbackCaller(NativeMemberReaderRole)
			if err != nil || e != caller.Endpoint {
				return model.CapacityNativeWorkerWorkloadObservation{}, errNativeMember
			}
			read, err := b.store.ReadRequest(ctx, in, caller)
			if err != nil || read.Redeemable || read.MutationPermitted || read.Context.RequestID != in.RequestID {
				return model.CapacityNativeWorkerWorkloadObservation{}, errNativeMember
			}
			return f.observe(read.Context)
		},
		Mutate: func(ctx context.Context, e model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerWorkloadEvictionSelectors) error {
			b.dispatches.Add(1)
			if b.mutate == nil {
				return nil
			}
			return b.mutate(ctx, e, in)
		},
	}
	var err error
	b.store, err = NewCapacityNativeWorkerWorkloadEvictionStore(NativeWorkerWorkloadEvictionConfig{DB: p.db, Policy: p.policy, Reader: p.reader, Writer: p.writer, Authority: f.authority, Ports: ports, Key: bytes.Repeat([]byte{31}, 32), ScopeSHA: p.scope, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.store.Close() }) // owned disposable CI database only
	return b
}

func (b *nativeWorkloadStorePG) issue(t *testing.T) model.CapacityNativeWorkerWorkloadEvictionContext {
	t.Helper()
	c, err := b.store.Begin(t.Context(), b.f.contract.ID)
	if err != nil {
		t.Fatal("workload issue stage: begin", err)
	}
	cut, err := b.store.Observe(t.Context(), c)
	if err != nil {
		t.Fatal("workload issue stage: observe", err)
	}
	defer cut.Close()
	q, err := b.f.authority.cutSnapshot(cut)
	if err != nil || len(q.Candidates) != 1 {
		t.Fatal("actual signed candidate prerequisite", err)
	}
	out, err := b.store.Issue(t.Context(), c, cut, q.Candidates[0])
	if err != nil {
		t.Fatal("workload issue stage: issue", err)
	}
	return out
}
func (b *nativeWorkloadStorePG) fresh(t *testing.T) (model.CapacityNativeWorkerWorkloadObserveContext, *VerifiedWorkloadCut) {
	t.Helper()
	c, err := b.store.Begin(t.Context(), b.f.contract.ID)
	if err != nil {
		t.Fatal(err)
	}
	cut, err := b.store.Observe(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err = b.store.RetainCut(t.Context(), c, cut); err != nil {
		cut.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cut.Close() })
	return c, cut
}
func (b *nativeWorkloadStorePG) writer() NativeWorkerWorkloadEvictionCaller {
	return NativeWorkerWorkloadEvictionCaller{Role: NativeMemberWriterRole, Endpoint: b.p.writer}
}
func (b *nativeWorkloadStorePG) selectors(id string) model.CapacityNativeWorkerWorkloadEvictionSelectors {
	return model.CapacityNativeWorkerWorkloadEvictionSelectors{BindingName: b.p.writer.BindingName, PermitID: id}
}

func (b *nativeWorkloadStorePG) grant(ctx context.Context, in model.CapacityNativeWorkerWorkloadEvictionSelectors) (model.CapacityNativeWorkerWorkloadEvictionReceive, error) {
	var zero model.CapacityNativeWorkerWorkloadEvictionReceive
	read, err := b.store.Read(ctx, in, b.writer())
	if err != nil || read.Redeemable || read.MutationPermitted {
		return zero, errNativeMember
	}
	permit, err := b.store.Redeem(ctx, in, b.writer())
	if err != nil {
		return zero, err
	}
	defer permit.Close()
	var wire struct {
		Schema            string                                            `json:"schema"`
		Context           model.CapacityNativeWorkerWorkloadEvictionContext `json:"context"`
		State             string                                            `json:"state"`
		MutationPermitted bool                                              `json:"mutation_permitted"`
		SettlementToken   string                                            `json:"settlement_token"`
	}
	var buf bytes.Buffer
	if err = permit.WritePrivateJSON(&buf); err != nil {
		return zero, err
	}
	defer clear(buf.Bytes())
	if json.Unmarshal(buf.Bytes(), &wire) != nil || !wire.MutationPermitted || wire.SettlementToken == "" {
		return zero, errNativeMember
	}
	b.effects.Add(1)
	return model.CapacityNativeWorkerWorkloadEvictionReceive{Schema: model.CapacityNativeWorkerWorkloadEvictionReceiveSchema, BindingName: in.BindingName, PermitID: in.PermitID, SettlementToken: wire.SettlementToken, HTTPStatus: 201, RequestID: "ci-kubernetes-audit-id", OriginalReturn: []byte(`{"kind":"Status","status":"Success","code":201}`), CaptureComplete: true, TransportCompleted: true, CompletedAt: time.Now().UTC()}, nil
}
