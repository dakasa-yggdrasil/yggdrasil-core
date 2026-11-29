package message

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	amqp "github.com/rabbitmq/amqp091-go"
)

// The distinct protected profiles select the workerless protocol. Its input
// cannot select a permit class or supply any object/VM identity to the SDK.
func NewNativeWorkerWorkloadSDKPorts(db *sql.DB, broker func() *amqp.Connection, writer, reader *capacity.NativeWorkerRPCClient) (repository.NativeWorkerWorkloadSDKPorts, error) {
	var zero repository.NativeWorkerWorkloadSDKPorts
	if db == nil || broker == nil || writer == nil || reader == nil || writer.SharesState(reader) {
		return zero, errCapacityBoundAssessment
	}
	call := func(ctx context.Context, endpoint model.CapacityNativeWorkerMemberEndpoint, binding string, fixed map[string]any, client *capacity.NativeWorkerRPCClient) (model.ExecuteIntegrationResponse, error) {
		var out model.ExecuteIntegrationResponse
		if ctx == nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil || binding != endpoint.BindingName || !client.Matches(endpoint.Adapter, endpoint.BindingName, endpoint.BindingName, endpoint.SourceCommit, endpoint.ScopeSHA256, endpoint.Capability) {
			return out, errCapacityBoundAssessment
		}
		bound, err := WithNativeWorkerRPCClient(ctx, client, endpoint.Adapter)
		if err != nil {
			return out, err
		}
		b := model.CapacityNativeWorkerProbeResourceBinding{Name: endpoint.BindingName, Adapter: endpoint.Adapter, SourceCommit: endpoint.SourceCommit, ScopeSHA256: endpoint.ScopeSHA256}
		conn := broker()
		resolved, err := resolveNativeClosedResourceAdapter(bound, conn, db, b, endpoint.Capability, nativeMemberCatalogOperation)
		if err != nil {
			return out, errCapacityBoundAssessment
		}
		child, cancel := context.WithTimeout(bound, 25*time.Second)
		defer cancel()
		out, err = executeIntegrationThroughResolvedWithPolicy(child, conn, model.ExecuteIntegrationRequest{Operation: endpoint.Capability, Capability: endpoint.Capability, Input: fixed}, resolved.instance, resolved.instanceSpec, resolved.typ, resolved.typeSpec, 25*time.Second, integrationExecutionPolicy{detailFreeErrors: true, exactJSONNumbers: true, safeError: errCapacityBoundAssessment, requireExplicitResponse: true, nativeHTTP: &nativeAdapterHTTPPolicy{limit: 2 << 20, parent: ctx}})
		if err != nil || capacityDispatchFence(ctx) != nil {
			return model.ExecuteIntegrationResponse{}, errCapacityBoundAssessment
		}
		return out, nil
	}
	return repository.NativeWorkerWorkloadSDKPorts{
		Observe: func(ctx context.Context, e model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerWorkloadObserveSelectors) (model.CapacityNativeWorkerWorkloadObservation, error) {
			var out model.CapacityNativeWorkerWorkloadObservation
			if e.Capability != "observe_native_worker_pod_placement" {
				return out, errCapacityBoundAssessment
			}
			wire, err := call(ctx, e, in.BindingName, map[string]any{"binding_name": in.BindingName, "request_id": in.RequestID}, reader)
			if err != nil || wire.Status != "observed" || capacity.DecodeNativeCapacity(wire.Output, &out) != nil || out.Schema != model.CapacityNativeWorkerWorkloadObservationSchema || out.BindingName != e.BindingName || out.RequestID != in.RequestID || out.SourceCommit != e.SourceCommit || out.ScopeSHA256 != e.ScopeSHA256 || out.Adapter != e.Adapter {
				return model.CapacityNativeWorkerWorkloadObservation{}, errCapacityBoundAssessment
			}
			return out, nil
		},
		Mutate: func(ctx context.Context, e model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerWorkloadEvictionSelectors) error {
			if e.Capability != "destroy_native_worker_pod_placement" {
				return errCapacityBoundAssessment
			}
			_, err := call(ctx, e, in.BindingName, map[string]any{"binding_name": in.BindingName, "permit_id": in.PermitID}, writer)
			return err
		},
	}, nil
}
