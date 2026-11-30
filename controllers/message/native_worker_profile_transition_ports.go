package message

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"
)

func nativeProfileTransitionCatalogOperation(spec model.IntegrationTypeManifestSpec, capability string) bool {
	if spec.Provider != "kubernetes" || spec.Adapter.Transport != "http_json" || !slices.Contains(spec.Capabilities, "execute") ||
		capability != "observe_native_worker_pool" && capability != "ensure_native_worker_pool" {
		return false
	}
	readonly := capability == "observe_native_worker_pool"
	actions, resources := 0, 0
	for _, action := range spec.ActionCatalog {
		if action.Name == capability {
			actions++
			if action.Idempotent != readonly || action.Category != "" && action.Category != "capability" ||
				len(action.ResourceTypes) != 1 || action.ResourceTypes[0] != "native_worker_pool" {
				return false
			}
		}
	}
	if slices.Contains(spec.Execution.IdempotentActions, capability) != readonly {
		return false
	}
	for _, resource := range spec.ResourceTypes {
		if resource.Name == "native_worker_pool" && slices.Contains(resource.DefaultActions, capability) {
			resources++
		}
	}
	return actions == 1 && resources == 1
}

// Only protected process composition supplies these three borrowed clients.
// The two dedicated roles cannot alias the staged ordinary pool reader. No
// workflow, JSON request or SDK output installs a client or chooses an endpoint.
func NewNativeWorkerProfileTransitionSDKPorts(db *sql.DB, broker func() *amqp.Connection, policy model.Manifest, reader, writer, ordinary *capacity.NativeWorkerRPCClient, ordinaryScope string) (repository.NativeWorkerProfileTransitionSDKPorts, error) {
	var zero repository.NativeWorkerProfileTransitionSDKPorts
	if db == nil || broker == nil || reader == nil || writer == nil || ordinary == nil ||
		reader.SharesState(writer) || reader.SharesState(ordinary) || writer.SharesState(ordinary) {
		return zero, errCapacityBoundAssessment
	}
	// Own Spec and metadata before closing over the caller's Manifest value.
	raw, err := json.Marshal(policy)
	var own model.Manifest
	if err != nil || json.Unmarshal(raw, &own) != nil {
		return zero, errCapacityBoundAssessment
	}
	p, err := manifest.ParseCapacityPolicySpec(own.Spec)
	if err != nil || capacity.ValidatePolicy(p) != nil || capacity.ValidateNativeWorkerProfileTransitionBinding(p) != nil ||
		own.ID == uuid.Nil || own.Kind != "capacity_policy" || own.Version < 1 || !capacity.ValidDigest(own.Checksum) ||
		own.Metadata.Namespace == "" || own.Metadata.Name == "" || !own.Metadata.Active || p.NativeWorkerPoolBinding == nil ||
		p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil ||
		p.NativeWorkerLifecycleBinding.SourceCommit != capacity.CurrentGuestCoreSource() {
		return zero, errCapacityBoundAssessment
	}
	b := p.NativeWorkerLifecycleBinding.ProfileTransition
	readEndpoint := model.CapacityNativeWorkerMemberEndpoint{Adapter: b.Reader.Adapter, BindingName: b.Reader.BindingName,
		SourceCommit: b.Reader.SourceCommit, ScopeSHA256: b.Reader.ScopeSHA256, Capability: "observe_native_worker_pool"}
	writeEndpoint := model.CapacityNativeWorkerMemberEndpoint{Adapter: b.Writer.Adapter, BindingName: b.Writer.BindingName,
		SourceCommit: b.Writer.SourceCommit, ScopeSHA256: b.Writer.ScopeSHA256, Capability: "ensure_native_worker_pool"}
	pool := p.NativeWorkerPoolBinding
	if !reader.Matches(readEndpoint.Adapter, readEndpoint.BindingName, readEndpoint.BindingName, readEndpoint.SourceCommit, readEndpoint.ScopeSHA256, readEndpoint.Capability) ||
		!writer.Matches(writeEndpoint.Adapter, writeEndpoint.BindingName, writeEndpoint.BindingName, writeEndpoint.SourceCommit, writeEndpoint.ScopeSHA256, writeEndpoint.Capability) ||
		!ordinary.Matches(pool.Adapter, pool.Name, pool.Name, pool.SourceCommit, ordinaryScope, "observe_native_worker_pool") {
		return zero, errCapacityBoundAssessment
	}
	call := func(ctx context.Context, endpoint model.CapacityNativeWorkerMemberEndpoint, fixed map[string]any, client *capacity.NativeWorkerRPCClient) (model.ExecuteIntegrationResponse, error) {
		var out model.ExecuteIntegrationResponse
		if ctx == nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil ||
			!client.Matches(endpoint.Adapter, endpoint.BindingName, endpoint.BindingName, endpoint.SourceCommit, endpoint.ScopeSHA256, endpoint.Capability) {
			return out, errCapacityBoundAssessment
		}
		bound, err := WithNativeWorkerRPCClient(ctx, client, endpoint.Adapter)
		if err != nil {
			return out, errCapacityBoundAssessment
		}
		binding := model.CapacityNativeWorkerProbeResourceBinding{Name: endpoint.BindingName, Adapter: endpoint.Adapter, SourceCommit: endpoint.SourceCommit, ScopeSHA256: endpoint.ScopeSHA256}
		conn := broker()
		resolved, err := resolveNativeClosedResourceAdapter(bound, conn, db, binding, endpoint.Capability, nativeProfileTransitionCatalogOperation)
		if err != nil {
			return out, errCapacityBoundAssessment
		}
		child, cancel := context.WithTimeout(bound, 25*time.Second)
		defer cancel()
		out, err = executeIntegrationThroughResolvedWithPolicy(child, conn, model.ExecuteIntegrationRequest{Operation: endpoint.Capability, Capability: endpoint.Capability, Input: fixed}, resolved.instance, resolved.instanceSpec, resolved.typ, resolved.typeSpec, 25*time.Second, integrationExecutionPolicy{
			detailFreeErrors: true, exactJSONNumbers: true, safeError: errCapacityBoundAssessment, requireExplicitResponse: true,
			nativeHTTP: &nativeAdapterHTTPPolicy{limit: 2 << 20, parent: ctx},
		})
		if err != nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil {
			return model.ExecuteIntegrationResponse{}, errCapacityBoundAssessment
		}
		return out, nil
	}
	return repository.NativeWorkerProfileTransitionSDKPorts{
		Observe: func(ctx context.Context, endpoint model.CapacityNativeWorkerMemberEndpoint) (model.CapacityNativeWorkerPoolObservation, error) {
			var out model.CapacityNativeWorkerPoolObservation
			if endpoint != readEndpoint {
				return out, errCapacityBoundAssessment
			}
			response, err := call(ctx, readEndpoint, map[string]any{"binding_name": readEndpoint.BindingName}, reader)
			if err != nil || response.Status != "observed" || capacity.DecodeNativeCapacity(response.Output, &out) != nil {
				return model.CapacityNativeWorkerPoolObservation{}, errCapacityBoundAssessment
			}
			if _, err = capacity.NativeWorkerProfileTransitionPoolView(p, &out, time.Now().UTC()); err != nil {
				return model.CapacityNativeWorkerPoolObservation{}, errCapacityBoundAssessment
			}
			return out, nil
		},
		ObserveOrdinary: func(ctx context.Context) (model.CapacityNativeWorkerPoolObservation, error) {
			if ctx == nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil {
				return model.CapacityNativeWorkerPoolObservation{}, errCapacityBoundAssessment
			}
			out, err := nativeWorkerPoolExecutionRead(ctx, broker(), db, p, ordinary, ordinaryScope)
			if err != nil || out == nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil {
				return model.CapacityNativeWorkerPoolObservation{}, errCapacityBoundAssessment
			}
			return *out, nil
		},
		Mutate: func(ctx context.Context, endpoint model.CapacityNativeWorkerMemberEndpoint, in model.CapacityNativeWorkerProfileTransitionSelectors) error {
			permit, err := uuid.Parse(in.PermitID)
			if endpoint != writeEndpoint || in.BindingName != writeEndpoint.BindingName ||
				in.PermitOrigin != model.CapacityNativeWorkerProfileTransitionOrigin || err != nil || permit == uuid.Nil || permit.String() != in.PermitID {
				return errCapacityBoundAssessment
			}
			// The exact three-field opt-in is distinct from the legacy request. A
			// safe reply/ACK never settles CAS; Store reconciliation reads it anew.
			_, err = call(ctx, writeEndpoint, map[string]any{"binding_name": writeEndpoint.BindingName, "permit_id": in.PermitID, "permit_origin": model.CapacityNativeWorkerProfileTransitionOrigin}, writer)
			return err
		},
		Assess: func(ctx context.Context, actual model.Manifest) (model.CapacityAssessment, error) {
			if ctx == nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil || actual.ID != own.ID || actual.Kind != own.Kind ||
				actual.Version != own.Version || actual.Checksum != own.Checksum || actual.Metadata.Namespace != own.Metadata.Namespace ||
				actual.Metadata.Name != own.Metadata.Name || !actual.Metadata.Active || !bytes.Equal(actual.Spec, own.Spec) {
				return model.CapacityAssessment{}, errCapacityBoundAssessment
			}
			// During overlap this existing helper reads signals and offers ONLY.
			// It cannot manufacture an ordinary single-profile allocation snapshot.
			out, err := NewNativeWorkerProfileAssessmentFunc(db, broker())(ctx, own)
			if err != nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil {
				return model.CapacityAssessment{}, errCapacityBoundAssessment
			}
			return out, nil
		},
	}, nil
}
