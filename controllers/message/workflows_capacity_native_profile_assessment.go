package message

import (
	"context"
	"database/sql"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/manifest"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	amqp "github.com/rabbitmq/amqp091-go"
)

// Protected process composition only. Policy supplies immutable producer pins,
// not endpoints, credentials, metric values or a caller-selected capability.
// Unlike ordinary assessment this returns no allocation snapshot: the profile
// Store separately joins its dedicated complete pool and durable child ledger.
func NewNativeWorkerProfileAssessmentFunc(db *sql.DB, conn *amqp.Connection) func(context.Context, model.Manifest) (model.CapacityAssessment, error) {
	return func(ctx context.Context, policy model.Manifest) (model.CapacityAssessment, error) {
		out := model.CapacityAssessment{Evidence: []model.CapacityEvidence{}}
		p, err := manifest.ParseCapacityPolicySpec(policy.Spec)
		if err != nil || capacity.ValidatePolicy(p) != nil || p.NativeWorkerPoolBinding == nil ||
			p.NativeWorkerLifecycleBinding == nil || p.NativeWorkerLifecycleBinding.ProfileTransition == nil ||
			db == nil || ctx == nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil {
			return out, errCapacityBoundAssessment
		}
		read := func(binding model.CapacityObservationAdapterBinding, op string, input map[string]any, dest any) (string, error) {
			if ctx.Err() != nil || capacityDispatchFence(ctx) != nil || op != capacity.ObserveMetricRange && op != capacity.ObserveComputeOffer {
				return "", errCapacityBoundAssessment
			}
			resolved, err := resolveCapacityObservationAdapterWithResolver(ctx, conn, db, binding, []string{op}, resolveIntegrationInstance)
			if err != nil || !capacityBoundCatalogOperation(resolved.typeSpec, op) {
				return "", errCapacityBoundAssessment
			}
			if version, known := capacityMarketAdapterVersion(p, binding); known && resolved.instance.Version != version {
				return "", errCapacityBoundAssessment
			}
			for _, action := range resolved.typeSpec.ActionCatalog {
				if action.Name == op && !action.Idempotent {
					return "", errCapacityBoundAssessment
				}
			}
			child, cancel := context.WithTimeout(ctx, 35*time.Second)
			defer cancel()
			result, err := executeIntegrationThroughResolvedWithPolicy(child, conn, model.ExecuteIntegrationRequest{Operation: op, Capability: op, Input: input}, resolved.instance, resolved.instanceSpec, resolved.typ, resolved.typeSpec, 35*time.Second, integrationExecutionPolicy{
				detailFreeErrors: true, exactJSONNumbers: true, safeError: errCapacityBoundAssessment, requireExplicitResponse: true,
				nativeHTTP: &nativeAdapterHTTPPolicy{limit: 2 << 20, parent: ctx},
			})
			if err != nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil || capacity.DecodeNativeCapacity(result.Output, dest) != nil {
				return "", errCapacityBoundAssessment
			}
			return result.Status, nil
		}
		for _, binding := range p.NativeWorkerPoolBinding.Signals {
			var metric model.CapacityMetricRangeObservation
			status, err := read(binding.Adapter, capacity.ObserveMetricRange, map[string]any{"binding": binding.BindingName}, &metric)
			if err != nil || status != "succeeded" {
				return out, errCapacityBoundAssessment
			}
			evidence, err := capacity.BoundMetricEvidence(p, binding, metric, time.Now().UTC())
			if err != nil {
				return out, err
			}
			out.Evidence = append(out.Evidence, evidence)
		}
		out.Market, err = observeCapacityComputeOffers(p, read, time.Now().UTC())
		if err != nil || ctx.Err() != nil || capacityDispatchFence(ctx) != nil {
			return model.CapacityAssessment{}, errCapacityBoundAssessment
		}
		return out, nil
	}
}
