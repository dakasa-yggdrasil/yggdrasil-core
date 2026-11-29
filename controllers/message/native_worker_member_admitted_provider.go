package message

import (
	"context"
	"database/sql"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	amqp "github.com/rabbitmq/amqp091-go"
)

// This is a separate Source-owned preparation path, not an AbortPermit cast.
// It resolves the exact active catalog/credentials without sending, then lends
// one synchronous sole RPC closure to the durable admitted-plan barrier.
func NewNativeWorkerMemberAdmittedProviderPort(db *sql.DB, broker func() *amqp.Connection, clients map[string]*capacity.NativeWorkerRPCClient) repository.NativeWorkerMemberPrepareAdmittedProviderFunc {
	owned := make(map[string]*capacity.NativeWorkerRPCClient, len(clients))
	for profile, client := range clients {
		owned[profile] = client
	}
	return func(ctx context.Context, a model.CapacityNativeWorkerAttempt, c model.CapacityNativeWorkerAdmittedRetirementContext) (func() error, error) {
		b := a.Execution
		if db == nil || broker == nil || ctx == nil || ctx.Err() != nil || c.Schema != model.CapacityNativeWorkerAdmittedRetirementContextSchema || c.PermitOrigin != model.CapacityNativeWorkerAdmittedRetirementOrigin || c.AttemptID != a.ID.String() || c.Actor.Adapter != b.Adapter || c.Actor.BindingName != b.BindingName || c.Actor.SourceCommit != b.SDKSourceCommit || c.Actor.ScopeSHA256 != b.ScopeSHA256 || c.Actor.Capability != "destroy_native_worker" || c.Actor.Capability != b.DestroyCapability {
			return nil, errCapacityBoundAssessment
		}
		if capacityDispatchInvocationFrom(ctx) == nil || capacityDispatchOriginalRun(ctx).String() != c.Parent.DispatchRunID || capacityDispatchFence(ctx) != nil {
			return nil, errCapacityBoundAssessment
		}
		conn := broker()
		if conn == nil || conn.IsClosed() {
			return nil, errCapacityBoundAssessment
		}
		deadline, capped := ctx.Deadline()
		if !capped || c.NotAfter.IsZero() || deadline.After(c.NotAfter) {
			return nil, errCapacityBoundAssessment
		}
		prepare, e := prepareNativeWorkerExecutionRPC(ctx, conn, db, owned[a.Profile], b.Adapter, a.Profile, b.BindingName, b.SDKSourceCommit, b.ScopeSHA256, b.DestroyCapability, map[string]any{"binding_name": b.BindingName, "permit_id": c.PermitID, "permit_origin": model.CapacityNativeWorkerAdmittedRetirementOrigin})
		if e != nil {
			return nil, e
		}
		return func() error {
			if ctx.Err() != nil {
				return errCapacityBoundAssessment
			}
			return prepare()
		}, nil
	}
}
