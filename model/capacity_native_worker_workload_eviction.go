package model

import "time"

// Standalone workload cleanup. It has no Attempt, Creator, Node, Physical,
// admission or provider fields, and cannot be converted into a Member fence.
const (
	CapacityNativeWorkerWorkloadZeroIdleOrigin        = "workload_zero_idle_v1"
	CapacityNativeWorkerWorkloadEvictionCallbackBase  = "/internal/capacity/native-workers/workload-eviction-permits/"
	CapacityNativeWorkerVerifiedWorkloadProtocol      = "native_worker_verified_workload_v1"
	CapacityNativeWorkerWorkloadObserveContextSchema  = "native_worker_workload_observe_context_v1"
	CapacityNativeWorkerWorkloadEvictionContextSchema = "native_worker_workload_eviction_context_v1"
	CapacityNativeWorkerWorkloadObserveReadSchema     = "native_worker_workload_observe_read_v1"
	CapacityNativeWorkerWorkloadObservationSchema     = "native_worker_workload_observation_v1"
	CapacityNativeWorkerWorkloadEvictionReadSchema    = "native_worker_workload_eviction_read_v1"
	CapacityNativeWorkerWorkloadEvictionPermitSchema  = "native_worker_workload_eviction_permit_v1"
	CapacityNativeWorkerWorkloadEvictionReceiveSchema = "native_worker_workload_eviction_receive_v1"
)

// The existing four-field projection ABI is preserved exactly. Only the
// disjoint workload schema may treat enforcement/legacy as out of scope.
type CapacityNativeWorkerWorkloadProjection struct {
	Objects           []CapacityNativeWorkerFenceObject      `json:"objects"`
	Enforcement       []CapacityNativeWorkerFenceEnforcement `json:"enforcement"`
	LegacyControllers []CapacityNativeWorkerLegacyController `json:"legacy_controllers"`
	ObservedAt        time.Time                              `json:"observed_at"`
}

type CapacityNativeWorkerWorkloadObserveSelectors struct {
	BindingName string `json:"binding_name"`
	RequestID   string `json:"request_id"`
}

type CapacityNativeWorkerWorkloadEvictionSelectors struct {
	BindingName string `json:"binding_name"`
	PermitID    string `json:"permit_id"`
}

// native_worker_workload_observe_context_v1 fixes the exact field order of the approved workload-only ABI.
type CapacityNativeWorkerWorkloadObserveContext struct {
	Schema                string                             `json:"schema"`
	RequestID             string                             `json:"request_id"`
	CoreSourceCommit      string                             `json:"core_source_commit"`
	Observer              CapacityNativeWorkerMemberEndpoint `json:"observer"`
	PolicyID              string                             `json:"policy_id"`
	PolicyChecksum        string                             `json:"policy_checksum"`
	RealmNamespace        string                             `json:"realm_namespace"`
	RealmUID              string                             `json:"realm_uid"`
	PoolUID               string                             `json:"pool_uid"`
	Owner                 string                             `json:"owner"`
	Epoch                 int64                              `json:"epoch"`
	ContractID            string                             `json:"contract_id"`
	Namespace             string                             `json:"namespace"`
	DeploymentName        string                             `json:"deployment_name"`
	DeploymentUID         string                             `json:"deployment_uid"`
	ApprovalBindingSHA256 string                             `json:"approval_binding_sha256"`
	NotAfter              time.Time                          `json:"not_after"`
}

// native_worker_workload_eviction_context_v1 fixes the exact field order of the approved workload-only ABI.
type CapacityNativeWorkerWorkloadEvictionContext struct {
	Schema                 string                                `json:"schema"`
	PermitOrigin           string                                `json:"permit_origin"`
	PermitID               string                                `json:"permit_id"`
	RequestID              string                                `json:"request_id"`
	CoreSourceCommit       string                                `json:"core_source_commit"`
	Actor                  CapacityNativeWorkerMemberEndpoint    `json:"actor"`
	Observer               CapacityNativeWorkerMemberEndpoint    `json:"observer"`
	PolicyID               string                                `json:"policy_id"`
	PolicyChecksum         string                                `json:"policy_checksum"`
	RealmNamespace         string                                `json:"realm_namespace"`
	RealmUID               string                                `json:"realm_uid"`
	PoolUID                string                                `json:"pool_uid"`
	Owner                  string                                `json:"owner"`
	Epoch                  int64                                 `json:"epoch"`
	ControllerGeneration   int64                                 `json:"controller_generation"`
	ControllerFencingToken int64                                 `json:"controller_fencing_token"`
	Pod                    CapacityNativeWorkerMemberPod         `json:"pod"`
	WorkloadRevision       CapacityNativeWorkerRevisionSeal      `json:"workload_revision"`
	WorkloadDownProof      CapacityNativeWorkerWorkloadDownProof `json:"workload_down_proof"`
	NotAfter               time.Time                             `json:"not_after"`
}

// native_worker_workload_observe_read_v1 fixes the exact field order of the approved workload-only ABI.
type CapacityNativeWorkerWorkloadObserveRead struct {
	Schema            string                                     `json:"schema"`
	BindingName       string                                     `json:"binding_name"`
	Context           CapacityNativeWorkerWorkloadObserveContext `json:"context"`
	State             string                                     `json:"state"`
	Redeemable        bool                                       `json:"redeemable"`
	MutationPermitted bool                                       `json:"mutation_permitted"`
	AuthorityProtocol string                                     `json:"authority_protocol"`
}

// native_worker_workload_observation_v1 fixes the exact field order of the approved workload-only ABI.
type CapacityNativeWorkerWorkloadObservation struct {
	Schema           string                                 `json:"schema"`
	BindingName      string                                 `json:"binding_name"`
	RequestID        string                                 `json:"request_id"`
	SourceCommit     string                                 `json:"source_commit"`
	ScopeSHA256      string                                 `json:"scope_sha256"`
	Adapter          CapacityMarketAdapterBinding           `json:"adapter"`
	ContextSHA256    string                                 `json:"context_sha256"`
	DescriptorSHA256 string                                 `json:"descriptor_sha256"`
	ProjectionSHA256 string                                 `json:"projection_sha256"`
	Projection       CapacityNativeWorkerWorkloadProjection `json:"projection"`
	ValidUntil       time.Time                              `json:"valid_until"`
}

// native_worker_workload_eviction_read_v1 fixes the exact field order of the approved workload-only ABI.
type CapacityNativeWorkerWorkloadEvictionRead struct {
	Schema                   string                                      `json:"schema"`
	BindingName              string                                      `json:"binding_name"`
	Context                  CapacityNativeWorkerWorkloadEvictionContext `json:"context"`
	State                    string                                      `json:"state"`
	Redeemable               bool                                        `json:"redeemable"`
	MutationPermitted        bool                                        `json:"mutation_permitted"`
	ApprovalBindingSHA256    string                                      `json:"approval_binding_sha256"`
	OriginalWorkloadApproval CapacityNativeWorkerSignedRevisionCatalog   `json:"original_workload_approval"`
	WorkloadApprovals        []CapacityNativeWorkerSignedRevisionCatalog `json:"workload_approvals,omitempty"`
}

// native_worker_workload_eviction_permit_v1 fixes the exact field order of the approved workload-only ABI.
type capacityNativeWorkerWorkloadEvictionPermitWire struct {
	Schema            string                                      `json:"schema"`
	Context           CapacityNativeWorkerWorkloadEvictionContext `json:"context"`
	State             string                                      `json:"state"`
	MutationPermitted bool                                        `json:"mutation_permitted"`
	SettlementToken   string                                      `json:"settlement_token"`
}

// native_worker_workload_eviction_receive_v1 fixes the exact field order of the approved workload-only ABI.
type CapacityNativeWorkerWorkloadEvictionReceive struct {
	Schema             string    `json:"schema"`
	BindingName        string    `json:"binding_name"`
	PermitID           string    `json:"permit_id"`
	SettlementToken    string    `json:"settlement_token"`
	HTTPStatus         int       `json:"http_status"`
	RequestID          string    `json:"request_id"`
	OriginalReturn     []byte    `json:"original_return"`
	CaptureComplete    bool      `json:"capture_complete"`
	TransportCompleted bool      `json:"transport_completed"`
	CompletedAt        time.Time `json:"completed_at"`
	ErrorClass         string    `json:"error_class"`
}

// RequestID in Receive is the Kubernetes audit response identifier, not the
// observation request UUID carried by the immutable Context. The PermitID is
// the sole journal selector; neither string is a VM identifier.
