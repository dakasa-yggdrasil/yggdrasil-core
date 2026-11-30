package model

import "time"

const (
	CapacityNativeWorkerProfileTransitionMode          = "native_worker_profile_transition_v1"
	CapacityNativeWorkerProfileInventorySchema         = "native_worker_profile_inventory_v1"
	CapacityNativeWorkerProfileTransitionOrigin        = "profile_transition_v1"
	CapacityNativeWorkerProfileTransitionParentSchema  = "native_worker_profile_transition_parent_v1"
	CapacityNativeWorkerProfileTransitionContextSchema = "native_worker_profile_transition_context_v1"
	CapacityNativeWorkerProfileTransitionReadSchema    = "native_worker_profile_transition_read_v1"
	CapacityNativeWorkerProfileTransitionPermitSchema  = "native_worker_profile_transition_permit_v1"
	CapacityNativeWorkerProfileTransitionReceiveSchema = "native_worker_profile_transition_receive_v1"
	CapacityNativeWorkerProfileTransitionCallbackBase  = "/internal/capacity/native-workers/profile-transition-permits/"
	CapacityNativeWorkerProfileTransitionWriterClass   = "profile_transition_writer"
	CapacityNativeWorkerProfileTransitionControlClass  = "profile_transition_controller"
)

// Omission retains the ordinary single-profile lifecycle. Both empty and live
// transitions belong to this one explicit mode; a partial implementation must
// not be enabled operationally.
type CapacityNativeWorkerProfileTransitionBinding struct {
	Mode   string                                      `json:"mode"`
	Reader CapacityNativeWorkerProfileTransitionReader `json:"reader"`
	Writer CapacityNativeWorkerProfileTransitionWriter `json:"writer"`
}

// Dedicated role identities keep the staged ordinary pool/member SDK cohort
// unchanged. They are not aliases of the old registry writer or pool reader.
type CapacityNativeWorkerProfileTransitionReader struct {
	Adapter       CapacityMarketAdapterBinding `json:"adapter"`
	BindingName   string                       `json:"binding_name"`
	SourceCommit  string                       `json:"source_commit"`
	ScopeSHA256   string                       `json:"scope_sha256"`
	MaxAgeSeconds int                          `json:"max_age_seconds"`
}

type CapacityNativeWorkerProfileTransitionWriter struct {
	Adapter          CapacityMarketAdapterBinding `json:"adapter"`
	BindingName      string                       `json:"binding_name"`
	PrincipalID      string                       `json:"principal_id"`
	SourceCommit     string                       `json:"source_commit"`
	ScopeSHA256      string                       `json:"scope_sha256"`
	MaxPermitSeconds int                          `json:"max_permit_seconds"`
}

// New-only coverage attached by the dedicated read role after its complete
// ALL-Node read/close and exact registry annotation read. Omission is not empty.
// Nodes in the surrounding observation retain both complete profile cohorts;
// unregistered claimants remain separate factual identities, never fake Nodes.
type CapacityNativeWorkerProfileInventory struct {
	Schema                   string                                        `json:"schema"`
	RegistryAnnotationSHA256 string                                        `json:"registry_annotation_sha256"`
	UnregisteredNodes        []CapacityNativeWorkerUnregisteredProfileNode `json:"unregistered_nodes"`
}

type CapacityNativeWorkerUnregisteredProfileNode struct {
	Name         string `json:"name"`
	UID          string `json:"uid"`
	ProviderID   string `json:"provider_id"`
	PoolLabel    string `json:"pool_label"`
	ProfileLabel string `json:"profile_label"`
}

// The original prepare identity remains immutable for the whole migration.
// Current controller ownership is a separate durable claim. Each child captures
// one claim and its actual dispatch; renewing it never changes this old child.
type CapacityNativeWorkerProfileTransitionParent struct {
	Schema          string                                        `json:"schema"`
	TransitionID    string                                        `json:"transition_id"`
	OriginalPrepare CapacityNativeWorkerProfileTransitionOriginal `json:"original_prepare"`
	ControllerClaim CapacityNativeWorkerProfileTransitionClaim    `json:"controller_claim"`
}

type CapacityNativeWorkerProfileTransitionOriginal struct {
	IntentGeneration       int64     `json:"intent_generation"`
	IntentFencingToken     int64     `json:"intent_fencing_token"`
	LeaseOwner             string    `json:"lease_owner"`
	LeaseExecutorID        string    `json:"lease_executor_id"`
	LeaseExpiresAt         time.Time `json:"lease_expires_at"`
	WorkflowID             string    `json:"workflow_id"`
	WorkflowChecksum       string    `json:"workflow_checksum"`
	DispatchJobID          string    `json:"dispatch_job_id"`
	DispatchRunID          string    `json:"dispatch_run_id"`
	DispatchFencingToken   int64     `json:"dispatch_fencing_token"`
	DispatchEnvelopeSHA256 string    `json:"dispatch_envelope_sha256"`
	DecisionSHA256         string    `json:"decision_sha256"`
}

type CapacityNativeWorkerProfileTransitionClaim struct {
	ControllerGeneration   int64     `json:"controller_generation"`
	ControllerFencingToken int64     `json:"controller_fencing_token"`
	LeaseOwner             string    `json:"lease_owner"`
	LeaseExecutorID        string    `json:"lease_executor_id"`
	LeaseExpiresAt         time.Time `json:"lease_expires_at"`
	WorkflowID             string    `json:"workflow_id"`
	WorkflowChecksum       string    `json:"workflow_checksum"`
	DispatchJobID          string    `json:"dispatch_job_id"`
	DispatchRunID          string    `json:"dispatch_run_id"`
	DispatchFencingToken   int64     `json:"dispatch_fencing_token"`
	DispatchEnvelopeSHA256 string    `json:"dispatch_envelope_sha256"`
}

// Typed immutable baseline, sorted by NodeUID. Allocatable is an independently
// observed resource floor; worker counts must not silently convert between
// different CPU/memory shapes or imply business throughput.
type CapacityNativeWorkerProfileTransitionMember struct {
	AttemptID                 string `json:"attempt_id"`
	NodeUID                   string `json:"node_uid"`
	ProviderID                string `json:"provider_id"`
	Profile                   string `json:"profile"`
	BirthSHA256               string `json:"birth_sha256"`
	AdmissionReceiptSHA256    string `json:"admission_receipt_sha256"`
	PhysicalSpecSHA256        string `json:"physical_spec_sha256"`
	RegistrationBindingSHA256 string `json:"registration_binding_sha256"`
	AllocatableMilliCPU       int64  `json:"allocatable_millicpu"`
	AllocatableMemoryBytes    int64  `json:"allocatable_memory_bytes"`
}

// Only the new origin accepts three selector fields. The old two-field
// ensure_native_worker_pool request remains byte-compatible on omission.
// Explicit null/empty/unknown origins or a different capability must refuse.
type CapacityNativeWorkerProfileTransitionSelectors struct {
	BindingName  string `json:"binding_name"`
	PermitID     string `json:"permit_id"`
	PermitOrigin string `json:"permit_origin,omitempty"`
}

// No Attempt, Node, admission or provider target exists in a registry-profile
// grant. The Store derives it from the independently read complete pool and the
// retained parent. RegistrySHA256 hashes the exact raw annotation string.
type CapacityNativeWorkerProfileTransitionContext struct {
	Schema                  string                                      `json:"schema"`
	PermitOrigin            string                                      `json:"permit_origin"`
	TransitionID            string                                      `json:"transition_id"`
	PermitID                string                                      `json:"permit_id"`
	CoreSourceCommit        string                                      `json:"core_source_commit"`
	Actor                   CapacityNativeWorkerMemberEndpoint          `json:"actor"`
	PolicyID                string                                      `json:"policy_id"`
	PolicyChecksum          string                                      `json:"policy_checksum"`
	RealmNamespace          string                                      `json:"realm_namespace"`
	RealmUID                string                                      `json:"realm_uid"`
	PoolUID                 string                                      `json:"pool_uid"`
	Owner                   string                                      `json:"owner"`
	Epoch                   int64                                       `json:"epoch"`
	FromProfile             string                                      `json:"from_profile"`
	ToProfile               string                                      `json:"to_profile"`
	Registry                CapacityNativePoolRegistryRef               `json:"registry"`
	RegistryResourceVersion string                                      `json:"registry_resource_version"`
	RegistrySHA256          string                                      `json:"registry_sha256"`
	Phase                   string                                      `json:"phase"`
	PoolEvidenceSHA256      string                                      `json:"pool_evidence_sha256"`
	Parent                  CapacityNativeWorkerProfileTransitionParent `json:"parent"`
	NotAfter                time.Time                                   `json:"not_after"`
}

// Read and reconciliation always return false flags, even for state=issued.
// They retain original clocks and context and never mint a send right.
type CapacityNativeWorkerProfileTransitionRead struct {
	Schema            string                                       `json:"schema"`
	BindingName       string                                       `json:"binding_name"`
	Context           CapacityNativeWorkerProfileTransitionContext `json:"context"`
	State             string                                       `json:"state"`
	Redeemable        bool                                         `json:"redeemable"`
	MutationPermitted bool                                         `json:"mutation_permitted"`
}

// Exact transport custody is not independent profile-CAS observation. Unknown
// sends, missing originals and expired redeemed rights remain durable blockers.
type CapacityNativeWorkerProfileTransitionReceive struct {
	Schema             string    `json:"schema"`
	BindingName        string    `json:"binding_name"`
	PermitID           string    `json:"permit_id"`
	SettlementToken    string    `json:"settlement_token"`
	HTTPStatus         int       `json:"http_status"`
	OriginalReturn     []byte    `json:"original_return"`
	CaptureComplete    bool      `json:"capture_complete"`
	TransportCompleted bool      `json:"transport_completed"`
	CompletedAt        time.Time `json:"completed_at"`
	ErrorClass         string    `json:"error_class"`
}
