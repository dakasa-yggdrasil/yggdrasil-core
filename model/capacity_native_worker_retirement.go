package model

import "time"

const (
	CapacityNativeWorkerWorkloadDownProofSchema           = "native_worker_workload_down_proof_v1"
	CapacityNativeWorkerWorkloadRosterSchema              = "native_worker_workload_roster_v1"
	CapacityNativeWorkerAdmittedRetirementOrigin          = "admitted_retirement_v1"
	CapacityNativeWorkerAdmittedRetirementContextSchema   = "native_worker_admitted_retirement_context_v1"
	CapacityNativeWorkerAdmittedRetirementParentSchema    = "native_worker_admitted_retirement_parent_v1"
	CapacityNativeWorkerAdmittedRetirementReadSchema      = "native_worker_admitted_retirement_read_v1"
	CapacityNativeWorkerAdmittedRetirementPermitSchema    = "native_worker_admitted_retirement_permit_v1"
	CapacityNativeWorkerAdmittedRetirementReceiveSchema   = "native_worker_admitted_retirement_receive_v1"
	CapacityNativeWorkerAdmittedRetirementCallbackBase    = "/internal/capacity/native-workers/admitted-retirement-permits/"
	CapacityNativeWorkerAdmittedRetirementWriterClass     = "admitted_retirement_writer"
	CapacityNativeWorkerAdmittedRetirementControllerClass = "admitted_retirement_controller"
)

// This proof is only for a signed zero-idle workload whose actual Deployment
// desires zero. It is not the authority to retire its Node or provider resource.
// The surrounding immutable member Context.NotAfter bounds its lifetime.
type CapacityNativeWorkerWorkloadDownProof struct {
	Schema               string    `json:"schema"`
	Namespace            string    `json:"namespace"`
	ContractID           string    `json:"contract_id"`
	DeploymentName       string    `json:"deployment_name"`
	DeploymentUID        string    `json:"deployment_uid"`
	ResourceVersion      string    `json:"resource_version"`
	Generation           int64     `json:"generation"`
	ObservedGeneration   int64     `json:"observed_generation"`
	DesiredReplicas      int32     `json:"desired_replicas"`
	ActiveRevisionSHA256 string    `json:"active_revision_sha256"`
	RosterSHA256         string    `json:"roster_sha256"`
	ObservedAt           time.Time `json:"observed_at"`
}

// Minimal facts independently derivable from retained Deployment/ReplicaSet/
// Pod originals. PDB and storage facts belong to the separate current Member
// preflight and must never be filled with invented empty values for this hash.
// Every matching workload Pod is retained on every Node, including Pending,
// terminal and deleting Pods. Pods are sorted by namespace, name, then UID.
type CapacityNativeWorkerWorkloadRosterPod struct {
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resource_version"`
	NodeName        string `json:"node_name"`
	Phase           string `json:"phase"`
	Deleting        bool   `json:"deleting"`
	ReplicaSetUID   string `json:"replica_set_uid"`
	ContractID      string `json:"contract_id"`
	RevisionSHA256  string `json:"revision_sha256"`
}

type CapacityNativeWorkerWorkloadRoster struct {
	Schema               string                                  `json:"schema"`
	Namespace            string                                  `json:"namespace"`
	ContractID           string                                  `json:"contract_id"`
	DeploymentUID        string                                  `json:"deployment_uid"`
	ActiveRevisionSHA256 string                                  `json:"active_revision_sha256"`
	Pods                 []CapacityNativeWorkerWorkloadRosterPod `json:"pods"`
}

// Optional ONLY on destroy_native_worker SDK Input. Omission is the unchanged
// pre-admission abort protocol. Explicit empty, null, unknown and aliases fail;
// an ensure operation must not accept this class. The callback selector remains
// the existing exact binding_name/permit_id pair, on the NEW fixed route.
type CapacityNativeWorkerDestroySelectors struct {
	BindingName  string `json:"binding_name"`
	PermitID     string `json:"permit_id"`
	PermitOrigin string `json:"permit_origin,omitempty"`
}

// Source-written identity of the separately claimed shrink command. Heartbeats
// do not extend an already issued child Context.NotAfter. None of these fields
// may be accepted from provider SDK Input or borrowed from a grow/abort lease.
type CapacityNativeWorkerAdmittedRetirementParent struct {
	Schema                 string    `json:"schema"`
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

// This distinct context is never an AbortPermit. The immutable admitted member
// plan selects its original lifetime; the current sealed cut and final database
// clock independently gate each child effect. Node/physical targets are never
// supplied by an HTTP selector. Actor pins Adapter, Source, scope and capability.
type CapacityNativeWorkerAdmittedRetirementContext struct {
	Schema                  string                                       `json:"schema"`
	PermitOrigin            string                                       `json:"permit_origin"`
	PlanID                  string                                       `json:"plan_id"`
	PermitID                string                                       `json:"permit_id"`
	AttemptID               string                                       `json:"attempt_id"`
	CoreSourceCommit        string                                       `json:"core_source_commit"`
	Actor                   CapacityNativeWorkerMemberEndpoint           `json:"actor"`
	PolicyID                string                                       `json:"policy_id"`
	PolicyChecksum          string                                       `json:"policy_checksum"`
	RealmNamespace          string                                       `json:"realm_namespace"`
	RealmUID                string                                       `json:"realm_uid"`
	PoolUID                 string                                       `json:"pool_uid"`
	Owner                   string                                       `json:"owner"`
	Epoch                   int64                                        `json:"epoch"`
	Profile                 string                                       `json:"profile"`
	BirthSHA256             string                                       `json:"birth_sha256"`
	Physical                CapacityNativeWorkerPhysical                 `json:"physical"`
	Node                    CapacityNativeWorkerMemberNode               `json:"node"`
	Registry                CapacityNativePoolRegistryRef                `json:"registry"`
	RegistryResourceVersion string                                       `json:"registry_resource_version"`
	RegistrySHA256          string                                       `json:"registry_sha256"`
	AdmissionReceiptSHA256  string                                       `json:"admission_receipt_sha256"`
	DrainEvidenceSHA256     string                                       `json:"drain_evidence_sha256"`
	ZeroPodRosterSHA256     string                                       `json:"zero_pod_roster_sha256"`
	CapacityEvidenceSHA256  string                                       `json:"capacity_evidence_sha256"`
	Parent                  CapacityNativeWorkerAdmittedRetirementParent `json:"parent"`
	NotAfter                time.Time                                    `json:"not_after"`
}

// Read-only projections are never send rights. Read/reconcile always return
// false for both flags, including while the private record remains issued.
type CapacityNativeWorkerAdmittedRetirementRead struct {
	Schema            string                                        `json:"schema"`
	Context           CapacityNativeWorkerAdmittedRetirementContext `json:"context"`
	State             string                                        `json:"state"`
	Redeemable        bool                                          `json:"redeemable"`
	MutationPermitted bool                                          `json:"mutation_permitted"`
}

// The exact provider return is private custody, not proof of physical absence
// or closed billing. Only explicit private serialization may contain the token
// and original. Historical receipt does not renew any send deadline.
type CapacityNativeWorkerAdmittedRetirementReceive struct {
	Schema          string `json:"schema"`
	BindingName     string `json:"binding_name"`
	PermitID        string `json:"permit_id"`
	SettlementToken string `json:"settlement_token"`
	OriginalReturn  []byte `json:"original_return"`
	CaptureComplete bool   `json:"capture_complete"`
	ErrorClass      string `json:"error_class"`
}
