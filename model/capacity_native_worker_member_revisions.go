package model

import (
	"encoding/json"
	"time"

	corev1 "k8s.io/api/core/v1"
)

const (
	CapacityNativeWorkerRevisionImageDigestPlaceholder = "__NATIVE_APPROVED_IMAGE_DIGEST__"
	CapacityNativeWorkerRevisionBindingSchema          = "native_worker_approved_revision_binding_v1"
	CapacityNativeWorkerRevisionCatalogSchema          = "native_worker_approved_revisions_v1"
	CapacityNativeWorkerRevisionSealSchema             = "native_worker_revision_seal_v1"
	CapacityNativeWorkerRevisionMode                   = "approved_revisions_v1"
	CapacityNativeWorkerRevisionSignatureDomain        = "native-placement-approved-revisions-v1"
	CapacityNativeWorkerRevisionMaxBytes               = 32 << 10
	CapacityNativeWorkerRevisionMaxEntries             = 16
	CapacityNativeWorkerMemberRevisionReadSchema       = "native_worker_member_read_v2"
	CapacityNativeWorkerMemberRevisionReadMaxBytes     = 3 << 20
)

// Revision pins are protected configuration, never workflow input. The complete
// SDK binding file pins these fields in v2. StableContracts use Image="" only;
// an actual image is always required from an exact signed revision identity.
type CapacityNativeWorkerRevisionBinding struct {
	Schema                string                                  `json:"schema"`
	Mode                  string                                  `json:"mode"`
	CatalogID             string                                  `json:"catalog_id"`
	ApprovalPublicKey     string                                  `json:"approval_public_key"`
	StableContractsSHA256 string                                  `json:"stable_contracts_sha256"`
	StableContracts       []CapacityNativeWorkerMemberPodContract `json:"stable_contracts"`
	InitialHeads          []CapacityNativeWorkerRevisionHead      `json:"initial_heads"`
}

// A separate bounded history per Deployment avoids imposing a service-count
// limit through the number of retained revisions in one snapshot.
type CapacityNativeWorkerRevisionHead struct {
	ContractID     string `json:"contract_id"`
	Sequence       int64  `json:"sequence"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
}

// This is the existing Kube PodContract wire, locally mirrored without a Core
// runtime dependency in the adapter. Field order is part of signature identity.
type CapacityNativeWorkerMemberPodContract struct {
	ID               string            `json:"id"`
	Namespace        string            `json:"namespace"`
	DeploymentName   string            `json:"deployment_name"`
	DeploymentUID    string            `json:"deployment_uid"`
	Selector         map[string]string `json:"selector"`
	ServiceAccount   string            `json:"service_account"`
	Container        string            `json:"container"`
	Image            string            `json:"image"`
	Command          string            `json:"command"`
	Environment      []corev1.EnvVar   `json:"environment"`
	MinReplicas      int32             `json:"min_replicas"`
	MaxReplicas      int32             `json:"max_replicas"`
	ProjectionDir    string            `json:"projection_dir"`
	ProjectionVolume string            `json:"projection_volume"`
	AdmissionSecret  string            `json:"admission_secret"`
	AdmissionKey     string            `json:"admission_key"`
	ZeroIdle         bool              `json:"zero_idle,omitempty"`
}

// Identity excludes approval state and validity. Active -> drain_only must not
// change RevisionSHA256 or invalidate an already sealed original permit.
type CapacityNativeWorkerRevisionIdentity struct {
	ContractID             string                                `json:"contract_id"`
	DeploymentUID          string                                `json:"deployment_uid"`
	ReplicaSetName         string                                `json:"replicaset_name"`
	ReplicaSetUID          string                                `json:"replicaset_uid"`
	ReplicaSetGeneration   int64                                 `json:"replicaset_generation"`
	DeploymentRevision     int64                                 `json:"deployment_revision"`
	Image                  string                                `json:"image"`
	SourceCommit           string                                `json:"source_commit"`
	PublisherReceiptSHA256 string                                `json:"publisher_receipt_sha256"`
	PodContract            CapacityNativeWorkerMemberPodContract `json:"pod_contract"`
}

type CapacityNativeWorkerRevisionApproval struct {
	RevisionSHA256 string                               `json:"revision_sha256"`
	Identity       CapacityNativeWorkerRevisionIdentity `json:"identity"`
	State          string                               `json:"state"`
	NotBefore      time.Time                            `json:"not_before"`
	NotAfter       time.Time                            `json:"not_after"`
}

type CapacityNativeWorkerRevisionCatalog struct {
	Schema                 string                                 `json:"schema"`
	CatalogID              string                                 `json:"catalog_id"`
	ContractID             string                                 `json:"contract_id"`
	Sequence               int64                                  `json:"sequence"`
	PreviousSnapshotSHA256 string                                 `json:"previous_snapshot_sha256"`
	RealmUID               string                                 `json:"realm_uid"`
	PoolUID                string                                 `json:"pool_uid"`
	StableContractsSHA256  string                                 `json:"stable_contracts_sha256"`
	NotBefore              time.Time                              `json:"not_before"`
	NotAfter               time.Time                              `json:"not_after"`
	Revisions              []CapacityNativeWorkerRevisionApproval `json:"revisions"`
}

type CapacityNativeWorkerSignedRevisionCatalog struct {
	Catalog   CapacityNativeWorkerRevisionCatalog `json:"catalog"`
	Signature string                              `json:"signature"`
}

// SnapshotSHA256 fixes the approval used at original issue; RevisionSHA256 fixes
// immutable content across later signed active/drain-only approval snapshots.
type CapacityNativeWorkerRevisionSeal struct {
	Schema         string `json:"schema"`
	CatalogID      string `json:"catalog_id"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
	Sequence       int64  `json:"sequence"`
	RevisionSHA256 string `json:"revision_sha256"`
}

// Explicit private wire conversion avoids future diagnostic formatting becoming
// a transport authority. No method grants rights or accepts a caller's selector.
func (v CapacityNativeWorkerSignedRevisionCatalog) MarshalPrivateJSON() ([]byte, error) {
	type wire CapacityNativeWorkerSignedRevisionCatalog
	return json.Marshal(wire(v))
}
