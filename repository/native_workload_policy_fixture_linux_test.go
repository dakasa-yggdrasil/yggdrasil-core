package repository

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

type nativeWorkloadPGPolicy struct {
	db             *sql.DB
	policy         model.Manifest
	reader, writer model.CapacityNativeWorkerMemberEndpoint
	scope          string
}

// Actual isolated CI DB/catalog/file pins and clean test-binary VCS metadata.
// External SDK catalogs and policy declarations are fixture data, not live
// Describe/installer/provider qualification. No Worker is claimed or reserved.
func nativeWorkloadPGPolicyFixture(t *testing.T) nativeWorkloadPGPolicy {
	t.Helper()
	db := nativeAttemptDatabase(t)
	source := capacity.CurrentGuestCoreSource()
	if !nativeRuntimeCommit(source) {
		t.Fatal("workload production factory requires a clean CI checkout and go test -buildvcs=true")
	}
	m := newMemberConfigFixture(t)
	p := m.base.p
	p.ExecutionEnabled = true
	p.NativeWorkerLifecycleBinding.SourceCommit = source
	p.NativeWorkerLifecycleBinding.ReadinessProducer.CoreWorkerSourceCommit = source
	p.NativeWorkerLifecycleBinding.ReadinessProducer.ProbeSourceCommit = source
	insert := func(kind, name string, value any) model.Manifest {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		checksum := fmt.Sprintf("%x", sha256.Sum256(raw))
		v := model.Manifest{ID: uuid.New(), APIVersion: "yggdrasil.io/v1alpha1", Kind: kind, Version: 1, Checksum: checksum, Spec: raw, Metadata: model.ManifestMetadata{Namespace: "infra", Name: name, Active: true}}
		_, err = db.ExecContext(t.Context(), `INSERT INTO public.manifests(id,api_version,kind,namespace,name,version,active,spec,checksum)
			VALUES($1,$2,$3,$4,$5,1,true,$6,$7)`, v.ID, v.APIVersion, kind, v.Metadata.Namespace, name, string(raw), checksum)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	typ := insert("integration_type", "ci-native-workload-kube", model.IntegrationTypeManifestSpec{Provider: "kubernetes", Capabilities: []string{"execute"}, ResourceTypes: []model.IntegrationResourceType{{Name: "native_worker_pod_placement", DefaultActions: []string{"observe_native_worker_pod_placement", "destroy_native_worker_pod_placement"}}}, ActionCatalog: []model.IntegrationActionDefinition{{Name: "observe_native_worker_pod_placement", Idempotent: true, Category: "capability", ResourceTypes: []string{"native_worker_pod_placement"}}, {Name: "destroy_native_worker_pod_placement", Category: "capability", ResourceTypes: []string{"native_worker_pod_placement"}}}})
	bind := func(name string) model.CapacityMarketAdapterBinding {
		v := insert("integration_instance", name, map[string]any{"type_ref": model.ManifestSelector{ManifestID: typ.ID.String()}, "status": "active"})
		return model.CapacityMarketAdapterBinding{ManifestID: v.ID.String(), Version: v.Version, Checksum: v.Checksum, IntegrationTypeID: typ.ID.String(), TypeChecksum: typ.Checksum}
	}
	p.NativeWorkerLifecycleBinding.Members.Reader.Adapter = bind("ci-native-workload-reader")
	p.NativeWorkerLifecycleBinding.Members.Writer.Adapter = bind("ci-native-workload-writer")
	if err := capacity.ValidatePolicy(p); err != nil {
		t.Fatal("fixture policy violates actual validator", err)
	}
	policy := insert("capacity_policy", "ci-native-workload", p)
	m.base.source, m.base.p, m.base.policy = source, p, policy
	m.config.CoreSourceCommit, m.config.PolicyID, m.config.PolicyChecksum = source, policy.ID.String(), policy.Checksum
	m.config.Binding = *p.NativeWorkerLifecycleBinding.Members
	scope := m.write(t)
	reader := capacity.NativeWorkerMemberEndpoint(p.NativeWorkerLifecycleBinding.Members.Reader, "observe_native_worker_pod_placement")
	writer := capacity.NativeWorkerMemberEndpoint(p.NativeWorkerLifecycleBinding.Members.Writer, "destroy_native_worker_pod_placement")
	reader.BindingName, writer.BindingName = "ci-workload-reader", "ci-workload-writer"
	return nativeWorkloadPGPolicy{db: db, policy: policy, reader: reader, writer: writer, scope: scope}
}
