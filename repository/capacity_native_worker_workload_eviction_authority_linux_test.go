//go:build linux

package repository

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

// Host/process/API data are explicitly synthetic signed CI originals. Custody
// GET uses an actual TLS1.3 mutual-authentication peer and the production14
// verifier. The raw fixture returns DATA, never a fake VerifiedWorkloadCut.
type nativeWorkloadAuthorityTestFixture struct {
	t            *testing.T
	mu           sync.Mutex
	wire         []byte
	responses    map[string][]byte
	state        *nativeWorkloadAuthorityLife
	context      model.CapacityNativeWorkerWorkloadObserveContext
	observation  model.CapacityNativeWorkerWorkloadObservation
	contract     model.CapacityNativeWorkerMemberPodContract
	binding      model.CapacityNativeWorkerRevisionBinding
	policy       model.Manifest
	files        NativeWorkerWorkloadAuthorityFiles
	authority    *NativeWorkerWorkloadAuthority
	leaves       map[string]nativeMemberOwnerFiveLeaf
	calls        *atomic.Int32
	write        func(string, []byte) string
	syntheticNow time.Time
}

func nativeWorkloadAuthorityRawFixture(t *testing.T, policy model.Manifest, reader model.CapacityNativeWorkerMemberEndpoint, ownerScope string) *nativeWorkloadAuthorityTestFixture {
	t.Helper()
	f := &nativeWorkloadAuthorityTestFixture{t: t, policy: policy, leaves: map[string]nativeMemberOwnerFiveLeaf{}, responses: map[string][]byte{}, syntheticNow: time.Now().UTC().Add(-2 * time.Second)}
	dir := t.TempDir()
	f.write = func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	d, _, calls, material := nativeMemberInstallerTLSFixture(t, func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		d := f.state.descriptor
		query := r.URL.Query()
		body, known := f.responses[r.URL.RawQuery]
		if r.Method != http.MethodGet || r.URL.Path != nativeMemberInstallerCustodyPath || len(query) != 3 || query.Get("epoch") != fmt.Sprint(d.Epoch) || !nativeMemberCustodySHA(query.Get("context_sha256")) || !nativeMemberCustodySHA(query.Get("projection_sha256")) || r.URL.RawQuery != query.Encode() || !known || !r.Close || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 || nativeMemberRawSHA(r.TLS.PeerCertificates[0].Raw) != d.Transport.CoreClient.CertificateSHA256 || r.Header.Get(nativeMemberInstallerCoreHeader) != d.CoreSourceCommit || r.Header.Get("Authorization") != "" {
			t.Error("workload custody escaped its authenticated immutable tuple")
			w.WriteHeader(403)
			return
		}
		w.Header().Set(nativeMemberInstallerSystemHeader, d.SystemSourceCommit)
		_, _ = w.Write(body)
	})
	f.calls = calls
	pool := model.CapacityNativeWorkerPoolBinding{RealmUID: uuid.NewString(), PoolUID: uuid.NewString(), Owner: "ci-workload-owner", ExpectedPoolEpoch: 7}
	pool.RegistryRef.Namespace = "ci-realm"
	coreSource := d.CoreSourceCommit
	if policy.ID == uuid.Nil {
		f.policy = model.Manifest{ID: uuid.New(), Checksum: strings.Repeat("4", 64), Metadata: model.ManifestMetadata{Namespace: "ci-native", Name: "synthetic-workload", Active: true}}
	} else {
		p, err := parseCapacityPolicy(policy)
		if err != nil || p.NativeWorkerPoolBinding == nil || p.NativeWorkerLifecycleBinding == nil {
			t.Fatal("real policy prerequisite", err)
		}
		pool = *p.NativeWorkerPoolBinding
		coreSource = p.NativeWorkerLifecycleBinding.SourceCommit
	}
	if reader.BindingName == "" {
		reader = model.CapacityNativeWorkerMemberEndpoint{Adapter: model.CapacityMarketAdapterBinding{ManifestID: uuid.NewString(), Version: 1, Checksum: strings.Repeat("5", 64), IntegrationTypeID: uuid.NewString(), TypeChecksum: strings.Repeat("6", 64)}, BindingName: "ci-workload-reader", SourceCommit: d.KubernetesSourceCommit, ScopeSHA256: strings.Repeat("7", 64), Capability: "observe_native_worker_pod_placement"}
	}
	if ownerScope == "" {
		ownerScope = strings.Repeat("8", 64)
	}
	d.Schema, d.CoreSourceCommit, d.KubernetesSourceCommit = nativeMemberInstallerDescriptorSchema, coreSource, reader.SourceCommit
	d.RealmUID, d.PoolUID, d.Owner, d.Epoch = pool.RealmUID, pool.PoolUID, pool.Owner, pool.ExpectedPoolEpoch
	d.GuardScopeSHA256 = strings.Repeat("9", 64)
	principal := "system:serviceaccount:ci-native:observer"
	api := newNativeMemberOwnerFiveTLS(t, "127.0.0.1", map[string][]string{principal: {"system:serviceaccounts", "system:serviceaccounts:ci-native"}}, false)
	// The backend contract is fixed port6443; the fixture retains synthetic API
	// returns and genuine generated PKI, not a claim of a live API at that port.
	backend := nativeMemberInstallerBackendItem{ID: "ci-local-k3s", Unit: "k3s.service", ExecutablePath: "/usr/local/bin/k3s", ExecutableSHA256: strings.Repeat("a", 64), ExecutableBytes: 128, Origin: "https://127.0.0.1:6443", ServerName: "127.0.0.1", CAFile: "/ci-unmounted/api-ca.pem", CASHA256: nativeMemberRawSHA(api.ca), ServerCertificateSHA256: nativeMemberRawSHA(api.leaf)}
	observer := nativeMemberInstallerAPICredential{ID: "observer", Principal: principal, Groups: api.groups[principal], CertificateFile: "/ci-unmounted/observer.pem", CertificateSHA256: nativeMemberRawSHA(api.clientPEM[principal]), KeyFile: "/ci-unmounted/observer.key"}
	backend.Credentials = []nativeMemberInstallerAPICredential{observer}
	for _, id := range []string{"ordinary", "writer"} {
		backend.Credentials = append(backend.Credentials, nativeMemberInstallerAPICredential{ID: id, Principal: "system:serviceaccount:ci-native:" + id, Groups: []string{}, CertificateFile: "/ci-unmounted/" + id + ".pem", CertificateSHA256: strings.Repeat("b", 64), KeyFile: "/ci-unmounted/" + id + ".key"})
	}
	revision, _, dp, rs, pod := nativeMemberInstallerWorkloadFixture(t)
	revision.now = f.syntheticNow
	revision.binding.StableContracts[0].ZeroIdle, revision.binding.StableContracts[0].MinReplicas = true, 0
	other := revision.binding.StableContracts[0]
	other.ID, other.Namespace, other.DeploymentName, other.DeploymentUID = "zz-unrelated-contract", "ci-unrelated", "nw-unrelated", uuid.NewString()
	other.ZeroIdle, other.MinReplicas = false, 1
	other.Selector = map[string]string{"app": "unrelated-service"}
	revision.binding.StableContracts = append(revision.binding.StableContracts, other)
	revision.binding.InitialHeads = append(revision.binding.InitialHeads, model.CapacityNativeWorkerRevisionHead{ContractID: other.ID, Sequence: 1, SnapshotSHA256: strings.Repeat("9", 64)})
	a := &revision.signed.Catalog.Revisions[0]
	a.Identity.PodContract.ZeroIdle, a.Identity.PodContract.MinReplicas = true, 0
	revision.binding.StableContractsSHA256 = nativeMemberRevisionSHA(revision.binding.StableContracts)
	revision.signed.Catalog.StableContractsSHA256, revision.signed.Catalog.PreviousSnapshotSHA256 = revision.binding.StableContractsSHA256, revision.binding.StableContractsSHA256
	revision.signed.Catalog.RealmUID, revision.signed.Catalog.PoolUID = d.RealmUID, d.PoolUID
	revision.signed.Catalog.NotBefore, revision.signed.Catalog.NotAfter = f.syntheticNow.Add(-time.Minute), f.syntheticNow.Add(time.Minute)
	a.NotBefore, a.NotAfter = revision.signed.Catalog.NotBefore, revision.signed.Catalog.NotAfter
	var err error
	a.RevisionSHA256, err = NativeWorkerMemberRevisionIdentitySHA(a.Identity)
	if err != nil {
		t.Fatal(err)
	}
	nativeRevisionSign(t, &revision)
	revision.binding.InitialHeads[0].SnapshotSHA256 = nativeMemberRevisionSHA(revision.signed.Catalog)
	f.binding, f.contract = revision.binding, revision.binding.StableContracts[0]
	*dp.Spec.Replicas, dp.Status.ReadyReplicas = 0, 0
	pod.Spec.NodeName, pod.Status.Phase = "", corev1.PodPending
	dp.TypeMeta, rs.TypeMeta = metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"}, metav1.TypeMeta{APIVersion: "apps/v1", Kind: "ReplicaSet"}
	pod.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}
	f.context = model.CapacityNativeWorkerWorkloadObserveContext{Schema: model.CapacityNativeWorkerWorkloadObserveContextSchema, RequestID: uuid.NewString(), CoreSourceCommit: d.CoreSourceCommit, Observer: reader, PolicyID: f.policy.ID.String(), PolicyChecksum: f.policy.Checksum, RealmNamespace: pool.RegistryRef.Namespace, RealmUID: d.RealmUID, PoolUID: d.PoolUID, Owner: d.Owner, Epoch: d.Epoch, ContractID: f.contract.ID, Namespace: f.contract.Namespace, DeploymentName: f.contract.DeploymentName, DeploymentUID: f.contract.DeploymentUID, ApprovalBindingSHA256: nativeMemberRevisionSHA(f.binding), NotAfter: f.syntheticNow.Add(25 * time.Second)}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{29}, 32))
	sha := strings.Repeat("c", 64)
	inventory := nativeMemberInstallerSingletonInventory{Schema: "native_placement_singleton_inventory_v2", HostMachineIDSHA256: sha, ServerNodeName: "ci-k3s-server", ServerNodeUID: uuid.NewString(), K3sConfigurationFile: "/etc/rancher/k3s/config.yaml", K3sConfigurationSHA256: sha, ConfigurationDropIns: []nativeMemberInstallerLocalFilePin{}, UnitFragment: nativeMemberInstallerLocalFilePin{Path: "/etc/systemd/system/k3s.service", SHA256: sha}, UnitDropIns: []nativeMemberInstallerLocalFilePin{}, EnvironmentFiles: []nativeMemberInstallerLocalFilePin{}, APIOrigins: []string{backend.Origin}, CredentialConsumers: []nativeMemberInstallerCredentialConsumer{{ID: "observer", Role: "read_only", APIOrigin: backend.Origin}}, MembershipMode: "embedded_etcd", Etcd: nativeMemberInstallerEtcdPins{Peer: nativeMemberInstallerEtcdTLS{Origin: "https://127.0.0.1:2380", ServerName: "127.0.0.1", CAFile: "/ci-unmounted/etcd-ca", CASHA256: sha, ServerCertificateSHA256: sha, CertificateFile: "/ci-unmounted/etcd-client", CertificateSHA256: sha, KeyFile: "/ci-unmounted/etcd-key"}, LocalHealthOrigin: "http://127.0.0.1:2381"}, Enrollment: nativeMemberInstallerEnrollmentRefs{OwnerJournalRoot: "/ci-unmounted/owner", OwnerJournalPublicKey: key, Mode: "dedicated_agent_token_v1", ServerTokenFile: "/ci-unmounted/server-token", AgentTokenFile: "/ci-unmounted/agent-token", AgentCredentialConsumerIDs: []string{}, Agents: []nativeMemberInstallerAgentEnrollmentRef{}, OwnerRefresh: nativeMemberInstallerLocalFilePin{Path: "/ci-unmounted/owner-refresh", SHA256: sha}}}
	inventoryRaw, err := inventory.marshalPrivateJSON()
	if err != nil {
		t.Fatal(err)
	}
	contracts := nativeWorkloadAuthorityStaticContracts(t, d, backend, f.binding, key, nativeMemberRawSHA(inventoryRaw), f.write)
	d.Backends, d.GuardObjects, d.Canaries, d.LegacyControllers, d.WorkloadRevisions = nativeMemberOwnerFiveJSON(t, contracts.backends), nativeMemberOwnerFiveJSON(t, contracts.guards), nativeMemberOwnerFiveJSON(t, contracts.canaries), nativeMemberOwnerFiveJSON(t, contracts.legacy), nativeMemberOwnerFiveJSON(t, contracts.workload)
	descriptorRaw, err := d.MarshalPrivateJSON()
	if err != nil {
		t.Fatal(err)
	}
	d.sha256 = nativeMemberRawSHA(descriptorRaw)
	loaded, err := nativeMemberInstallerContractsLoad(d)
	if err != nil {
		t.Fatal("shared static contract prerequisite", err)
	}
	f.state = &nativeWorkloadAuthorityLife{policy: f.policy, reader: reader, scope: ownerScope, realmNamespace: f.context.RealmNamespace, descriptor: d, contracts: loaded, approval: f.binding}
	cfg := nativeWorkloadAuthorityConfig{Schema: "native_worker_workload_authority_config_v1", CoreSourceCommit: d.CoreSourceCommit, SystemSourceCommit: d.SystemSourceCommit, Reader: reader, DescriptorFile: f.write("descriptor.json", descriptorRaw), DescriptorSHA256: d.sha256, ApprovalBindingFile: contracts.workload.ApprovalBindingFile, ApprovalBindingSHA256: contracts.workload.ApprovalBindingSHA256}
	cfgRaw := nativeMemberOwnerFiveJSON(t, cfg)
	f.files = NativeWorkerWorkloadAuthorityFiles{File: f.write("workload-authority.json", cfgRaw), SHA256: nativeMemberRawSHA(cfgRaw)}
	put := func(id, kind, backend string, raw []byte) {
		f.leaves[id] = nativeMemberOwnerFiveLeaf{kind: kind, backend: backend, raw: raw}
	}
	put("singleton-inventory", inventory.Schema, "installer-local", inventoryRaw)
	times := func(n int) time.Time { return f.syntheticNow.Add(time.Duration(n) * time.Millisecond) }
	contextSHA := capacity.NativeWorkerWorkloadObserveContextSHA(f.context)
	transport := nativeMemberInstallerTransportOriginal{Schema: nativeMemberInstallerTransportKind, DescriptorSHA256: d.sha256, ContextSHA256: contextSHA, StartedAt: times(0), CompletedAt: times(1), CAB64URL: nativeMemberOwnerFiveB64(material.ca), SystemServerB64URL: nativeMemberOwnerFiveB64(material.server), KubernetesClientB64URL: nativeMemberOwnerFiveB64(material.kube), CoreClientB64URL: nativeMemberOwnerFiveB64(material.core)}
	put("transport-certificates", transport.Schema, "installer-local", nativeMemberOwnerFiveJSON(t, transport))
	apiPKI := struct {
		Schema        string    `json:"schema"`
		BackendID     string    `json:"backend_id"`
		ContextSHA256 string    `json:"context_sha256"`
		StartedAt     time.Time `json:"started_at"`
		CompletedAt   time.Time `json:"completed_at"`
		Items         []struct {
			ID          string `json:"id"`
			Path        string `json:"path"`
			BytesB64URL string `json:"bytes_b64url"`
		} `json:"items"`
	}{Schema: nativeWorkloadAPICertificatesKind, BackendID: backend.ID, ContextSHA256: contextSHA, StartedAt: times(1), CompletedAt: times(2)}
	for _, item := range []struct {
		id, path string
		raw      []byte
	}{{"api-ca", backend.CAFile, api.ca}, {"api-client/observer", observer.CertificateFile, api.clientPEM[principal]}} {
		apiPKI.Items = append(apiPKI.Items, struct {
			ID          string `json:"id"`
			Path        string `json:"path"`
			BytesB64URL string `json:"bytes_b64url"`
		}{item.id, item.path, nativeMemberOwnerFiveB64(item.raw)})
	}
	put(backend.ID+"/workload-certificates", nativeWorkloadAPICertificatesKind, backend.ID, nativeMemberOwnerFiveJSON(t, apiPKI))
	catalog := struct {
		Schema        string                                          `json:"schema"`
		BackendID     string                                          `json:"backend_id"`
		ContextSHA256 string                                          `json:"context_sha256"`
		StartedAt     time.Time                                       `json:"started_at"`
		CompletedAt   time.Time                                       `json:"completed_at"`
		ContractID    string                                          `json:"contract_id"`
		SignedCatalog model.CapacityNativeWorkerSignedRevisionCatalog `json:"signed_catalog"`
	}{nativeMemberInstallerCatalogReadKind, backend.ID, contextSHA, times(2), times(3), f.contract.ID, revision.signed}
	catalogRaw, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal("synthetic signed catalog encoding", err)
	}
	if _, _, _, _, err := nativeMemberInstallerVerifyCatalog(catalogRaw, backend.ID, contextSHA, f.contract.ID, d.RealmUID, d.PoolUID, f.binding, catalog.CompletedAt, 30*time.Second); err != nil {
		t.Fatal("synthetic signed catalog wire prerequisite", err)
	}
	put(nativeMemberInstallerCatalogOriginalID(f.contract.ID), nativeMemberInstallerCatalogReadKind, backend.ID, catalogRaw)
	boot := uuid.NewString()
	for i, phase := range []string{"before", "after"} {
		n := 4 + i*7
		host := nativeMemberInstallerHostOriginal{Schema: nativeMemberInstallerHostKind, BackendID: backend.ID, BootID: boot, Unit: "k3s.service", PID: 22, StartTicks: 211, ExecutablePath: "/var/lib/rancher/k3s/data/ci/bin/k3s", ExecutableSHA256: backend.ExecutableSHA256, ExecutableBytes: backend.ExecutableBytes, NetworkNamespace: "net:[19]", ListenerInodes: []string{"31"}, StartedAt: times(n), CompletedAt: times(n + 1)}
		hostRaw := nativeMemberOwnerFiveJSON(t, host)
		put(backend.ID+"/host-"+phase, host.Schema, backend.ID, hostRaw)
		httpOriginal := func(id, path string, body []byte, at int) {
			o := nativeMemberInstallerHTTPOriginal{Schema: nativeMemberInstallerHTTPKind, BackendID: backend.ID, ContextSHA256: contextSHA, HostAssociationSHA256: nativeMemberRawSHA(hostRaw), Method: "GET", Path: path, Principal: principal, ClientCertificateB64URL: nativeMemberOwnerFiveB64(api.clientPEM[principal]), ServerName: backend.ServerName, ServerLeafSHA256: backend.ServerCertificateSHA256, ServerCertificateB64URL: nativeMemberOwnerFiveB64(api.leaf), StartedAt: times(at), CompletedAt: times(at + 1), HTTPStatus: 200, RequestB64URL: "", ResponseB64URL: nativeMemberOwnerFiveB64(body), BodyReadEOF: true, BodyCloseOK: true}
			put(id, o.Schema, backend.ID, nativeMemberOwnerFiveJSON(t, o))
		}
		realm := map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": f.context.RealmNamespace, "uid": f.context.RealmUID, "resourceVersion": "ci-realm-rv"}}
		httpOriginal("workload/realm-"+phase, "/api/v1/namespaces/"+f.context.RealmNamespace, nativeMemberOwnerFiveJSON(t, realm), n+1)
		deploymentRaw, err := json.Marshal(dp)
		if err != nil {
			t.Fatal("synthetic Kubernetes Deployment encoding", err)
		}
		httpOriginal("workload/deployment-"+phase, "/apis/apps/v1/namespaces/"+dp.Namespace+"/deployments/"+dp.Name, deploymentRaw, n+2)
		unrelated := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "unrelated-current-uid", Namespace: pod.Namespace, ResourceVersion: "ci-unrelated-rv"}}
		// SAME unrelated UID in both phases, without any target selector/owner.
		unrelated.UID = types.UID("10000000-0000-4000-8000-000000000099")
		for j, row := range []struct {
			kind, api, singular string
			items               []any
		}{{"replicasets", "apps/v1", "ReplicaSet", []any{rs}}, {"pods", "v1", "Pod", []any{pod, unrelated}}, {"poddisruptionbudgets", "policy/v1", "PodDisruptionBudget", []any{}}} {
			_, _, path, e := nativeMemberInstallerWorkloadListPath(phase, pod.Namespace, row.kind)
			if e != nil {
				t.Fatal(e)
			}
			id := nativeMemberInstallerWorkloadID(phase, pod.Namespace, row.kind) + "/page-000"
			httpOriginal(id, path+"?limit=3", nativeMemberInstallerListFixture(t, row.api, row.singular, row.items...), n+3+j)
		}
	}
	observed := times(17)
	verified := nativeRevisionVerify(t, revision)
	convert := func(v any) *unstructured.Unstructured {
		t.Helper()
		b, e := runtime.DefaultUnstructuredConverter.ToUnstructured(v)
		if e != nil {
			t.Fatal(e)
		}
		return &unstructured.Unstructured{Object: b}
	}
	current, _, _, _, _, err := nativeWorkloadAuthorityObjects(f.context, convert(&dp), []*unstructured.Unstructured{convert(&rs)}, []*unstructured.Unstructured{convert(&pod)}, []*unstructured.Unstructured{}, verified, f.binding, observed, observed)
	if err != nil {
		t.Fatal("synthetic selected workload prerequisite", err)
	}
	rosterSHA, err := capacity.NativeWorkerWorkloadRosterSHA(current.Roster)
	if err != nil {
		t.Fatal(err)
	}
	proof := model.CapacityNativeWorkerWorkloadDownProof{Schema: model.CapacityNativeWorkerWorkloadDownProofSchema, Namespace: f.context.Namespace, ContractID: f.context.ContractID, DeploymentName: dp.Name, DeploymentUID: string(dp.UID), ResourceVersion: dp.ResourceVersion, Generation: dp.Generation, ObservedGeneration: dp.Status.ObservedGeneration, DesiredReplicas: 0, ActiveRevisionSHA256: current.ActiveRevisionSHA256, RosterSHA256: rosterSHA, ObservedAt: observed}
	proofRaw, _ := json.Marshal(proof)
	projection := model.CapacityNativeWorkerWorkloadProjection{Objects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: dp.Namespace, Name: dp.Name, UID: string(dp.UID), ResourceVersion: dp.ResourceVersion, Generation: dp.Generation, PublicContentSHA256: nativeMemberRawSHA(proofRaw)}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, ObservedAt: observed}
	f.observation = model.CapacityNativeWorkerWorkloadObservation{Schema: model.CapacityNativeWorkerWorkloadObservationSchema, BindingName: reader.BindingName, RequestID: f.context.RequestID, SourceCommit: reader.SourceCommit, ScopeSHA256: reader.ScopeSHA256, Adapter: reader.Adapter, ContextSHA256: contextSHA, DescriptorSHA256: d.sha256, ProjectionSHA256: nativeMemberProjectionSHA(nativeMemberFenceProjection{Objects: projection.Objects, Enforcement: projection.Enforcement, LegacyControllers: projection.LegacyControllers, ObservedAt: observed}), Projection: projection, ValidUntil: f.syntheticNow.Add(20 * time.Second)}
	f.resign()
	return f
}

func (f *nativeWorkloadAuthorityTestFixture) resign() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resignLocked()
}

func (f *nativeWorkloadAuthorityTestFixture) queryLocked() string {
	return url.Values{"context_sha256": {f.observation.ContextSHA256}, "epoch": {fmt.Sprint(f.context.Epoch)}, "projection_sha256": {f.observation.ProjectionSHA256}}.Encode()
}

func (f *nativeWorkloadAuthorityTestFixture) resignLocked() {
	f.t.Helper()
	o, c, d := f.observation, f.context, f.state.descriptor
	r := nativeMemberCustodyReply{Schema: "native_placement_custody_reply_v1", Index: nativeMemberCustodyIndex{Schema: "native_placement_custody_index_v1", DescriptorSHA256: d.sha256, ContextSHA256: o.ContextSHA256, Epoch: c.Epoch, ScopeSHA256: c.Observer.ScopeSHA256, ProjectionSHA256: o.ProjectionSHA256, ObservedAt: o.Projection.ObservedAt, ValidUntil: o.ValidUntil, Originals: []nativeMemberCustodyManifestItem{}}, Projection: nativeMemberCustodyProjection{Objects: o.Projection.Objects, Enforcement: o.Projection.Enforcement, LegacyControllers: o.Projection.LegacyControllers, ObservedAt: o.Projection.ObservedAt}, Originals: []nativeMemberCustodyOriginal{}}
	ids := make([]string, 0, len(f.leaves))
	for id := range f.leaves {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		v := f.leaves[id]
		r.Index.Originals = append(r.Index.Originals, nativeMemberCustodyManifestItem{ID: id, Kind: v.kind, BackendID: v.backend, Bytes: int64(len(v.raw)), SHA256: nativeMemberRawSHA(v.raw)})
		r.Originals = append(r.Originals, nativeMemberCustodyOriginal{ID: id, BytesB64URL: nativeMemberOwnerFiveB64(v.raw)})
	}
	wire := custodySign(f.t, r)
	f.wire = wire
	// Preserve older exact tuples for concurrent/replayed fixture custody.
	f.responses[f.queryLocked()] = wire
}

func (f *nativeWorkloadAuthorityTestFixture) semantic(ctx context.Context) (nativeWorkloadVerifiedSnapshot, error) {
	h, err := newNativeMemberInstallerHTTP(f.state.descriptor)
	if err != nil {
		return nativeWorkloadVerifiedSnapshot{}, err
	}
	defer h.close()
	f.mu.Lock()
	c, o := f.context, f.observation
	f.mu.Unlock()
	r, err := h.custodyContextSHA(ctx, o.ContextSHA256, c.Epoch, c.Observer.ScopeSHA256, o.ProjectionSHA256)
	if err != nil {
		return nativeWorkloadVerifiedSnapshot{}, err
	}
	defer r.custody.Close()
	v, _, err := nativeWorkloadAuthorityVerifyCut(ctx, r, f.state, c, o)
	return v, err
}

// Only the real protected factory can produce the opaque handle, using the
// supplied real PostgreSQL policy and normal monotonic catalog acceptance.
func newNativeWorkloadAuthorityFixture(t *testing.T, db *sql.DB, policy model.Manifest, reader model.CapacityNativeWorkerMemberEndpoint, ownerScope string) *nativeWorkloadAuthorityTestFixture {
	t.Helper()
	f := nativeWorkloadAuthorityRawFixture(t, policy, reader, ownerScope)
	a, err := NewNativeWorkerWorkloadAuthorityFromProtectedFile(t.Context(), db, policy, reader, ownerScope, f.files)
	if err != nil {
		t.Fatal("real protected workload factory prerequisite", err)
	}
	f.authority = a
	t.Cleanup(func() { _ = a.Close() })
	return f
}

func (f *nativeWorkloadAuthorityTestFixture) cut(t *testing.T) *VerifiedWorkloadCut {
	t.Helper()
	if f.authority == nil {
		t.Fatal("semantic data fixture is not an opaque authority")
	}
	cut, err := f.authority.VerifyWorkload(t.Context(), f.context, f.observation)
	if err != nil {
		t.Fatal("real signed custody workload cut", err)
	}
	t.Cleanup(func() { _ = cut.Close() })
	return cut
}

func nativeWorkloadAuthorityStaticContracts(t *testing.T, d nativeMemberInstallerDescriptor, backend nativeMemberInstallerBackendItem, binding model.CapacityNativeWorkerRevisionBinding, ownerKey, inventorySHA string, write func(string, []byte) string) nativeMemberInstallerContracts {
	t.Helper()
	c := nativeMemberInstallerContracts{}
	c.backends = nativeMemberInstallerBackendContract{Schema: "native_placement_backends_v2", Mode: "singleton_local_k3s_v1", InventoryFile: "/ci-unmounted/inventory.json", InventorySHA256: inventorySHA, Items: []nativeMemberInstallerBackendItem{backend}, OriginalEncoding: nativeMemberInstallerPackMode}
	c.guards = nativeMemberInstallerGuardContract{Schema: "native_placement_guard_objects_v1", ProjectionAlgorithm: "kube_member_fence_main377_v1", Items: []nativeMemberInstallerGuardPin{}}
	add := func(id, api, kind, ns, name string) {
		c.guards.Items = append(c.guards.Items, nativeMemberInstallerGuardPin{ID: id, APIVersion: api, Kind: kind, Namespace: ns, Name: name, UID: uuid.NewString(), PublicContentSHA256: strings.Repeat("d", 64)})
	}
	add("parameters", "v1", "ConfigMap", "ci-native", "dakasa-native-placement-parameters")
	add("scheduler", "v1", "ConfigMap", "ci-native", "dakasa-native-placement-scheduler")
	add("priority-class", "scheduling.k8s.io/v1", "PriorityClass", "", "dakasa-native-placement-workloads")
	for _, suffix := range []string{"nodes", "pods", "bindings", "pod-deletions", "evictions"} {
		add("policy-"+suffix, "admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy", "", "dakasa-native-placement-"+suffix)
		add("binding-"+suffix, "admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding", "", "dakasa-native-placement-"+suffix)
	}
	sort.Slice(c.guards.Items, func(i, j int) bool { return c.guards.Items[i].ID < c.guards.Items[j].ID })
	c.canaries = nativeMemberInstallerCanaryContract{Schema: "native_placement_canaries_v1", Suite: "guard_matrix_v1", Fixtures: []nativeMemberInstallerCanaryFixture{}, Cases: []nativeMemberInstallerCanaryCase{}}
	for _, row := range []struct{ id, kind, ns, name string }{{"floor", "Pod", "ci-native", "floor-fixture"}, {"node", "Node", "", "nw-fence-canary-1234567890abcdef1234"}, {"probe", "Pod", "ci-probes", "nwp-1234567890abcdef1234-cp"}, {"workload", "Pod", "ci-native", "nw-workload-fixture"}} {
		c.canaries.Fixtures = append(c.canaries.Fixtures, nativeMemberInstallerCanaryFixture{ID: row.id, APIVersion: "v1", Kind: row.kind, Namespace: row.ns, Name: row.name, UID: uuid.NewString()})
	}
	// These Source-generated references only satisfy the unrelated protected
	// descriptor shape. No guard/canary original is supplied or claimed here.
	for _, id := range nativeMemberInstallerRequiredRecipeIDs() {
		rule, err := nativeMemberInstallerCanaryRecipeSpecification(id)
		if err != nil {
			t.Fatal(err)
		}
		reason := ""
		if rule.HTTPStatus == 403 {
			reason = "native-placement-guard/" + d.GuardScopeSHA256
		}
		c.canaries.Cases = append(c.canaries.Cases, nativeMemberInstallerCanaryCase{ID: strings.ReplaceAll(id, "_", "-"), RecipeID: id, FixtureID: rule.FixtureClass, CredentialID: "writer", PolicyObjectID: "policy-" + rule.PolicySuffix, ParameterObjectID: "parameters", ExpectedHTTPStatus: rule.HTTPStatus, ExpectedReason: reason})
	}
	c.legacy = nativeMemberInstallerLegacyContract{Schema: "native_placement_legacy_v1", ExposureScope: "new_native_cohort", OwnerJournalRoot: "/ci-unmounted/owner", OwnerJournalPublicKey: ownerKey, CredentialInventoryFile: "/ci-unmounted/expected-credentials", CredentialInventorySHA256: strings.Repeat("e", 64), Items: []nativeMemberInstallerLegacyItem{}}
	for i, row := range []struct{ id, role, mode string }{{"ca", "ca_compute_mutator", "stopped_before_first_native_birth"}, {"hccm", "hccm_cloud_get_only", "pinned_get_only_api_fenced"}} {
		c.legacy.Items = append(c.legacy.Items, nativeMemberInstallerLegacyItem{ID: row.id, Role: row.role, Controller: nativeMemberInstallerObjectRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ci-legacy", Name: row.id}, ControllerUID: uuid.NewString(), Image: "ci.example/" + row.id + "@sha256:" + strings.Repeat("f", 64), SourceCommit: strings.Repeat(fmt.Sprint(i+1), 40), PublicArgsSHA256: strings.Repeat("f", 64), CredentialConsumerIDs: []string{row.id}, Mode: row.mode})
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	c.workload = nativeMemberInstallerWorkloadContract{Schema: "native_placement_workload_revisions_v2", Mode: model.CapacityNativeWorkerRevisionMode, CatalogRoot: "/ci-unmounted/catalogs", ApprovalBindingFile: write("approval-binding.json", raw), ApprovalBindingSHA256: nativeMemberRawSHA(raw), ApprovalBinding: binding}
	return c
}

func (f *nativeWorkloadAuthorityTestFixture) mutateHTTP(id string, mutate func(*nativeMemberInstallerHTTPOriginal)) {
	f.t.Helper()
	leaf, ok := f.leaves[id]
	if !ok {
		f.t.Fatal("missing original fixture", id)
	}
	type wire nativeMemberInstallerHTTPOriginal
	var v wire
	if nativeMemberInstallerOriginalJSON(leaf.raw, &v) != nil {
		f.t.Fatal("fixture original framing")
	}
	o := nativeMemberInstallerHTTPOriginal(v)
	mutate(&o)
	leaf.raw = nativeMemberOwnerFiveJSON(f.t, o)
	f.leaves[id] = leaf
}

// A fresh synthetic collector return for the ACTUAL Store.Begin context.
// Approval contents/validity, descriptor, key, policy and endpoints never change.
// Only this CI data builder can alter these fixtures; production has no setter.
func (f *nativeWorkloadAuthorityTestFixture) observe(c model.CapacityNativeWorkerWorkloadObserveContext) (model.CapacityNativeWorkerWorkloadObservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	zero := model.CapacityNativeWorkerWorkloadObservation{}
	old := f.context
	old.RequestID, old.NotAfter = c.RequestID, c.NotAfter
	now := time.Now().UTC()
	if old != c || capacity.NativeWorkerWorkloadObserveContextValid(c, now, true) != nil {
		return zero, errNativeMember
	}
	contextSHA := capacity.NativeWorkerWorkloadObserveContextSHA(c)
	for id, leaf := range f.leaves {
		fields, err := nativeMemberCustodyFields(leaf.raw, 32)
		if err != nil {
			return zero, err
		}
		for key, value := range map[string]any{"started_at": now, "completed_at": now, "context_sha256": contextSHA} {
			if oldRaw, exists := fields[key]; exists {
				encoded, err := json.Marshal(value)
				if err != nil {
					return zero, err
				}
				leaf.raw = bytes.Replace(leaf.raw, append([]byte(`"`+key+`":`), oldRaw...), append([]byte(`"`+key+`":`), encoded...), 1)
			}
		}
		f.leaves[id] = leaf
	}
	for id, leaf := range f.leaves {
		if leaf.kind != nativeMemberInstallerHTTPKind {
			continue
		}
		phase := "after"
		if strings.HasSuffix(id, "-before") || strings.Contains(id, "/before/") {
			phase = "before"
		}
		host, exists := f.leaves[f.state.contracts.backends.Items[0].ID+"/host-"+phase]
		if !exists {
			return zero, errNativeMember
		}
		type wire nativeMemberInstallerHTTPOriginal
		var original wire
		if nativeMemberInstallerOriginalJSON(leaf.raw, &original) != nil {
			return zero, errNativeMember
		}
		original.HostAssociationSHA256 = nativeMemberRawSHA(host.raw)
		leaf.raw = nativeMemberOwnerFiveJSON(f.t, original)
		f.leaves[id] = leaf
	}
	f.context = c
	if err := f.reprojectLocked(now); err != nil {
		return zero, err
	}
	f.resignLocked()
	return f.observation, nil
}

func (f *nativeWorkloadAuthorityTestFixture) httpBodyLocked(id string) ([]byte, error) {
	leaf, exists := f.leaves[id]
	if !exists || leaf.kind != nativeMemberInstallerHTTPKind {
		return nil, errNativeMember
	}
	type wire nativeMemberInstallerHTTPOriginal
	var o wire
	if nativeMemberInstallerOriginalJSON(leaf.raw, &o) != nil {
		return nil, errNativeMember
	}
	return nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
}

func (f *nativeWorkloadAuthorityTestFixture) reprojectLocked(observed time.Time) error {
	c, d := f.context, f.state.descriptor
	raw, err := f.httpBodyLocked("workload/deployment-after")
	if err != nil {
		return err
	}
	dp, err := nativeMemberInstallerAPIObject(raw)
	clear(raw)
	if err != nil {
		return err
	}
	collections := map[string][]*unstructured.Unstructured{}
	for _, row := range []struct{ kind, api, singular string }{{"replicasets", "apps/v1", "ReplicaSet"}, {"pods", "v1", "Pod"}, {"poddisruptionbudgets", "policy/v1", "PodDisruptionBudget"}} {
		raw, err := f.httpBodyLocked(nativeMemberInstallerWorkloadID("after", c.Namespace, row.kind) + "/page-000")
		if err != nil {
			return err
		}
		items, err := nativeMemberInstallerCompleteList(raw, row.api, row.singular, c.Namespace)
		clear(raw)
		if err != nil {
			return err
		}
		collections[row.kind] = items
	}
	var wrapper struct {
		SignedCatalog model.CapacityNativeWorkerSignedRevisionCatalog `json:"signed_catalog"`
	}
	if json.Unmarshal(f.leaves[nativeMemberInstallerCatalogOriginalID(c.ContractID)].raw, &wrapper) != nil {
		return errNativeMember
	}
	raw, err = wrapper.SignedCatalog.MarshalPrivateJSON()
	if err != nil {
		return err
	}
	verified, err := NativeWorkerMemberVerifyRevisionCatalog(raw, f.binding, c.RealmUID, c.PoolUID, observed)
	if err != nil {
		return err
	}
	current, _, _, _, until, err := nativeWorkloadAuthorityObjects(c, dp, collections["replicasets"], collections["pods"], collections["poddisruptionbudgets"], verified, f.binding, observed, observed)
	if err != nil {
		return err
	}
	rosterSHA, err := capacity.NativeWorkerWorkloadRosterSHA(current.Roster)
	if err != nil {
		return err
	}
	proof := model.CapacityNativeWorkerWorkloadDownProof{Schema: model.CapacityNativeWorkerWorkloadDownProofSchema, Namespace: c.Namespace, ContractID: c.ContractID, DeploymentName: c.DeploymentName, DeploymentUID: c.DeploymentUID, ResourceVersion: dp.GetResourceVersion(), Generation: dp.GetGeneration(), ObservedGeneration: current.Deployment.ObservedGeneration, DesiredReplicas: current.DesiredReplicas, ActiveRevisionSHA256: current.ActiveRevisionSHA256, RosterSHA256: rosterSHA, ObservedAt: observed}
	raw, err = json.Marshal(proof)
	if err != nil {
		return err
	}
	p := model.CapacityNativeWorkerWorkloadProjection{Objects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: c.Namespace, Name: c.DeploymentName, UID: c.DeploymentUID, ResourceVersion: dp.GetResourceVersion(), Generation: dp.GetGeneration(), PublicContentSHA256: nativeMemberRawSHA(raw)}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, ObservedAt: observed}
	f.observation = model.CapacityNativeWorkerWorkloadObservation{Schema: model.CapacityNativeWorkerWorkloadObservationSchema, BindingName: c.Observer.BindingName, RequestID: c.RequestID, SourceCommit: c.Observer.SourceCommit, ScopeSHA256: c.Observer.ScopeSHA256, Adapter: c.Observer.Adapter, ContextSHA256: capacity.NativeWorkerWorkloadObserveContextSHA(c), DescriptorSHA256: d.sha256, ProjectionSHA256: nativeMemberProjectionSHA(nativeMemberFenceProjection{Objects: p.Objects, Enforcement: p.Enforcement, LegacyControllers: p.LegacyControllers, ObservedAt: observed}), Projection: p, ValidUntil: nativeMemberMin(observed.Add(20*time.Second), c.NotAfter, until)}
	return nil
}

func (f *nativeWorkloadAuthorityTestFixture) setDesired(desired int32) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, phase := range []string{"before", "after"} {
		f.mutateHTTP("workload/deployment-"+phase, func(o *nativeMemberInstallerHTTPOriginal) {
			raw, err := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
			if err != nil {
				f.t.Fatal(err)
			}
			var dp appsv1.Deployment
			if json.Unmarshal(raw, &dp) != nil || dp.Spec.Replicas == nil {
				f.t.Fatal("fixture Deployment")
			}
			*dp.Spec.Replicas = desired
			dp.ResourceVersion = "ci-scaled-" + fmt.Sprint(desired)
			raw, err = json.Marshal(dp)
			if err != nil {
				f.t.Fatal(err)
			}
			o.ResponseB64URL = nativeMemberOwnerFiveB64(raw)
		})
	}
}

func (f *nativeWorkloadAuthorityTestFixture) removePod(uid string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, phase := range []string{"before", "after"} {
		f.mutateHTTP(nativeMemberInstallerWorkloadID(phase, f.context.Namespace, "pods")+"/page-000", func(o *nativeMemberInstallerHTTPOriginal) {
			raw, err := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
			if err != nil {
				f.t.Fatal(err)
			}
			var list corev1.PodList
			if json.Unmarshal(raw, &list) != nil {
				f.t.Fatal("fixture PodList")
			}
			keep := []corev1.Pod{}
			for _, pod := range list.Items {
				if string(pod.UID) != uid {
					keep = append(keep, pod)
				}
			}
			list.Items = keep
			raw, err = json.Marshal(list)
			if err != nil {
				f.t.Fatal(err)
			}
			o.ResponseB64URL = nativeMemberOwnerFiveB64(raw)
		})
	}
}

func TestNativeWorkloadAuthorityActualMTLSVerifiesSignedSelectedObjects(t *testing.T) {
	f := nativeWorkloadAuthorityRawFixture(t, model.Manifest{}, model.CapacityNativeWorkerMemberEndpoint{}, "")
	q, err := f.semantic(t.Context())
	if err != nil || f.calls.Load() != 1 || len(q.Candidates) != 1 || len(q.AllPodUIDs) != 2 || len(q.Roster.Pods) != 1 || len(f.binding.StableContracts) != 2 || len(q.WorkloadApprovals) != 1 || !nativeWorkloadSnapshotValid(f.state, q, f.context) || q.ValidUntil != f.observation.ValidUntil || q.ContextSHA256 != f.observation.ContextSHA256 || q.ScopeSHA256 == q.ReaderScopeSHA256 {
		t.Fatal("signed14/mTLS/selected raw workload control refused", err)
	}
	if q.AllPodUIDs[0] != "10000000-0000-4000-8000-000000000099" && q.AllPodUIDs[1] != "10000000-0000-4000-8000-000000000099" {
		t.Fatal("unrelated raw UID disappeared from absence inventory")
	}
	// Nothing in the workload cut declares owner5 or Node/provider absence.
	if len(f.observation.Projection.Enforcement) != 0 || len(f.observation.Projection.LegacyControllers) != 0 || len(q.WorkloadApprovals) != 1 || q.DownProof.DesiredReplicas != 0 {
		t.Fatal("workload observation manufactured another class")
	}
	clone, err := nativeWorkloadSnapshotClone(q)
	if err != nil {
		t.Fatal(err)
	}
	clone.AllPodUIDs[0] = uuid.NewString()
	clone.Roster.Pods[0].ResourceVersion = "mutated"
	clone.OriginalApproval.Catalog.Revisions[0].Identity.PodContract.Selector["caller"] = "mutated"
	delete(clone.CandidateRevisions, q.Candidates[0].UID)
	if !nativeWorkloadSnapshotValid(f.state, q, f.context) || nativeWorkloadSnapshotValid(f.state, clone, f.context) {
		t.Fatal("owned snapshot aliases or accepts substitution")
	}
}

func TestNativeWorkloadAuthorityRefusesResignedRawSubstitutionAndOrphans(t *testing.T) {
	for _, fault := range []string{"host-pid", "missing-original", "extra-owner-leaf", "all-uid-drift", "api-pki", "catalog-expired", "pagination", "realm", "expired-index", "signature"} {
		t.Run(fault, func(t *testing.T) {
			f := nativeWorkloadAuthorityRawFixture(t, model.Manifest{}, model.CapacityNativeWorkerMemberEndpoint{}, "")
			if _, err := f.semantic(t.Context()); err != nil {
				t.Fatal("adversary positive prerequisite", err)
			}
			switch fault {
			case "host-pid":
				id := f.state.contracts.backends.Items[0].ID + "/host-after"
				leaf := f.leaves[id]
				type wire nativeMemberInstallerHostOriginal
				var h wire
				if nativeMemberInstallerOriginalJSON(leaf.raw, &h) != nil {
					t.Fatal("host fixture")
				}
				h.PID++
				leaf.raw = nativeMemberOwnerFiveJSON(t, h)
				f.leaves[id] = leaf
				// Keep every after-phase HTTP association coherent with the
				// changed host, so only the bracket identity check can refuse it.
				for httpID, item := range f.leaves {
					if item.kind == nativeMemberInstallerHTTPKind && (strings.HasSuffix(httpID, "-after") || strings.Contains(httpID, "/after/")) {
						f.mutateHTTP(httpID, func(o *nativeMemberInstallerHTTPOriginal) { o.HostAssociationSHA256 = nativeMemberRawSHA(leaf.raw) })
					}
				}
			case "missing-original":
				delete(f.leaves, "workload/realm-after")
			case "extra-owner-leaf":
				f.leaves["owner-extra"] = nativeMemberOwnerFiveLeaf{kind: "native_placement_owner_closure_v1", backend: "installer-local", raw: []byte(`{"not_a_workload_fact":true}`)}
			case "all-uid-drift":
				id := nativeMemberInstallerWorkloadID("after", f.context.Namespace, "pods") + "/page-000"
				f.mutateHTTP(id, func(o *nativeMemberInstallerHTTPOriginal) {
					body, e := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
					if e != nil {
						t.Fatal(e)
					}
					var list corev1.PodList
					if json.Unmarshal(body, &list) != nil || len(list.Items) != 2 {
						t.Fatal("PodList fixture")
					}
					list.Items[1].UID = types.UID(uuid.NewString())
					body, e = json.Marshal(list)
					if e != nil {
						t.Fatal(e)
					}
					o.ResponseB64URL = nativeMemberOwnerFiveB64(body)
				})
			case "api-pki":
				f.mutateHTTP("workload/realm-after", func(o *nativeMemberInstallerHTTPOriginal) { o.ServerLeafSHA256 = strings.Repeat("f", 64) })
			case "catalog-expired":
				id := nativeMemberInstallerCatalogOriginalID(f.context.ContractID)
				leaf := f.leaves[id]
				var v struct {
					Schema        string                                          `json:"schema"`
					BackendID     string                                          `json:"backend_id"`
					ContextSHA256 string                                          `json:"context_sha256"`
					StartedAt     time.Time                                       `json:"started_at"`
					CompletedAt   time.Time                                       `json:"completed_at"`
					ContractID    string                                          `json:"contract_id"`
					SignedCatalog model.CapacityNativeWorkerSignedRevisionCatalog `json:"signed_catalog"`
				}
				if json.Unmarshal(leaf.raw, &v) != nil {
					t.Fatal("catalog fixture")
				}
				v.SignedCatalog.Catalog.NotAfter = f.syntheticNow.Add(-time.Second)
				rf := nativeRevisionTestFixture{binding: f.binding, signed: v.SignedCatalog, key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, 32))}
				nativeRevisionSign(t, &rf)
				v.SignedCatalog = rf.signed
				catalogRaw, err := json.Marshal(v)
				if err != nil {
					t.Fatal("synthetic expired catalog encoding", err)
				}
				leaf.raw = catalogRaw
				f.leaves[id] = leaf
			case "pagination":
				id := nativeMemberInstallerWorkloadID("after", f.context.Namespace, "replicasets") + "/page-000"
				f.mutateHTTP(id, func(o *nativeMemberInstallerHTTPOriginal) { o.Path = strings.Replace(o.Path, "limit=3", "limit=4", 1) })
			case "realm":
				f.mutateHTTP("workload/realm-after", func(o *nativeMemberInstallerHTTPOriginal) {
					o.ResponseB64URL = nativeMemberOwnerFiveB64([]byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"foreign","uid":"10000000-0000-4000-8000-000000000099","resourceVersion":"rv"}}`))
				})
			case "expired-index":
				f.observation.ValidUntil = f.syntheticNow.Add(-time.Second)
			}
			f.resign()
			if fault == "signature" {
				func() {
					f.mu.Lock()
					defer f.mu.Unlock()
					var r nativeMemberCustodyReply
					if json.Unmarshal(f.wire, &r) != nil {
						t.Fatal("signed fixture")
					}
					raw, _ := base64.RawURLEncoding.DecodeString(r.Signature)
					raw[0] ^= 1
					r.Signature = nativeMemberOwnerFiveB64(raw)
					f.wire, _ = r.MarshalPrivateJSON()
					f.responses[f.queryLocked()] = f.wire
				}()
			}
			before := f.calls.Load()
			if _, err := f.semantic(t.Context()); err == nil || f.calls.Load() != before+1 {
				t.Fatal("bad signed original accepted or custody replayed")
			}
		})
	}
}

func TestNativeWorkloadAuthorityReadonlyReboundKeepsAllUIDsWithoutCandidates(t *testing.T) {
	f := nativeWorkloadAuthorityRawFixture(t, model.Manifest{}, model.CapacityNativeWorkerMemberEndpoint{}, "")
	before, err := f.semantic(t.Context())
	if err != nil {
		t.Fatal("zero control", err)
	}
	for _, phase := range []string{"before", "after"} {
		f.mutateHTTP("workload/deployment-"+phase, func(o *nativeMemberInstallerHTTPOriginal) {
			body, e := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
			if e != nil {
				t.Fatal(e)
			}
			var dp appsv1.Deployment
			if json.Unmarshal(body, &dp) != nil || dp.Spec.Replicas == nil {
				t.Fatal("Deployment fixture")
			}
			*dp.Spec.Replicas = 1
			body, e = json.Marshal(dp)
			if e != nil {
				t.Fatal(e)
			}
			o.ResponseB64URL = nativeMemberOwnerFiveB64(body)
		})
	}
	proof := before.DownProof
	proof.DesiredReplicas = 1
	raw, _ := json.Marshal(proof)
	f.observation.Projection.Objects[0].PublicContentSHA256 = nativeMemberRawSHA(raw)
	f.observation.ProjectionSHA256 = nativeMemberProjectionSHA(nativeMemberFenceProjection{Objects: f.observation.Projection.Objects, Enforcement: f.observation.Projection.Enforcement, LegacyControllers: f.observation.Projection.LegacyControllers, ObservedAt: f.observation.Projection.ObservedAt})
	f.resign()
	current, err := f.semantic(t.Context())
	if err != nil || len(current.Candidates) != 0 || len(current.CandidateRevisions) != 0 || current.DownProof.DesiredReplicas != 1 || !reflect.DeepEqual(current.AllPodUIDs, before.AllPodUIDs) || !nativeWorkloadSnapshotValid(f.state, current, f.context) {
		t.Fatal("readonly rebound lost actual absence inventory or offered eviction", err)
	}
	if capacity.NativeWorkerWorkloadDownProofValid(current.DownProof, current.Roster, current.ObservedAt, current.ValidUntil) {
		t.Fatal("readonly desired1 became a mutation proof")
	}
}

func TestNativeWorkloadAuthoritySnapshotReplayRetainsOriginalClockAndSignature(t *testing.T) {
	f := nativeWorkloadAuthorityRawFixture(t, model.Manifest{}, model.CapacityNativeWorkerMemberEndpoint{}, "")
	q, err := f.semantic(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"clock", "seal", "candidate", "all-uid", "catalog", "projection", "context", "scope"} {
		t.Run(fault, func(t *testing.T) {
			bad, err := nativeWorkloadSnapshotClone(q)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "clock":
				bad.ValidUntil = f.context.NotAfter.Add(time.Second)
			case "seal":
				bad.Revision.Sequence++
			case "candidate":
				bad.Candidates[0].ResourceVersion = "different-current-rv"
			case "all-uid":
				bad.AllPodUIDs = []string{}
			case "catalog":
				bad.OriginalApproval.Signature = strings.Repeat("A", 86)
			case "projection":
				bad.ProjectionSHA256 = strings.Repeat("f", 64)
			case "context":
				bad.ContextSHA256 = strings.Repeat("f", 64)
			case "scope":
				bad.ScopeSHA256 = f.context.Observer.ScopeSHA256
			}
			if nativeWorkloadSnapshotValid(f.state, bad, f.context) {
				t.Fatal("AEAD data substitution accepted")
			}
		})
	}
	// Replay is pure and checked at the retained clock. No now argument can
	// refresh its expiry or manufacture a current opaque cut.
	if !nativeWorkloadSnapshotValid(f.state, q, f.context) || !q.ValidUntil.Equal(f.observation.ValidUntil) {
		t.Fatal("original snapshot clocks changed")
	}
}

func TestNativeWorkloadAuthorityPDBGenerationBelongsToCandidateEligibility(t *testing.T) {
	for _, fault := range []string{"positive", "missing-generation", "stale-observed-generation", "no-disruption"} {
		t.Run(fault, func(t *testing.T) {
			f := nativeWorkloadAuthorityRawFixture(t, model.Manifest{}, model.CapacityNativeWorkerMemberEndpoint{}, "")
			pdb := policyv1.PodDisruptionBudget{TypeMeta: metav1.TypeMeta{APIVersion: "policy/v1", Kind: "PodDisruptionBudget"}, ObjectMeta: metav1.ObjectMeta{Name: "workload-disruptions", Namespace: f.context.Namespace, UID: types.UID(uuid.NewString()), ResourceVersion: "actual-ci-pdb-rv", Generation: 1}, Spec: policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: f.contract.Selector}}, Status: policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: 1}}
			switch fault {
			case "missing-generation":
				pdb.Generation, pdb.Status.ObservedGeneration = 0, 0
			case "stale-observed-generation":
				pdb.Generation = 2
			case "no-disruption":
				pdb.Status.DisruptionsAllowed = 0
			}
			body := nativeMemberInstallerListFixture(t, "policy/v1", "PodDisruptionBudget", pdb)
			if fault == "missing-generation" && bytes.Contains(body, []byte(`"generation":`)) {
				t.Fatal("negative must omit generation, not fabricate a typed zero observation")
			}
			for _, phase := range []string{"before", "after"} {
				f.mutateHTTP(nativeMemberInstallerWorkloadID(phase, f.context.Namespace, "poddisruptionbudgets")+"/page-000", func(o *nativeMemberInstallerHTTPOriginal) { o.ResponseB64URL = nativeMemberOwnerFiveB64(body) })
			}
			f.resign()
			q, err := f.semantic(t.Context())
			if err != nil || len(q.AllPodUIDs) != 2 {
				t.Fatal("PDB eligibility must preserve independently observed readonly UID inventory", err)
			}
			if fault == "positive" {
				if len(q.Candidates) != 1 || len(q.CandidateRevisions) != 1 {
					t.Fatal("valid current matching PDB control refused")
				}
			} else if len(q.Candidates) != 0 || len(q.CandidateRevisions) != 0 {
				t.Fatal("invalid or unobserved matching PDB offered an eviction candidate")
			}
		})
	}
}
