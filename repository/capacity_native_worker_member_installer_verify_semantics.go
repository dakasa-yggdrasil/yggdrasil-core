package repository

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type nativeMemberInstallerSemanticCut struct {
	projection nativeMemberFenceProjection
	revisions  *nativeMemberRevisionCut
	validUntil time.Time
	reference  string
}

func (nativeMemberInstallerSemanticCut) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerSemanticCut) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

type nativeMemberInstallerSemanticPhase struct {
	host       nativeMemberInstallerHostOriginal
	hostSHA    string
	coverage   nativeMemberInstallerCoverageOriginal
	members    []nativeMemberInstallerEtcdMember
	cluster    string
	objects    map[string]model.CapacityNativeWorkerFenceObject
	parameters map[string]string
	fixtures   map[string][]byte
	lineage    map[string][]model.CapacityNativeWorkerMemberController
	workloads  map[string]nativeMemberWorkloadCurrent
	legacy     []model.CapacityNativeWorkerLegacyController
}

func (nativeMemberInstallerSemanticPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerSemanticPhase) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (p *nativeMemberInstallerSemanticPhase) close() {
	for _, raw := range p.fixtures {
		clear(raw)
	}
	p.fixtures = nil
}

// This is the semantic boundary AFTER the leaf codec's signature, exact tuple
// and byte hashes. No DTO, signed manifest or successful HTTP framing alone
// reaches the authority constructor; every expected native original is used.
func nativeMemberInstallerVerifySemanticCut(ctx context.Context, response nativeMemberInstallerCustodyResponse, d nativeMemberInstallerDescriptor, contracts nativeMemberInstallerContracts, allocator model.CapacityNativeWorkerAllocatorFenceContext) (nativeMemberInstallerSemanticCut, error) {
	var zero nativeMemberInstallerSemanticCut
	if ctx == nil || ctx.Err() != nil || len(contracts.backends.Items) != 1 {
		return zero, errNativeMember
	}
	set, e := nativeMemberInstallerOriginalsContext(ctx, response.custody, contracts.backends.OriginalEncoding, response.completedAt)
	if e != nil {
		return zero, e
	}
	defer set.close()
	contextSHA := nativeMemberDigest(allocator)
	if set.index.DescriptorSHA256 != d.sha256 || set.index.ContextSHA256 != contextSHA || set.index.Epoch != allocator.Epoch || set.index.ScopeSHA256 != allocator.Observer.ScopeSHA256 {
		return zero, errNativeMember
	}
	age := time.Duration(d.MaxOriginalAgeSeconds) * time.Second
	backend := contracts.backends.Items[0]
	raw, e := set.take("singleton-inventory", "native_placement_singleton_inventory_v2", "installer-local")
	if e != nil {
		return zero, e
	}
	inventory, e := nativeMemberInstallerVerifyInventory(raw, contracts)
	if e != nil {
		return zero, e
	}
	raw, e = set.take("transport-certificates", "native_placement_transport_certificates_v1", "installer-local")
	if e != nil {
		return zero, e
	}
	_, completed, end, e := nativeMemberInstallerVerifyTransport(raw, d, contextSHA, response.peer, set.now)
	if e != nil || set.includeClock(completed, end) != nil {
		return zero, errNativeMember
	}
	pins := map[string]nativeMemberInstallerPublicCertificatePin{
		"api-ca":           {Path: backend.CAFile, SHA256: backend.CASHA256},
		"etcd-peer-ca":     {Path: inventory.Etcd.Peer.CAFile, SHA256: inventory.Etcd.Peer.CASHA256},
		"etcd-peer-client": {Path: inventory.Etcd.Peer.CertificateFile, SHA256: inventory.Etcd.Peer.CertificateSHA256, Principal: "etcd-peer", Groups: []string{}},
	}
	for _, credential := range backend.Credentials {
		pins["api-client/"+credential.ID] = nativeMemberInstallerPublicCertificatePin{Path: credential.CertificateFile, SHA256: credential.CertificateSHA256, Principal: credential.Principal, Groups: credential.Groups}
	}
	raw, e = set.take(backend.ID+"/certificates", nativeMemberInstallerBackendPKIKind, backend.ID)
	if e != nil {
		return zero, e
	}
	materials, e := nativeMemberInstallerVerifyBackendPKI(raw, backend.ID, contextSHA, pins, set.now, age)
	if e != nil {
		return zero, e
	}
	defer materials.close()
	if set.includeClock(materials.completedAt, materials.validUntil) != nil {
		return zero, errNativeMember
	}
	reader := nativeMemberInstallerSemanticReader{set: set, backend: backend, materials: materials, contextSHA: contextSHA, age: age}
	catalogs := map[string]*NativeWorkerMemberVerifiedRevisionCatalog{}
	revisions := &nativeMemberRevisionCut{Binding: contracts.workload.ApprovalBinding, Catalogs: []*NativeWorkerMemberVerifiedRevisionCatalog{}, Lineage: map[string][]model.CapacityNativeWorkerMemberController{}}
	for _, stable := range contracts.workload.ApprovalBinding.StableContracts {
		raw, e = set.take(nativeMemberInstallerCatalogOriginalID(stable.ID), nativeMemberInstallerCatalogReadKind, backend.ID)
		if e != nil {
			return zero, e
		}
		catalog, _, completed, end, e := nativeMemberInstallerVerifyCatalog(raw, backend.ID, contextSHA, stable.ID, d.RealmUID, d.PoolUID, contracts.workload.ApprovalBinding, set.now, age)
		if e != nil || set.includeClock(completed, end) != nil {
			return zero, errNativeMember
		}
		catalogs[stable.ID] = catalog
		revisions.Catalogs = append(revisions.Catalogs, catalog)
	}
	before, e := nativeMemberInstallerReadSemanticPhase(reader, contracts, inventory, d, "before", catalogs)
	if e != nil {
		return zero, e
	}
	defer before.close()
	if nativeMemberInstallerVerifyOwner(set, contracts, inventory, allocator, d, materials, before.host, before.hostSHA, before.coverage) != nil {
		return zero, errNativeMember
	}
	parameters := before.parameters
	if parameters["pool_uid"] != allocator.PoolUID || parameters["system_source_commit"] != d.SystemSourceCommit || parameters["core_source_commit"] != allocator.CoreSourceCommit || parameters["kube_source_commit"] != allocator.Observer.SourceCommit || parameters["bootstrap_policy_sha256"] != allocator.BootstrapPolicySHA256 || parameters["guard_scope_sha256"] != d.GuardScopeSHA256 {
		return zero, errNativeMember
	}
	enforcement, e := nativeMemberInstallerSemanticCanaries(reader, contracts, before)
	if e != nil {
		return zero, e
	}
	beforeCompleted := set.observedAt
	after, e := nativeMemberInstallerReadSemanticPhase(reader, contracts, inventory, d, "after", catalogs)
	if e != nil {
		return zero, e
	}
	defer after.close()
	if after.host.StartedAt.Before(beforeCompleted) || !nativeMemberInstallerSameHost(before.host, after.host) || !nativeMemberInstallerSameCoverage(before.coverage, after.coverage) || !reflect.DeepEqual(before.members, after.members) || before.cluster != after.cluster || !reflect.DeepEqual(before.objects, after.objects) || !reflect.DeepEqual(before.parameters, after.parameters) || !reflect.DeepEqual(before.lineage, after.lineage) || !reflect.DeepEqual(before.workloads, after.workloads) || !reflect.DeepEqual(before.legacy, after.legacy) {
		return zero, errNativeMember
	}
	for id, body := range before.fixtures {
		if !bytes.Equal(body, after.fixtures[id]) {
			return zero, errNativeMember
		}
	}
	objects, e := nativeMemberInstallerOrderedObjects(after.objects, set.projection.Objects)
	if e != nil || !set.exhausted() || !set.observedAt.Equal(set.index.ObservedAt) || !set.observedAt.Equal(set.projection.ObservedAt) || !set.until.After(set.now) || ctx.Err() != nil {
		return zero, errNativeMember
	}
	projection := nativeMemberFenceProjection{Objects: objects, Enforcement: enforcement, LegacyControllers: after.legacy, ObservedAt: set.observedAt}
	if !reflect.DeepEqual(projection.Objects, set.projection.Objects) || !reflect.DeepEqual(projection.Enforcement, set.projection.Enforcement) || !reflect.DeepEqual(projection.LegacyControllers, set.projection.LegacyControllers) || nativeMemberProjectionSHA(projection) != set.index.ProjectionSHA256 {
		return zero, errNativeMember
	}
	// The producer may choose a shorter end, never a newer one than minALL.
	if set.index.ValidUntil.After(set.until) {
		return zero, errNativeMember
	}
	revisions.Lineage = after.lineage
	revisions.Workloads = after.workloads
	owned, e := nativeMemberRevisionCutClone(revisions)
	if e != nil {
		return zero, e
	}
	return nativeMemberInstallerSemanticCut{projection: projection, revisions: owned, validUntil: set.until, reference: "native-placement/" + contextSHA + "/" + strconv.FormatInt(allocator.Epoch, 10) + "/" + set.index.ProjectionSHA256}, nil
}

func nativeMemberInstallerReadSemanticPhase(reader nativeMemberInstallerSemanticReader, contracts nativeMemberInstallerContracts, inventory nativeMemberInstallerSingletonInventory, d nativeMemberInstallerDescriptor, phase string, catalogs map[string]*NativeWorkerMemberVerifiedRevisionCatalog) (nativeMemberInstallerSemanticPhase, error) {
	var zero nativeMemberInstallerSemanticPhase
	set, backend := reader.set, reader.backend
	out := nativeMemberInstallerSemanticPhase{objects: map[string]model.CapacityNativeWorkerFenceObject{}, parameters: map[string]string{}, fixtures: map[string][]byte{}, lineage: map[string][]model.CapacityNativeWorkerMemberController{}, legacy: []model.CapacityNativeWorkerLegacyController{}}
	out.workloads = map[string]nativeMemberWorkloadCurrent{}
	ok := false
	defer func() {
		if !ok {
			out.close()
		}
	}()
	raw, e := set.take(backend.ID+"/host-"+phase, nativeMemberInstallerHostKind, backend.ID)
	if e != nil {
		return zero, e
	}
	out.hostSHA = nativeMemberRawSHA(raw)
	var end time.Time
	out.host, end, e = nativeMemberInstallerVerifyHost(raw, nativeMemberInstallerHostExpected{BackendID: backend.ID, LaunchPath: backend.ExecutablePath, ExecutableSHA256: backend.ExecutableSHA256, ExecutableBytes: backend.ExecutableBytes}, set.now, reader.age)
	if e != nil || set.includeClock(out.host.CompletedAt, end) != nil {
		return zero, errNativeMember
	}
	raw, e = set.take(backend.ID+"/coverage-"+phase, nativeMemberInstallerCoverageKind, backend.ID)
	if e != nil {
		return zero, e
	}
	out.coverage, end, e = nativeMemberInstallerVerifyCoverage(raw, backend.ID, reader.contextSHA, out.hostSHA, out.host, nativeMemberInstallerCoveragePins(inventory), set.now, reader.age)
	if e != nil || set.includeClock(out.coverage.CompletedAt, end) != nil {
		return zero, errNativeMember
	}
	membersRaw, e := set.take(backend.ID+"/members-"+phase, nativeMemberInstallerHTTPKind, backend.ID)
	if e != nil {
		return zero, e
	}
	metadata, e := set.take(backend.ID+"/members-"+phase+"-metadata", nativeMemberInstallerEtcdMetadataKind, backend.ID)
	if e != nil {
		return zero, e
	}
	peer := inventory.Etcd.Peer
	want := nativeMemberInstallerHTTPExpected{BackendID: backend.ID, ContextSHA256: reader.contextSHA, HostSHA256: out.hostSHA, Method: http.MethodGet, Path: "/members", Principal: "etcd-peer", Groups: []string{}, ServerName: peer.ServerName, ServerLeafSHA256: peer.ServerCertificateSHA256, CASHA256: peer.CASHA256, ClientCertificateSHA256: peer.CertificateSHA256, CAPEM: reader.materials.files["etcd-peer-ca"]}
	var memberHTTP nativeMemberInstallerHTTPOriginal
	out.members, out.cluster, memberHTTP, end, e = nativeMemberInstallerVerifyEtcdMembers(membersRaw, metadata, want, set.now, reader.age)
	if e != nil || len(out.members) != 1 || out.members[0].Name != out.coverage.EtcdMemberName || memberHTTP.StartedAt.Before(out.coverage.CompletedAt) || set.includeClock(memberHTTP.CompletedAt, end) != nil {
		return zero, errNativeMember
	}
	raw, e = set.take(backend.ID+"/etcd-health-"+phase, nativeMemberInstallerEtcdHealthKind, backend.ID)
	if e != nil {
		return zero, e
	}
	health, end, e := nativeMemberInstallerVerifyEtcdHealth(raw, out.host, out.hostSHA, reader.contextSHA, set.now, reader.age)
	if e != nil || health.StartedAt.Before(memberHTTP.CompletedAt) || set.includeClock(health.CompletedAt, end) != nil {
		return zero, errNativeMember
	}
	version, _, e := reader.get(backend.ID+"/api-version-"+phase, "/version", out.host, out.hostSHA)
	if e != nil {
		return zero, e
	}
	var v map[string]any
	parseErr := nativeMemberInstallerAPIJSON(version, &v, false)
	clear(version)
	if parseErr != nil || nativeMemberInstallerString(v["gitVersion"]) != "v1.34.6+k3s1" || nativeMemberInstallerString(v["gitCommit"]) != "234e61326ca4e005522be1e69645c1ca5754121f" {
		return zero, errNativeMember
	}
	endpoint, _, e := reader.get(backend.ID+"/api-endpoints-"+phase, "/api/v1/namespaces/default/endpoints/kubernetes", out.host, out.hostSHA)
	if e != nil {
		return zero, e
	}
	nodes, _, nodeErr := reader.get(backend.ID+"/control-plane-nodes-"+phase, "/api/v1/nodes", out.host, out.hostSHA)
	rosterErr := nativeMemberInstallerSingletonAPIRoster(endpoint, nodes, inventory, backend)
	clear(endpoint)
	clear(nodes)
	if nodeErr != nil || rosterErr != nil {
		return zero, errNativeMember
	}
	paths, e := nativeMemberInstallerGuardPaths(contracts, d.GuardScopeSHA256)
	if e != nil {
		return zero, e
	}
	for _, path := range paths {
		body, _, e := reader.get(nativeMemberInstallerGuardID(phase, path), path, out.host, out.hostSHA)
		if e != nil {
			return zero, e
		}
		objects, parameters, e := nativeMemberInstallerGuardCollection(body, path, contracts, d.GuardScopeSHA256)
		clear(body)
		if e != nil {
			return zero, e
		}
		for id, fact := range objects {
			if out.objects[id].UID != "" {
				return zero, errNativeMember
			}
			out.objects[id] = fact
		}
		for k, v := range parameters {
			if _, exists := out.parameters[k]; exists {
				return zero, errNativeMember
			}
			out.parameters[k] = v
		}
	}
	for _, fixture := range contracts.canaries.Fixtures {
		path, e := nativeMemberInstallerObjectPath(fixture.APIVersion, fixture.Kind, fixture.Namespace, fixture.Name)
		if e != nil {
			return zero, e
		}
		body, _, e := reader.get("fixture-"+phase+"/"+fixture.ID, path, out.host, out.hostSHA)
		if e != nil {
			return zero, e
		}
		if nativeMemberInstallerFixtureCurrent(body, fixture) != nil {
			clear(body)
			return zero, errNativeMember
		}
		canonical, e := nativeMemberInstallerCanonicalAPI(body)
		clear(body)
		if e != nil {
			return zero, e
		}
		out.fixtures[fixture.ID] = canonical
	}
	namespaces := map[string]bool{}
	for _, stable := range contracts.workload.ApprovalBinding.StableContracts {
		namespaces[stable.Namespace] = true
	}
	ordered := make([]string, 0, len(namespaces))
	for ns := range namespaces {
		ordered = append(ordered, ns)
	}
	sort.Strings(ordered)
	for _, ns := range ordered {
		collections := map[string][]*unstructured.Unstructured{}
		for _, kind := range []string{"deployments", "replicasets", "pods"} {
			items, e := reader.workloadCollection(phase, ns, kind, out.host, out.hostSHA)
			if e != nil {
				return zero, e
			}
			collections[kind] = items
		}
		lineage, until, e := nativeMemberInstallerWorkloadNamespaceObjects(ns, collections["deployments"], collections["replicasets"], collections["pods"], catalogs, contracts, set.now)
		if e != nil || !until.After(set.now) {
			return zero, errNativeMember
		}
		workloads, e := nativeMemberInstallerWorkloadCurrentObjects(ns, collections["deployments"], collections["replicasets"], collections["pods"], catalogs, contracts, set.index.ObservedAt)
		if e != nil {
			return zero, e
		}
		for id, current := range workloads {
			if _, exists := out.workloads[id]; exists {
				return zero, errNativeMember
			}
			out.workloads[id] = current
		}
		set.until = nativeMemberMin(set.until, until)
		for sha, controllers := range lineage {
			if out.lineage[sha] != nil {
				return zero, errNativeMember
			}
			out.lineage[sha] = controllers
		}
	}
	for _, legacy := range contracts.legacy.Items {
		path, e := nativeMemberInstallerObjectPath(legacy.Controller.APIVersion, legacy.Controller.Kind, legacy.Controller.Namespace, legacy.Controller.Name)
		if e != nil {
			return zero, e
		}
		deployment, _, e1 := reader.get("legacy/"+legacy.ID+"/deployment-"+phase, path, out.host, out.hostSHA)
		sets, _, e2 := reader.get("legacy/"+legacy.ID+"/replicasets-"+phase, "/apis/apps/v1/namespaces/"+legacy.Controller.Namespace+"/replicasets", out.host, out.hostSHA)
		pods, _, e3 := reader.get("legacy/"+legacy.ID+"/pods-"+phase, "/api/v1/namespaces/"+legacy.Controller.Namespace+"/pods", out.host, out.hostSHA)
		controller, parseErr := nativeMemberInstallerLegacyRoster(deployment, sets, pods, legacy)
		clear(deployment)
		clear(sets)
		clear(pods)
		if e1 != nil || e2 != nil || e3 != nil || parseErr != nil {
			return zero, errNativeMember
		}
		out.legacy = append(out.legacy, controller)
	}
	ok = true
	return out, nil
}

func nativeMemberInstallerSemanticCanaries(reader nativeMemberInstallerSemanticReader, contracts nativeMemberInstallerContracts, before nativeMemberInstallerSemanticPhase) ([]model.CapacityNativeWorkerFenceEnforcement, error) {
	fixtures := map[string]nativeMemberInstallerCanaryFixture{}
	for _, f := range contracts.canaries.Fixtures {
		fixtures[f.ID] = f
	}
	out := []model.CapacityNativeWorkerFenceEnforcement{}
	for _, test := range contracts.canaries.Cases {
		fixture, exists := fixtures[test.FixtureID]
		if !exists {
			return nil, errNativeMember
		}
		path, e := nativeMemberInstallerObjectPath(fixture.APIVersion, fixture.Kind, fixture.Namespace, fixture.Name)
		if e != nil {
			return nil, e
		}
		body, read, e := reader.get("canary-read/"+test.ID, path, before.host, before.hostSHA)
		if e != nil {
			return nil, e
		}
		fixtureErr := nativeMemberInstallerFixtureCurrent(body, fixture)
		request, e := nativeMemberInstallerBuildCanaryRecipe(test.RecipeID, fixture, body, before.parameters)
		clear(body)
		if fixtureErr != nil || e != nil {
			clear(request.Body)
			return nil, errNativeMember
		}
		want, e := reader.expected(test.CredentialID, request.Method, request.Target, before.hostSHA)
		if e != nil {
			clear(request.Body)
			return nil, e
		}
		raw, e := reader.set.take("canary/"+test.ID, nativeMemberInstallerHTTPKind, reader.backend.ID)
		if e != nil {
			clear(request.Body)
			return nil, e
		}
		if !nativeMemberInstallerCanaryAfterRead(raw, read.CompletedAt) {
			clear(request.Body)
			return nil, errNativeMember
		}
		denial, completed, end, e := nativeMemberInstallerVerifyCanary(raw, test, request, want, before.objects[test.PolicyObjectID], before.objects[test.ParameterObjectID], fixture, reader.set.now, reader.age)
		clear(request.Body)
		if e != nil || completed.Before(read.CompletedAt) || reader.set.includeClock(completed, end) != nil {
			return nil, errNativeMember
		}
		if denial != nil {
			out = append(out, *denial)
		}
	}
	if len(contracts.canaries.Cases) != 20 || len(out) != 12 {
		return nil, errNativeMember
	}
	return out, nil
}

// Completing after the GET is insufficient: a request already in flight
// cannot have been constructed from that GET's actual UID/resourceVersion.
func nativeMemberInstallerCanaryAfterRead(raw []byte, readCompleted time.Time) bool {
	type wire nativeMemberInstallerHTTPOriginal
	var original wire
	return nativeMemberRevisionUTC(readCompleted) && nativeMemberInstallerOriginalJSON(raw, &original) == nil && nativeMemberRevisionUTC(original.StartedAt) && !original.StartedAt.Before(readCompleted)
}
