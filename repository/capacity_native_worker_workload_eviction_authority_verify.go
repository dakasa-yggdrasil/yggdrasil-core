package repository

import (
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
)

type nativeWorkloadAuthorityPhase struct {
	host       nativeMemberInstallerHostOriginal
	workload   nativeMemberWorkloadCurrent
	candidates []model.CapacityNativeWorkerMemberPod
	revisions  map[string]model.CapacityNativeWorkerRevisionSeal
	allUIDs    []string
	pdbs       []*unstructured.Unstructured
	until      time.Time
}

func nativeWorkloadAuthorityVerifyCut(ctx context.Context, response nativeMemberInstallerCustodyResponse, s *nativeWorkloadAuthorityLife, c model.CapacityNativeWorkerWorkloadObserveContext, o model.CapacityNativeWorkerWorkloadObservation) (nativeWorkloadVerifiedSnapshot, *NativeWorkerMemberVerifiedRevisionCatalog, error) {
	zero := nativeWorkloadVerifiedSnapshot{}
	if ctx == nil || ctx.Err() != nil || s == nil || len(s.contracts.backends.Items) != 1 {
		return zero, nil, errNativeMember
	}
	set, err := nativeMemberInstallerOriginalsContext(ctx, response.custody, s.contracts.backends.OriginalEncoding, response.completedAt)
	if err != nil {
		return zero, nil, err
	}
	defer set.close()
	d := s.descriptor
	contextSHA := capacity.NativeWorkerWorkloadObserveContextSHA(c)
	backend := s.contracts.backends.Items[0]
	age := time.Duration(d.MaxOriginalAgeSeconds) * time.Second
	if set.index.ContextSHA256 != contextSHA || set.index.DescriptorSHA256 != d.sha256 || set.index.Epoch != c.Epoch || set.index.ScopeSHA256 != c.Observer.ScopeSHA256 || set.index.ProjectionSHA256 != o.ProjectionSHA256 || !set.index.ValidUntil.Equal(o.ValidUntil) || set.index.ValidUntil.After(c.NotAfter) {
		return zero, nil, errNativeMember
	}
	raw, err := set.take("singleton-inventory", "native_placement_singleton_inventory_v2", "installer-local")
	if err != nil {
		return zero, nil, err
	}
	if _, err := nativeMemberInstallerVerifyInventory(raw, s.contracts); err != nil {
		return zero, nil, err
	}
	raw, err = set.take("transport-certificates", "native_placement_transport_certificates_v1", "installer-local")
	if err != nil {
		return zero, nil, err
	}
	_, completed, end, err := nativeMemberInstallerVerifyTransport(raw, d, contextSHA, response.peer, set.now)
	if err != nil || set.includeClock(completed, end) != nil {
		return zero, nil, errNativeMember
	}
	raw, err = set.take(backend.ID+"/workload-certificates", nativeWorkloadAPICertificatesKind, backend.ID)
	if err != nil {
		return zero, nil, err
	}
	materials, err := nativeWorkloadAuthorityPKI(raw, backend, contextSHA, set.now, age)
	if err != nil {
		return zero, nil, err
	}
	defer materials.close()
	if set.includeClock(materials.completedAt, materials.validUntil) != nil {
		return zero, nil, errNativeMember
	}
	raw, err = set.take(nativeMemberInstallerCatalogOriginalID(c.ContractID), nativeMemberInstallerCatalogReadKind, backend.ID)
	if err != nil {
		return zero, nil, err
	}
	catalog, _, completed, end, err := nativeMemberInstallerVerifyCatalog(raw, backend.ID, contextSHA, c.ContractID, c.RealmUID, c.PoolUID, s.approval, set.now, age)
	if err != nil || set.includeClock(completed, end) != nil {
		return zero, nil, errNativeMember
	}
	reader := nativeMemberInstallerSemanticReader{set: set, backend: backend, materials: materials, contextSHA: contextSHA, age: age}
	before, err := nativeWorkloadAuthorityReadPhase(reader, s, c, catalog, "before")
	if err != nil {
		return zero, nil, err
	}
	beforeCompleted := set.observedAt
	after, err := nativeWorkloadAuthorityReadPhase(reader, s, c, catalog, "after")
	if err != nil {
		return zero, nil, err
	}
	bw, aw := before.workload, after.workload
	bw.ObservedAt, aw.ObservedAt = time.Time{}, time.Time{}
	if after.host.StartedAt.Before(beforeCompleted) || !nativeMemberInstallerSameHost(before.host, after.host) || !reflect.DeepEqual(bw, aw) || !reflect.DeepEqual(before.allUIDs, after.allUIDs) || !reflect.DeepEqual(before.pdbs, after.pdbs) || !reflect.DeepEqual(before.candidates, after.candidates) || !reflect.DeepEqual(before.revisions, after.revisions) {
		return zero, nil, errNativeMember
	}
	if set.includeClock(set.observedAt, nativeMemberMin(before.until, after.until)) != nil || !set.exhausted() || !set.observedAt.Equal(set.index.ObservedAt) || !set.observedAt.Equal(set.projection.ObservedAt) || set.index.ValidUntil.After(set.until) || !set.until.After(set.now) || ctx.Err() != nil {
		return zero, nil, errNativeMember
	}
	current := after.workload
	current.ObservedAt = set.observedAt
	r := current.Roster
	dp := current.Deployment
	rosterSHA, err := capacity.NativeWorkerWorkloadRosterSHA(r)
	if err != nil {
		return zero, nil, err
	}
	// This readonly record may contain desired>0 after a rebound. Only a
	// zero-valued desired count can later pass the independent effect validator.
	proof := model.CapacityNativeWorkerWorkloadDownProof{Schema: model.CapacityNativeWorkerWorkloadDownProofSchema, Namespace: c.Namespace, ContractID: c.ContractID, DeploymentName: c.DeploymentName, DeploymentUID: c.DeploymentUID, ResourceVersion: dp.ResourceVersion, Generation: dp.Generation, ObservedGeneration: dp.ObservedGeneration, DesiredReplicas: current.DesiredReplicas, ActiveRevisionSHA256: current.ActiveRevisionSHA256, RosterSHA256: rosterSHA, ObservedAt: set.observedAt}
	proofRaw, err := json.Marshal(proof)
	if err != nil {
		return zero, nil, errNativeMember
	}
	projection := nativeMemberFenceProjection{Objects: []model.CapacityNativeWorkerFenceObject{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: c.Namespace, Name: c.DeploymentName, UID: c.DeploymentUID, ResourceVersion: dp.ResourceVersion, Generation: dp.Generation, PublicContentSHA256: nativeMemberRawSHA(proofRaw)}}, Enforcement: []model.CapacityNativeWorkerFenceEnforcement{}, LegacyControllers: []model.CapacityNativeWorkerLegacyController{}, ObservedAt: set.observedAt}
	if !reflect.DeepEqual(projection.Objects, set.projection.Objects) || !reflect.DeepEqual(projection.Enforcement, set.projection.Enforcement) || !reflect.DeepEqual(projection.LegacyControllers, set.projection.LegacyControllers) || nativeMemberProjectionSHA(projection) != set.index.ProjectionSHA256 {
		return zero, nil, errNativeMember
	}
	seal := model.CapacityNativeWorkerRevisionSeal{Schema: model.CapacityNativeWorkerRevisionSealSchema, CatalogID: catalog.signed.Catalog.CatalogID, SnapshotSHA256: catalog.sha, Sequence: catalog.signed.Catalog.Sequence, RevisionSHA256: current.ActiveRevisionSHA256}
	snapshot := nativeWorkloadVerifiedSnapshot{Schema: nativeWorkloadSnapshotSchema, ContextSHA256: contextSHA, DescriptorSHA256: d.sha256, ProjectionSHA256: set.index.ProjectionSHA256, SourceCommit: d.CoreSourceCommit, SystemSourceCommit: d.SystemSourceCommit, ScopeSHA256: s.scope, ReaderScopeSHA256: s.reader.ScopeSHA256, BindingSHA256: nativeMemberRevisionSHA(s.approval), ObservedAt: set.observedAt, ValidUntil: set.index.ValidUntil, DownProof: proof, Candidates: after.candidates, CandidateRevisions: after.revisions, Revision: seal, OriginalApproval: catalog.signed, WorkloadApprovals: []model.CapacityNativeWorkerSignedRevisionCatalog{catalog.signed}, Roster: r, AllPodUIDs: after.allUIDs, CustodyReference: "native-placement/" + contextSHA + "/" + strconv.FormatInt(c.Epoch, 10) + "/" + set.index.ProjectionSHA256}
	if !nativeWorkloadSnapshotSameObservation(snapshot, c, o) {
		return zero, nil, errNativeMember
	}
	return snapshot, catalog, nil
}

func nativeWorkloadAuthorityCollection(r nativeMemberInstallerSemanticReader, phase, namespace, kind string, host nativeMemberInstallerHostOriginal, hostSHA string) ([]*unstructured.Unstructured, error) {
	var completed time.Time
	return nativeMemberInstallerReadWorkloadPages(r.set.ctx, phase, namespace, kind, func(id, target string) ([]byte, error) {
		body, original, err := r.get(id, target, host, hostSHA)
		if err == nil && !completed.IsZero() && original.StartedAt.Before(completed) {
			clear(body)
			return nil, errNativeMember
		}
		completed = original.CompletedAt
		return body, err
	})
}

func nativeWorkloadAuthorityReadPhase(r nativeMemberInstallerSemanticReader, s *nativeWorkloadAuthorityLife, c model.CapacityNativeWorkerWorkloadObserveContext, catalog *NativeWorkerMemberVerifiedRevisionCatalog, phase string) (nativeWorkloadAuthorityPhase, error) {
	var zero nativeWorkloadAuthorityPhase
	raw, err := r.set.take(r.backend.ID+"/host-"+phase, nativeMemberInstallerHostKind, r.backend.ID)
	if err != nil {
		return zero, err
	}
	hostSHA := nativeMemberRawSHA(raw)
	host, end, err := nativeMemberInstallerVerifyHost(raw, nativeMemberInstallerHostExpected{BackendID: r.backend.ID, LaunchPath: r.backend.ExecutablePath, ExecutableSHA256: r.backend.ExecutableSHA256, ExecutableBytes: r.backend.ExecutableBytes}, r.set.now, r.age)
	if err != nil || r.set.includeClock(host.CompletedAt, end) != nil {
		return zero, errNativeMember
	}
	body, _, err := r.get("workload/realm-"+phase, "/api/v1/namespaces/"+url.PathEscape(c.RealmNamespace), host, hostSHA)
	if err != nil {
		return zero, err
	}
	realm, parseErr := nativeMemberInstallerAPIObject(body)
	clear(body)
	if parseErr != nil || realm.GetAPIVersion() != "v1" || realm.GetKind() != "Namespace" || realm.GetNamespace() != "" || realm.GetName() != c.RealmNamespace || string(realm.GetUID()) != c.RealmUID || realm.GetResourceVersion() == "" || realm.GetDeletionTimestamp() != nil {
		return zero, errNativeMember
	}
	path, err := nativeMemberInstallerObjectPath("apps/v1", "Deployment", c.Namespace, c.DeploymentName)
	if err != nil {
		return zero, err
	}
	body, _, err = r.get("workload/deployment-"+phase, path, host, hostSHA)
	if err != nil {
		return zero, err
	}
	dp, parseErr := nativeMemberInstallerAPIObject(body)
	clear(body)
	if parseErr != nil || dp.GetAPIVersion() != "apps/v1" || dp.GetKind() != "Deployment" || dp.GetNamespace() != c.Namespace || dp.GetName() != c.DeploymentName || string(dp.GetUID()) != c.DeploymentUID || dp.GetDeletionTimestamp() != nil {
		return zero, errNativeMember
	}
	sets, err := nativeWorkloadAuthorityCollection(r, phase, c.Namespace, "replicasets", host, hostSHA)
	if err != nil {
		return zero, err
	}
	pods, err := nativeWorkloadAuthorityCollection(r, phase, c.Namespace, "pods", host, hostSHA)
	if err != nil {
		return zero, err
	}
	pdbs, err := nativeWorkloadAuthorityCollection(r, phase, c.Namespace, "poddisruptionbudgets", host, hostSHA)
	if err != nil {
		return zero, err
	}
	workload, candidates, seals, allUIDs, end, err := nativeWorkloadAuthorityObjects(c, dp, sets, pods, pdbs, catalog, s.approval, r.set.observedAt, r.set.now)
	if err != nil {
		return zero, err
	}
	sort.Slice(pdbs, func(i, j int) bool { return string(pdbs[i].GetUID()) < string(pdbs[j].GetUID()) })
	return nativeWorkloadAuthorityPhase{host: host, workload: workload, candidates: candidates, revisions: seals, allUIDs: allUIDs, pdbs: pdbs, until: end}, nil
}

func nativeWorkloadAuthorityObjects(c model.CapacityNativeWorkerWorkloadObserveContext, dp *unstructured.Unstructured, sets, pods, pdbs []*unstructured.Unstructured, catalog *NativeWorkerMemberVerifiedRevisionCatalog, binding model.CapacityNativeWorkerRevisionBinding, observedAt, now time.Time) (nativeMemberWorkloadCurrent, []model.CapacityNativeWorkerMemberPod, map[string]model.CapacityNativeWorkerRevisionSeal, []string, time.Time, error) {
	fail := func() (nativeMemberWorkloadCurrent, []model.CapacityNativeWorkerMemberPod, map[string]model.CapacityNativeWorkerRevisionSeal, []string, time.Time, error) {
		return nativeMemberWorkloadCurrent{}, nil, nil, nil, time.Time{}, errNativeMember
	}
	if dp == nil || catalog == nil || catalog.bindingSHA != nativeMemberRevisionSHA(binding) || catalog.signed.Catalog.ContractID != c.ContractID || !nativeMemberRevisionUTC(observedAt) || !nativeMemberRevisionUTC(now) {
		return fail()
	}
	var stable model.CapacityNativeWorkerMemberPodContract
	for _, v := range binding.StableContracts {
		if v.ID == c.ContractID {
			stable = v
		}
	}
	if !stable.ZeroIdle || stable.MinReplicas != 0 || stable.Namespace != c.Namespace || stable.DeploymentUID != c.DeploymentUID || stable.DeploymentName != c.DeploymentName {
		return fail()
	}
	fact, err := nativeMemberInstallerController(dp)
	desired, present, de := unstructured.NestedInt64(dp.Object, "spec", "replicas")
	if err != nil || !nativeMemberRevisionText(fact.ResourceVersion) || de != nil || !present || desired < 0 || desired > int64(stable.MaxReplicas) {
		return fail()
	}
	byApproval := map[string]model.CapacityNativeWorkerRevisionApproval{}
	var active model.CapacityNativeWorkerRevisionApproval
	for _, a := range catalog.signed.Catalog.Revisions {
		if a.Identity.ContractID != c.ContractID || a.Identity.DeploymentUID != c.DeploymentUID || byApproval[a.Identity.ReplicaSetUID].RevisionSHA256 != "" {
			return fail()
		}
		byApproval[a.Identity.ReplicaSetUID] = a
		if a.State == "active" {
			if active.RevisionSHA256 != "" {
				return fail()
			}
			active = a
		}
	}
	if active.RevisionSHA256 == "" || now.Before(active.NotBefore) || !now.Before(active.NotAfter) {
		return fail()
	}
	byRS := map[string]*unstructured.Unstructured{}
	for _, rs := range sets {
		_, known := byApproval[string(rs.GetUID())]
		claims := false
		for _, owner := range rs.GetOwnerReferences() {
			claims = claims || string(owner.UID) == c.DeploymentUID
		}
		if claims && !known {
			return fail()
		}
		if !known {
			continue
		}
		a := byApproval[string(rs.GetUID())]
		if !nativeMemberInstallerOwner(rs, "Deployment", c.DeploymentName, c.DeploymentUID) {
			return fail()
		}
		template, ok, e := unstructured.NestedMap(rs.Object, "spec", "template")
		var p corev1.Pod
		if e != nil || !ok || runtime.DefaultUnstructuredConverter.FromUnstructured(template, &p) != nil {
			return fail()
		}
		p.Namespace = c.Namespace
		if !nativeMemberInstallerApprovedMatches(a, active, p, []*unstructured.Unstructured{rs, dp}) {
			return fail()
		}
		byRS[string(rs.GetUID())] = rs
	}
	if byRS[active.Identity.ReplicaSetUID] == nil {
		return fail()
	}
	roster := model.CapacityNativeWorkerWorkloadRoster{Schema: model.CapacityNativeWorkerWorkloadRosterSchema, Namespace: c.Namespace, ContractID: c.ContractID, DeploymentUID: c.DeploymentUID, ActiveRevisionSHA256: active.RevisionSHA256, Pods: []model.CapacityNativeWorkerWorkloadRosterPod{}}
	candidates := []model.CapacityNativeWorkerMemberPod{}
	seals := map[string]model.CapacityNativeWorkerRevisionSeal{}
	allUIDs := []string{}
	names := map[string]bool{}
	uids := map[string]bool{}
	until := nativeMemberMin(catalog.signed.Catalog.NotAfter, active.NotAfter)
	for _, u := range pods {
		uid := string(u.GetUID())
		name := u.GetName()
		if !nativeMemberRevisionUUID(uid) || len(validation.IsDNS1123Subdomain(name)) != 0 || u.GetNamespace() != c.Namespace || !nativeMemberRevisionText(u.GetResourceVersion()) || names[name] || uids[uid] {
			return fail()
		}
		names[name] = true
		uids[uid] = true
		allUIDs = append(allUIDs, uid)
		selected := true
		for k, v := range stable.Selector {
			selected = selected && u.GetLabels()[k] == v
		}
		refs := u.GetOwnerReferences()
		var a model.CapacityNativeWorkerRevisionApproval
		for _, owner := range refs {
			if approval, known := byApproval[string(owner.UID)]; known {
				selected = true
				a = approval
			}
		}
		if !selected {
			continue
		}
		if a.RevisionSHA256 == "" || byRS[a.Identity.ReplicaSetUID] == nil || !nativeMemberInstallerOwner(u, "ReplicaSet", a.Identity.ReplicaSetName, a.Identity.ReplicaSetUID) || now.Before(a.NotBefore) || !now.Before(a.NotAfter) {
			return fail()
		}
		if _, _, e := unstructured.NestedString(u.Object, "spec", "nodeName"); e != nil {
			return fail()
		}
		if _, _, e := unstructured.NestedString(u.Object, "status", "phase"); e != nil {
			return fail()
		}
		var pod corev1.Pod
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &pod) != nil || !nativeMemberInstallerApprovedMatches(a, active, pod, []*unstructured.Unstructured{byRS[a.Identity.ReplicaSetUID], dp}) {
			return fail()
		}
		roster.Pods = append(roster.Pods, model.CapacityNativeWorkerWorkloadRosterPod{Namespace: c.Namespace, Name: pod.Name, UID: uid, ResourceVersion: pod.ResourceVersion, NodeName: pod.Spec.NodeName, Phase: string(pod.Status.Phase), Deleting: pod.DeletionTimestamp != nil, ReplicaSetUID: a.Identity.ReplicaSetUID, ContractID: c.ContractID, RevisionSHA256: a.RevisionSHA256})
		until = nativeMemberMin(until, a.NotAfter)
		if desired == 0 && pod.Spec.NodeName == "" && pod.DeletionTimestamp == nil && nativeWorkloadAuthorityPodSafe(pod, pdbs) {
			candidates = append(candidates, model.CapacityNativeWorkerMemberPod{Namespace: pod.Namespace, Name: pod.Name, UID: uid, ResourceVersion: pod.ResourceVersion})
			seals[uid] = model.CapacityNativeWorkerRevisionSeal{Schema: model.CapacityNativeWorkerRevisionSealSchema, CatalogID: catalog.signed.Catalog.CatalogID, SnapshotSHA256: catalog.sha, Sequence: catalog.signed.Catalog.Sequence, RevisionSHA256: a.RevisionSHA256}
		}
	}
	if _, err := capacity.NativeWorkerWorkloadRosterSHA(roster); err != nil {
		return fail()
	}
	sort.Slice(roster.Pods, func(i, j int) bool {
		a, b := roster.Pods[i], roster.Pods[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.UID < b.UID
	})
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.UID < b.UID
	})
	sort.Strings(allUIDs)
	return nativeMemberWorkloadCurrent{Deployment: fact, DesiredReplicas: int32(desired), ActiveRevisionSHA256: active.RevisionSHA256, ObservedAt: observedAt, Roster: roster}, candidates, seals, allUIDs, until, nil
}

func nativeWorkloadAuthorityPodSafe(p corev1.Pod, objects []*unstructured.Unstructured) bool {
	if len(p.Finalizers) != 0 || p.Annotations["kubernetes.io/config.mirror"] != "" {
		return false
	}
	for _, v := range p.Spec.Volumes {
		if v.Secret == nil && v.ConfigMap == nil && v.DownwardAPI == nil && v.Projected == nil && v.EmptyDir == nil {
			return false
		}
	}
	matched := 0
	for _, u := range objects {
		var pdb policyv1.PodDisruptionBudget
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &pdb) != nil {
			return false
		}
		selector, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if err != nil {
			return false
		}
		if !selector.Matches(labels.Set(p.Labels)) {
			continue
		}
		matched++
		if matched > 1 || pdb.Generation < 1 || pdb.Status.ObservedGeneration < pdb.Generation || pdb.Status.DisruptionsAllowed <= 0 {
			return false
		}
		if _, present := pdb.Status.DisruptedPods[p.Name]; present {
			return false
		}
	}
	return true
}
