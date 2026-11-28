//go:build linux

package repository

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func nativeMemberInstallerPageFixture(t *testing.T, api, kind, rv, cursor string, remaining *int64, items ...any) []byte {
	t.Helper()
	if items == nil {
		items = []any{}
	}
	raw, e := json.Marshal(struct {
		APIVersion string          `json:"apiVersion"`
		Kind       string          `json:"kind"`
		Metadata   metav1.ListMeta `json:"metadata"`
		Items      []any           `json:"items"`
	}{api, kind + "List", metav1.ListMeta{ResourceVersion: rv, Continue: cursor, RemainingItemCount: remaining}, items})
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func nativeMemberInstallerPagePod(i int) map[string]any {
	meta := map[string]any{"name": fmt.Sprintf("nw-pod-%03d", i), "namespace": "infra", "uid": fmt.Sprintf("10000000-0000-4000-8000-%012d", i+1), "resourceVersion": fmt.Sprintf("opaque-%d", i), "annotations": map[string]any{"ci-padding": strings.Repeat("x", 1024)}}
	p := map[string]any{"metadata": meta, "status": map[string]any{"phase": "Running"}}
	if i%3 == 0 {
		p["status"] = map[string]any{"phase": "Succeeded"}
	}
	if i%3 == 1 {
		meta["deletionTimestamp"] = "2026-11-28T12:00:00Z"
	}
	if i%3 == 2 {
		meta["ownerReferences"] = []any{map[string]any{"apiVersion": "apps/v1", "kind": "DaemonSet", "name": "foreign", "uid": "20000000-0000-4000-8000-000000000001", "controller": true}}
	}
	return p
}

func TestNativeMemberInstallerPagedWorkloadsRetainWholeRosterAndExactTargets(t *testing.T) {
	items := []any{}
	for i := range 300 {
		items = append(items, nativeMemberInstallerPagePod(i))
	}
	whole := nativeMemberInstallerPageFixture(t, "v1", "Pod", "same-mvcc", "", nil, items...)
	if len(whole) <= 128<<10 {
		t.Fatal("regression fixture must exceed the unchanged HTTP response bound")
	}
	if _, e := nativeMemberInstallerCompleteList(whole, "v1", "Pod", "infra"); e == nil {
		t.Fatal("legacy whole-list HTTP bound was silently raised")
	}
	calls := 0
	out, e := nativeMemberInstallerReadWorkloadPages(context.Background(), "before", "infra", "pods", func(id, target string) ([]byte, error) {
		page := calls
		calls++
		wantTarget := "/api/v1/namespaces/infra/pods?limit=3"
		if page > 0 {
			wantTarget = fmt.Sprintf("/api/v1/namespaces/infra/pods?continue=cursor%%2B%%2F%%3D%d&limit=3", page)
		}
		if id != fmt.Sprintf("%s/page-%03d", nativeMemberInstallerWorkloadID("before", "infra", "pods"), page) || target != wantTarget {
			t.Fatal("page target/id was not the exact Source-derived predecessor query")
		}
		next := ""
		if page < 99 {
			next = fmt.Sprintf("cursor+/=%d", page+1)
		}
		remaining := int64(300 - (page+1)*3)
		var count *int64
		if page%2 == 0 || next == "" {
			count = &remaining
		}
		return nativeMemberInstallerPageFixture(t, "v1", "Pod", "same-mvcc", next, count, items[page*3:page*3+3]...), nil
	})
	if e != nil || len(out) != 300 || calls != 100 {
		t.Fatal("a large complete roster was truncated or pagination did not terminate", e)
	}
	for i, pod := range out {
		if pod.GetName() != fmt.Sprintf("nw-pod-%03d", i) || pod.GetAPIVersion() != "v1" || pod.GetKind() != "Pod" || i%3 == 1 && pod.GetDeletionTimestamp() == nil || i%3 == 2 && pod.GetOwnerReferences()[0].Kind != "DaemonSet" {
			t.Fatal("terminal/deleting/DaemonSet facts were filtered or changed")
		}
	}
}

func TestNativeMemberInstallerPagedWorkloadsRejectOpenOrMixedCollections(t *testing.T) {
	for _, fault := range []string{"missing-page", "changed-rv", "repeated-cursor", "duplicate-uid", "four-items", "remaining-mismatch", "remaining-open", "remaining-negative", "foreign-parent", "parent-kind-alias", "empty-rv", "null-items", "null-item", "null-cursor", "null-remaining", "page-bound", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			out, e := nativeMemberInstallerReadWorkloadPages(ctx, "after", "infra", "pods", func(_, _ string) ([]byte, error) {
				page := calls
				calls++
				if fault == "missing-page" && page == 1 {
					return nil, errors.New("retained page missing")
				}
				rv, next := "same", ""
				if page == 0 || fault == "page-bound" {
					next = fmt.Sprintf("cursor-%d", page+1)
				}
				item := nativeMemberInstallerPagePod(page)
				items := []any{item}
				var remaining *int64
				switch fault {
				case "changed-rv":
					if page == 1 {
						rv = "foreign"
					}
				case "repeated-cursor":
					if page == 1 {
						next = "cursor-1"
					}
				case "duplicate-uid":
					item["metadata"].(map[string]any)["uid"] = "10000000-0000-4000-8000-000000000001"
				case "four-items":
					items = []any{item, nativeMemberInstallerPagePod(2), nativeMemberInstallerPagePod(3), nativeMemberInstallerPagePod(4)}
				case "remaining-mismatch":
					n := int64(1)
					remaining = &n
				case "remaining-open":
					if page == 0 {
						n := int64(2)
						remaining = &n
					}
				case "remaining-negative":
					n := int64(-1)
					remaining = &n
				case "empty-rv":
					rv = ""
				case "null-item":
					items = []any{nil}
				case "cancel":
					cancel()
				}
				raw := nativeMemberInstallerPageFixture(t, "v1", "Pod", rv, next, remaining, items...)
				if fault == "foreign-parent" {
					raw = bytes.Replace(raw, []byte(`"kind":"PodList"`), []byte(`"kind":"List"`), 1)
				}
				if fault == "parent-kind-alias" {
					raw = bytes.Replace(raw, []byte(`"kind":"PodList"`), []byte(`"Kind":"PodList"`), 1)
				}
				if fault == "null-items" || fault == "null-cursor" || fault == "null-remaining" {
					var value map[string]any
					if json.Unmarshal(raw, &value) != nil {
						t.Fatal("fixture")
					}
					if fault == "null-items" {
						value["items"] = nil
					} else {
						field := "continue"
						if fault == "null-remaining" {
							field = "remainingItemCount"
						}
						value["metadata"].(map[string]any)[field] = nil
					}
					raw, _ = json.Marshal(value)
				}
				return raw, nil
			})
			if e == nil || out != nil {
				t.Fatal("open/mixed/foreign collection qualified")
			}
			if fault == "page-bound" && calls != 128 {
				t.Fatal("bounded chain either omitted a page or read a 129th page")
			}
		})
	}
	for _, args := range [][3]string{{"unknown", "infra", "pods"}, {"before", "../infra", "pods"}, {"before", "infra", "secrets"}} {
		calls := 0
		if _, e := nativeMemberInstallerReadWorkloadPages(context.Background(), args[0], args[1], args[2], func(_, _ string) ([]byte, error) { calls++; return nil, nil }); e == nil || calls != 0 {
			t.Fatal("free phase/namespace/kind reached a retained-original lookup")
		}
	}
}

func TestNativeMemberInstallerPagedWorkloadViewKeepsRevisionMatcher(t *testing.T) {
	f, c, dp, rs, pod := nativeMemberInstallerWorkloadFixture(t)
	verified := nativeRevisionVerify(t, f)
	catalogs := map[string]*NativeWorkerMemberVerifiedRevisionCatalog{f.binding.StableContracts[0].ID: verified}
	terminal, deleting := pod.DeepCopy(), pod.DeepCopy()
	terminal.Name += "-terminal"
	terminal.UID = "10000000-0000-4000-8000-000000000041"
	terminal.Status.Phase = corev1.PodSucceeded
	deleting.Name += "-deleting"
	deleting.UID = "10000000-0000-4000-8000-000000000042"
	when := metav1.NewTime(f.now)
	deleting.DeletionTimestamp = &when
	pods := []any{pod, terminal, deleting}
	legacy, legacyEnd, e := nativeMemberInstallerWorkloadNamespace(dp.Namespace, nativeMemberInstallerListFixture(t, "apps/v1", "Deployment", dp), nativeMemberInstallerListFixture(t, "apps/v1", "ReplicaSet", rs), nativeMemberInstallerListFixture(t, "v1", "Pod", pods...), catalogs, c, f.now)
	if e != nil {
		t.Fatal("unchanged legacy matcher prerequisite", e)
	}
	for _, foreign := range []bool{false, true} {
		current := deleting.DeepCopy()
		if foreign {
			current.Spec.Containers[0].Image = "registry.invalid/foreign@sha256:" + strings.Repeat("a", 64)
		}
		values := map[string][]any{"deployments": {dp}, "replicasets": {rs}, "pods": {pod, terminal, current}}
		collections := map[string][]*unstructured.Unstructured{}
		for _, plural := range []string{"deployments", "replicasets", "pods"} {
			api, kind, _, e := nativeMemberInstallerWorkloadListPath("before", dp.Namespace, plural)
			if e != nil {
				t.Fatal(e)
			}
			objects, e := nativeMemberInstallerReadWorkloadPages(context.Background(), "before", dp.Namespace, plural, func(_, _ string) ([]byte, error) {
				return nativeMemberInstallerPageFixture(t, api, kind, "one-cut-rv", "", nil, values[plural]...), nil
			})
			if e != nil {
				t.Fatal(e)
			}
			collections[plural] = objects
		}
		got, end, e := nativeMemberInstallerWorkloadNamespaceObjects(dp.Namespace, collections["deployments"], collections["replicasets"], collections["pods"], catalogs, c, f.now)
		if !foreign {
			if e != nil || !reflect.DeepEqual(got, legacy) || !end.Equal(legacyEnd) {
				t.Fatal("Go-only page view weakened or changed the legacy revision matcher", e)
			}
		} else if e == nil {
			t.Fatal("foreign deleting Pod escaped the paged revision matcher")
		}
	}
}

func TestNativeMemberInstallerPagedWorkloadsRealTLSOriginalsThroughSignedZlibCut(t *testing.T) {
	pages := [][]byte{
		nativeMemberInstallerPageFixture(t, "v1", "Pod", "actual-ci-mvcc", "next+/=", nil, nativeMemberInstallerPagePod(0), nativeMemberInstallerPagePod(1), nativeMemberInstallerPagePod(2)),
		nativeMemberInstallerPageFixture(t, "v1", "Pod", "actual-ci-mvcc", "", nil, nativeMemberInstallerPagePod(3)),
	}
	targets := []string{"/api/v1/namespaces/infra/pods?limit=3", "/api/v1/namespaces/infra/pods?continue=next%2B%2F%3D&limit=3"}
	d, _, _, material := nativeMemberInstallerTLSFixture(t, func(w http.ResponseWriter, r *http.Request) {
		for i, target := range targets {
			if r.Method == http.MethodGet && r.URL.RequestURI() == target {
				_, _ = w.Write(pages[i])
				return
			}
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, e := nativeMemberInstallerPublicCertificates(material.core)
	if e != nil {
		t.Fatal(e)
	}
	host := nativeMemberInstallerHostOriginal{CompletedAt: time.Now().UTC()}
	originals := []nativeMemberInstallerHTTPOriginal{}
	for _, target := range targets {
		request, e := http.NewRequestWithContext(ctx, http.MethodGet, d.Transport.Origin+target, nil)
		if e != nil {
			t.Fatal(e)
		}
		request.GetBody, request.Close = nil, true
		started := time.Now().UTC()
		response, e := h.client.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (128<<10)+1))
		closeErr := response.Body.Close()
		completed := time.Now().UTC()
		if readErr != nil || closeErr != nil || len(body) > 128<<10 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("actual CI-local mTLS original incomplete")
		}
		originals = append(originals, nativeMemberInstallerHTTPOriginal{Schema: nativeMemberInstallerHTTPKind, BackendID: "ci-backend", ContextSHA256: strings.Repeat("c", 64), HostAssociationSHA256: strings.Repeat("b", 64), Method: http.MethodGet, Path: target, Principal: client[0].Subject.CommonName, ClientCertificateB64URL: base64.RawURLEncoding.EncodeToString(material.core), ServerName: d.Transport.ServerName, ServerLeafSHA256: nativeMemberRawSHA(response.TLS.PeerCertificates[0].Raw), ServerCertificateB64URL: base64.RawURLEncoding.EncodeToString(response.TLS.PeerCertificates[0].Raw), StartedAt: started, CompletedAt: completed, HTTPStatus: response.StatusCode, ResponseB64URL: base64.RawURLEncoding.EncodeToString(body), BodyReadEOF: true, BodyCloseOK: true})
	}
	cancel()
	now := time.Now().UTC()
	for _, fault := range []string{"none", "foreign-selector", "foreign-cursor", "predecessor-clock", "close", "http410", "extra-page"} {
		t.Run(fault, func(t *testing.T) {
			cutCtx, cutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cutCancel()
			leaves := []nativeMemberInstallerOriginalLeaf{}
			for i, original := range originals {
				if i == 0 {
					switch fault {
					case "foreign-selector":
						original.Path += "&fieldSelector=spec.nodeName%3Dforeign"
					case "close":
						original.BodyCloseOK = false
					case "http410":
						original.HTTPStatus = http.StatusGone
					}
				}
				if i == 1 && fault == "foreign-cursor" {
					original.Path = "/api/v1/namespaces/infra/pods?continue=foreign&limit=3"
				}
				if i == 1 && fault == "predecessor-clock" {
					original.StartedAt = originals[0].StartedAt
				}
				type wire nativeMemberInstallerHTTPOriginal
				raw, e := json.Marshal(wire(original))
				if e != nil {
					t.Fatal(e)
				}
				leaves = append(leaves, nativeMemberInstallerPackLeaf(fmt.Sprintf("%s/page-%03d", nativeMemberInstallerWorkloadID("before", "infra", "pods"), i), nativeMemberInstallerHTTPKind, "ci-backend", raw))
			}
			if fault == "extra-page" {
				extra := leaves[1]
				extra.item.ID = nativeMemberInstallerWorkloadID("before", "infra", "pods") + "/page-002"
				leaves = append(leaves, extra)
			}
			physical := nativeMemberInstallerPackLeaf("packed2/000", nativeMemberInstallerZlibPackKind, "installer-local", nativeMemberInstallerZlibVector(t, nativeMemberInstallerPackVector(leaves), nil))
			r, want := custodyFixture(t)
			r.Index.ObservedAt, r.Projection.ObservedAt, want.Now = now, now, now
			r.Index.ValidUntil = now.Add(10 * time.Second)
			r.Index.Originals = []nativeMemberCustodyManifestItem{physical.item}
			r.Originals = []nativeMemberCustodyOriginal{{ID: physical.item.ID, BytesB64URL: base64.RawURLEncoding.EncodeToString(physical.raw)}}
			custodyReproject(t, &r, &want)
			verified, e := nativeMemberVerifyCustody(custodySign(t, r), want)
			if e != nil {
				t.Fatal("signed physical framing prerequisite", e)
			}
			defer verified.Close()
			set, e := nativeMemberInstallerOriginalsContext(cutCtx, verified, nativeMemberInstallerZlibPackMode, now)
			if e != nil {
				t.Fatal(e)
			}
			defer set.close()
			backend := nativeMemberInstallerBackendItem{ID: "ci-backend", ServerName: d.Transport.ServerName, ServerCertificateSHA256: originals[0].ServerLeafSHA256, CASHA256: d.Transport.CASHA256, Credentials: []nativeMemberInstallerAPICredential{{ID: "observer", Principal: client[0].Subject.CommonName, Groups: []string{}, CertificateSHA256: nativeMemberRawSHA(material.core)}}}
			reader := nativeMemberInstallerSemanticReader{set: set, backend: backend, materials: &nativeMemberInstallerBackendPKI{files: map[string][]byte{"api-ca": material.ca}}, contextSHA: strings.Repeat("c", 64), age: 30 * time.Second}
			out, e := reader.workloadCollection("before", "infra", "pods", host, strings.Repeat("b", 64))
			if fault == "none" || fault == "extra-page" {
				if e != nil || len(out) != 4 || set.exhausted() != (fault == "none") {
					t.Fatal("actual retained page chain lost facts or concealed an unconsumed page", e)
				}
			} else if e == nil || out != nil {
				t.Fatal("selector/cursor/Close/status mismatch qualified a collection")
			}
		})
	}
}
