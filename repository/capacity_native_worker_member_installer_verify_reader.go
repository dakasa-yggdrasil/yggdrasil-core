package repository

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	nativeMemberInstallerListPageLimit = 3
	nativeMemberInstallerListMaxPages  = 128
)

type nativeMemberInstallerSemanticReader struct {
	set        *nativeMemberInstallerOriginalSet
	backend    nativeMemberInstallerBackendItem
	materials  *nativeMemberInstallerBackendPKI
	contextSHA string
	age        time.Duration
}

func (nativeMemberInstallerSemanticReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerSemanticReader) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func (r nativeMemberInstallerSemanticReader) expected(credential, method, path, hostSHA string) (nativeMemberInstallerHTTPExpected, error) {
	if r.set == nil || r.materials == nil || r.materials.files == nil {
		return nativeMemberInstallerHTTPExpected{}, errNativeMember
	}
	for _, c := range r.backend.Credentials {
		if c.ID == credential {
			return nativeMemberInstallerHTTPExpected{BackendID: r.backend.ID, ContextSHA256: r.contextSHA, HostSHA256: hostSHA, Method: method, Path: path, Principal: c.Principal, Groups: c.Groups, ServerName: r.backend.ServerName, ServerLeafSHA256: r.backend.ServerCertificateSHA256, CASHA256: r.backend.CASHA256, ClientCertificateSHA256: c.CertificateSHA256, CAPEM: r.materials.files["api-ca"]}, nil
		}
	}
	return nativeMemberInstallerHTTPExpected{}, errNativeMember
}

// This interprets retained bytes only. There is no URL, credential read or
// network send in the semantic reader, including when verifying every backend.
func (r nativeMemberInstallerSemanticReader) get(id, path string, host nativeMemberInstallerHostOriginal, hostSHA string) ([]byte, nativeMemberInstallerHTTPOriginal, error) {
	var zero nativeMemberInstallerHTTPOriginal
	want, e := r.expected("observer", http.MethodGet, path, hostSHA)
	if e != nil {
		return nil, zero, e
	}
	raw, e := r.set.take(id, nativeMemberInstallerHTTPKind, r.backend.ID)
	if e != nil {
		return nil, zero, e
	}
	o, request, body, end, e := nativeMemberInstallerVerifyHTTP(raw, want, r.set.now, r.age)
	clear(request)
	if e != nil || o.HTTPStatus != http.StatusOK || host.CompletedAt.After(o.StartedAt) || r.set.includeClock(o.CompletedAt, end) != nil {
		clear(body)
		return nil, zero, errNativeMember
	}
	return body, o, nil
}

func nativeMemberInstallerWorkloadListPath(phase, namespace, kind string) (string, string, string, error) {
	if phase != "before" && phase != "after" || len(validation.IsDNS1123Label(namespace)) != 0 {
		return "", "", "", errNativeMember
	}
	switch kind {
	case "deployments":
		return "apps/v1", "Deployment", "/apis/apps/v1/namespaces/" + namespace + "/deployments", nil
	case "replicasets":
		return "apps/v1", "ReplicaSet", "/apis/apps/v1/namespaces/" + namespace + "/replicasets", nil
	case "pods":
		return "v1", "Pod", "/api/v1/namespaces/" + namespace + "/pods", nil
	case "poddisruptionbudgets":
		return "policy/v1", "PodDisruptionBudget", "/apis/policy/v1/namespaces/" + namespace + "/poddisruptionbudgets", nil
	}
	return "", "", "", errNativeMember
}

func (r nativeMemberInstallerSemanticReader) workloadCollection(phase, namespace, kind string, host nativeMemberInstallerHostOriginal, hostSHA string) ([]*unstructured.Unstructured, error) {
	api, singular, path, e := nativeMemberInstallerWorkloadListPath(phase, namespace, kind)
	if e != nil || r.set == nil {
		return nil, errNativeMember
	}
	if r.set.encoding == nativeMemberInstallerPackMode {
		body, _, e := r.get(nativeMemberInstallerWorkloadID(phase, namespace, kind), path, host, hostSHA)
		if e != nil {
			return nil, e
		}
		defer clear(body)
		return nativeMemberInstallerCompleteList(body, api, singular, namespace)
	}
	if r.set.encoding != nativeMemberInstallerZlibPackMode {
		return nil, errNativeMember
	}
	var previousCompleted time.Time
	return nativeMemberInstallerReadWorkloadPages(r.set.ctx, phase, namespace, kind, func(id, target string) ([]byte, error) {
		body, original, e := r.get(id, target, host, hostSHA)
		if e == nil && !previousCompleted.IsZero() && original.StartedAt.Before(previousCompleted) {
			clear(body)
			return nil, errNativeMember
		}
		previousCompleted = original.CompletedAt
		return body, e
	})
}

// get is a private retained-original reader, never a caller-supplied URL or
// network callback. Every expected ID and target is derived from Source here.
func nativeMemberInstallerReadWorkloadPages(ctx context.Context, phase, namespace, kind string, get func(string, string) ([]byte, error)) ([]*unstructured.Unstructured, error) {
	api, singular, path, e := nativeMemberInstallerWorkloadListPath(phase, namespace, kind)
	if e != nil || ctx == nil || ctx.Err() != nil || get == nil {
		return nil, errNativeMember
	}
	out := []*unstructured.Unstructured{}
	seenUID, seenCursor := map[string]bool{}, map[string]bool{}
	cursor, rv := "", ""
	remaining := int64(-1)
	for page := range nativeMemberInstallerListMaxPages {
		if ctx.Err() != nil {
			return nil, errNativeMember
		}
		query := url.Values{"limit": {"3"}}
		if cursor != "" {
			query.Set("continue", cursor)
		}
		target := path + "?" + query.Encode()
		if !nativeMemberInstallerHTTPRoute(http.MethodGet, target) {
			return nil, errNativeMember
		}
		id := fmt.Sprintf("%s/page-%03d", nativeMemberInstallerWorkloadID(phase, namespace, kind), page)
		raw, e := get(id, target)
		if e != nil {
			clear(raw)
			return nil, errNativeMember
		}
		items, meta, e := nativeMemberInstallerListPage(raw, api, singular, namespace)
		clear(raw)
		if e != nil || ctx.Err() != nil || len(items) > nativeMemberInstallerListPageLimit || rv != "" && meta.ResourceVersion != rv {
			return nil, errNativeMember
		}
		rv = meta.ResourceVersion
		if remaining >= 0 {
			remaining -= int64(len(items))
			if remaining < 0 || meta.RemainingItemCount != nil && *meta.RemainingItemCount != remaining {
				return nil, errNativeMember
			}
		} else if meta.RemainingItemCount != nil {
			remaining = *meta.RemainingItemCount
		}
		for _, item := range items {
			uid := string(item.GetUID())
			if seenUID[uid] {
				return nil, errNativeMember
			}
			seenUID[uid] = true
			out = append(out, item)
		}
		if meta.Continue == "" {
			if remaining > 0 {
				return nil, errNativeMember
			}
			return out, nil
		}
		if remaining == 0 || meta.Continue == cursor || seenCursor[meta.Continue] {
			return nil, errNativeMember
		}
		seenCursor[meta.Continue] = true
		cursor = meta.Continue
	}
	return nil, errNativeMember
}
