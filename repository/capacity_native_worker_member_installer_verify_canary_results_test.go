//go:build linux

package repository

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

// Actual ephemeral mTLS, followed by adversarial retained originals. This is
// a semantic parser qualification; the peer is not an actual VAP/apiserver.
func TestNativeMemberInstallerCanaryRequiresExactDryRunPreimageAndSource403(t *testing.T) {
	pool := uuid.NewString()
	fixture := nativeMemberInstallerCanaryFixture{ID: "canary-node", APIVersion: "v1", Kind: "Node", Name: "nw-source-canary", UID: uuid.NewString()}
	parameters := map[string]string{"pool_uid": pool, "canary_node_name": fixture.Name}
	fixtureRaw := []byte(`{"apiVersion":"v1","kind":"Node","metadata":{"name":"` + fixture.Name + `","uid":"` + fixture.UID + `","resourceVersion":"fresh-rv-2","labels":{"dakasa.io/native-placement-api-canary":"true"}},"spec":{"providerID":"native-canary://` + pool + `/` + fixture.Name + `","unschedulable":true}}`)
	request, e := nativeMemberInstallerBuildCanaryRecipe("node_ordinary_cordon_deny", fixture, fixtureRaw, parameters)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(request.Body)
	policy := model.CapacityNativeWorkerFenceObject{Kind: "ValidatingAdmissionPolicy", Name: "dakasa-native-placement-nodes", UID: uuid.NewString(), ResourceVersion: "vap-rv"}
	parameter := model.CapacityNativeWorkerFenceObject{Kind: "ConfigMap", UID: uuid.NewString(), ResourceVersion: "cm-rv"}
	marker := "dakasa-native-placement-denial/ci-source-only"
	responseBody, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Forbidden", "code": 403, "message": policy.Name + " denied request: " + marker})
	d, _, _, material := nativeMemberInstallerTLSFixture(t, func(w http.ResponseWriter, r *http.Request) {
		raw, readErr := io.ReadAll(r.Body)
		closeErr := r.Body.Close()
		if readErr != nil || closeErr != nil || !bytes.Equal(raw, request.Body) || r.Method != request.Method || r.URL.RequestURI() != request.Target {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write(responseBody)
	})
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, request.Method, d.Transport.Origin+request.Target, bytes.NewReader(request.Body))
	if e != nil {
		t.Fatal(e)
	}
	req.GetBody = nil
	req.Close = true
	started := time.Now().UTC()
	resp, e := h.client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	completed := time.Now().UTC()
	if readErr != nil || closeErr != nil || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatal("real mTLS framing failed")
	}
	client, e := nativeMemberInstallerPublicCertificates(material.core)
	if e != nil {
		t.Fatal(e)
	}
	o := nativeMemberInstallerHTTPOriginal{Schema: nativeMemberInstallerHTTPKind, BackendID: "backend-ci", ContextSHA256: strings.Repeat("a", 64), HostAssociationSHA256: strings.Repeat("b", 64), Method: request.Method, Path: request.Target, Principal: client[0].Subject.CommonName, ClientCertificateB64URL: base64.RawURLEncoding.EncodeToString(material.core), ServerName: d.Transport.ServerName, ServerLeafSHA256: nativeMemberRawSHA(resp.TLS.PeerCertificates[0].Raw), ServerCertificateB64URL: base64.RawURLEncoding.EncodeToString(resp.TLS.PeerCertificates[0].Raw), StartedAt: started, CompletedAt: completed, HTTPStatus: resp.StatusCode, RequestB64URL: base64.RawURLEncoding.EncodeToString(request.Body), ResponseB64URL: base64.RawURLEncoding.EncodeToString(body), BodyReadEOF: true, BodyCloseOK: true}
	want := nativeMemberInstallerHTTPExpected{BackendID: o.BackendID, ContextSHA256: o.ContextSHA256, HostSHA256: o.HostAssociationSHA256, Method: o.Method, Path: o.Path, Principal: o.Principal, Groups: []string{}, ServerName: o.ServerName, ServerLeafSHA256: o.ServerLeafSHA256, CASHA256: d.Transport.CASHA256, ClientCertificateSHA256: nativeMemberRawSHA(material.core), CAPEM: material.ca}
	test := nativeMemberInstallerCanaryCase{ID: "ordinary-cordon", RecipeID: "node_ordinary_cordon_deny", FixtureID: fixture.ID, ExpectedHTTPStatus: 403, ExpectedReason: marker}
	encode := func(v nativeMemberInstallerHTTPOriginal) []byte {
		t.Helper()
		type wire nativeMemberInstallerHTTPOriginal
		raw, e := json.Marshal(wire(v))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	denial, at, end, e := nativeMemberInstallerVerifyCanary(encode(o), test, request, want, policy, parameter, fixture, completed, 30*time.Second)
	if e != nil || denial == nil || denial.HTTPStatus != 403 || !at.Equal(completed) || !end.Equal(started.Add(30*time.Second)) || denial.ParameterResourceVersion != "cm-rv" {
		t.Fatal("exact Source403 rejected or lifetime renewed", e)
	}
	for _, fault := range []string{"generic403", "429", "500", "wrong-rv", "missing-close", "wrong-subject", "wrong-policy", "duplicated-marker", "wrong-marker", "wrong-context"} {
		t.Run(fault, func(t *testing.T) {
			v, tc, fc, pc := o, test, fixture, policy
			switch fault {
			case "generic403":
				v.ResponseB64URL = base64.RawURLEncoding.EncodeToString([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Forbidden","code":403,"message":"RBAC denied"}`))
			case "429":
				v.HTTPStatus = 429
			case "500":
				v.HTTPStatus = 500
			case "wrong-rv":
				v.RequestB64URL = base64.RawURLEncoding.EncodeToString(bytes.ReplaceAll(request.Body, []byte("fresh-rv-2"), []byte("stale-rv-1")))
			case "missing-close":
				v.BodyCloseOK = false
			case "wrong-subject":
				fc.ID = "foreign"
			case "wrong-policy":
				pc.Name = "foreign"
			case "duplicated-marker":
				v.ResponseB64URL = base64.RawURLEncoding.EncodeToString(bytes.Replace(body, []byte(marker), []byte(marker+marker), 1))
			case "wrong-marker":
				tc.ExpectedReason = "different-marker"
			case "wrong-context":
				v.ContextSHA256 = strings.Repeat("e", 64)
			}
			if got, _, _, e := nativeMemberInstallerVerifyCanary(encode(v), tc, request, want, pc, parameter, fc, completed, 30*time.Second); e == nil || got != nil {
				t.Fatal("generic/error/divergent result became enforcement")
			}
		})
	}
	allow := test
	allow.RecipeID = "node_member_delete_allow"
	allow.ExpectedHTTPStatus = 200
	allow.ExpectedReason = ""
	positive := o
	positive.Method = http.MethodDelete
	positive.Path = "/api/v1/nodes/" + fixture.Name + "?dryRun=All"
	positive.HTTPStatus = 200
	positive.ResponseB64URL = base64.RawURLEncoding.EncodeToString([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
	allowRequest, e := nativeMemberInstallerBuildCanaryRecipe(allow.RecipeID, fixture, fixtureRaw, parameters)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(allowRequest.Body)
	positive.RequestB64URL = base64.RawURLEncoding.EncodeToString(allowRequest.Body)
	allowWant := want
	allowWant.Method, allowWant.Path = positive.Method, positive.Path
	if got, _, _, e := nativeMemberInstallerVerifyCanary(encode(positive), allow, allowRequest, allowWant, policy, parameter, fixture, completed, 30*time.Second); e != nil || got != nil {
		t.Fatal("positive control was converted into a false denial", e)
	}
}
