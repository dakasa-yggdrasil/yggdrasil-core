//go:build linux

package repository

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNativeMemberInstallerHostOriginalExactIdentityAndAcceptanceWindow(t *testing.T) {
	now := time.Date(2026, 11, 28, 18, 0, 0, 0, time.UTC)
	o := nativeMemberInstallerHostOriginal{Schema: nativeMemberInstallerHostKind, BackendID: "ci-backend", BootID: "10000000-0000-4000-8000-000000000001", Unit: "k3s.service", PID: 42, StartTicks: 100, ExecutablePath: "/var/lib/rancher/k3s/data/ci-only/bin/k3s", ExecutableSHA256: strings.Repeat("a", 64), ExecutableBytes: 100, NetworkNamespace: "net:[123]", ListenerInodes: []string{"10", "20"}, StartedAt: now.Add(-time.Second), CompletedAt: now}
	want := nativeMemberInstallerHostExpected{BackendID: o.BackendID, LaunchPath: "/usr/local/bin/k3s", ExecutableSHA256: o.ExecutableSHA256, ExecutableBytes: o.ExecutableBytes}
	type wire nativeMemberInstallerHostOriginal
	encode := func(v nativeMemberInstallerHostOriginal) []byte {
		t.Helper()
		raw, e := json.Marshal(wire(v))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	if got, end, e := nativeMemberInstallerVerifyHost(encode(o), want, now, 30*time.Second); e != nil || got.PID != 42 || !end.Equal(o.StartedAt.Add(30*time.Second)) {
		t.Fatal("synthetic host framing prerequisite", e)
	}
	for _, fault := range []string{"schema", "backend", "boot", "unit", "pid", "start", "exe", "exe-bytes", "exe-deleted", "namespace", "inodes-empty", "inodes-duplicate", "inodes-unsorted", "inodes-zero", "slow", "stale", "future", "offset"} {
		t.Run(fault, func(t *testing.T) {
			bad := o
			switch fault {
			case "schema":
				bad.Schema = "other"
			case "backend":
				bad.BackendID = "foreign"
			case "boot":
				bad.BootID = "not-a-uuid"
			case "unit":
				bad.Unit = "other.service"
			case "pid":
				bad.PID = 1
			case "start":
				bad.StartTicks = 0
			case "exe":
				bad.ExecutableSHA256 = strings.Repeat("b", 64)
			case "exe-bytes":
				bad.ExecutableBytes++
			case "exe-deleted":
				bad.ExecutablePath += " (deleted)"
			case "namespace":
				bad.NetworkNamespace = "net:[0123]"
			case "inodes-empty":
				bad.ListenerInodes = []string{}
			case "inodes-duplicate":
				bad.ListenerInodes = []string{"10", "10"}
			case "inodes-unsorted":
				bad.ListenerInodes = []string{"20", "10"}
			case "inodes-zero":
				bad.ListenerInodes = []string{"0"}
			case "slow":
				bad.StartedAt = now.Add(-5*time.Second - time.Nanosecond)
			case "stale":
				bad.StartedAt = now.Add(-31 * time.Second)
				bad.CompletedAt = bad.StartedAt.Add(time.Second)
			case "future":
				bad.CompletedAt = now.Add(time.Nanosecond)
			case "offset":
				bad.StartedAt = bad.StartedAt.In(time.FixedZone("offset", 3600))
			}
			if _, _, e := nativeMemberInstallerVerifyHost(encode(bad), want, now, 30*time.Second); e == nil {
				t.Fatal("invalid host association became framing evidence")
			}
		})
	}
}

func TestNativeMemberInstallerHTTPOriginalRealPeerFramingNotStatusAuthority(t *testing.T) {
	version := []byte(`{"gitVersion":"ci-only-not-k3s-qualification"}`)
	d, _, _, material := nativeMemberInstallerTLSFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/version" {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(version)
	})
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, e := http.NewRequestWithContext(ctx, http.MethodGet, d.Transport.Origin+"/version", nil)
	if e != nil {
		t.Fatal(e)
	}
	request.GetBody, request.Close = nil, true
	started := time.Now().UTC()
	response, e := h.client.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	raw, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	completed := time.Now().UTC()
	if readErr != nil || closeErr != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		t.Fatal("actual ephemeral mTLS read incomplete")
	}
	client, e := nativeMemberInstallerPublicCertificates(material.core)
	if e != nil {
		t.Fatal(e)
	}
	o := nativeMemberInstallerHTTPOriginal{Schema: nativeMemberInstallerHTTPKind, BackendID: "ci-backend", ContextSHA256: strings.Repeat("b", 64), HostAssociationSHA256: strings.Repeat("c", 64), Method: request.Method, Path: request.URL.RequestURI(), Principal: client[0].Subject.CommonName, ClientCertificateB64URL: base64.RawURLEncoding.EncodeToString(material.core), ServerName: d.Transport.ServerName, ServerLeafSHA256: nativeMemberRawSHA(response.TLS.PeerCertificates[0].Raw), ServerCertificateB64URL: base64.RawURLEncoding.EncodeToString(response.TLS.PeerCertificates[0].Raw), StartedAt: started, CompletedAt: completed, HTTPStatus: response.StatusCode, RequestB64URL: "", ResponseB64URL: base64.RawURLEncoding.EncodeToString(raw), BodyReadEOF: true, BodyCloseOK: true}
	want := nativeMemberInstallerHTTPExpected{BackendID: o.BackendID, ContextSHA256: o.ContextSHA256, HostSHA256: o.HostAssociationSHA256, Method: o.Method, Path: o.Path, Principal: o.Principal, ServerName: o.ServerName, ServerLeafSHA256: o.ServerLeafSHA256, CASHA256: d.Transport.CASHA256, ClientCertificateSHA256: nativeMemberRawSHA(material.core), Groups: []string{}, CAPEM: material.ca}
	type wire nativeMemberInstallerHTTPOriginal
	encode := func(v nativeMemberInstallerHTTPOriginal) []byte {
		t.Helper()
		raw, e := json.Marshal(wire(v))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	for _, status := range []int{101, 200, 403, 429, 500, 599} {
		// Adversarial typed records isolate framing from result semantics. The
		// actual HTTP exchange above is CI-local; no backend/journal is claimed.
		v := o
		v.HTTPStatus = status
		got, request, body, end, e := nativeMemberInstallerVerifyHTTP(encode(v), want, completed, 30*time.Second)
		if e != nil || got.HTTPStatus != status || len(request) != 0 || string(body) != string(version) || !end.Equal(started.Add(30*time.Second)) {
			t.Fatal("integral framing was confused with HTTP acceptance", e)
		}
		clear(body)
	}
	for _, fault := range []string{"host", "context", "backend", "path", "status-zero", "status-over", "read", "close", "cancel", "error-class", "observed-leaf", "client-pin-der", "principal", "groups", "ca", "request-on-get", "slow", "stale"} {
		t.Run(fault, func(t *testing.T) {
			v, x := o, want
			switch fault {
			case "host":
				v.HostAssociationSHA256 = strings.Repeat("d", 64)
			case "context":
				v.ContextSHA256 = strings.Repeat("d", 64)
			case "backend":
				v.BackendID = "foreign"
			case "path":
				v.Path = "/api/v1/secrets"
			case "status-zero":
				v.HTTPStatus = 0
			case "status-over":
				v.HTTPStatus = 600
			case "read":
				v.BodyReadEOF = false
			case "close":
				v.BodyCloseOK = false
			case "cancel":
				v.ContextFailed = true
			case "error-class":
				v.TransportErrorClass = "request_failed"
			case "observed-leaf":
				v.ServerCertificateB64URL = ""
			case "client-pin-der":
				x.ClientCertificateSHA256 = nativeMemberRawSHA(client[0].Raw)
			case "principal":
				x.Principal = "foreign"
			case "groups":
				x.Groups = []string{"system:masters"}
			case "ca":
				x.CASHA256 = strings.Repeat("e", 64)
			case "request-on-get":
				v.RequestB64URL = base64.RawURLEncoding.EncodeToString([]byte("{}"))
			case "slow":
				v.StartedAt = completed.Add(-5*time.Second - time.Nanosecond)
			case "stale":
				v.StartedAt = completed.Add(-31 * time.Second)
				v.CompletedAt = v.StartedAt.Add(time.Second)
			}
			if _, request, body, _, e := nativeMemberInstallerVerifyHTTP(encode(v), x, completed, 30*time.Second); e == nil {
				clear(request)
				clear(body)
				t.Fatal("incomplete or substituted HTTP original became evidence")
			}
		})
	}
	for _, route := range []string{"/api/v1/secrets", "/apis/authentication.k8s.io/v1/tokenreviews", "/apis/authorization.k8s.io/v1/subjectaccessreviews", "/api/v1/nodes/ci/proxy/configz", "/api/v1/pods?watch=true", "https://foreign/version", "/api/v1/pods?limit=1&limit=2"} {
		if nativeMemberInstallerHTTPRoute(http.MethodGet, route) {
			t.Fatal("forbidden original route accepted")
		}
	}
	if nativeMemberInstallerHTTPRoute(http.MethodDelete, "/api/v1/nodes/ci") || !nativeMemberInstallerHTTPRoute(http.MethodDelete, "/api/v1/nodes/ci?dryRun=All") {
		t.Fatal("effect-shaped evidence must be exact dry-run")
	}
}
