package repository

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	nativeMemberInstallerHostKind = "native_placement_backend_host_v1"
	nativeMemberInstallerHTTPKind = "native_placement_http_original_v1"
)

// Exact mirrors of the frozen host14 and HTTP20 originals. Their fields are
// private input to interpretation, never an authority DTO or a public receipt.
type nativeMemberInstallerHostOriginal struct {
	Schema           string    `json:"schema"`
	BackendID        string    `json:"backend_id"`
	BootID           string    `json:"boot_id"`
	Unit             string    `json:"unit"`
	PID              int       `json:"pid"`
	StartTicks       uint64    `json:"start_ticks"`
	ExecutablePath   string    `json:"executable_path"`
	ExecutableSHA256 string    `json:"executable_sha256"`
	ExecutableBytes  int64     `json:"executable_bytes"`
	NetworkNamespace string    `json:"network_namespace"`
	ListenerInodes   []string  `json:"listener_inodes"`
	StartedAt        time.Time `json:"started_at"`
	CompletedAt      time.Time `json:"completed_at"`
}

type nativeMemberInstallerHTTPOriginal struct {
	Schema                  string    `json:"schema"`
	BackendID               string    `json:"backend_id"`
	ContextSHA256           string    `json:"context_sha256"`
	HostAssociationSHA256   string    `json:"host_association_sha256"`
	Method                  string    `json:"method"`
	Path                    string    `json:"path"`
	Principal               string    `json:"principal"`
	ClientCertificateB64URL string    `json:"client_certificate_b64url"`
	ServerName              string    `json:"server_name"`
	ServerLeafSHA256        string    `json:"server_leaf_sha256"`
	ServerCertificateB64URL string    `json:"server_certificate_b64url"`
	StartedAt               time.Time `json:"started_at"`
	CompletedAt             time.Time `json:"completed_at"`
	HTTPStatus              int       `json:"http_status"`
	RequestB64URL           string    `json:"request_b64url"`
	ResponseB64URL          string    `json:"response_b64url"`
	BodyReadEOF             bool      `json:"body_read_eof"`
	BodyCloseOK             bool      `json:"body_close_ok"`
	ContextFailed           bool      `json:"context_failed"`
	TransportErrorClass     string    `json:"transport_error_class"`
}

type nativeMemberInstallerHostExpected struct {
	BackendID, LaunchPath, ExecutableSHA256 string
	ExecutableBytes                         int64
}

type nativeMemberInstallerHTTPExpected struct {
	BackendID, ContextSHA256, HostSHA256, Method, Path string
	Principal, ServerName, ServerLeafSHA256            string
	CASHA256, ClientCertificateSHA256                  string
	Groups                                             []string
	CAPEM                                              []byte
}

func (nativeMemberInstallerHostOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerHTTPOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerHostExpected) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerHTTPExpected) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerHostOriginal) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberInstallerHTTPOriginal) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberInstallerHostExpected) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (nativeMemberInstallerHTTPExpected) MarshalJSON() ([]byte, error) { return nil, errNativeMember }

func nativeMemberInstallerInterval(start, completed, now time.Time, age time.Duration) (time.Time, error) {
	if !nativeMemberRevisionUTC(start) || !nativeMemberRevisionUTC(completed) || !nativeMemberRevisionUTC(now) || age <= 0 || age > nativeMemberCustodyMaxAge || completed.Before(start) || completed.After(now) || completed.Sub(start) > 5*time.Second || !start.Add(age).After(now) {
		return time.Time{}, errNativeMember
	}
	return start.Add(age), nil
}

func nativeMemberInstallerInodes(inodes []string) bool {
	if len(inodes) < 1 || len(inodes) > 8 {
		return false
	}
	previous := ""
	for _, inode := range inodes {
		n, e := strconv.ParseUint(inode, 10, 64)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != inode || inode <= previous {
			return false
		}
		previous = inode
	}
	return true
}

func nativeMemberInstallerHTTPRoute(method, target string) bool {
	if method == http.MethodGet && target == "/members" {
		return true // Only the separately joined pinned Etcd peer lane uses it.
	}
	u, e := url.ParseRequestURI(target)
	if e != nil || u.IsAbs() || u.Host != "" || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") || u.RawPath != "" || u.Fragment != "" || strings.Contains(u.Path, "//") || strings.ContainsAny(target, "\x00\r\n") || len(target) > 8192 {
		return false
	}
	for _, part := range strings.Split(strings.ToLower(u.Path), "/") {
		switch part {
		case "secrets", "token", "serviceaccounts", "tokenrequests", "authentication.k8s.io", "authorization.k8s.io", "tokenreviews", "subjectaccessreviews", "selfsubjectaccessreviews", "selfsubjectrulesreviews", "localsubjectaccessreviews", "proxy", "exec", "attach", "portforward", "log", "watch", ".", "..":
			return false
		}
		if strings.ContainsAny(part, "\\%") {
			return false
		}
	}
	if method == http.MethodGet {
		query, e := url.ParseQuery(u.RawQuery)
		if e != nil || u.ForceQuery {
			return false
		}
		for key, values := range query {
			if len(values) != 1 || values[0] == "" || key != "limit" && key != "continue" && key != "fieldSelector" && key != "labelSelector" && key != "resourceVersion" {
				return false
			}
		}
		return u.Path == "/version" && len(query) == 0 || strings.HasPrefix(u.Path, "/api/v1/") || strings.HasPrefix(u.Path, "/apis/")
	}
	return (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete) && u.RawQuery == "dryRun=All" && (strings.HasPrefix(u.Path, "/api/v1/") || strings.HasPrefix(u.Path, "/apis/"))
}

func nativeMemberInstallerVerifyHost(raw []byte, want nativeMemberInstallerHostExpected, now time.Time, age time.Duration) (nativeMemberInstallerHostOriginal, time.Time, error) {
	type wire nativeMemberInstallerHostOriginal
	var value wire
	if nativeMemberInstallerOriginalJSON(raw, &value) != nil {
		return nativeMemberInstallerHostOriginal{}, time.Time{}, errNativeMember
	}
	o := nativeMemberInstallerHostOriginal(value)
	if o.Schema != nativeMemberInstallerHostKind || !nativeMemberCustodyASCII(want.BackendID) || o.BackendID != want.BackendID || o.Unit != "k3s.service" || o.PID < 2 || o.StartTicks == 0 || !nativeMemberCustodySHA(want.ExecutableSHA256) || o.ExecutableSHA256 != want.ExecutableSHA256 || want.LaunchPath != "/usr/local/bin/k3s" || !strings.HasPrefix(o.ExecutablePath, "/var/lib/rancher/k3s/data/") || !strings.HasSuffix(o.ExecutablePath, "/bin/k3s") || strings.Contains(o.ExecutablePath, " (deleted)") || o.ExecutableBytes != want.ExecutableBytes || o.ExecutableBytes < 1 || o.ExecutableBytes > 256<<20 || !nativeMemberInstallerInodes(o.ListenerInodes) {
		return nativeMemberInstallerHostOriginal{}, time.Time{}, errNativeMember
	}
	boot, e := uuid.Parse(o.BootID)
	if e != nil || boot == uuid.Nil || boot.String() != o.BootID || !strings.HasPrefix(o.NetworkNamespace, "net:[") || !strings.HasSuffix(o.NetworkNamespace, "]") {
		return nativeMemberInstallerHostOriginal{}, time.Time{}, errNativeMember
	}
	ns := strings.TrimSuffix(strings.TrimPrefix(o.NetworkNamespace, "net:["), "]")
	n, e := strconv.ParseUint(ns, 10, 64)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != ns {
		return nativeMemberInstallerHostOriginal{}, time.Time{}, errNativeMember
	}
	end, e := nativeMemberInstallerInterval(o.StartedAt, o.CompletedAt, now, age)
	if e != nil {
		return nativeMemberInstallerHostOriginal{}, time.Time{}, e
	}
	return o, end, nil
}

// This proves integral authenticated HTTP framing only. A 4xx or 5xx can have
// integral framing; the closed operation/canary interpreters separately require
// their exact result and Source policy marker. No status here authorizes work.
func nativeMemberInstallerVerifyHTTP(raw []byte, want nativeMemberInstallerHTTPExpected, now time.Time, age time.Duration) (nativeMemberInstallerHTTPOriginal, []byte, []byte, time.Time, error) {
	type wire nativeMemberInstallerHTTPOriginal
	var value wire
	fail := func() (nativeMemberInstallerHTTPOriginal, []byte, []byte, time.Time, error) {
		return nativeMemberInstallerHTTPOriginal{}, nil, nil, time.Time{}, errNativeMember
	}
	if nativeMemberInstallerOriginalJSON(raw, &value) != nil {
		return fail()
	}
	o := nativeMemberInstallerHTTPOriginal(value)
	if o.Schema != nativeMemberInstallerHTTPKind || !nativeMemberCustodyASCII(want.BackendID) || !nativeMemberCustodySHA(want.ContextSHA256) || !nativeMemberCustodySHA(want.HostSHA256) || !nativeMemberCustodySHA(want.ServerLeafSHA256) || !nativeMemberCustodySHA(want.CASHA256) || !nativeMemberCustodySHA(want.ClientCertificateSHA256) || !nativeMemberInstallerHTTPRoute(want.Method, want.Path) || want.Principal == "" || want.ServerName == "" || o.BackendID != want.BackendID || o.ContextSHA256 != want.ContextSHA256 || o.HostAssociationSHA256 != want.HostSHA256 || o.Method != want.Method || o.Path != want.Path || o.Principal != want.Principal || o.ServerName != want.ServerName || o.ServerLeafSHA256 != want.ServerLeafSHA256 || o.HTTPStatus < 100 || o.HTTPStatus > 599 || !o.BodyReadEOF || !o.BodyCloseOK || o.ContextFailed || o.TransportErrorClass != "" || nativeMemberRawSHA(want.CAPEM) != want.CASHA256 {
		return fail()
	}
	end, e := nativeMemberInstallerInterval(o.StartedAt, o.CompletedAt, now, age)
	if e != nil {
		return fail()
	}
	rootCertificates, e := nativeMemberInstallerPublicCertificates(want.CAPEM)
	if e != nil {
		return fail()
	}
	roots := x509.NewCertPool()
	for _, root := range rootCertificates {
		if !root.IsCA || now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
			return fail()
		}
		roots.AddCert(root)
		end = nativeMemberMin(end, root.NotAfter)
	}
	clientPEM, e := nativeMemberInstallerBase64(o.ClientCertificateB64URL, 64<<10)
	if e != nil {
		return fail()
	}
	defer clear(clientPEM)
	if nativeMemberRawSHA(clientPEM) != want.ClientCertificateSHA256 {
		return fail()
	}
	clientCertificates, e := nativeMemberInstallerPublicCertificates(clientPEM)
	if e != nil {
		return fail()
	}
	client := clientCertificates[0]
	actualGroups := append([]string{}, client.Subject.Organization...)
	sort.Strings(actualGroups)
	if client.IsCA || client.Subject.CommonName != want.Principal || len(actualGroups) != len(want.Groups) {
		return fail()
	}
	for i, group := range want.Groups {
		if actualGroups[i] != group {
			return fail()
		}
	}
	intermediates := x509.NewCertPool()
	for i, c := range clientCertificates {
		if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return fail()
		}
		end = nativeMemberMin(end, c.NotAfter)
		if i > 0 {
			intermediates.AddCert(c)
		}
	}
	if _, e = client.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return fail()
	}
	serverDER, e := nativeMemberInstallerBase64(o.ServerCertificateB64URL, 16<<10)
	if e != nil {
		return fail()
	}
	defer clear(serverDER)
	server, e := x509.ParseCertificate(serverDER)
	if e != nil || server.IsCA || nativeMemberRawSHA(server.Raw) != want.ServerLeafSHA256 {
		return fail()
	}
	if _, e = server.Verify(x509.VerifyOptions{Roots: roots, DNSName: want.ServerName, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return fail()
	}
	end = nativeMemberMin(end, server.NotAfter)
	request, e := nativeMemberInstallerBase64(o.RequestB64URL, 32<<10)
	if e != nil {
		return fail()
	}
	response, e := nativeMemberInstallerBase64(o.ResponseB64URL, 128<<10)
	if e != nil || o.Method == http.MethodGet && len(request) != 0 {
		clear(request)
		clear(response)
		return fail()
	}
	return o, request, response, end, nil
}
