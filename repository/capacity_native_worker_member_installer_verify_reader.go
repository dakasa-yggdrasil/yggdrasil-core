package repository

import (
	"fmt"
	"io"
	"net/http"
	"time"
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
