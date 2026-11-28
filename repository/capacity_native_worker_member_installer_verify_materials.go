package repository

import (
	"crypto/x509"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const nativeMemberInstallerBackendPKIKind = "native_placement_backend_certificates_v1"

type nativeMemberInstallerPublicCertificatePin struct {
	Path, SHA256, Principal string
	Groups                  []string
}

func (nativeMemberInstallerPublicCertificatePin) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerPublicCertificatePin) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

type nativeMemberInstallerBackendPKI struct {
	startedAt, completedAt, validUntil time.Time
	files                              map[string][]byte
}

func (nativeMemberInstallerBackendPKI) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerBackendPKI) MarshalJSON() ([]byte, error) { return nil, errNativeMember }
func (v *nativeMemberInstallerBackendPKI) close() {
	if v != nil {
		for _, raw := range v.files {
			clear(raw)
		}
		v.files = nil
	}
}

// Expected IDs/paths/pins come only from the protected descriptor/inventory.
// Keys and server expected leaves are never substituted into these originals.
func nativeMemberInstallerVerifyBackendPKI(raw []byte, backend, contextSHA string, pins map[string]nativeMemberInstallerPublicCertificatePin, now time.Time, age time.Duration) (*nativeMemberInstallerBackendPKI, error) {
	var wire struct {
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
	}
	if nativeMemberInstallerOriginalJSON(raw, &wire) != nil || wire.Schema != nativeMemberInstallerBackendPKIKind || wire.BackendID != backend || !nativeMemberCustodyASCII(backend) || wire.ContextSHA256 != contextSHA || !nativeMemberCustodySHA(contextSHA) || !nativeMemberRevisionUTC(now) || age <= 0 || age > nativeMemberCustodyMaxAge || wire.CompletedAt.Before(wire.StartedAt) || wire.CompletedAt.After(now) || !wire.StartedAt.Add(age).After(now) || len(pins) < 4 || len(pins) > 19 || len(wire.Items) != len(pins) || pins["api-ca"].Path == "" || pins["etcd-peer-ca"].Path == "" || pins["etcd-peer-client"].Path == "" {
		return nil, errNativeMember
	}
	out := &nativeMemberInstallerBackendPKI{startedAt: wire.StartedAt, completedAt: wire.CompletedAt, validUntil: wire.StartedAt.Add(age), files: map[string][]byte{}}
	ok := false
	defer func() {
		if !ok {
			out.close()
		}
	}()
	parsed := map[string][]*x509.Certificate{}
	last, total := "", 0
	for _, item := range wire.Items {
		pin, found := pins[item.ID]
		if !found || item.ID <= last || !nativeMemberInstallerPath(pin.Path) || item.Path != pin.Path || !nativeMemberCustodySHA(pin.SHA256) {
			return nil, errNativeMember
		}
		if item.ID != "api-ca" && item.ID != "etcd-peer-ca" && item.ID != "etcd-peer-client" && (!strings.HasPrefix(item.ID, "api-client/") || !nativeMemberCustodyASCII(strings.TrimPrefix(item.ID, "api-client/"))) {
			return nil, errNativeMember
		}
		public, e := nativeMemberInstallerBase64(item.BytesB64URL, 64<<10)
		if e != nil {
			return nil, errNativeMember
		}
		out.files[item.ID] = public
		total += len(public)
		if total > 128<<10 || nativeMemberRawSHA(public) != pin.SHA256 {
			return nil, errNativeMember
		}
		certificates, e := nativeMemberInstallerPublicCertificates(public)
		if e != nil {
			return nil, e
		}
		parsed[item.ID] = certificates
		for _, c := range certificates {
			if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
				return nil, errNativeMember
			}
			out.validUntil = nativeMemberMin(out.validUntil, c.NotAfter)
		}
		last = item.ID
	}
	for id, certificates := range parsed {
		leaf := certificates[0]
		if id == "api-ca" || id == "etcd-peer-ca" {
			for _, c := range certificates {
				if !c.IsCA {
					return nil, errNativeMember
				}
			}
			continue
		}
		pin := pins[id]
		groups := append([]string{}, leaf.Subject.Organization...)
		sort.Strings(groups)
		if leaf.IsCA || pin.Principal == "" || leaf.Subject.CommonName != pin.Principal || len(groups) != len(pin.Groups) {
			return nil, errNativeMember
		}
		for i, g := range groups {
			if g != pin.Groups[i] {
				return nil, errNativeMember
			}
		}
		caID := "api-ca"
		if id == "etcd-peer-client" {
			caID = "etcd-peer-ca"
			if pin.Principal != "etcd-peer" || len(groups) != 0 {
				return nil, errNativeMember
			}
		}
		roots := x509.NewCertPool()
		for _, root := range parsed[caID] {
			roots.AddCert(root)
		}
		intermediates := x509.NewCertPool()
		for _, c := range certificates[1:] {
			intermediates.AddCert(c)
		}
		if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
			return nil, errNativeMember
		}
	}
	ok = true
	return out, nil
}
