package repository

import (
	"crypto/x509"
	"reflect"
	"sort"
	"time"
)

const nativeWorkloadAPICertificatesKind = "native_placement_workload_api_certificates_v1"

// API-only public material. No Etcd/client bootstrap/owner credentials are
// substituted or opened locally by the Core custody principal.
func nativeWorkloadAuthorityPKI(raw []byte, b nativeMemberInstallerBackendItem, contextSHA string, now time.Time, age time.Duration) (*nativeMemberInstallerBackendPKI, error) {
	var w struct {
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
	if nativeMemberInstallerOriginalJSON(raw, &w) != nil || w.Schema != nativeWorkloadAPICertificatesKind || w.BackendID != b.ID || w.ContextSHA256 != contextSHA || !nativeMemberRevisionUTC(w.StartedAt) || !nativeMemberRevisionUTC(w.CompletedAt) || w.CompletedAt.Before(w.StartedAt) || w.CompletedAt.After(now) || age <= 0 || age > 30*time.Second || !w.StartedAt.Add(age).After(now) || len(w.Items) != 2 {
		return nil, errNativeMember
	}
	var observer nativeMemberInstallerAPICredential
	for _, v := range b.Credentials {
		if v.ID == "observer" {
			observer = v
		}
	}
	if observer.ID == "" {
		return nil, errNativeMember
	}
	pins := map[string]nativeMemberInstallerPublicCertificatePin{"api-ca": {Path: b.CAFile, SHA256: b.CASHA256}, "api-client/observer": {Path: observer.CertificateFile, SHA256: observer.CertificateSHA256, Principal: observer.Principal, Groups: observer.Groups}}
	out := &nativeMemberInstallerBackendPKI{startedAt: w.StartedAt, completedAt: w.CompletedAt, validUntil: w.StartedAt.Add(age), files: map[string][]byte{}}
	ok := false
	defer func() {
		if !ok {
			out.close()
		}
	}()
	parsed := map[string][]*x509.Certificate{}
	last := ""
	total := 0
	for _, item := range w.Items {
		pin, present := pins[item.ID]
		if !present || item.ID <= last || item.Path != pin.Path || !nativeMemberInstallerPath(item.Path) || !nativeMemberRevisionHash(pin.SHA256) {
			return nil, errNativeMember
		}
		last = item.ID
		public, err := nativeMemberInstallerBase64(item.BytesB64URL, 64<<10)
		if err != nil {
			return nil, errNativeMember
		}
		out.files[item.ID] = public
		total += len(public)
		if total > 128<<10 || nativeMemberRawSHA(public) != pin.SHA256 {
			return nil, errNativeMember
		}
		certs, err := nativeMemberInstallerPublicCertificates(public)
		if err != nil {
			return nil, errNativeMember
		}
		parsed[item.ID] = certs
		for _, cert := range certs {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, errNativeMember
			}
			out.validUntil = nativeMemberMin(out.validUntil, cert.NotAfter)
		}
	}
	roots := x509.NewCertPool()
	for _, cert := range parsed["api-ca"] {
		if !cert.IsCA {
			return nil, errNativeMember
		}
		roots.AddCert(cert)
	}
	chain := parsed["api-client/observer"]
	if len(chain) == 0 {
		return nil, errNativeMember
	}
	leaf := chain[0]
	groups := append([]string{}, leaf.Subject.Organization...)
	sort.Strings(groups)
	if leaf.IsCA || leaf.Subject.CommonName != observer.Principal || !reflect.DeepEqual(groups, observer.Groups) {
		return nil, errNativeMember
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, errNativeMember
	}
	ok = true
	return out, nil
}
