package repository

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

const nativeMemberInstallerTransportKind = "native_placement_transport_certificates_v1"

type nativeMemberInstallerTransportOriginal struct {
	Schema                 string    `json:"schema"`
	DescriptorSHA256       string    `json:"descriptor_sha256"`
	ContextSHA256          string    `json:"context_sha256"`
	StartedAt              time.Time `json:"started_at"`
	CompletedAt            time.Time `json:"completed_at"`
	CAB64URL               string    `json:"ca_b64url"`
	SystemServerB64URL     string    `json:"system_server_b64url"`
	KubernetesClientB64URL string    `json:"kubernetes_client_b64url"`
	CoreClientB64URL       string    `json:"core_client_b64url"`
}

func (nativeMemberInstallerTransportOriginal) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerTransportOriginal) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberInstallerOriginalJSON(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > nativeMemberCustodyMaxOriginalBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return errNativeMember
	}
	if nativeMemberCustodyDecode(raw, out) != nil {
		return errNativeMember
	}
	// Every caller passes its local private wire alias. The producer retains
	// typed canonical field order; whitespace outside strings is immaterial.
	encoded, e := json.Marshal(out)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(encoded, compact.Bytes()) {
		return errNativeMember
	}
	return nil
}

func nativeMemberInstallerBase64(s string, max int) ([]byte, error) {
	if max < 0 || len(s) > base64.RawURLEncoding.EncodedLen(max) {
		return nil, errNativeMember
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil || len(b) > max || base64.RawURLEncoding.EncodeToString(b) != s {
		clear(b)
		return nil, errNativeMember
	}
	return b, nil
}

func nativeMemberInstallerPublicCertificates(raw []byte) ([]*x509.Certificate, error) {
	if len(raw) == 0 || len(raw) > 64<<10 {
		return nil, errNativeMember
	}
	original := raw
	var canonical []byte
	var certificates []*x509.Certificate
	for len(bytes.TrimSpace(raw)) != 0 {
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(certificates) >= 16 || len(block.Bytes) == 0 || len(block.Bytes) > 16<<10 {
			return nil, errNativeMember
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, errNativeMember
		}
		certificates = append(certificates, c)
		canonical = append(canonical, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		raw = rest
	}
	if len(certificates) == 0 || !bytes.Equal(original, canonical) {
		return nil, errNativeMember
	}
	return certificates, nil
}

// Certificate time is derived from exact same-cut public originals, never
// supplied as a deadline. The System leaf must also equal the authenticated
// peer observed by the independent Core Custody GET.
func nativeMemberInstallerVerifyTransport(raw []byte, d nativeMemberInstallerDescriptor, contextSHA string, peer *x509.Certificate, now time.Time) (time.Time, time.Time, time.Time, error) {
	var zero time.Time
	type wire nativeMemberInstallerTransportOriginal
	var value wire
	if nativeMemberInstallerOriginalJSON(raw, &value) != nil {
		return zero, zero, zero, errNativeMember
	}
	original := nativeMemberInstallerTransportOriginal(value)
	if original.Schema != nativeMemberInstallerTransportKind || original.DescriptorSHA256 != d.sha256 || original.ContextSHA256 != contextSHA || !nativeMemberRevisionUTC(now) || original.CompletedAt.Before(original.StartedAt) || original.CompletedAt.After(now) || original.StartedAt.IsZero() || peer == nil {
		return zero, zero, zero, errNativeMember
	}
	age := time.Duration(d.MaxOriginalAgeSeconds) * time.Second
	end := original.StartedAt.Add(age)
	if age <= 0 || age > nativeMemberCustodyMaxAge || !end.After(now) {
		return zero, zero, zero, errNativeMember
	}
	rootPEM, e := nativeMemberInstallerBase64(original.CAB64URL, 64<<10)
	if e != nil || nativeMemberRawSHA(rootPEM) != d.Transport.CASHA256 {
		clear(rootPEM)
		return zero, zero, zero, errNativeMember
	}
	defer clear(rootPEM)
	total := len(rootPEM)
	rootCertificates, e := nativeMemberInstallerPublicCertificates(rootPEM)
	if e != nil {
		return zero, zero, zero, errNativeMember
	}
	roots := x509.NewCertPool()
	for _, c := range rootCertificates {
		if !c.IsCA || now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
			return zero, zero, zero, errNativeMember
		}
		roots.AddCert(c)
		end = nativeMemberMin(end, c.NotAfter)
	}
	for i, value := range []string{original.SystemServerB64URL, original.KubernetesClientB64URL, original.CoreClientB64URL} {
		public, e := nativeMemberInstallerBase64(value, 64<<10)
		if e != nil {
			return zero, zero, zero, errNativeMember
		}
		total += len(public)
		if total > 128<<10 {
			clear(public)
			return zero, zero, zero, errNativeMember
		}
		certificates, e := nativeMemberInstallerPublicCertificates(public)
		clear(public)
		if e != nil {
			return zero, zero, zero, errNativeMember
		}
		pin, uri := d.Transport.ServerCertificateSHA256, nativeMemberInstallerSystemURI
		usage, dns := x509.ExtKeyUsageServerAuth, d.Transport.ServerName
		if i == 1 {
			pin, uri, usage, dns = d.Transport.KubernetesClient.CertificateSHA256, nativeMemberInstallerKubernetesURI, x509.ExtKeyUsageClientAuth, ""
		}
		if i == 2 {
			pin, uri, usage, dns = d.Transport.CoreClient.CertificateSHA256, nativeMemberInstallerCoreURI, x509.ExtKeyUsageClientAuth, ""
		}
		leaf := certificates[0]
		if leaf.IsCA || nativeMemberRawSHA(leaf.Raw) != pin || !nativeMemberInstallerURI(leaf, uri) || i == 0 && !bytes.Equal(leaf.Raw, peer.Raw) {
			return zero, zero, zero, errNativeMember
		}
		intermediates := x509.NewCertPool()
		for j, c := range certificates {
			if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
				return zero, zero, zero, errNativeMember
			}
			end = nativeMemberMin(end, c.NotAfter)
			if j > 0 {
				intermediates.AddCert(c)
			}
		}
		if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: dns, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}}); e != nil {
			return zero, zero, zero, errNativeMember
		}
	}
	return original.StartedAt, original.CompletedAt, end, nil
}
