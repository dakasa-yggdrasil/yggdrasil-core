package repository

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

type nativeMemberInstallerPKIItemFixture struct {
	ID          string `json:"id"`
	Path        string `json:"path"`
	BytesB64URL string `json:"bytes_b64url"`
}

type nativeMemberInstallerPKIWireFixture struct {
	Schema        string                                `json:"schema"`
	BackendID     string                                `json:"backend_id"`
	ContextSHA256 string                                `json:"context_sha256"`
	StartedAt     time.Time                             `json:"started_at"`
	CompletedAt   time.Time                             `json:"completed_at"`
	Items         []nativeMemberInstallerPKIItemFixture `json:"items"`
}

// Generated PKI is confined to the CI test. The parser receives public-only
// files and protected pins, never a private key or an authority constructor.
func nativeMemberInstallerBackendPKIFixture(t *testing.T) (nativeMemberInstallerPKIWireFixture, map[string]nativeMemberInstallerPublicCertificatePin, time.Time, time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	makeCA := func(serial int64) (*x509.Certificate, ed25519.PrivateKey, []byte) {
		t.Helper()
		public, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "CI-only backend public CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		der, e := x509.CreateCertificate(rand.Reader, template, template, public, key)
		if e != nil {
			t.Fatal(e)
		}
		certificate, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	apiCA, apiKey, apiPEM := makeCA(1)
	defer clear(apiKey)
	peerCA, peerKey, peerPEM := makeCA(2)
	defer clear(peerKey)
	shortEnd := now.Add(10 * time.Second)
	makeClient := func(serial int64, parent *x509.Certificate, signing ed25519.PrivateKey, principal string, groups []string, end time.Time) []byte {
		t.Helper()
		public, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(key)
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: principal, Organization: groups}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: now.Add(-time.Hour), NotAfter: end}
		der, e := x509.CreateCertificate(rand.Reader, template, parent, public, signing)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	apiClient := makeClient(3, apiCA, apiKey, "system:serviceaccount:infra:native-fence", []string{"system:authenticated", "system:serviceaccounts"}, now.Add(time.Hour))
	peerClient := makeClient(4, peerCA, peerKey, "etcd-peer", nil, shortEnd)
	pins := map[string]nativeMemberInstallerPublicCertificatePin{}
	wire := nativeMemberInstallerPKIWireFixture{Schema: nativeMemberInstallerBackendPKIKind, BackendID: "backend-ci", ContextSHA256: strings.Repeat("b", 64), StartedAt: now.Add(-time.Second), CompletedAt: now}
	for _, v := range []struct {
		id, principal string
		groups        []string
		public        []byte
	}{{"api-ca", "", nil, apiPEM}, {"api-client/observer", "system:serviceaccount:infra:native-fence", []string{"system:authenticated", "system:serviceaccounts"}, apiClient}, {"etcd-peer-ca", "", nil, peerPEM}, {"etcd-peer-client", "etcd-peer", []string{}, peerClient}} {
		path := "/ci-public-only/" + strings.ReplaceAll(v.id, "/", "-") + ".crt"
		pins[v.id] = nativeMemberInstallerPublicCertificatePin{Path: path, SHA256: nativeMemberRawSHA(v.public), Principal: v.principal, Groups: v.groups}
		wire.Items = append(wire.Items, nativeMemberInstallerPKIItemFixture{ID: v.id, Path: path, BytesB64URL: base64.RawURLEncoding.EncodeToString(v.public)})
	}
	return wire, pins, now, shortEnd
}

func TestNativeMemberInstallerBackendPublicPKIExactSetAndEveryCertificateLifetime(t *testing.T) {
	wire, pins, now, shortEnd := nativeMemberInstallerBackendPKIFixture(t)
	raw, e := json.Marshal(wire)
	if e != nil {
		t.Fatal(e)
	}
	verified, e := nativeMemberInstallerVerifyBackendPKI(raw, wire.BackendID, wire.ContextSHA256, pins, now, 30*time.Second)
	if e != nil {
		t.Fatal("independent API and peer chains did not verify", e)
	}
	if !verified.validUntil.Equal(shortEnd) || !verified.startedAt.Equal(wire.StartedAt) || !verified.completedAt.Equal(wire.CompletedAt) || len(verified.files) != 4 {
		t.Fatal("public cut dropped a chain lifetime, original clock or exact item")
	}
	original, e := base64.RawURLEncoding.DecodeString(wire.Items[1].BytesB64URL)
	if e != nil || !bytes.Equal(verified.files[wire.Items[1].ID], original) {
		t.Fatal("public certificate original was reconstructed")
	}
	clear(original)
	verified.close()
	if verified.files != nil {
		t.Fatal("private parser retained its owned file map after close")
	}
	for _, fault := range []string{"context", "backend", "path", "sha", "principal", "groups", "foreign-ca", "combined-key", "whitespace", "unsorted", "duplicate", "missing", "extra", "future", "old", "expired-certificate"} {
		t.Run(fault, func(t *testing.T) {
			changed := wire
			changed.Items = append([]nativeMemberInstallerPKIItemFixture(nil), wire.Items...)
			want := make(map[string]nativeMemberInstallerPublicCertificatePin, len(pins))
			for k, v := range pins {
				v.Groups = append([]string(nil), v.Groups...)
				want[k] = v
			}
			at := now
			alterPin := func(id string, change func(*nativeMemberInstallerPublicCertificatePin)) {
				p := want[id]
				change(&p)
				want[id] = p
			}
			alterPublic := func(i int, public []byte) {
				changed.Items[i].BytesB64URL = base64.RawURLEncoding.EncodeToString(public)
				alterPin(changed.Items[i].ID, func(p *nativeMemberInstallerPublicCertificatePin) { p.SHA256 = nativeMemberRawSHA(public) })
			}
			switch fault {
			case "context":
				changed.ContextSHA256 = strings.Repeat("c", 64)
			case "backend":
				changed.BackendID = "foreign"
			case "path":
				changed.Items[1].Path += "-foreign"
			case "sha":
				alterPin("api-client/observer", func(p *nativeMemberInstallerPublicCertificatePin) { p.SHA256 = strings.Repeat("d", 64) })
			case "principal":
				alterPin("api-client/observer", func(p *nativeMemberInstallerPublicCertificatePin) { p.Principal = "system:admin" })
			case "groups":
				alterPin("api-client/observer", func(p *nativeMemberInstallerPublicCertificatePin) { p.Groups = []string{"system:masters"} })
			case "foreign-ca":
				public, _ := base64.RawURLEncoding.DecodeString(changed.Items[0].BytesB64URL)
				alterPublic(2, public)
			case "combined-key", "whitespace":
				public, _ := base64.RawURLEncoding.DecodeString(changed.Items[1].BytesB64URL)
				if fault == "combined-key" {
					public = append(public, []byte("-----BEGIN PRIVATE KEY-----\nCI-ONLY-NOT-A-KEY\n-----END PRIVATE KEY-----\n")...)
				} else {
					public = append([]byte("\n"), public...)
				}
				alterPublic(1, public)
			case "unsorted":
				changed.Items[0], changed.Items[1] = changed.Items[1], changed.Items[0]
			case "duplicate":
				changed.Items[1] = changed.Items[0]
			case "missing":
				changed.Items = changed.Items[:3]
			case "extra":
				changed.Items = append(changed.Items, changed.Items[3])
			case "future":
				changed.CompletedAt = now.Add(time.Second)
			case "old":
				changed.StartedAt = now.Add(-30 * time.Second)
			case "expired-certificate":
				at = shortEnd
			}
			body, e := json.Marshal(changed)
			if e != nil {
				t.Fatal(e)
			}
			if result, e := nativeMemberInstallerVerifyBackendPKI(body, wire.BackendID, wire.ContextSHA256, want, at, 30*time.Second); e == nil || result != nil {
				t.Fatal("invalid public PKI entered the same-cut material set")
			}
		})
	}
}
