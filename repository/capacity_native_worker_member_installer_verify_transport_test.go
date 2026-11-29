//go:build linux

package repository

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNativeMemberInstallerTransportSamePeerEveryCertificateAndOriginalClock(t *testing.T) {
	var d nativeMemberInstallerDescriptor
	var body []byte
	d, c, _, material := nativeMemberInstallerTLSFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(nativeMemberInstallerSystemHeader, d.SystemSourceCommit)
		_, _ = w.Write(body)
	})
	var projection string
	body, projection = nativeMemberInstallerFreshCustody(t, d, c)
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	received, e := h.custody(context.Background(), c, projection)
	if e != nil {
		t.Fatal(e)
	}
	defer received.custody.Close()
	// The isolated crypto verifier receives an injected clock. Move it close
	// to the real ephemeral certificate end to expose minALL, without sleeping
	// or claiming that this synthetic cut was sampled live at that future time.
	now := received.peer.NotAfter.Add(-time.Second)
	original := nativeMemberInstallerTransportOriginal{Schema: nativeMemberInstallerTransportKind, DescriptorSHA256: d.sha256, ContextSHA256: nativeMemberDigest(c), StartedAt: now.Add(-time.Second), CompletedAt: now, CAB64URL: base64.RawURLEncoding.EncodeToString(material.ca), SystemServerB64URL: base64.RawURLEncoding.EncodeToString(material.server), KubernetesClientB64URL: base64.RawURLEncoding.EncodeToString(material.kube), CoreClientB64URL: base64.RawURLEncoding.EncodeToString(material.core)}
	type wire nativeMemberInstallerTransportOriginal
	encode := func(v nativeMemberInstallerTransportOriginal) []byte {
		t.Helper()
		b, e := json.Marshal(wire(v))
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	start, completed, end, e := nativeMemberInstallerVerifyTransport(encode(original), d, nativeMemberDigest(c), received.peer, now)
	if e != nil || !start.Equal(original.StartedAt) || !completed.Equal(original.CompletedAt) || !end.Equal(received.peer.NotAfter) || !end.Before(original.StartedAt.Add(30*time.Second)) {
		t.Fatal("certificate minALL or original times changed", e)
	}
	for _, fault := range []string{"context", "descriptor", "peer", "ca-der-pin", "client-pem-pin", "foreign-client-uri", "private-key-block", "ca-whitespace", "future-completion", "stale-original", "expired-certificate", "null", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			o, descriptor, peer, clock := original, d, received.peer, now
			switch fault {
			case "context":
				o.ContextSHA256 = strings.Repeat("e", 64)
			case "descriptor":
				o.DescriptorSHA256 = strings.Repeat("e", 64)
			case "peer":
				chain, e := nativeMemberInstallerPublicCertificates(material.core)
				if e != nil {
					t.Fatal(e)
				}
				peer = chain[0]
			case "ca-der-pin":
				block, _ := pem.Decode(material.ca)
				descriptor.Transport.CASHA256 = nativeMemberRawSHA(block.Bytes)
			case "client-pem-pin":
				descriptor.Transport.KubernetesClient.CertificateSHA256 = nativeMemberRawSHA(material.kube)
			case "foreign-client-uri":
				o.KubernetesClientB64URL = o.CoreClientB64URL
				chain, e := nativeMemberInstallerPublicCertificates(material.core)
				if e != nil {
					t.Fatal(e)
				}
				descriptor.Transport.KubernetesClient.CertificateSHA256 = nativeMemberRawSHA(chain[0].Raw)
			case "private-key-block":
				o.CoreClientB64URL = base64.RawURLEncoding.EncodeToString(append(append([]byte{}, material.core...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic-invalid-private-marker")})...))
			case "ca-whitespace":
				raw := append(append([]byte{}, material.ca...), '\n')
				o.CAB64URL = base64.RawURLEncoding.EncodeToString(raw)
				descriptor.Transport.CASHA256 = nativeMemberRawSHA(raw)
			case "future-completion":
				o.CompletedAt = now.Add(time.Nanosecond)
			case "stale-original":
				o.StartedAt = now.Add(-31 * time.Second)
			case "expired-certificate":
				clock = peer.NotAfter
			}
			raw := encode(o)
			if fault == "null" {
				raw = bytes.Replace(raw, []byte(`"started_at":"`+o.StartedAt.Format(time.RFC3339Nano)+`"`), []byte(`"started_at":null`), 1)
			}
			if fault == "duplicate" {
				raw = bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"native_placement_transport_certificates_v1","schema":`), 1)
			}
			if _, _, _, e := nativeMemberInstallerVerifyTransport(raw, descriptor, nativeMemberDigest(c), peer, clock); e == nil {
				t.Fatal("invalid transport original became evidence")
			}
		})
	}
	// Public-only parsing never accepts a key block, extra text or a different
	// encoding and does not log the offending body on refusal.
	for _, raw := range [][]byte{append([]byte("unexpected-prefix"), material.core...), append(append([]byte{}, material.core...), '\n'), bytes.ReplaceAll(material.core, []byte("\n"), []byte("\r\n"))} {
		if _, e := nativeMemberInstallerPublicCertificates(raw); e == nil {
			t.Fatal("noncanonical public PKI accepted")
		}
	}
	block, _ := pem.Decode(material.server)
	if _, e := x509.ParseCertificate(block.Bytes); e != nil {
		t.Fatal("ephemeral public certificate fixture")
	}
}
