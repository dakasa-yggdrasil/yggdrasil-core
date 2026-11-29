//go:build linux

package repository

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

// These real TLS peers and keys are generated only inside CI. Their signed
// custody body is framing data with an unresolved legacy call, never authority.
type nativeMemberInstallerTLSMaterial struct{ ca, server, kube, core []byte }

func nativeMemberInstallerHTTPFixture(t *testing.T, serve func(http.ResponseWriter, *http.Request)) (nativeMemberInstallerDescriptor, model.CapacityNativeWorkerAllocatorFenceContext, *atomic.Int32) {
	t.Helper()
	d, c, calls, _ := nativeMemberInstallerTLSFixture(t, serve)
	return d, c, calls
}

func nativeMemberInstallerTLSFixture(t *testing.T, serve func(http.ResponseWriter, *http.Request)) (nativeMemberInstallerDescriptor, model.CapacityNativeWorkerAllocatorFenceContext, *atomic.Int32, nativeMemberInstallerTLSMaterial) {
	t.Helper()
	now := time.Now().UTC()
	pub, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CI-only installer custody CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, pub, private)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	cert := func(serial int64, uri string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		t.Helper()
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		u, e := url.Parse(uri)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "CI-only installer custody peer"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, URIs: []*url.URL{u}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, pub, private)
		if e != nil {
			t.Fatal(e)
		}
		keyDER, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		pair, e := tls.X509KeyPair(certificate, secret)
		if e != nil {
			t.Fatal(e)
		}
		return pair, certificate, secret
	}
	serverPair, serverPEM, _ := cert(2, nativeMemberInstallerSystemURI, x509.ExtKeyUsageServerAuth)
	clientPair, clientPEM, clientKey := cert(3, nativeMemberInstallerCoreURI, x509.ExtKeyUsageClientAuth)
	defer clear(clientKey)
	kubePair, kubePEM, kubeKey := cert(4, nativeMemberInstallerKubernetesURI, x509.ExtKeyUsageClientAuth)
	clear(kubeKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	calls := &atomic.Int32{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		serve(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverPair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	t.Cleanup(server.Close)
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	d := nativeMemberInstallerDescriptor{SystemSourceCommit: strings.Repeat("1", 40), CoreSourceCommit: strings.Repeat("2", 40), KubernetesSourceCommit: strings.Repeat("3", 40), RealmUID: "10000000-0000-4000-8000-000000000001", PoolUID: "10000000-0000-4000-8000-000000000002", Owner: "ci-owner", Epoch: 7, MaxOriginalAgeSeconds: 30, CustodyPublicKey: custodyGoldenPublicKey, sha256: strings.Repeat("b", 64), Transport: nativeMemberInstallerTransport{Origin: server.URL, ServerName: "127.0.0.1", ServerURI: nativeMemberInstallerSystemURI, CAFile: write("ca.pem", caPEM), CASHA256: nativeMemberRawSHA(caPEM), ServerCertificateSHA256: nativeMemberRawSHA(serverPair.Certificate[0]), CoreClient: nativeMemberInstallerCredential{CertificateFile: write("core.pem", clientPEM), CertificateSHA256: nativeMemberRawSHA(clientPair.Certificate[0]), KeyFile: write("core.key", clientKey), URI: nativeMemberInstallerCoreURI}, KubernetesClient: nativeMemberInstallerCredential{CertificateFile: "/ci-unmounted/kube.pem", CertificateSHA256: nativeMemberRawSHA(kubePair.Certificate[0]), KeyFile: "/ci-unmounted/kube.key", URI: nativeMemberInstallerKubernetesURI}}}
	c := model.CapacityNativeWorkerAllocatorFenceContext{Schema: "native_worker_allocator_fence_context_v1", CreatorPermitID: "10000000-0000-4000-8000-000000000003", AttemptID: "10000000-0000-4000-8000-000000000003", CoreSourceCommit: d.CoreSourceCommit, Observer: model.CapacityNativeWorkerMemberEndpoint{SourceCommit: d.KubernetesSourceCommit, ScopeSHA256: strings.Repeat("d", 64)}, RealmUID: d.RealmUID, PoolUID: d.PoolUID, Owner: d.Owner, Epoch: d.Epoch, NotAfter: now.Add(-time.Hour)}
	return d, c, calls, nativeMemberInstallerTLSMaterial{ca: caPEM, server: serverPEM, kube: kubePEM, core: clientPEM}
}

func nativeMemberInstallerFreshCustody(t *testing.T, d nativeMemberInstallerDescriptor, c model.CapacityNativeWorkerAllocatorFenceContext) ([]byte, string) {
	t.Helper()
	r, _ := custodyFixture(t)
	r.Index.DescriptorSHA256, r.Index.ContextSHA256, r.Index.ScopeSHA256 = d.sha256, nativeMemberDigest(c), c.Observer.ScopeSHA256
	r.Index.ObservedAt = time.Now().UTC().Add(-time.Second)
	r.Index.ValidUntil = r.Index.ObservedAt.Add(25 * time.Second)
	r.Projection.ObservedAt = r.Index.ObservedAt
	for i := range r.Projection.Enforcement {
		r.Projection.Enforcement[i].ObservedAt = r.Index.ObservedAt
	}
	hash, e := nativeMemberCustodyProjectionSHA(r.Projection)
	if e != nil {
		t.Fatal(e)
	}
	r.Index.ProjectionSHA256 = hash
	return custodySign(t, r), hash
}

func TestNativeMemberInstallerHTTPRealMTLSExactHistoricalTuple(t *testing.T) {
	var body []byte
	var d nativeMemberInstallerDescriptor
	var c model.CapacityNativeWorkerAllocatorFenceContext
	var projection string
	var accepted atomic.Bool
	d, c, calls := nativeMemberInstallerHTTPFixture(t, func(w http.ResponseWriter, r *http.Request) {
		want := url.Values{"context_sha256": {nativeMemberDigest(c)}, "epoch": {"7"}, "projection_sha256": {projection}}
		raw, e := io.ReadAll(r.Body)
		if e == nil && len(raw) == 0 && r.Method == http.MethodGet && r.URL.Path == nativeMemberInstallerCustodyPath && r.URL.RawQuery == want.Encode() && r.Host == strings.TrimPrefix(d.Transport.Origin, "https://") && r.ContentLength == 0 && len(r.TransferEncoding) == 0 && r.Close && r.Proto == "HTTP/1.1" && nativeMemberInstallerSingleHeader(r.Header, nativeMemberInstallerCoreHeader, c.CoreSourceCommit) && r.Header.Get("Authorization") == "" && r.Header.Get("X-Dakasa-Kubernetes-Source-Commit") == "" && r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 && nativeMemberRawSHA(r.TLS.PeerCertificates[0].Raw) == d.Transport.CoreClient.CertificateSHA256 {
			accepted.Store(true)
		}
		w.Header().Set(nativeMemberInstallerSystemHeader, d.SystemSourceCommit)
		_, _ = w.Write(body)
	})
	body, projection = nativeMemberInstallerFreshCustody(t, d, c)
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	originalExpiry := c.NotAfter
	r, e := h.custody(context.Background(), c, projection)
	if e != nil {
		t.Fatal("real mTLS historical read failed", e)
	}
	defer r.custody.Close()
	if calls.Load() != 1 || !accepted.Load() || !c.NotAfter.Equal(originalExpiry) || r.peer == nil || nativeMemberRawSHA(r.peer.Raw) != d.Transport.ServerCertificateSHA256 || r.completedAt.IsZero() {
		t.Fatal("fixed tuple/TLS/read-only identity changed")
	}
	p, e := r.custody.safeProjection()
	if e != nil || p.LegacyControllers[0].ExposedCallsUnresolved != 1 {
		t.Fatal("framing turned unresolved custody into authority")
	}
	transport := h.client.Transport.(*http.Transport)
	if transport.Proxy != nil || !transport.DisableKeepAlives || !transport.DisableCompression || transport.ForceAttemptHTTP2 || h.client.CheckRedirect == nil {
		t.Fatal("transport permits environment proxy, pooled replay or redirect")
	}
}

func TestNativeMemberInstallerHTTPRejectsPinsAndPreSendIdentity(t *testing.T) {
	d, c, calls := nativeMemberInstallerHTTPFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	pemBytes, e := os.ReadFile(d.Transport.CoreClient.CertificateFile)
	if e != nil {
		t.Fatal(e)
	}
	if nativeMemberRawSHA(pemBytes) == d.Transport.CoreClient.CertificateSHA256 {
		t.Fatal("fixture cannot distinguish public PEM from leaf DER")
	}
	pemPin := d
	pemPin.Transport.CoreClient.CertificateSHA256 = nativeMemberRawSHA(pemBytes)
	if h, e := newNativeMemberInstallerHTTP(pemPin); e == nil || h != nil {
		t.Fatal("descriptor leaf pin was reinterpreted as PEM file hash")
	}
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	for _, fault := range []string{"source", "scope", "realm", "pool", "owner", "epoch", "zero-expiry", "offset-expiry", "projection", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			changed, sha := c, custodyGoldenProjectionSHA
			ctx := context.Background()
			switch fault {
			case "source":
				changed.CoreSourceCommit = strings.Repeat("e", 40)
			case "scope":
				changed.Observer.ScopeSHA256 = ""
			case "realm":
				changed.RealmUID = "foreign"
			case "pool":
				changed.PoolUID = "foreign"
			case "owner":
				changed.Owner = "foreign"
			case "epoch":
				changed.Epoch++
			case "zero-expiry":
				changed.NotAfter = time.Time{}
			case "offset-expiry":
				changed.NotAfter = changed.NotAfter.In(time.FixedZone("offset", 3600))
			case "projection":
				sha = strings.Repeat("0", 64)
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if r, e := h.custody(ctx, changed, sha); e == nil || r.custody.state != nil {
				t.Fatal("invalid pre-send identity became custody")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid descriptor/context reached HTTP")
	}
}

func TestNativeMemberInstallerHTTPCloseClearsOwnedEd25519AfterBorrowersJoined(t *testing.T) {
	d, c, calls := nativeMemberInstallerHTTPFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	transport := h.client.Transport.(*http.Transport)
	if len(transport.TLSClientConfig.Certificates) != 1 || len(h.privateKey) != ed25519.PrivateKeySize {
		t.Fatal("opt-in client did not retain exactly its owned Ed25519 carrier")
	}
	tlsKey, ok := transport.TLSClientConfig.Certificates[0].PrivateKey.(ed25519.PrivateKey)
	if !ok || !bytes.Equal(tlsKey, h.privateKey) || &tlsKey[0] != &h.privateKey[0] {
		t.Fatal("TLS retained a different private key copy than the owned carrier")
	}
	owned := h.privateKey
	// No borrower has started. Runtime/addon joining is exercised separately;
	// this primitive must only be closed after that ownership barrier succeeds.
	h.close()
	h.close()
	if !bytes.Equal(owned, make([]byte, ed25519.PrivateKeySize)) || !bytes.Equal(tlsKey, owned) || len(transport.TLSClientConfig.Certificates) != 0 || h.privateKey != nil || h.client != nil || h.origin != nil || h.clientLeaf != nil || !h.closed.Load() {
		t.Fatal("close retained its owned key bytes or TLS/client references")
	}
	if out, e := h.custody(context.Background(), c, custodyGoldenProjectionSHA); e == nil || out.custody.state != nil || calls.Load() != 0 {
		t.Fatal("closed client made an HTTP request or returned custody")
	}
}

func TestNativeMemberInstallerHTTPRealTLSFailedResponsesNeverRedirect(t *testing.T) {
	for _, fault := range []string{"redirect", "wrong-source", "duplicate-source", "partial-response", "oversize", "server-leaf"} {
		t.Run(fault, func(t *testing.T) {
			var d nativeMemberInstallerDescriptor
			var body []byte
			d, c, calls := nativeMemberInstallerHTTPFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(nativeMemberInstallerSystemHeader, d.SystemSourceCommit)
				switch fault {
				case "redirect":
					w.Header().Set("Location", d.Transport.Origin+"/second")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				case "wrong-source":
					w.Header().Set(nativeMemberInstallerSystemHeader, strings.Repeat("f", 40))
				case "duplicate-source":
					w.Header().Add(nativeMemberInstallerSystemHeader, d.SystemSourceCommit)
				case "partial-response":
					w.Header().Set("Content-Length", fmt.Sprint(len(body)+1))
				case "oversize":
					_, _ = w.Write(bytes.Repeat([]byte{' '}, nativeMemberCustodyMaxReplyBytes+1))
					return
				}
				_, _ = w.Write(body)
			})
			var projection string
			body, projection = nativeMemberInstallerFreshCustody(t, d, c)
			if fault == "server-leaf" {
				d.Transport.ServerCertificateSHA256 = strings.Repeat("e", 64)
			}
			h, e := newNativeMemberInstallerHTTP(d)
			if e != nil {
				t.Fatal(e)
			}
			defer h.close()
			if r, e := h.custody(context.Background(), c, projection); e == nil || r.custody.state != nil {
				t.Fatal("failed response became signed custody")
			}
			want := int32(1)
			if fault == "server-leaf" {
				want = 0
			}
			if calls.Load() != want {
				t.Fatal("redirect/retry or failed TLS reached HTTP", calls.Load())
			}
		})
	}
}

func TestNativeMemberInstallerPrivateCarrierSupportedFormatting(t *testing.T) {
	d, _, _ := nativeMemberInstallerHTTPFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	h, e := newNativeMemberInstallerHTTP(d)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	r, want := custodyFixture(t)
	verified, e := nativeMemberVerifyCustody([]byte(custodyGoldenReply), want)
	if e != nil {
		t.Fatal(e)
	}
	defer verified.Close()
	values := []any{nativeMemberInstallerHostOriginal{ExecutablePath: d.Transport.CoreClient.KeyFile}, nativeMemberInstallerHTTPOriginal{RequestB64URL: r.Originals[0].BytesB64URL}, nativeMemberInstallerHostExpected{LaunchPath: d.Transport.CoreClient.KeyFile}, nativeMemberInstallerHTTPExpected{CAPEM: []byte(r.Signature)}, nativeMemberInstallerEtcdMetadata{HTTPOriginalSHA256: r.Index.Originals[0].SHA256}, nativeMemberInstallerEtcdHealthOriginal{ResponseB64URL: r.Originals[0].BytesB64URL}, nativeMemberInstallerEtcdMember{Name: d.Transport.CoreClient.KeyFile}, nativeMemberInstallerTransportOriginal{CoreClientB64URL: r.Originals[0].BytesB64URL}, d, &d, d.Transport, &d.Transport, d.Transport.CoreClient, &d.Transport.CoreClient, h, *h, nativeMemberInstallerCustodyResponse{custody: verified}, NativeWorkerMemberInstallerFiles{File: "/ci-private-descriptor", SHA256: d.sha256}, r, &r, r.Index, r.Projection, r.Index.Originals[0], r.Originals[0], want, verified, verified.state, *verified.state}
	for _, value := range values {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%+d", "%f"} {
			for _, wrapped := range []any{value, []any{value}, struct{ Private any }{value}} {
				text := fmt.Sprintf(format, wrapped)
				for _, secret := range []string{d.Transport.CoreClient.KeyFile, d.Transport.Origin, r.Signature, r.Originals[0].BytesB64URL, r.Index.Originals[0].SHA256, "/ci-private-descriptor"} {
					if strings.Contains(text, secret) {
						t.Fatal("supported fmt verb exposed private carrier", format)
					}
				}
			}
		}
		ordinary, _ := json.Marshal(value)
		if strings.Contains(string(ordinary), d.Transport.CoreClient.KeyFile) || strings.Contains(string(ordinary), r.Signature) {
			t.Fatal("ordinary JSON exposed private carrier")
		}
	}
	// %p on a struct VALUE is unsupported: fmt bypasses its Formatter. This
	// test deliberately makes no universal redaction claim for that operation.
}

type nativeMemberInstallerTestRoundTrip func(*http.Request) (*http.Response, error)

func (f nativeMemberInstallerTestRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type nativeMemberInstallerTestBody struct {
	io.ReadCloser
	fault  string
	cancel context.CancelFunc
	closed *atomic.Bool
}

func (b *nativeMemberInstallerTestBody) Read(p []byte) (int, error) {
	n, e := b.ReadCloser.Read(p)
	if b.fault == "read" && n > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, e
}
func (b *nativeMemberInstallerTestBody) Close() error {
	e := b.ReadCloser.Close()
	b.closed.Store(true)
	if b.fault == "cancel" {
		b.cancel()
	}
	if b.fault == "close" {
		return io.ErrClosedPipe
	}
	return e
}

func TestNativeMemberInstallerHTTPReadCloseAndCancellationPrecedeInterpretation(t *testing.T) {
	for _, fault := range []string{"read", "close", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			var d nativeMemberInstallerDescriptor
			var body []byte
			d, c, calls := nativeMemberInstallerHTTPFixture(t, func(w http.ResponseWriter, _ *http.Request) {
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
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			closed := &atomic.Bool{}
			base := h.client.Transport
			h.client.Transport = nativeMemberInstallerTestRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.GetBody != nil || r.Body != nil || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
					return nil, io.ErrUnexpectedEOF
				}
				response, e := base.RoundTrip(r)
				if response != nil && response.Body != nil {
					response.Body = &nativeMemberInstallerTestBody{ReadCloser: response.Body, fault: fault, cancel: cancel, closed: closed}
				}
				return response, e
			})
			if got, e := h.custody(ctx, c, projection); e == nil || got.custody.state != nil {
				t.Fatal("incomplete/canceled read was interpreted as custody")
			}
			if calls.Load() != 1 || !closed.Load() {
				t.Fatal("failed body was replayed or not closed")
			}
		})
	}
}
