package repository

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
)

const (
	nativeMemberInstallerCustodyPath  = "/internal/native-placement/fence/custody"
	nativeMemberInstallerSystemHeader = "X-Dakasa-System-Source-Commit"
	nativeMemberInstallerCoreHeader   = "X-Dakasa-Core-Source-Commit"
)

type nativeMemberInstallerHTTP struct {
	client     *http.Client
	origin     *url.URL
	descriptor nativeMemberInstallerDescriptor
	clientLeaf *x509.Certificate
	privateKey ed25519.PrivateKey
	closed     *atomic.Bool
}

type nativeMemberInstallerCustodyResponse struct {
	custody     nativeMemberVerifiedCustody
	peer        *x509.Certificate
	completedAt time.Time
}

func (nativeMemberInstallerHTTP) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerHTTP) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}
func (nativeMemberInstallerCustodyResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, nativeMemberCurrentPrivate)
}
func (nativeMemberInstallerCustodyResponse) MarshalJSON() ([]byte, error) {
	return nil, errNativeMember
}

func nativeMemberInstallerURI(c *x509.Certificate, want string) bool {
	return c != nil && !c.IsCA && len(c.URIs) == 1 && c.URIs[0].String() == want
}

func newNativeMemberInstallerHTTP(d nativeMemberInstallerDescriptor) (*nativeMemberInstallerHTTP, error) {
	if !nativeMemberCustodySHA(d.sha256) {
		return nil, errNativeMember
	}
	t := d.Transport
	u, e := url.Parse(t.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.String() != t.Origin || t.ServerURI != nativeMemberInstallerSystemURI || !nativeMemberInstallerCredentialShape(t.CoreClient, nativeMemberInstallerCoreURI) {
		return nil, errNativeMember
	}
	ca, e := nativeReadinessReadFile(t.CAFile, 1<<20, false)
	defer clear(ca)
	if e != nil || nativeMemberRawSHA(ca) != t.CASHA256 {
		return nil, errNativeMember
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errNativeMember
	}
	cert, e := nativeReadinessReadFile(t.CoreClient.CertificateFile, 1<<20, true)
	defer clear(cert)
	if e != nil {
		return nil, errNativeMember
	}
	key, e := nativeReadinessReadFile(t.CoreClient.KeyFile, 1<<20, true)
	defer clear(key)
	if e != nil {
		return nil, errNativeMember
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil || len(pair.Certificate) == 0 {
		return nil, errNativeMember
	}
	parsedKey, ok := pair.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(parsedKey) != ed25519.PrivateKeySize {
		return nil, errNativeMember
	}
	defer clear(parsedKey)
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now().UTC()
	if e != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || nativeMemberRawSHA(leaf.Raw) != t.CoreClient.CertificateSHA256 || !nativeMemberInstallerURI(leaf, nativeMemberInstallerCoreURI) {
		return nil, errNativeMember
	}
	clientAuth := false
	for _, use := range leaf.ExtKeyUsage {
		clientAuth = clientAuth || use == x509.ExtKeyUsageClientAuth
	}
	if !clientAuth {
		return nil, errNativeMember
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		certificate, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return nil, errNativeMember
		}
		intermediates.AddCert(certificate)
	}
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return nil, errNativeMember
	}
	pair.Leaf = leaf
	ownedKey := append(ed25519.PrivateKey(nil), parsedKey...)
	pair.PrivateKey = ownedKey
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: t.ServerName, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || subtle.ConstantTimeCompare([]byte(nativeMemberRawSHA(s.PeerCertificates[0].Raw)), []byte(t.ServerCertificateSHA256)) != 1 || !nativeMemberInstallerURI(s.PeerCertificates[0], nativeMemberInstallerSystemURI) {
			return errNativeMember
		}
		return nil
	}}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSClientConfig: config, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}, MaxResponseHeaderBytes: 32 << 10}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// The Kubernetes credential is shape-checked by the descriptor loader, but
	// neither its certificate nor its private key is opened by this principal.
	return &nativeMemberInstallerHTTP{client: client, origin: u, descriptor: d, clientLeaf: leaf, privateKey: ownedKey, closed: &atomic.Bool{}}, nil
}

func nativeMemberInstallerSingleHeader(h http.Header, name, want string) bool {
	var values []string
	for k, v := range h {
		if strings.EqualFold(k, name) {
			values = append(values, v...)
		}
	}
	return len(values) == 1 && values[0] == want
}

// One immutable tuple, one GET, no redirect, environment proxy, replay body or
// HTTP retry. Creator expiry remains the original value: this is a read only.
func (h *nativeMemberInstallerHTTP) custody(ctx context.Context, c model.CapacityNativeWorkerAllocatorFenceContext, projectionSHA string) (nativeMemberInstallerCustodyResponse, error) {
	var zero nativeMemberInstallerCustodyResponse
	if h == nil || h.closed == nil || h.closed.Load() || h.client == nil || h.origin == nil || h.clientLeaf == nil || ctx == nil || ctx.Err() != nil || !nativeMemberCustodySHA(projectionSHA) {
		return zero, errNativeMember
	}
	d := h.descriptor
	now := time.Now().UTC()
	if !nativeMemberCustodySHA(d.sha256) || c.CoreSourceCommit != d.CoreSourceCommit || c.Observer.SourceCommit != d.KubernetesSourceCommit || c.RealmUID != d.RealmUID || c.PoolUID != d.PoolUID || c.Owner != d.Owner || c.Epoch != d.Epoch || !nativeMemberCustodySHA(c.Observer.ScopeSHA256) || c.NotAfter.IsZero() || c.NotAfter.Location() != time.UTC || now.Before(h.clientLeaf.NotBefore) || !now.Before(h.clientLeaf.NotAfter) {
		return zero, errNativeMember
	}
	return h.custodyContextSHA(ctx, nativeMemberDigest(c), c.Epoch, c.Observer.ScopeSHA256, projectionSHA)
}

// Private common transport for an already authenticated typed context. This
// accepts no VM/Creator alias and never selects latest; both wrappers use the
// same immutable signed tuple and physical-original verification.
func (h *nativeMemberInstallerHTTP) custodyContextSHA(ctx context.Context, contextSHA string, epoch int64, scopeSHA, projectionSHA string) (nativeMemberInstallerCustodyResponse, error) {
	var zero nativeMemberInstallerCustodyResponse
	if h == nil || h.closed == nil || h.closed.Load() || h.client == nil || h.origin == nil || h.clientLeaf == nil || ctx == nil || ctx.Err() != nil || !nativeMemberCustodySHA(contextSHA) || !nativeMemberCustodySHA(scopeSHA) || !nativeMemberCustodySHA(projectionSHA) || epoch != h.descriptor.Epoch {
		return zero, errNativeMember
	}
	d := h.descriptor
	now := time.Now().UTC()
	if !nativeMemberCustodySHA(d.sha256) || now.Before(h.clientLeaf.NotBefore) || !now.Before(h.clientLeaf.NotAfter) {
		return zero, errNativeMember
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	u := *h.origin
	u.Path = nativeMemberInstallerCustodyPath
	q := url.Values{"context_sha256": {contextSHA}, "epoch": {strconv.FormatInt(epoch, 10)}, "projection_sha256": {projectionSHA}}
	u.RawQuery = q.Encode()
	req, e := http.NewRequestWithContext(bounded, http.MethodGet, u.String(), nil)
	if e != nil {
		return zero, errNativeMember
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Accept", "application/json")
	req.Header.Set(nativeMemberInstallerCoreHeader, d.CoreSourceCommit)
	if bounded.Err() != nil {
		return zero, errNativeMember
	}
	resp, se := h.client.Do(req)
	if resp == nil || resp.Body == nil {
		return zero, errNativeMember
	}
	raw, re := io.ReadAll(io.LimitReader(resp.Body, nativeMemberCustodyMaxReplyBytes+1))
	ce := resp.Body.Close()
	// EOF/Close/context are checked before status, headers, JSON or any new
	// interpretation time. A complete error response never becomes a cut.
	if se != nil || re != nil || ce != nil || bounded.Err() != nil || len(raw) > nativeMemberCustodyMaxReplyBytes {
		clear(raw)
		return zero, errNativeMember
	}
	defer clear(raw)
	completedAt := time.Now().UTC()
	if resp.StatusCode != http.StatusOK || !nativeMemberInstallerSingleHeader(resp.Header, nativeMemberInstallerSystemHeader, d.SystemSourceCommit) || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(resp.TLS.PeerCertificates) == 0 {
		return zero, errNativeMember
	}
	peer, e := x509.ParseCertificate(append([]byte(nil), resp.TLS.PeerCertificates[0].Raw...))
	if e != nil || nativeMemberRawSHA(peer.Raw) != d.Transport.ServerCertificateSHA256 || !nativeMemberInstallerURI(peer, nativeMemberInstallerSystemURI) {
		return zero, errNativeMember
	}
	verified, e := nativeMemberVerifyCustody(raw, nativeMemberCustodyExpected{DescriptorSHA256: d.sha256, ContextSHA256: contextSHA, ScopeSHA256: scopeSHA, ProjectionSHA256: projectionSHA, Epoch: epoch, PublicKey: d.CustodyPublicKey, Now: completedAt, MaxAge: time.Duration(d.MaxOriginalAgeSeconds) * time.Second})
	if e != nil {
		return zero, errNativeMember
	}
	if bounded.Err() != nil {
		_ = verified.Close()
		return zero, errNativeMember
	}
	return nativeMemberInstallerCustodyResponse{custody: verified, peer: peer, completedAt: completedAt}, nil
}

func (h *nativeMemberInstallerHTTP) close() {
	if h == nil || h.closed == nil || !h.closed.CompareAndSwap(false, true) {
		return
	}
	// The owning factory calls this only after runtime borrowers and original
	// receiving have joined. It clears our Ed25519 slice and removes retained
	// key references; it cannot promise erasure of historical Go TLS/GC copies.
	if h.client != nil {
		h.client.CloseIdleConnections()
		if transport, ok := h.client.Transport.(*http.Transport); ok && transport.TLSClientConfig != nil {
			for i := range transport.TLSClientConfig.Certificates {
				transport.TLSClientConfig.Certificates[i].PrivateKey = nil
			}
			transport.TLSClientConfig.Certificates = nil
		}
	}
	clear(h.privateKey)
	h.privateKey = nil
	h.client, h.origin, h.clientLeaf = nil, nil, nil
}
