//go:build linux

package addons

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dakasa-yggdrasil/yggdrasil-core/internal/capacity"
	"github.com/dakasa-yggdrasil/yggdrasil-core/model"
	"github.com/google/uuid"
)

func TestNativeProfileTransitionKeyFilesRequireExactPrivate32ByteReadAndClose(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x71}, 32)
	path := filepath.Join(dir, "aead.key")
	if err := os.WriteFile(path, key, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(key)
	c := nativeWorkerProfileTransitionConfig{AEADKeyFile: path, AEADKeySHA256: hex.EncodeToString(digest[:])}
	actual, err := nativeWorkerProfileTransitionReadKey(t.Context(), c)
	if err != nil || !bytes.Equal(actual, key) {
		t.Fatal("exact private key file refused", err)
	}
	actual[0] ^= 1
	clear(actual)
	again, err := nativeWorkerProfileTransitionReadKey(t.Context(), c)
	if err != nil || !bytes.Equal(again, key) {
		t.Fatal("returned key bytes shared caller memory or changed the file", err)
	}
	clear(again)
	for _, fault := range []string{"hash", "short", "newline", "permissions", "symlink", "hardlink", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			candidate := filepath.Join(dir, fault+".key")
			data := append([]byte{}, key...)
			if fault == "short" {
				data = data[:31]
			}
			if fault == "newline" {
				data = append(data, '\n')
			}
			if err := os.WriteFile(candidate, data, 0600); err != nil {
				t.Fatal(err)
			}
			changed := c
			changed.AEADKeyFile = candidate
			sum := sha256.Sum256(data)
			changed.AEADKeySHA256 = hex.EncodeToString(sum[:])
			switch fault {
			case "hash":
				changed.AEADKeySHA256 = strings.Repeat("0", 64)
			case "permissions":
				if err := os.Chmod(candidate, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				link := candidate + ".link"
				if err := os.Symlink(candidate, link); err != nil {
					t.Fatal(err)
				}
				changed.AEADKeyFile = link
			case "hardlink":
				if err := os.Link(candidate, candidate+".link"); err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			if fault == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, err := nativeWorkerProfileTransitionReadKey(ctx, changed)
			if err == nil || got != nil {
				t.Fatal("unqualified key returned private bytes")
			}
		})
	}
}

type nativeProfileOwnedTLS struct {
	client *capacity.NativeWorkerRPCClient
	url    string
	calls  *atomic.Int32
}

// Actual in-runner mTLS qualifies only key/client ownership and read/Close.
// It is not a public policy, Store, CAS, callback or provider qualification.
func nativeProfileOwnedTLSFixture(t *testing.T, role string) nativeProfileOwnedTLS {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CI profile ownership CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(serial int64, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		t.Helper()
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		certificate := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		der, e := x509.CreateCertificate(rand.Reader, certificate, issuer, key.Public(), caKey)
		if e != nil {
			t.Fatal(e)
		}
		private, e := x509.MarshalECPrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		certPEM, keyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})
		pair, e := tls.X509KeyPair(certPEM, keyPEM)
		if e != nil {
			t.Fatal(e)
		}
		return pair, certPEM, keyPEM
	}
	serverPair, _, _ := leaf(2, x509.ExtKeyUsageServerAuth)
	clientPair, clientPEM, keyPEM := leaf(3, x509.ExtKeyUsageClientAuth)
	calls := new(atomic.Int32)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/rpc/describe" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			len(r.TLS.PeerCertificates) == 0 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, clientPair.Certificate[0]) {
			t.Error("ownership fixture did not retain exact client mTLS")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		calls.Add(1)
		w.Header().Set("X-Yggdrasil-Source-Commit", strings.Repeat("b", 40))
		_, _ = w.Write([]byte(`{"ownership":"CI-only"}`))
	}))
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverPair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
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
	caSHA, serverSHA := sha256.Sum256(caPEM), sha256.Sum256(serverPair.Certificate[0])
	adapter := model.CapacityMarketAdapterBinding{ManifestID: uuid.NewString(), Version: 1, Checksum: strings.Repeat("c", 64), IntegrationTypeID: uuid.NewString(), TypeChecksum: strings.Repeat("d", 64)}
	capability := "observe_native_worker_pool"
	if role == "profile-writer" {
		capability = "ensure_native_worker_pool"
	}
	client, err := capacity.NewNativeWorkerRPCClient(capacity.NativeWorkerRPCConfig{Adapter: adapter, Profile: role, BindingName: role,
		SDKSourceCommit: strings.Repeat("b", 40), ScopeSHA256: strings.Repeat("e", 64), AllowedCapabilities: []string{capability},
		BaseURL: server.URL, HealthURL: server.URL + "/healthz", ServerCAFile: write("ca.pem", caPEM), ServerCASHA256: hex.EncodeToString(caSHA[:]),
		ServerCertificateSHA256: hex.EncodeToString(serverSHA[:]), ClientCertificateFile: write("client.pem", clientPEM), ClientKeyFile: write("client.key", keyPEM)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return nativeProfileOwnedTLS{client: client, url: server.URL, calls: calls}
}

func TestNativeProfileTransitionOwnedTLSClientsCloseTogetherAndBorrowedReaderSurvives(t *testing.T) {
	read, write, ordinary := nativeProfileOwnedTLSFixture(t, "profile-reader"), nativeProfileOwnedTLSFixture(t, "profile-writer"), nativeProfileOwnedTLSFixture(t, "ordinary-pool")
	call := func(f nativeProfileOwnedTLS) error {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := f.client.Call(ctx, f.url+"/rpc/describe", []byte(`{"provider":"kubernetes","expected_version":"1.29.0"}`), 4096)
		return err
	}
	for _, f := range []nativeProfileOwnedTLS{read, write, ordinary} {
		if err := call(f); err != nil || f.calls.Load() != 1 {
			t.Fatal("real protected TLS fixture did not qualify", err)
		}
	}
	o := &nativeWorkerProfileTransitionOwner{life: &nativeWorkerProfileTransitionOwnerLife{
		mu: new(sync.Mutex), clients: [2]*capacity.NativeWorkerRPCClient{read.client, write.client}, closed: new(bool), closeErr: new(error)}}
	copyOwner := *o
	copyLife := *o.life
	if err := copyOwner.Close(); err != nil || !*copyLife.closed || !*o.life.closed {
		t.Fatal("copied owner lost its shared Close fence", err)
	}
	for _, f := range []nativeProfileOwnedTLS{read, write} {
		if err := call(f); err == nil || f.calls.Load() != 1 {
			t.Fatal("closed owner retried an original RPC or retained a callable owned client")
		}
	}
	if err := call(ordinary); err != nil || ordinary.calls.Load() != 2 {
		t.Fatal("owner closed or replaced the borrowed ordinary reader", err)
	}
	if err := o.Close(); err != nil {
		t.Fatal("second owner Close was not idempotent", err)
	}
}
