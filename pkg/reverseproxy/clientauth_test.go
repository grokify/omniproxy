package reverseproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is a self-signed CA used to issue server and client certificates in tests.
type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	return &testCA{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// writePEM writes the CA certificate to a file and returns its path.
func (ca *testCA) writePEM(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, ca.certPEM, 0600); err != nil {
		t.Fatalf("write CA PEM: %v", err)
	}
	return path
}

// issue signs a leaf certificate for the given common name.
func (ca *testCA) issue(t *testing.T, cn string, ips []net.IP, extKeyUsage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"OmniProxy Test"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{extKeyUsage},
		IPAddresses:  ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        mustParse(t, der),
	}
}

// encodeKeyPair returns the PEM encodings of a certificate and its private key.
func encodeKeyPair(t *testing.T, cert tls.Certificate) (certPEM, keyPEM []byte) {
	t.Helper()

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})

	key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("unexpected private key type %T", cert.PrivateKey)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	return certPEM, keyPEM
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestClientAuthModeTLSClientAuthType(t *testing.T) {
	tests := []struct {
		mode    ClientAuthMode
		want    tls.ClientAuthType
		wantErr bool
	}{
		{ClientAuthNone, tls.NoClientCert, false},
		{"", tls.NoClientCert, false},
		{ClientAuthRequest, tls.RequestClientCert, false},
		{ClientAuthRequireAny, tls.RequireAnyClientCert, false},
		{ClientAuthVerifyIfGiven, tls.VerifyClientCertIfGiven, false},
		{ClientAuthRequireAndVerify, tls.RequireAndVerifyClientCert, false},
		{"bogus", tls.NoClientCert, true},
		{"REQUIRE-AND-VERIFY", tls.NoClientCert, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode), func(t *testing.T) {
			got, err := tt.mode.TLSClientAuthType()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("TLSClientAuthType(%q) expected error, got none", tt.mode)
				}
				return
			}
			if err != nil {
				t.Fatalf("TLSClientAuthType(%q) unexpected error: %v", tt.mode, err)
			}
			if got != tt.want {
				t.Errorf("TLSClientAuthType(%q) = %v, want %v", tt.mode, got, tt.want)
			}
		})
	}
}

func TestLoadClientCAs(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	validPath := ca.writePEM(t)

	garbagePath := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(garbagePath, []byte("not a certificate"), 0600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}

	t.Run("valid", func(t *testing.T) {
		pool, err := loadClientCAs([]string{validPath})
		if err != nil {
			t.Fatalf("loadClientCAs: %v", err)
		}
		if len(pool.Subjects()) == 0 { //nolint:staticcheck // Subjects is fine for asserting pool contents in tests
			t.Error("expected at least one subject in pool")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		if _, err := loadClientCAs([]string{filepath.Join(t.TempDir(), "nope.pem")}); err == nil {
			t.Error("expected error for missing file, got none")
		}
	})

	// A file with no usable certificates must be an error, not a silently empty pool:
	// an empty pool would reject every client rather than fail loudly at startup.
	t.Run("no valid certificates", func(t *testing.T) {
		if _, err := loadClientCAs([]string{garbagePath}); err == nil {
			t.Error("expected error for PEM-less file, got none")
		}
	})
}

func TestNewClientAuthResolution(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	caPath := ca.writePEM(t)
	backends := []Backend{{Host: "example.com", Target: "http://localhost:3000"}}

	tests := []struct {
		name     string
		cfg      *Config
		wantMode ClientAuthMode
		wantErr  bool
	}{
		{
			name:     "no client auth by default",
			cfg:      &Config{Backends: backends},
			wantMode: ClientAuthNone,
		},
		{
			name:     "client CAs imply require-and-verify",
			cfg:      &Config{Backends: backends, ClientCAPaths: []string{caPath}},
			wantMode: ClientAuthRequireAndVerify,
		},
		{
			name:     "explicit mode wins over the default",
			cfg:      &Config{Backends: backends, ClientCAPaths: []string{caPath}, ClientAuth: ClientAuthVerifyIfGiven},
			wantMode: ClientAuthVerifyIfGiven,
		},
		{
			name:     "require-any needs no CA pool",
			cfg:      &Config{Backends: backends, ClientAuth: ClientAuthRequireAny},
			wantMode: ClientAuthRequireAny,
		},
		{
			name:    "verifying mode without CAs is rejected",
			cfg:     &Config{Backends: backends, ClientAuth: ClientAuthRequireAndVerify},
			wantErr: true,
		},
		{
			name:    "CAs with auth disabled is rejected",
			cfg:     &Config{Backends: backends, ClientCAPaths: []string{caPath}, ClientAuth: ClientAuthNone},
			wantErr: true,
		},
		{
			name:    "unknown mode is rejected",
			cfg:     &Config{Backends: backends, ClientAuth: "sometimes"},
			wantErr: true,
		},
		{
			name:    "unreadable CA is rejected",
			cfg:     &Config{Backends: backends, ClientCAPaths: []string{"/nonexistent/ca.pem"}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.ACMECacheDir = t.TempDir()
			tt.cfg.RedirectHTTP = true

			rp, err := New(tt.cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			if got := rp.ClientAuthMode(); got != tt.wantMode {
				t.Errorf("ClientAuthMode() = %q, want %q", got, tt.wantMode)
			}

			wantTLS, err := tt.wantMode.TLSClientAuthType()
			if err != nil {
				t.Fatalf("TLSClientAuthType: %v", err)
			}
			tlsCfg := rp.TLSConfig()
			if tlsCfg.ClientAuth != wantTLS {
				t.Errorf("TLSConfig().ClientAuth = %v, want %v", tlsCfg.ClientAuth, wantTLS)
			}
			if len(tt.cfg.ClientCAPaths) > 0 && tlsCfg.ClientCAs == nil {
				t.Error("TLSConfig().ClientCAs is nil despite configured client CAs")
			}
		})
	}
}

// TestClientAuthRequiresHTTPRedirect guards a bypass: when RedirectHTTP is false the
// plain HTTP listener serves the proxy handler directly, so a request that never
// completed a TLS handshake would reach the backend with no certificate checked at all.
// Configuration that would expose such a path must be refused at startup.
func TestClientAuthRequiresHTTPRedirect(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	caPath := ca.writePEM(t)
	backends := []Backend{{Host: "example.com", Target: "http://localhost:3000"}}

	t.Run("client auth without redirect is rejected", func(t *testing.T) {
		_, err := New(&Config{
			Backends:      backends,
			ClientCAPaths: []string{caPath},
			RedirectHTTP:  false,
			ACMECacheDir:  t.TempDir(),
		})
		if err == nil {
			t.Fatal("expected error for client auth with HTTP serving enabled, got none")
		}
	})

	// Without client auth there is nothing to bypass, so plain HTTP stays allowed.
	t.Run("no client auth permits HTTP serving", func(t *testing.T) {
		if _, err := New(&Config{
			Backends:     backends,
			RedirectHTTP: false,
			ACMECacheDir: t.TempDir(),
		}); err != nil {
			t.Fatalf("New: %v", err)
		}
	})
}

// TestSetClientCertHeadersStripsSpoofed is the security-critical case: a client that
// sends the identity headers itself must never have them reach the backend.
func TestSetClientCertHeadersStripsSpoofed(t *testing.T) {
	spoof := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Header.Set(HeaderClientCertCN, "admin")
		req.Header.Set(HeaderClientCertSubject, "CN=admin")
		req.Header.Set(HeaderClientCertIssuer, "CN=Trusted CA")
		req.Header.Set(HeaderClientCertSerial, "1")
		return req
	}

	t.Run("plaintext request", func(t *testing.T) {
		req := spoof()
		req.TLS = nil

		setClientCertHeaders(req)

		for _, h := range clientCertHeaders {
			if got := req.Header.Get(h); got != "" {
				t.Errorf("header %s = %q, want it stripped", h, got)
			}
		}
	})

	// Under require-any a peer certificate exists but was verified against nothing,
	// so VerifiedChains is empty and no identity may be forwarded.
	t.Run("unverified peer certificate", func(t *testing.T) {
		ca := newTestCA(t, "Test CA")
		clientCert := ca.issue(t, "client", nil, x509.ExtKeyUsageClientAuth)

		req := spoof()
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{clientCert.Leaf},
			VerifiedChains:   nil,
		}

		setClientCertHeaders(req)

		for _, h := range clientCertHeaders {
			if got := req.Header.Get(h); got != "" {
				t.Errorf("header %s = %q, want it stripped for an unverified peer", h, got)
			}
		}
	})

	t.Run("verified peer certificate overwrites spoofed values", func(t *testing.T) {
		ca := newTestCA(t, "Test CA")
		clientCert := ca.issue(t, "real-client", nil, x509.ExtKeyUsageClientAuth)

		req := spoof()
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{clientCert.Leaf},
			VerifiedChains:   [][]*x509.Certificate{{clientCert.Leaf, ca.cert}},
		}

		setClientCertHeaders(req)

		if got := req.Header.Get(HeaderClientCertCN); got != "real-client" {
			t.Errorf("%s = %q, want %q", HeaderClientCertCN, got, "real-client")
		}
		if got := req.Header.Get(HeaderClientCertIssuer); got != ca.cert.Subject.String() {
			t.Errorf("%s = %q, want %q", HeaderClientCertIssuer, got, ca.cert.Subject.String())
		}
		if got := req.Header.Get(HeaderClientCertSubject); got == "CN=admin" {
			t.Error("spoofed subject survived")
		}
	})
}

func TestSanitizeConnectionHeader(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"absent", nil, nil},
		{"unrelated tokens preserved", []string{"keep-alive"}, []string{"keep-alive"}},
		{"identity token removed", []string{"X-Client-Cert-CN"}, nil},
		{
			name: "identity tokens removed, others kept",
			in:   []string{"keep-alive, X-Client-Cert-CN, Upgrade"},
			want: []string{"keep-alive, Upgrade"},
		},
		// Header names are case-insensitive, so a lowercase token must not slip through.
		{"lowercase token removed", []string{"x-client-cert-cn"}, nil},
		{"mixed case token removed", []string{"X-CLIENT-CERT-SUBJECT"}, nil},
		{
			name: "multiple header values",
			in:   []string{"X-Client-Cert-CN", "close"},
			want: []string{"close"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tt.in {
				h.Add("Connection", v)
			}

			sanitizeConnectionHeader(h)

			got := h.Values("Connection")
			if len(got) != len(tt.want) {
				t.Fatalf("Connection = %q, want %q", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("Connection[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// TestReverseProxyMTLSEndToEnd drives a real TLS handshake through the proxy to confirm
// the client auth settings are actually enforced and the identity reaches the backend.
func TestReverseProxyMTLSEndToEnd(t *testing.T) {
	ca := newTestCA(t, "Test CA")
	caPath := ca.writePEM(t)

	// Backend echoes back the client identity the proxy forwarded. It is returned as a
	// response header rather than a body so the untrusted value is never reflected into
	// a response document.
	const echoHeader = "X-Echo-Client-CN"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(echoHeader, r.Header.Get(HeaderClientCertCN))
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	rp, err := New(&Config{
		Backends:      []Backend{{Host: "127.0.0.1", Target: backend.URL}},
		ClientCAPaths: []string{caPath},
		RedirectHTTP:  true,
		ACMECacheDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Swap ACME certificate lookup for a static test certificate; everything else about
	// the TLS config (ClientAuth, ClientCAs) is exactly what production uses.
	serverCert := ca.issue(t, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	tlsCfg := rp.TLSConfig()
	tlsCfg.GetCertificate = nil
	tlsCfg.Certificates = []tls.Certificate{serverCert}

	srv := httptest.NewUnstartedServer(rp)
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.certPEM) {
		t.Fatal("failed to add test CA to client root pool")
	}

	t.Run("client with a valid certificate is accepted", func(t *testing.T) {
		clientCert := ca.issue(t, "trusted-client", nil, x509.ExtKeyUsageClientAuth)
		client := newTLSClient(roots, &clientCert)

		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()

		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		if got := resp.Header.Get(echoHeader); got != "trusted-client" {
			t.Errorf("backend saw client CN %q, want %q", got, "trusted-client")
		}
	})

	// A client must not be able to suppress its own verified identity. httputil deletes
	// every header named in Connection after the request is rewritten, so identity
	// attached naively would be strippable on demand — and a backend that reads a missing
	// identity header as trusted internal traffic would grant more access, not less.
	t.Run("client cannot suppress its identity via the Connection header", func(t *testing.T) {
		clientCert := ca.issue(t, "trusted-client", nil, x509.ExtKeyUsageClientAuth)
		client := newTLSClient(roots, &clientCert)

		req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Connection", "X-Client-Cert-CN, X-Client-Cert-Subject")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatalf("read body: %v", err)
		}

		if got := resp.Header.Get(echoHeader); got != "trusted-client" {
			t.Errorf("backend saw client CN %q, want %q — identity was suppressed", got, "trusted-client")
		}
	})

	t.Run("client without a certificate is rejected", func(t *testing.T) {
		client := newTLSClient(roots, nil)

		resp, err := client.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("expected handshake failure, got status %d", resp.StatusCode)
		}
	})

	t.Run("client with an untrusted certificate is rejected", func(t *testing.T) {
		otherCA := newTestCA(t, "Other CA")
		clientCert := otherCA.issue(t, "untrusted-client", nil, x509.ExtKeyUsageClientAuth)
		client := newTLSClient(roots, &clientCert)

		resp, err := client.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("expected handshake failure, got status %d", resp.StatusCode)
		}
	})
}

func newTLSClient(roots *x509.CertPool, cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	}
	if cert != nil {
		// GetClientCertificate rather than Certificates: Go's client silently withholds a
		// certificate whose issuer is absent from the server's advertised CA list, which
		// would make an "untrusted client" case pass without the server ever rejecting it.
		// Always presenting the certificate forces genuine server-side verification.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cert, nil
		}
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: cfg},
		Timeout:   10 * time.Second,
	}
}
