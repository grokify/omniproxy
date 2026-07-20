package reverseproxy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// writeKeyPair writes a certificate and its private key to files and returns their paths.
func writeKeyPair(t *testing.T, cert tls.Certificate, dir string) (certPath, keyPath string) {
	t.Helper()

	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")

	certPEM, keyPEM := encodeKeyPair(t, cert)
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestBackendTLSConfigured(t *testing.T) {
	tests := []struct {
		name string
		tls  *BackendTLS
		want bool
	}{
		{"nil", nil, false},
		{"empty", &BackendTLS{}, false},
		{"cert", &BackendTLS{CertFile: "c.pem"}, true},
		{"ca only", &BackendTLS{CAFile: "ca.pem"}, true},
		{"insecure", &BackendTLS{InsecureSkipVerify: true}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.tls.configured(); got != tt.want {
				t.Errorf("configured() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBackendTLSValidateForTarget(t *testing.T) {
	tests := []struct {
		name    string
		tls     *BackendTLS
		target  string
		wantErr bool
	}{
		{"unconfigured http is fine", &BackendTLS{}, "http://localhost:3000", false},
		{"configured https is fine", &BackendTLS{CertFile: "c.pem"}, "https://localhost:8443", false},
		{"configured http is rejected", &BackendTLS{CertFile: "c.pem"}, "http://localhost:3000", true},
		{"insecure on http is rejected", &BackendTLS{InsecureSkipVerify: true}, "http://localhost:3000", true},
		{"case-insensitive scheme", &BackendTLS{CertFile: "c.pem"}, "HTTPS://localhost:8443", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.tls.validateForTarget(tt.target)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateForTarget(%q) error = %v, wantErr %v", tt.target, err, tt.wantErr)
			}
		})
	}
}

func TestBackendTLSTransportErrors(t *testing.T) {
	dir := t.TempDir()

	t.Run("key without cert", func(t *testing.T) {
		if _, err := (&BackendTLS{KeyFile: "k.pem"}).transport(); err == nil {
			t.Error("expected error for key without cert")
		}
	})

	t.Run("missing cert file", func(t *testing.T) {
		if _, err := (&BackendTLS{CertFile: filepath.Join(dir, "nope.pem")}).transport(); err == nil {
			t.Error("expected error for missing cert")
		}
	})

	t.Run("CA with no valid PEM", func(t *testing.T) {
		bad := filepath.Join(dir, "bad-ca.pem")
		if err := os.WriteFile(bad, []byte("not pem"), 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := (&BackendTLS{CAFile: bad}).transport(); err == nil {
			t.Error("expected error for CA with no certificates")
		}
	})
}

// TestReverseProxyBackendMTLSEndToEnd stands up a backend that requires client
// certificates and confirms the proxy can only reach it once configured to present one.
func TestReverseProxyBackendMTLSEndToEnd(t *testing.T) {
	backendCA := newTestCA(t, "Backend CA")
	dir := t.TempDir()

	// A backend that demands a client certificate signed by backendCA.
	backendServerCert := backendCA.issue(t, "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	clientPool := x509.NewCertPool()
	if !clientPool.AppendCertsFromPEM(backendCA.certPEM) {
		t.Fatal("add backend CA to client pool")
	}

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "backend-ok")
	}))
	backend.TLS = &tls.Config{
		Certificates: []tls.Certificate{backendServerCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
		MinVersion:   tls.VersionTLS12,
	}
	backend.StartTLS()
	defer backend.Close()

	// The certificate the proxy presents to the backend, and the CA file it trusts.
	proxyClientCert := backendCA.issue(t, "omniproxy", nil, x509.ExtKeyUsageClientAuth)
	certPath, keyPath := writeKeyPair(t, proxyClientCert, dir)
	caPath := backendCA.writePEM(t)

	newProxy := func(t *testing.T, tlsCfg *BackendTLS) *ReverseProxy {
		t.Helper()
		rp, err := New(&Config{
			Backends:     []Backend{{Host: "127.0.0.1", Target: backend.URL, TLS: tlsCfg}},
			RedirectHTTP: true,
			ACMECacheDir: t.TempDir(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return rp
	}

	get := func(t *testing.T, rp *ReverseProxy) (int, string) {
		t.Helper()
		front := httptest.NewServer(rp)
		defer front.Close()
		resp, err := http.Get(front.URL)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return resp.StatusCode, string(body)
	}

	t.Run("without a client certificate the backend refuses the proxy", func(t *testing.T) {
		// The proxy trusts the backend CA but presents no certificate.
		rp := newProxy(t, &BackendTLS{CAFile: caPath})
		status, _ := get(t, rp)
		if status != http.StatusBadGateway {
			t.Errorf("status = %d, want %d (backend should reject a certless proxy)", status, http.StatusBadGateway)
		}
	})

	t.Run("with a client certificate the proxy reaches the backend", func(t *testing.T) {
		rp := newProxy(t, &BackendTLS{CertFile: certPath, KeyFile: keyPath, CAFile: caPath})
		status, body := get(t, rp)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want %d", status, http.StatusOK)
		}
		if body != "backend-ok" {
			t.Errorf("body = %q, want %q", body, "backend-ok")
		}
	})

	t.Run("insecure skip verify reaches a backend with an untrusted server cert", func(t *testing.T) {
		// No CAFile, so the backend's server certificate is not in any trust store;
		// only InsecureSkipVerify lets the handshake complete.
		rp := newProxy(t, &BackendTLS{CertFile: certPath, KeyFile: keyPath, InsecureSkipVerify: true})
		status, body := get(t, rp)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want %d", status, http.StatusOK)
		}
		if body != "backend-ok" {
			t.Errorf("body = %q, want %q", body, "backend-ok")
		}
	})

	t.Run("a mismatched CA cannot verify the backend", func(t *testing.T) {
		otherCA := newTestCA(t, "Unrelated CA")
		otherCAPath := otherCA.writePEM(t)
		rp := newProxy(t, &BackendTLS{CertFile: certPath, KeyFile: keyPath, CAFile: otherCAPath})
		status, _ := get(t, rp)
		if status != http.StatusBadGateway {
			t.Errorf("status = %d, want %d (server cert should fail verification)", status, http.StatusBadGateway)
		}
	})
}

func TestNewRejectsBackendTLSOnHTTPTarget(t *testing.T) {
	_, err := New(&Config{
		Backends:     []Backend{{Host: "x", Target: "http://localhost:3000", TLS: &BackendTLS{InsecureSkipVerify: true}}},
		RedirectHTTP: true,
		ACMECacheDir: t.TempDir(),
	})
	if err == nil {
		t.Fatal("expected error for backend TLS options on a plain HTTP target")
	}
}
