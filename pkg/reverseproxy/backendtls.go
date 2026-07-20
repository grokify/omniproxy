package reverseproxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// BackendTLS configures the TLS client used to connect to an HTTPS backend, including a
// client certificate to present when the backend itself requires mutual TLS. It is the
// mirror of the frontend ClientCAPaths/ClientAuth options: those verify certificates
// presented by callers, these present a certificate to upstream servers.
type BackendTLS struct {
	// CertFile is the PEM client certificate to present to the backend.
	CertFile string `yaml:"certFile,omitempty"`
	// KeyFile is the PEM private key for CertFile. If empty, the key is read from CertFile.
	KeyFile string `yaml:"keyFile,omitempty"`
	// CAFile is a PEM bundle of CAs used to verify the backend server certificate. If empty,
	// the system trust store is used.
	CAFile string `yaml:"caFile,omitempty"`
	// InsecureSkipVerify disables verification of the backend server certificate. It exists
	// for self-signed backends in development and must not be used in production.
	InsecureSkipVerify bool `yaml:"insecureSkipVerify,omitempty"`
}

// configured reports whether any TLS option has been set.
func (b *BackendTLS) configured() bool {
	if b == nil {
		return false
	}
	return b.CertFile != "" || b.KeyFile != "" || b.CAFile != "" || b.InsecureSkipVerify
}

// transport builds an http.Transport that presents the configured client certificate and
// trusts the configured CA when connecting to the backend. It clones http.DefaultTransport
// so that connection pooling, timeouts, and proxy support are preserved.
func (b *BackendTLS) transport() (*http.Transport, error) {
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: b.InsecureSkipVerify, //nolint:gosec // Opt-in for self-signed dev backends; documented as unsafe.
	}

	if b.CertFile != "" || b.KeyFile != "" {
		if b.CertFile == "" {
			return nil, fmt.Errorf("backend TLS key %q was given without a certificate", b.KeyFile)
		}
		keyFile := b.KeyFile
		if keyFile == "" {
			// A single file holding both certificate and key.
			keyFile = b.CertFile
		}
		cert, err := tls.LoadX509KeyPair(expandPath(b.CertFile), expandPath(keyFile))
		if err != nil {
			return nil, fmt.Errorf("failed to load backend client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if b.CAFile != "" {
		pemBytes, err := os.ReadFile(expandPath(b.CAFile))
		if err != nil {
			return nil, fmt.Errorf("failed to read backend CA %q: %w", b.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("backend CA %q contains no valid PEM certificates", b.CAFile)
		}
		tlsConfig.RootCAs = pool
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return transport, nil
}

// validateForTarget rejects a configuration whose TLS options can never take effect because
// the backend is reached over plain HTTP. Failing loudly avoids the silent surprise of a
// client certificate that is configured but never presented.
func (b *BackendTLS) validateForTarget(target string) error {
	if !b.configured() {
		return nil
	}
	if !strings.HasPrefix(strings.ToLower(target), "https://") {
		return fmt.Errorf("backend TLS options are set but target %q is not https, so they would have no effect", target)
	}
	return nil
}
