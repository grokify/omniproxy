package reverseproxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/textproto"
	"os"
	"strings"
)

// ClientAuthMode controls how client certificates are requested and verified
// during the TLS handshake (mutual TLS).
type ClientAuthMode string

const (
	// ClientAuthNone disables client certificate authentication.
	ClientAuthNone ClientAuthMode = "none"
	// ClientAuthRequest asks for a client certificate but neither requires nor verifies it.
	ClientAuthRequest ClientAuthMode = "request"
	// ClientAuthRequireAny requires a client certificate but does not verify it against the CA pool.
	ClientAuthRequireAny ClientAuthMode = "require-any"
	// ClientAuthVerifyIfGiven verifies a client certificate against the CA pool, but allows
	// connections that offer none.
	ClientAuthVerifyIfGiven ClientAuthMode = "verify-if-given"
	// ClientAuthRequireAndVerify requires a client certificate and verifies it against the
	// CA pool. This is the usual mTLS posture.
	ClientAuthRequireAndVerify ClientAuthMode = "require-and-verify"
)

// ClientAuthModes lists every supported mode, in increasing order of strictness.
var ClientAuthModes = []ClientAuthMode{
	ClientAuthNone,
	ClientAuthRequest,
	ClientAuthRequireAny,
	ClientAuthVerifyIfGiven,
	ClientAuthRequireAndVerify,
}

// TLSClientAuthType maps the mode onto its crypto/tls equivalent.
func (m ClientAuthMode) TLSClientAuthType() (tls.ClientAuthType, error) {
	switch m {
	case ClientAuthNone, "":
		return tls.NoClientCert, nil
	case ClientAuthRequest:
		return tls.RequestClientCert, nil
	case ClientAuthRequireAny:
		return tls.RequireAnyClientCert, nil
	case ClientAuthVerifyIfGiven:
		return tls.VerifyClientCertIfGiven, nil
	case ClientAuthRequireAndVerify:
		return tls.RequireAndVerifyClientCert, nil
	default:
		return tls.NoClientCert, fmt.Errorf("unknown client auth mode %q, want one of %v", m, ClientAuthModes)
	}
}

// Enabled reports whether the mode requests a client certificate at all.
func (m ClientAuthMode) Enabled() bool {
	return m != ClientAuthNone && m != ""
}

// RequiresCAPool reports whether the mode verifies client certificates against a CA pool,
// and therefore needs at least one client CA to be configured.
func (m ClientAuthMode) RequiresCAPool() bool {
	return m == ClientAuthVerifyIfGiven || m == ClientAuthRequireAndVerify
}

// loadClientCAs reads each PEM file and returns a pool of CAs used to verify client
// certificates. It returns an error rather than silently ignoring a file that contains
// no usable certificates, since that would quietly weaken authentication.
func loadClientCAs(paths []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()

	for _, path := range paths {
		pemBytes, err := os.ReadFile(expandPath(path))
		if err != nil {
			return nil, fmt.Errorf("failed to read client CA %q: %w", path, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("client CA %q contains no valid PEM certificates", path)
		}
	}

	return pool, nil
}

// Headers carrying the verified client certificate identity to backends.
const (
	HeaderClientCertSubject = "X-Client-Cert-Subject"
	HeaderClientCertIssuer  = "X-Client-Cert-Issuer"
	HeaderClientCertCN      = "X-Client-Cert-CN"
	HeaderClientCertSerial  = "X-Client-Cert-Serial"
)

// clientCertHeaders is every header derived from the client certificate.
var clientCertHeaders = []string{
	HeaderClientCertSubject,
	HeaderClientCertIssuer,
	HeaderClientCertCN,
	HeaderClientCertSerial,
}

// isClientCertHeader reports whether name refers to one of the identity headers.
//
// Both sides are canonicalized: HTTP header names are case-insensitive, and the constants
// are not themselves in canonical form ("X-Client-Cert-CN" canonicalizes to
// "X-Client-Cert-Cn"), so comparing a canonicalized token against a raw constant would
// silently fail to match.
func isClientCertHeader(name string) bool {
	canonical := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name))
	for _, h := range clientCertHeaders {
		if canonical == textproto.CanonicalMIMEHeaderKey(h) {
			return true
		}
	}
	return false
}

// sanitizeConnectionHeader drops any client certificate header named in the request's
// Connection header, preserving the remaining tokens.
//
// net/http/httputil deletes hop-by-hop headers — every header listed in Connection — after
// the request has been rewritten. A client sending "Connection: X-Client-Cert-CN" would
// therefore strip the identity attached to its own request and reach the backend looking
// like traffic that never presented a certificate. Backends that treat a missing identity
// header as trusted internal traffic would then grant more access, not less.
func sanitizeConnectionHeader(h http.Header) {
	values := h.Values("Connection")
	if len(values) == 0 {
		return
	}

	kept := make([]string, 0, len(values))
	for _, value := range values {
		tokens := make([]string, 0, strings.Count(value, ",")+1)
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" && !isClientCertHeader(token) {
				tokens = append(tokens, token)
			}
		}
		if len(tokens) > 0 {
			kept = append(kept, strings.Join(tokens, ", "))
		}
	}

	h.Del("Connection")
	for _, value := range kept {
		h.Add("Connection", value)
	}
}

// setClientCertHeaders replaces the client certificate headers on a request with values
// taken from the verified peer certificate.
//
// The headers are unconditionally stripped first: without that, a client could simply
// send X-Client-Cert-CN itself and impersonate any identity to the backend. Values are
// read from VerifiedChains rather than PeerCertificates so that only an identity TLS
// actually verified against the CA pool is ever forwarded — under require-any, for
// example, a peer certificate exists but has been verified against nothing.
//
// This is applied to the inbound request before it is captured and proxied, so that the
// traffic record attributes the request to the certificate that actually authenticated
// it rather than to whatever the client claimed.
func setClientCertHeaders(req *http.Request) {
	for _, h := range clientCertHeaders {
		req.Header.Del(h)
	}
	sanitizeConnectionHeader(req.Header)

	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.VerifiedChains[0]) == 0 {
		return
	}

	leaf := req.TLS.VerifiedChains[0][0]
	req.Header.Set(HeaderClientCertSubject, leaf.Subject.String())
	req.Header.Set(HeaderClientCertIssuer, leaf.Issuer.String())
	req.Header.Set(HeaderClientCertCN, leaf.Subject.CommonName)
	req.Header.Set(HeaderClientCertSerial, leaf.SerialNumber.String())
}
