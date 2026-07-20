// Package reverseproxy provides reverse proxy functionality with automatic TLS via ACME.
package reverseproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/grokify/mogo/log/slogutil"
	"github.com/grokify/omniproxy/pkg/capture"
)

// Backend represents a backend server configuration.
type Backend struct {
	// Host is the hostname/pattern to match (e.g., "api.example.com" or "*.example.com")
	Host string `yaml:"host"`
	// Target is the backend URL (e.g., "http://localhost:3000")
	Target string `yaml:"target"`
	// StripPrefix removes a path prefix before forwarding
	StripPrefix string `yaml:"stripPrefix,omitempty"`
	// AddHeaders are headers to add to proxied requests
	AddHeaders map[string]string `yaml:"addHeaders,omitempty"`
	// HealthCheck is the health check path
	HealthCheck string `yaml:"healthCheck,omitempty"`
	// TLS configures the client presented to an HTTPS backend that requires mutual TLS.
	TLS *BackendTLS `yaml:"tls,omitempty"`
}

// Config holds reverse proxy configuration.
type Config struct {
	// HTTPPort is the port for HTTP traffic (default: 80)
	HTTPPort int
	// HTTPSPort is the port for HTTPS traffic (default: 443)
	HTTPSPort int
	// Backends is the list of backend configurations
	Backends []Backend
	// ACMEEmail is the email for Let's Encrypt registration
	ACMEEmail string
	// ACMECacheDir is the directory to cache certificates
	ACMECacheDir string
	// ACMEStaging uses Let's Encrypt staging environment (for testing)
	ACMEStaging bool
	// Capturer is the traffic capturer (optional)
	Capturer *capture.Capturer
	// Verbose enables verbose logging
	Verbose bool
	// RedirectHTTP redirects HTTP to HTTPS
	RedirectHTTP bool
	// ClientCAPaths are PEM files holding the CAs used to verify client certificates (mTLS).
	ClientCAPaths []string
	// ClientAuth controls client certificate verification. It defaults to
	// ClientAuthRequireAndVerify when ClientCAPaths is non-empty, and ClientAuthNone otherwise.
	ClientAuth ClientAuthMode
	// Middleware optionally wraps the request-serving handler, e.g. for telemetry. It is
	// applied on the HTTPS listener, and on the HTTP listener when RedirectHTTP is false.
	Middleware func(http.Handler) http.Handler
}

// DefaultConfig returns default reverse proxy configuration.
func DefaultConfig() *Config {
	return &Config{
		HTTPPort:     80,
		HTTPSPort:    443,
		ACMECacheDir: "~/.omniproxy/acme",
		RedirectHTTP: true,
	}
}

// ReverseProxy represents a reverse proxy server with ACME support.
type ReverseProxy struct {
	config      *Config
	certManager *autocert.Manager
	proxies     map[string]*httputil.ReverseProxy
	mu          sync.RWMutex
	capturer    *capture.Capturer
	clientCAs   *x509.CertPool
	clientAuth  tls.ClientAuthType
	// clientAuthMode is the resolved mode, which may differ from Config.ClientAuth
	// when it was defaulted from ClientCAPaths.
	clientAuthMode ClientAuthMode
}

// ClientAuthMode returns the resolved client certificate authentication mode.
func (rp *ReverseProxy) ClientAuthMode() ClientAuthMode {
	if rp.clientAuthMode == "" {
		return ClientAuthNone
	}
	return rp.clientAuthMode
}

// New creates a new reverse proxy with the given configuration.
func New(cfg *Config) (*ReverseProxy, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}

	if len(cfg.Backends) == 0 {
		return nil, fmt.Errorf("at least one backend is required")
	}

	rp := &ReverseProxy{
		config:   cfg,
		proxies:  make(map[string]*httputil.ReverseProxy),
		capturer: cfg.Capturer,
	}

	// Setup client certificate authentication (mTLS). Configuring client CAs implies
	// require-and-verify unless an explicit mode says otherwise.
	clientAuthMode := cfg.ClientAuth
	if clientAuthMode == "" && len(cfg.ClientCAPaths) > 0 {
		clientAuthMode = ClientAuthRequireAndVerify
	}

	clientAuth, err := clientAuthMode.TLSClientAuthType()
	if err != nil {
		return nil, err
	}
	rp.clientAuth = clientAuth
	rp.clientAuthMode = clientAuthMode

	if clientAuthMode.RequiresCAPool() && len(cfg.ClientCAPaths) == 0 {
		return nil, fmt.Errorf("client auth mode %q verifies client certificates but no client CAs were configured", clientAuthMode)
	}

	// Serving requests on the plain HTTP port would hand backends traffic that never
	// completed a TLS handshake, bypassing client authentication entirely. Fail closed
	// rather than silently offering an unauthenticated path to a protected backend.
	if clientAuthMode.Enabled() && !cfg.RedirectHTTP {
		return nil, fmt.Errorf("client auth mode %q requires RedirectHTTP, otherwise the HTTP port proxies to backends without verifying client certificates", clientAuthMode)
	}

	if len(cfg.ClientCAPaths) > 0 {
		if !clientAuthMode.Enabled() {
			return nil, fmt.Errorf("client CAs were configured but client auth mode is %q", clientAuthMode)
		}
		pool, err := loadClientCAs(cfg.ClientCAPaths)
		if err != nil {
			return nil, err
		}
		rp.clientCAs = pool
	}

	// Setup reverse proxies for each backend
	for _, backend := range cfg.Backends {
		targetURL, err := url.Parse(backend.Target)
		if err != nil {
			return nil, fmt.Errorf("invalid backend target %q: %w", backend.Target, err)
		}

		proxy := httputil.NewSingleHostReverseProxy(targetURL)
		proxy.ErrorHandler = rp.errorHandler

		// Present a client certificate to the backend when it requires mutual TLS.
		if err := backend.TLS.validateForTarget(backend.Target); err != nil {
			return nil, fmt.Errorf("backend %q: %w", backend.Host, err)
		}
		if backend.TLS.configured() {
			transport, err := backend.TLS.transport()
			if err != nil {
				return nil, fmt.Errorf("backend %q: %w", backend.Host, err)
			}
			proxy.Transport = transport
		}

		// Customize director to add headers and strip prefix
		originalDirector := proxy.Director
		proxy.Director = func(req *http.Request) {
			originalDirector(req)

			// Strip prefix if configured
			if backend.StripPrefix != "" {
				req.URL.Path = strings.TrimPrefix(req.URL.Path, backend.StripPrefix)
				if req.URL.Path == "" {
					req.URL.Path = "/"
				}
			}

			// Add custom headers
			for k, v := range backend.AddHeaders {
				req.Header.Set(k, v)
			}

			// Preserve original host for the backend
			req.Header.Set("X-Forwarded-Host", req.Host)
			req.Header.Set("X-Forwarded-Proto", "https")
			if req.TLS == nil {
				req.Header.Set("X-Forwarded-Proto", "http")
			}
		}

		// Normalized at registration so lookups match regardless of configured casing.
		rp.proxies[normalizeHost(backend.Host)] = proxy
	}

	// Setup ACME certificate manager
	hosts := make([]string, 0, len(cfg.Backends))
	for _, backend := range cfg.Backends {
		// Only add non-wildcard hosts to whitelist
		if !strings.HasPrefix(backend.Host, "*") {
			hosts = append(hosts, backend.Host)
		}
	}

	rp.certManager = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(hosts...),
		Cache:      autocert.DirCache(expandPath(cfg.ACMECacheDir)),
		Email:      cfg.ACMEEmail,
	}

	return rp, nil
}

// ServeHTTP implements the http.Handler interface.
func (rp *ReverseProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Attach the verified client identity, and strip any the caller sent, before the
	// request is captured or proxied so that both see the authenticated identity rather
	// than a claimed one.
	setClientCertHeaders(r)

	// Find matching backend
	proxy := rp.findProxy(r.Host)
	if proxy == nil {
		http.Error(w, "Backend not found", http.StatusBadGateway)
		return
	}

	// Capture request if capturer is configured
	var rec *capture.Record
	if rp.capturer != nil {
		rec = rp.capturer.StartCapture(r)
	}

	// Wrap response writer to capture response
	wrapper := &responseWrapper{
		ResponseWriter: w,
		statusCode:     http.StatusOK,
	}

	// Proxy the request
	proxy.ServeHTTP(wrapper, r)

	// Finish capture
	if rec != nil {
		if err := rp.capturer.FinishCaptureWithStatus(rec, wrapper.statusCode, wrapper.bytesWritten); err != nil {
			logger := slogutil.LoggerFromContext(r.Context(), slogutil.Null())
			logger.Error("failed to finish capture", "error", err)
		}
	}
}

// normalizeHost strips any port and lowercases the host, so that matching does not depend
// on the casing a client happens to send. Hostnames are case-insensitive per RFC 4343.
func normalizeHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// findProxy finds the reverse proxy for a given host.
func (rp *ReverseProxy) findProxy(host string) *httputil.ReverseProxy {
	rp.mu.RLock()
	defer rp.mu.RUnlock()

	host = normalizeHost(host)

	// An exact match always wins over a wildcard.
	if proxy, ok := rp.proxies[host]; ok {
		return proxy
	}

	// Otherwise the most specific wildcard wins. Returning the first match instead would
	// be nondeterministic: Go randomizes map iteration order, so with both "*.example.com"
	// and "*.api.example.com" configured, the same hostname would reach different backends
	// on different requests.
	var bestPattern string
	var bestProxy *httputil.ReverseProxy

	for pattern, proxy := range rp.proxies {
		if !strings.HasPrefix(pattern, "*.") {
			continue
		}
		suffix := pattern[1:] // Keep the leading dot so "*.example.com" cannot match "myexample.com"
		if strings.HasSuffix(host, suffix) && len(pattern) > len(bestPattern) {
			bestPattern, bestProxy = pattern, proxy
		}
	}

	return bestProxy
}

// errorHandler handles proxy errors.
func (rp *ReverseProxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	if rp.config.Verbose {
		log.Printf("Proxy error for %s: %v", r.Host, err)
	}
	http.Error(w, "Bad Gateway", http.StatusBadGateway)
}

// ListenAndServe starts the reverse proxy server.
func (rp *ReverseProxy) ListenAndServe() error {
	errChan := make(chan error, 2)

	// The request-serving handler, optionally wrapped with telemetry middleware.
	proxyHandler := http.Handler(rp)
	if rp.config.Middleware != nil {
		proxyHandler = rp.config.Middleware(proxyHandler)
	}

	// Start HTTP server
	go func() {
		httpAddr := fmt.Sprintf(":%d", rp.config.HTTPPort)

		var handler http.Handler
		if rp.config.RedirectHTTP {
			// Redirect HTTP to HTTPS
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Handle ACME HTTP-01 challenge
				if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
					rp.certManager.HTTPHandler(nil).ServeHTTP(w, r)
					return
				}

				// Redirect to HTTPS
				target := "https://" + r.Host + r.RequestURI
				http.Redirect(w, r, target, http.StatusMovedPermanently)
			})
		} else {
			handler = proxyHandler
		}

		log.Printf("HTTP server listening on %s", httpAddr)
		server := &http.Server{
			Addr:              httpAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		if err := server.ListenAndServe(); err != nil {
			errChan <- fmt.Errorf("HTTP server: %w", err)
		}
	}()

	// Start HTTPS server
	go func() {
		httpsAddr := fmt.Sprintf(":%d", rp.config.HTTPSPort)

		server := &http.Server{
			Addr:              httpsAddr,
			Handler:           proxyHandler,
			TLSConfig:         rp.TLSConfig(),
			ReadHeaderTimeout: 10 * time.Second,
		}

		log.Printf("HTTPS server listening on %s", httpsAddr)
		if err := server.ListenAndServeTLS("", ""); err != nil {
			errChan <- fmt.Errorf("HTTPS server: %w", err)
		}
	}()

	return <-errChan
}

// TLSConfig returns the TLS configuration with ACME support, including client
// certificate verification (mTLS) when configured.
func (rp *ReverseProxy) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: rp.certManager.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
		MinVersion:     tls.VersionTLS12,
		ClientAuth:     rp.clientAuth,
		ClientCAs:      rp.clientCAs,
	}
}

// HealthCheck performs health checks on all backends.
func (rp *ReverseProxy) HealthCheck(ctx context.Context) map[string]bool {
	results := make(map[string]bool)
	client := &http.Client{Timeout: 5 * time.Second}

	for _, backend := range rp.config.Backends {
		if backend.HealthCheck == "" {
			results[backend.Host] = true
			continue
		}

		checkURL := backend.Target + backend.HealthCheck
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, checkURL, nil)
		if err != nil {
			results[backend.Host] = false
			continue
		}

		resp, err := client.Do(req)
		if err != nil {
			results[backend.Host] = false
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body) // Discard body; errors don't affect health check result
		resp.Body.Close()

		results[backend.Host] = resp.StatusCode >= 200 && resp.StatusCode < 400
	}

	return results
}

// responseWrapper wraps http.ResponseWriter to capture status code and bytes written.
type responseWrapper struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
}

func (rw *responseWrapper) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWrapper) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.bytesWritten += int64(n)
	return n, err
}

// expandPath expands ~ to home directory.
func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return strings.Replace(path, "~", home, 1)
		}
	}
	return path
}
