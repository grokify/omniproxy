package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/grokify/omniproxy/pkg/capture"
	"github.com/grokify/omniproxy/pkg/config"
	"github.com/grokify/omniproxy/pkg/reverseproxy"
	"github.com/spf13/cobra"
)

type reverseOptions struct {
	httpPort       int
	httpsPort      int
	backends       []string
	acmeEmail      string
	acmeCacheDir   string
	acmeStaging    bool
	verbose        bool
	redirectHTTP   bool
	clientCAs      []string
	clientAuth     string
	backendCert    string
	backendKey     string
	backendCA      string
	backendInsec   bool
	output         string
	format         string
	filterHeader   []string
	stripPrefix    string
	addHeader      []string
	staticDir      string
	corsOrigin     string
	includeHosts   []string
	excludeHosts   []string
	includePaths   []string
	excludePaths   []string
	includeMethods []string
	excludeMethods []string

	// Observability options
	metrics      bool
	metricsPort  int
	traces       bool
	logs         bool
	otlpEndpoint string
	otlpInsecure bool

	configPath string
}

func newReverseCmd() *cobra.Command {
	opts := &reverseOptions{}

	cmd := &cobra.Command{
		Use:   "reverse",
		Short: "Start the reverse proxy server with ACME/Let's Encrypt",
		Long: `Start a reverse proxy server with automatic TLS certificate management via ACME (Let's Encrypt).

The reverse proxy sits in front of your backend servers and handles TLS termination.
Certificates are automatically obtained and renewed from Let's Encrypt.

Examples:
  # Basic reverse proxy (requires ports 80 and 443)
  sudo omniproxy reverse --backend "api.example.com=http://localhost:3000" --acme-email admin@example.com

  # Multiple backends
  sudo omniproxy reverse \
    --backend "api.example.com=http://localhost:3000" \
    --backend "web.example.com=http://localhost:8080" \
    --acme-email admin@example.com

  # Custom ports (for testing)
  omniproxy reverse --http-port 8080 --https-port 8443 --backend "localhost:8443=http://localhost:3000"

  # Use Let's Encrypt staging (for testing)
  sudo omniproxy reverse --backend "api.example.com=http://localhost:3000" --acme-staging

  # With traffic capture
  sudo omniproxy reverse --backend "api.example.com=http://localhost:3000" --output traffic.ndjson

  # Local dev: path-based proxy + static files (HTTP only, no ACME)
  omniproxy reverse --http-port 8081 --backend "/api=https://upstream.example.com/path" --static ./public/ --cors-origin "*"

Note: Running on ports 80 and 443 typically requires root/sudo.
When --acme-email is omitted, the server runs HTTP-only (no TLS) for local development.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReverse(cmd, opts)
		},
	}

	registerReverseFlags(cmd, opts)
	return cmd
}

// registerReverseFlags binds the reverse command's flags to opts. It is separated from
// command construction so tests can bind the same flags to their own opts.
func registerReverseFlags(cmd *cobra.Command, opts *reverseOptions) {
	// Port options
	cmd.Flags().IntVar(&opts.httpPort, "http-port", 80, "HTTP port (for ACME challenges and redirect)")
	cmd.Flags().IntVar(&opts.httpsPort, "https-port", 443, "HTTPS port")

	// Backend options
	cmd.Flags().StringSliceVarP(&opts.backends, "backend", "b", nil, "Backend mapping: host=target (e.g., api.example.com=http://localhost:3000)")

	// ACME options
	cmd.Flags().StringVar(&opts.acmeEmail, "acme-email", "", "Email for Let's Encrypt registration (required)")
	cmd.Flags().StringVar(&opts.acmeCacheDir, "acme-cache", "~/.omniproxy/acme", "Directory to cache ACME certificates")
	cmd.Flags().BoolVar(&opts.acmeStaging, "acme-staging", false, "Use Let's Encrypt staging environment (for testing)")

	// Server options
	cmd.Flags().BoolVarP(&opts.verbose, "verbose", "v", false, "Enable verbose logging")
	cmd.Flags().BoolVar(&opts.redirectHTTP, "redirect-http", true, "Redirect HTTP to HTTPS")

	// Client certificate (mTLS) options
	cmd.Flags().StringSliceVar(&opts.clientCAs, "client-ca", nil, "PEM file of CAs used to verify client certificates (mTLS); repeatable. Every certificate signed by these CAs reaches every backend, so use a CA dedicated to this proxy rather than an organization-wide one")
	cmd.Flags().StringVar(&opts.clientAuth, "client-auth", "", "Client certificate mode: none, request, require-any, verify-if-given, require-and-verify (default: require-and-verify when --client-ca is set)")

	// Config file
	cmd.Flags().StringVar(&opts.configPath, "config", "", "Path to a YAML config file; explicitly set flags override its values")

	// Observability options
	cmd.Flags().BoolVar(&opts.metrics, "metrics", false, "Enable Prometheus metrics (requires --metrics-port)")
	cmd.Flags().IntVar(&opts.metricsPort, "metrics-port", 0, "Port for metrics/health endpoints (0 = disabled)")
	cmd.Flags().BoolVar(&opts.traces, "traces", false, "Enable distributed tracing (exported when --otlp-endpoint is set)")
	cmd.Flags().BoolVar(&opts.logs, "logs", false, "Export structured logs via OpenTelemetry (requires --otlp-endpoint)")
	cmd.Flags().StringVar(&opts.otlpEndpoint, "otlp-endpoint", "", "OTLP gRPC collector address (host:port) for pushing telemetry")
	cmd.Flags().BoolVar(&opts.otlpInsecure, "otlp-insecure", false, "Send OTLP over plaintext gRPC (for local collectors)")

	// Backend mutual TLS options (presenting a certificate to an HTTPS backend)
	cmd.Flags().StringVar(&opts.backendCert, "backend-cert", "", "PEM client certificate to present to HTTPS backends that require mTLS")
	cmd.Flags().StringVar(&opts.backendKey, "backend-key", "", "PEM private key for --backend-cert (defaults to the certificate file if it contains the key)")
	cmd.Flags().StringVar(&opts.backendCA, "backend-ca", "", "PEM bundle of CAs used to verify backend server certificates (defaults to the system trust store)")
	cmd.Flags().BoolVar(&opts.backendInsec, "backend-insecure", false, "Skip verification of backend server certificates (UNSAFE; for self-signed dev backends only)")

	// Output options
	cmd.Flags().StringVarP(&opts.output, "output", "o", "", "Output file for captured traffic")
	cmd.Flags().StringVarP(&opts.format, "format", "f", "ndjson", "Output format: ndjson, json, har, ir")
	cmd.Flags().StringSliceVar(&opts.filterHeader, "filter-header", nil, "Additional headers to filter from output")

	// Routing options
	cmd.Flags().StringVar(&opts.stripPrefix, "strip-prefix", "", "Strip path prefix before forwarding")
	cmd.Flags().StringSliceVar(&opts.addHeader, "add-header", nil, "Headers to add to proxied requests (key=value)")
	cmd.Flags().StringVar(&opts.staticDir, "static", "", "Serve static files from this directory as fallback")
	cmd.Flags().StringVar(&opts.corsOrigin, "cors-origin", "", `Add CORS headers to path-based backend responses (e.g., "*")`)

	// Filtering options
	cmd.Flags().StringSliceVar(&opts.includeHosts, "include-host", nil, "Only capture requests to these hosts")
	cmd.Flags().StringSliceVar(&opts.excludeHosts, "exclude-host", nil, "Exclude requests to these hosts")
	cmd.Flags().StringSliceVar(&opts.includePaths, "include-path", nil, "Only capture requests matching these paths")
	cmd.Flags().StringSliceVar(&opts.excludePaths, "exclude-path", nil, "Exclude requests matching these paths")
	cmd.Flags().StringSliceVar(&opts.includeMethods, "include-method", nil, "Only capture these HTTP methods")
	cmd.Flags().StringSliceVar(&opts.excludeMethods, "exclude-method", nil, "Exclude these HTTP methods")
}

func runReverse(cmd *cobra.Command, opts *reverseOptions) error {
	ctx := context.Background()

	// A config file, when given, is the base; explicitly-set flags override it.
	var cfg *config.Config
	if opts.configPath != "" {
		var err error
		cfg, err = config.Load(opts.configPath)
		if err != nil {
			return err
		}
		applyReverseConfig(cmd, opts, cfg)
	}

	backends, err := reverseBackends(cmd, opts, cfg)
	if err != nil {
		return err
	}

	// Setup filter
	filter := capture.NewFilter()
	filter.IncludeHosts = opts.includeHosts
	filter.ExcludeHosts = opts.excludeHosts
	filter.IncludePaths = opts.includePaths
	filter.ExcludePaths = opts.excludePaths
	filter.IncludeMethods = opts.includeMethods
	filter.ExcludeMethods = opts.excludeMethods

	if err := filter.Compile(); err != nil {
		return fmt.Errorf("failed to compile filter: %w", err)
	}

	// Setup capturer
	var capturer *capture.Capturer
	var outputFile *os.File
	var harWriter *capture.HARWriter

	if opts.output != "" {
		var err error
		outputFile, err = os.Create(opts.output)
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		defer outputFile.Close()

		capturerCfg := capture.DefaultConfig()
		capturerCfg.Output = outputFile
		capturerCfg.Filter = filter

		// Body/header capture settings have no flags; take them from the config when present.
		if cfg != nil {
			capturerCfg.IncludeHeaders = cfg.Capture.IncludeHeaders
			capturerCfg.IncludeBody = cfg.Capture.IncludeBody
			capturerCfg.MaxBodySize = cfg.Capture.MaxBodySize
			capturerCfg.SkipBinary = cfg.Capture.SkipBinary
		}

		switch opts.format {
		case "ndjson":
			capturerCfg.Format = capture.FormatNDJSON
		case "json":
			capturerCfg.Format = capture.FormatJSON
		case "har":
			capturerCfg.Format = capture.FormatHAR
			harWriter = capture.NewHARWriter(outputFile)
			capturerCfg.Output = nil
		case "ir":
			capturerCfg.Format = capture.FormatIR
		default:
			return fmt.Errorf("unknown format: %s", opts.format)
		}

		if len(opts.filterHeader) > 0 {
			capturerCfg.FilterHeaders = append(capturerCfg.FilterHeaders, opts.filterHeader...)
		}

		capturer = capture.NewCapturer(capturerCfg)

		if harWriter != nil {
			capturer.AddHandler(func(rec *capture.Record) {
				harWriter.AddRecord(rec)
			})
		}
	}

	// Setup observability (metrics, traces, logs) via observops.
	tset := telemetrySettings{
		metrics:      opts.metrics,
		metricsPort:  opts.metricsPort,
		traces:       opts.traces,
		logs:         opts.logs,
		otlpEndpoint: opts.otlpEndpoint,
		otlpInsecure: opts.otlpInsecure,
	}
	if cfg != nil {
		telemetryFromConfig(&tset, cfg.Observability)
	}

	obs, obsShutdown, err := setupTelemetry(ctx, tset)
	if err != nil {
		return err
	}
	defer obsShutdown(ctx)

	// Setup reverse proxy
	rpCfg := &reverseproxy.Config{
		HTTPPort:      opts.httpPort,
		HTTPSPort:     opts.httpsPort,
		Backends:      backends,
		ACMEEmail:     opts.acmeEmail,
		ACMECacheDir:  opts.acmeCacheDir,
		ACMEStaging:   opts.acmeStaging,
		Capturer:      capturer,
		Verbose:       opts.verbose,
		RedirectHTTP:  opts.redirectHTTP,
		ClientCAPaths: opts.clientCAs,
		ClientAuth:    reverseproxy.ClientAuthMode(opts.clientAuth),
		StaticDir:     opts.staticDir,
	}

	// Instrument the request path (spans + HTTP server metrics) when telemetry is enabled.
	if obs != nil && obs.tel != nil {
		rpCfg.Middleware = obs.tel.Middleware("reverse-proxy")
	}

	rp, err := reverseproxy.New(rpCfg)
	if err != nil {
		return fmt.Errorf("failed to create reverse proxy: %w", err)
	}

	// Serve metrics and health endpoints if a port is configured.
	startTelemetryServer(obs, opts.metricsPort)

	// Print startup info
	fmt.Printf("OmniProxy Reverse Proxy\n")
	fmt.Printf("HTTP port: %d\n", opts.httpPort)
	if opts.acmeEmail != "" {
		fmt.Printf("HTTPS port: %d\n", opts.httpsPort)
	} else {
		fmt.Printf("Mode: HTTP-only (no ACME email, skipping TLS)\n")
	}
	fmt.Printf("\nBackends:\n")
	for _, b := range backends {
		name := b.Host
		if b.PathPrefix != "" {
			name = b.PathPrefix
		}
		fmt.Printf("  %s -> %s\n", name, b.Target)
	}
	if opts.staticDir != "" {
		fmt.Printf("  (fallback) -> %s (static files)\n", opts.staticDir)
	}

	if opts.acmeEmail != "" {
		fmt.Printf("\nACME Email: %s\n", opts.acmeEmail)
	}
	if opts.acmeStaging {
		fmt.Printf("Using Let's Encrypt STAGING environment\n")
	}

	if opts.redirectHTTP {
		fmt.Printf("HTTP -> HTTPS redirect enabled\n")
	}

	if len(opts.clientCAs) > 0 {
		fmt.Printf("\nClient certificate auth (mTLS): %s\n", rp.ClientAuthMode())
		for _, ca := range opts.clientCAs {
			fmt.Printf("  Client CA: %s\n", ca)
		}
	}

	if opts.backendCert != "" || opts.backendInsec {
		fmt.Printf("\nBackend mTLS:\n")
		if opts.backendCert != "" {
			fmt.Printf("  Client cert: %s\n", opts.backendCert)
		}
		if opts.backendInsec {
			fmt.Printf("  WARNING: backend certificate verification is DISABLED (--backend-insecure)\n")
		}
	}

	if opts.output != "" {
		fmt.Printf("Capturing traffic to: %s (%s format)\n", opts.output, opts.format)
	}

	fmt.Printf("\nStarting server...\n")

	// Handle graceful shutdown for HAR format
	if harWriter != nil {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

		go func() {
			<-sigChan
			fmt.Println("\nShutting down, writing HAR file...")
			if err := harWriter.Write(); err != nil {
				fmt.Fprintf(os.Stderr, "Error writing HAR: %v\n", err)
			}
			os.Exit(0)
		}()
	}

	return rp.ListenAndServe()
}

// reverseBackends builds the backend list. Explicitly-set --backend flags win; otherwise
// the config file's backends are used, which alone can express per-backend TLS. A backend
// must come from one source or the other.
func reverseBackends(cmd *cobra.Command, opts *reverseOptions, cfg *config.Config) ([]reverseproxy.Backend, error) {
	if !changed(cmd, "backend") && cfg != nil && len(cfg.Reverse.Backends) > 0 {
		return reverseBackendsFromConfig(cfg.Reverse.Backends), nil
	}

	if len(opts.backends) == 0 {
		return nil, fmt.Errorf("at least one backend is required (--backend host=target or a config file)")
	}

	// Global backend mTLS options, applied to every flag-defined backend.
	var backendTLS *reverseproxy.BackendTLS
	if opts.backendCert != "" || opts.backendKey != "" || opts.backendCA != "" || opts.backendInsec {
		backendTLS = &reverseproxy.BackendTLS{
			CertFile:           opts.backendCert,
			KeyFile:            opts.backendKey,
			CAFile:             opts.backendCA,
			InsecureSkipVerify: opts.backendInsec,
		}
	}

	// Global additional headers, applied to every flag-defined backend.
	var addHeaders map[string]string
	if len(opts.addHeader) > 0 {
		addHeaders = make(map[string]string, len(opts.addHeader))
		for _, h := range opts.addHeader {
			key, value, err := parseHeader(h)
			if err != nil {
				return nil, fmt.Errorf("invalid header %q: %w", h, err)
			}
			addHeaders[key] = value
		}
	}

	backends := make([]reverseproxy.Backend, 0, len(opts.backends))
	for _, b := range opts.backends {
		host, target, err := parseBackend(b)
		if err != nil {
			return nil, fmt.Errorf("invalid backend %q: %w", b, err)
		}
		backend := reverseproxy.Backend{
			Target:      target,
			StripPrefix: opts.stripPrefix,
			AddHeaders:  addHeaders,
			TLS:         backendTLS,
		}
		if strings.HasPrefix(host, "/") {
			backend.PathPrefix = host
			backend.CORSOrigin = opts.corsOrigin
		} else {
			backend.Host = host
		}
		backends = append(backends, backend)
	}
	return backends, nil
}

// parseBackend parses a backend string like "host=target" into host and target.
func parseBackend(s string) (host, target string, err error) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			host = s[:i]
			target = s[i+1:]
			if host == "" || target == "" {
				return "", "", fmt.Errorf("empty host or target")
			}
			return host, target, nil
		}
	}
	return "", "", fmt.Errorf("missing '=' separator")
}

// parseHeader parses a header string like "key=value" into key and value.
func parseHeader(s string) (key, value string, err error) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			key = s[:i]
			value = s[i+1:]
			if key == "" {
				return "", "", fmt.Errorf("empty key")
			}
			return key, value, nil
		}
	}
	return "", "", fmt.Errorf("missing '=' separator")
}
