package main

import (
	"testing"

	"github.com/grokify/omniproxy/pkg/config"
	"github.com/spf13/cobra"
)

func TestApplyReverseConfigPrecedence(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Reverse.HTTPPort = 8080
	cfg.Reverse.HTTPSPort = 8443
	cfg.Reverse.ACMEEmail = "config@example.com"
	cfg.Reverse.ClientCAPaths = []string{"/config/ca.pem"}
	cfg.Reverse.ClientAuth = "verify-if-given"

	t.Run("unset flags take config values", func(t *testing.T) {
		opts := &reverseOptions{}
		cmd := &cobra.Command{Use: "reverse"}
		registerReverseFlags(cmd, opts)
		applyReverseConfig(cmd, opts, cfg)

		if opts.httpPort != 8080 {
			t.Errorf("httpPort = %d, want 8080 (from config)", opts.httpPort)
		}
		if opts.acmeEmail != "config@example.com" {
			t.Errorf("acmeEmail = %q, want config value", opts.acmeEmail)
		}
		if opts.clientAuth != "verify-if-given" {
			t.Errorf("clientAuth = %q, want config value", opts.clientAuth)
		}
		if len(opts.clientCAs) != 1 || opts.clientCAs[0] != "/config/ca.pem" {
			t.Errorf("clientCAs = %v, want config value", opts.clientCAs)
		}
	})

	t.Run("explicitly set flags override config", func(t *testing.T) {
		opts := &reverseOptions{}
		cmd := &cobra.Command{Use: "reverse"}
		registerReverseFlags(cmd, opts)
		if err := cmd.Flags().Set("http-port", "9000"); err != nil {
			t.Fatalf("set http-port: %v", err)
		}
		if err := cmd.Flags().Set("acme-email", "flag@example.com"); err != nil {
			t.Fatalf("set acme-email: %v", err)
		}

		applyReverseConfig(cmd, opts, cfg)

		if opts.httpPort != 9000 {
			t.Errorf("httpPort = %d, want 9000 (flag overrides config)", opts.httpPort)
		}
		if opts.acmeEmail != "flag@example.com" {
			t.Errorf("acmeEmail = %q, want flag value", opts.acmeEmail)
		}
		// A field with no flag set still takes the config value.
		if opts.httpsPort != 8443 {
			t.Errorf("httpsPort = %d, want 8443 (from config)", opts.httpsPort)
		}
	})
}

func TestReverseBackendsFromConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Reverse.Backends = []config.BackendConfig{
		{Host: "a.example.com", Target: "https://a-internal:8443", TLS: &config.BackendTLSConfig{
			CertFile: "/certs/a.pem", CAFile: "/certs/a-ca.pem",
		}},
		{Host: "b.example.com", Target: "https://b-internal:8443", TLS: &config.BackendTLSConfig{
			CertFile: "/certs/b.pem", InsecureSkipVerify: true,
		}},
	}

	opts := &reverseOptions{}
	cmd := &cobra.Command{Use: "reverse"}
	registerReverseFlags(cmd, opts)

	backends, err := reverseBackends(cmd, opts, cfg)
	if err != nil {
		t.Fatalf("reverseBackends: %v", err)
	}
	if len(backends) != 2 {
		t.Fatalf("got %d backends, want 2", len(backends))
	}

	// Per-backend TLS is the flexibility flags cannot express: two backends, two certs.
	if backends[0].TLS == nil || backends[0].TLS.CertFile != "/certs/a.pem" {
		t.Errorf("backend a TLS = %+v, want cert /certs/a.pem", backends[0].TLS)
	}
	if backends[1].TLS == nil || !backends[1].TLS.InsecureSkipVerify {
		t.Errorf("backend b TLS = %+v, want InsecureSkipVerify", backends[1].TLS)
	}
	if backends[0].TLS.CertFile == backends[1].TLS.CertFile {
		t.Error("expected the two backends to carry distinct certificates")
	}
}

func TestReverseBackendsFlagsWinOverConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Reverse.Backends = []config.BackendConfig{
		{Host: "from-config.example.com", Target: "https://internal:8443"},
	}

	opts := &reverseOptions{}
	cmd := &cobra.Command{Use: "reverse"}
	registerReverseFlags(cmd, opts)
	if err := cmd.Flags().Set("backend", "from-flag.example.com=http://localhost:3000"); err != nil {
		t.Fatalf("set backend: %v", err)
	}

	backends, err := reverseBackends(cmd, opts, cfg)
	if err != nil {
		t.Fatalf("reverseBackends: %v", err)
	}
	if len(backends) != 1 || backends[0].Host != "from-flag.example.com" {
		t.Fatalf("got %+v, want the flag-defined backend to win", backends)
	}
}

func TestReverseBackendsRequiresASource(t *testing.T) {
	opts := &reverseOptions{}
	cmd := &cobra.Command{Use: "reverse"}
	registerReverseFlags(cmd, opts)
	if _, err := reverseBackends(cmd, opts, nil); err == nil {
		t.Error("expected an error when neither flags nor config define a backend")
	}
}

func TestApplyServeConfigPrecedence(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Port = 9999
	cfg.Server.Host = "0.0.0.0"
	cfg.MITM.Enabled = false
	cfg.Upstream = "http://config-proxy:8080"
	cfg.Filter.IncludeHosts = []string{"api.example.com"}
	cfg.Capture.SkipBinary = false
	cfg.Observability.Metrics = true
	cfg.Observability.MetricsPort = 9090
	cfg.Storage.DatabaseURL = "sqlite://traffic.db"
	cfg.Storage.Async.QueueSize = 42
	cfg.Storage.Async.BatchSize = 7
	cfg.Storage.Async.Workers = 3

	t.Run("unset flags take config values", func(t *testing.T) {
		opts := &serveOptions{}
		cmd := &cobra.Command{Use: "serve"}
		registerServeFlags(cmd, opts)
		applyServeConfig(cmd, opts, cfg)

		if opts.port != 9999 {
			t.Errorf("port = %d, want 9999 (from config)", opts.port)
		}
		if opts.host != "0.0.0.0" {
			t.Errorf("host = %q, want config value", opts.host)
		}
		if opts.enableMITM {
			t.Error("enableMITM = true, want false (from config)")
		}
		if opts.upstream != "http://config-proxy:8080" {
			t.Errorf("upstream = %q, want config value", opts.upstream)
		}
		if len(opts.includeHosts) != 1 || opts.includeHosts[0] != "api.example.com" {
			t.Errorf("includeHosts = %v, want config value", opts.includeHosts)
		}
		if opts.skipBinary {
			t.Error("skipBinary = true, want false (from config)")
		}
		if !opts.enableMetrics {
			t.Error("enableMetrics = false, want true (from config)")
		}
		if opts.metricsPort != 9090 {
			t.Errorf("metricsPort = %d, want 9090 (from config)", opts.metricsPort)
		}
		if opts.db != "sqlite://traffic.db" {
			t.Errorf("db = %q, want config value", opts.db)
		}
		if opts.asyncQueue != 42 || opts.asyncBatchSize != 7 || opts.asyncWorkers != 3 {
			t.Errorf("async = %d/%d/%d, want 42/7/3 (from config)", opts.asyncQueue, opts.asyncBatchSize, opts.asyncWorkers)
		}
	})

	t.Run("explicitly set flags override config", func(t *testing.T) {
		opts := &serveOptions{}
		cmd := &cobra.Command{Use: "serve"}
		registerServeFlags(cmd, opts)
		if err := cmd.Flags().Set("port", "7777"); err != nil {
			t.Fatalf("set port: %v", err)
		}
		applyServeConfig(cmd, opts, cfg)

		if opts.port != 7777 {
			t.Errorf("port = %d, want 7777 (flag overrides config)", opts.port)
		}
		if opts.host != "0.0.0.0" {
			t.Errorf("host = %q, want config value (flag not set)", opts.host)
		}
	})
}
