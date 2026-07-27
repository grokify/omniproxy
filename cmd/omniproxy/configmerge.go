package main

import (
	"github.com/grokify/omniproxy/pkg/config"
	"github.com/grokify/omniproxy/pkg/reverseproxy"
	"github.com/spf13/cobra"
)

// Precedence: a configuration file is the base, and an explicitly-set command-line flag
// overrides it. These helpers are only invoked when --config is passed, so flag-only
// invocations are unaffected. config.Load fills omitted fields from DefaultConfig, so an
// unchanged flag can adopt the config value without ambiguous zero-value checks.

// changed reports whether the named flag was explicitly set on the command line.
func changed(cmd *cobra.Command, name string) bool {
	return cmd.Flags().Changed(name)
}

// applyReverseConfig merges a loaded config into reverse-command options for every field
// except backends, which are structured and handled in runReverse.
func applyReverseConfig(cmd *cobra.Command, opts *reverseOptions, cfg *config.Config) {
	r := cfg.Reverse

	if !changed(cmd, "http-port") {
		opts.httpPort = r.HTTPPort
	}
	if !changed(cmd, "https-port") {
		opts.httpsPort = r.HTTPSPort
	}
	if !changed(cmd, "acme-email") {
		opts.acmeEmail = r.ACMEEmail
	}
	if !changed(cmd, "acme-cache") {
		opts.acmeCacheDir = r.ACMECacheDir
	}
	if !changed(cmd, "acme-staging") {
		opts.acmeStaging = r.ACMEStaging
	}
	if !changed(cmd, "redirect-http") {
		opts.redirectHTTP = r.RedirectHTTP
	}
	if !changed(cmd, "verbose") {
		opts.verbose = cfg.Server.Verbose
	}
	if !changed(cmd, "client-ca") {
		opts.clientCAs = r.ClientCAPaths
	}
	if !changed(cmd, "client-auth") {
		opts.clientAuth = r.ClientAuth
	}
	if !changed(cmd, "static") {
		opts.staticDir = r.StaticDir
	}

	// Capture and filter settings shared with the serve command's schema.
	if !changed(cmd, "output") {
		opts.output = cfg.Capture.Output
	}
	if !changed(cmd, "format") {
		opts.format = cfg.Capture.Format
	}
	if !changed(cmd, "filter-header") {
		opts.filterHeader = cfg.Capture.FilterHeaders
	}
	applyFilterConfig(cmd, cfg.Filter,
		&opts.includeHosts, &opts.excludeHosts,
		&opts.includePaths, &opts.excludePaths,
		&opts.includeMethods, &opts.excludeMethods)

	// Observability signals shared with the serve command's schema.
	if !changed(cmd, "metrics") {
		opts.metrics = cfg.Observability.Metrics
	}
	if !changed(cmd, "metrics-port") {
		opts.metricsPort = cfg.Observability.MetricsPort
	}
	if !changed(cmd, "traces") {
		opts.traces = cfg.Observability.Traces
	}
	if !changed(cmd, "logs") {
		opts.logs = cfg.Observability.Logs
	}
	if !changed(cmd, "otlp-endpoint") {
		opts.otlpEndpoint = cfg.Observability.OTLP.Endpoint
	}
	if !changed(cmd, "otlp-insecure") {
		opts.otlpInsecure = cfg.Observability.OTLP.Insecure
	}
}

// reverseBackendsFromConfig converts config backends into reverseproxy backends, carrying
// per-backend TLS options that global CLI flags cannot express.
func reverseBackendsFromConfig(backends []config.BackendConfig) []reverseproxy.Backend {
	out := make([]reverseproxy.Backend, 0, len(backends))
	for _, b := range backends {
		rb := reverseproxy.Backend{
			Host:        b.Host,
			PathPrefix:  b.PathPrefix,
			Target:      b.Target,
			StripPrefix: b.StripPrefix,
			AddHeaders:  b.AddHeaders,
			HealthCheck: b.HealthCheck,
			CORSOrigin:  b.CORSOrigin,
		}
		if b.TLS != nil {
			rb.TLS = &reverseproxy.BackendTLS{
				CertFile:           b.TLS.CertFile,
				KeyFile:            b.TLS.KeyFile,
				CAFile:             b.TLS.CAFile,
				InsecureSkipVerify: b.TLS.InsecureSkipVerify,
			}
		}
		out = append(out, rb)
	}
	return out
}

// applyServeConfig merges a loaded config into serve-command options.
func applyServeConfig(cmd *cobra.Command, opts *serveOptions, cfg *config.Config) {
	if !changed(cmd, "port") {
		opts.port = cfg.Server.Port
	}
	if !changed(cmd, "host") {
		opts.host = cfg.Server.Host
	}
	if !changed(cmd, "verbose") {
		opts.verbose = cfg.Server.Verbose
	}
	if !changed(cmd, "mitm") {
		opts.enableMITM = cfg.MITM.Enabled
	}
	if !changed(cmd, "ca-cert") {
		opts.caPath = cfg.MITM.CertPath
	}
	if !changed(cmd, "ca-key") {
		opts.keyPath = cfg.MITM.KeyPath
	}
	if !changed(cmd, "skip-host") {
		opts.skipHosts = cfg.MITM.SkipHosts
	}
	if !changed(cmd, "output") {
		opts.output = cfg.Capture.Output
	}
	if !changed(cmd, "format") {
		opts.format = cfg.Capture.Format
	}
	if !changed(cmd, "filter-header") {
		opts.filterHeader = cfg.Capture.FilterHeaders
	}
	if !changed(cmd, "skip-binary") {
		opts.skipBinary = cfg.Capture.SkipBinary
	}
	if !changed(cmd, "upstream") {
		opts.upstream = cfg.Upstream
	}
	if !changed(cmd, "metrics") {
		opts.enableMetrics = cfg.Observability.Metrics
	}
	if !changed(cmd, "metrics-port") {
		opts.metricsPort = cfg.Observability.MetricsPort
	}
	if !changed(cmd, "traces") {
		opts.traces = cfg.Observability.Traces
	}
	if !changed(cmd, "logs") {
		opts.logs = cfg.Observability.Logs
	}
	if !changed(cmd, "otlp-endpoint") {
		opts.otlpEndpoint = cfg.Observability.OTLP.Endpoint
	}
	if !changed(cmd, "otlp-insecure") {
		opts.otlpInsecure = cfg.Observability.OTLP.Insecure
	}
	if !changed(cmd, "db") {
		opts.db = cfg.Storage.DatabaseURL
	}
	if !changed(cmd, "async-queue") {
		opts.asyncQueue = cfg.Storage.Async.QueueSize
	}
	if !changed(cmd, "async-batch") {
		opts.asyncBatchSize = cfg.Storage.Async.BatchSize
	}
	if !changed(cmd, "async-workers") {
		opts.asyncWorkers = cfg.Storage.Async.Workers
	}
	applyFilterConfig(cmd, cfg.Filter,
		&opts.includeHosts, &opts.excludeHosts,
		&opts.includePaths, &opts.excludePaths,
		&opts.includeMethods, &opts.excludeMethods)
}

// applyFilterConfig merges the shared filter block, used by both commands.
func applyFilterConfig(cmd *cobra.Command, f config.FilterConfig,
	includeHosts, excludeHosts, includePaths, excludePaths, includeMethods, excludeMethods *[]string) {
	if !changed(cmd, "include-host") {
		*includeHosts = f.IncludeHosts
	}
	if !changed(cmd, "exclude-host") {
		*excludeHosts = f.ExcludeHosts
	}
	if !changed(cmd, "include-path") {
		*includePaths = f.IncludePaths
	}
	if !changed(cmd, "exclude-path") {
		*excludePaths = f.ExcludePaths
	}
	if !changed(cmd, "include-method") {
		*includeMethods = f.IncludeMethods
	}
	if !changed(cmd, "exclude-method") {
		*excludeMethods = f.ExcludeMethods
	}
}
