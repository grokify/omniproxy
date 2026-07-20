package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/grokify/omniproxy/pkg/config"
	"github.com/grokify/omniproxy/pkg/observability"
	"github.com/plexusone/omniobserve/observops"
)

// telemetrySettings is the resolved observability configuration shared by commands,
// populated from flags merged with the config file.
type telemetrySettings struct {
	metrics        bool
	metricsPort    int
	traces         bool
	logs           bool
	otlpEndpoint   string
	otlpInsecure   bool
	traceRatio     float64
	serviceName    string
	serviceVersion string
}

// enabled reports whether any observability signal is active.
func (s telemetrySettings) enabled() bool {
	return s.metrics || s.metricsPort > 0 || s.traces || s.logs || s.otlpEndpoint != ""
}

// telemetry bundles the observops handles with OmniProxy's domain metrics.
type telemetry struct {
	tel     *observops.Telemetry
	metrics *observability.Metrics
	health  *observability.HealthChecker
}

// setupTelemetry bootstraps OpenTelemetry via observops and builds OmniProxy's domain
// metrics on top of the configured meter provider. It returns a nil telemetry and a no-op
// shutdown when no signal is enabled.
func setupTelemetry(ctx context.Context, s telemetrySettings) (*telemetry, func(context.Context), error) {
	if !s.enabled() {
		return nil, func(context.Context) {}, nil
	}

	name := s.serviceName
	if name == "" {
		name = "omniproxy"
	}
	ratio := s.traceRatio
	if ratio <= 0 {
		ratio = 1.0
	}

	opts := []observops.ClientOption{
		observops.WithServiceName(name),
		observops.WithServiceVersion(s.serviceVersion),
		observops.WithMetrics(s.metrics || s.metricsPort > 0),
		observops.WithTraces(s.traces),
		observops.WithLogs(s.logs),
		observops.WithTraceSampleRatio(ratio),
	}
	if s.metrics || s.metricsPort > 0 {
		opts = append(opts, observops.WithPrometheus())
	}
	if s.otlpEndpoint != "" {
		opts = append(opts, observops.WithEndpoint(s.otlpEndpoint))
		if s.otlpInsecure {
			opts = append(opts, observops.WithInsecure())
		}
	}

	tel, err := observops.Setup(ctx, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to setup observability: %w", err)
	}

	// OmniProxy's domain instruments (request/cert/traffic) register on the meter provider
	// observops configured, so they export through the same Prometheus and OTLP pipelines.
	metrics, err := observability.NewMetrics(tel.MeterProvider)
	if err != nil {
		_ = tel.Shutdown(ctx)
		return nil, nil, fmt.Errorf("failed to create metrics: %w", err)
	}

	t := &telemetry{tel: tel, metrics: metrics, health: observability.NewHealthChecker()}
	shutdown := func(ctx context.Context) {
		if err := tel.Shutdown(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "observability shutdown error: %v\n", err)
		}
	}
	return t, shutdown, nil
}

// startTelemetryServer serves the Prometheus metrics and health endpoints on the configured
// port, if any, and marks the health checker ready.
func startTelemetryServer(t *telemetry, port int) {
	if t == nil || port <= 0 {
		return
	}

	mux := http.NewServeMux()
	if t.health != nil {
		mux.Handle("/healthz", t.health.LivenessHandler())
		mux.Handle("/readyz", t.health.ReadinessHandler())
	}
	if t.tel != nil && t.tel.MetricsHandler != nil {
		mux.Handle("/metrics", t.tel.MetricsHandler)
	}

	addr := fmt.Sprintf(":%d", port)
	go func() {
		fmt.Printf("Metrics/health server on %s\n", addr)
		server := &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		if err := server.ListenAndServe(); err != nil {
			fmt.Fprintf(os.Stderr, "Metrics server error: %v\n", err)
		}
	}()

	if t.health != nil {
		t.health.SetReady(true)
	}
}

// telemetryFromConfig fills the flagless telemetry settings (service name/version, sample
// ratio) from a loaded config file.
func telemetryFromConfig(s *telemetrySettings, obs config.ObservabilityConfig) {
	s.traceRatio = obs.TraceSampleRatio
	if obs.ServiceName != "" {
		s.serviceName = obs.ServiceName
	}
	s.serviceVersion = obs.ServiceVersion
}
