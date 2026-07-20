package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadRoundTrip writes the example config, reads it back, and confirms representative
// values from every section survive, including the reverse proxy's per-backend TLS.
func TestLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	orig := DefaultConfig()
	orig.Capture.Output = "traffic.ndjson"
	orig.Observability.Metrics = true
	orig.Observability.MetricsPort = 9090
	orig.Storage.DatabaseURL = "sqlite://traffic.db"
	orig.Storage.Async.Workers = 4
	orig.Reverse.ClientAuth = "require-and-verify"
	orig.Reverse.Backends = []BackendConfig{
		{Host: "app.example.com", Target: "https://internal:8443", TLS: &BackendTLSConfig{
			CertFile: "/certs/client.pem", CAFile: "/certs/ca.pem",
		}},
	}

	if err := orig.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Capture.Output != "traffic.ndjson" {
		t.Errorf("Capture.Output = %q", got.Capture.Output)
	}
	if !got.Observability.Metrics || got.Observability.MetricsPort != 9090 {
		t.Errorf("Observability = %+v", got.Observability)
	}
	if got.Storage.DatabaseURL != "sqlite://traffic.db" || got.Storage.Async.Workers != 4 {
		t.Errorf("Storage = %+v", got.Storage)
	}
	if len(got.Reverse.Backends) != 1 {
		t.Fatalf("got %d backends, want 1", len(got.Reverse.Backends))
	}
	b := got.Reverse.Backends[0]
	if b.TLS == nil || b.TLS.CertFile != "/certs/client.pem" || b.TLS.CAFile != "/certs/ca.pem" {
		t.Errorf("backend TLS = %+v", b.TLS)
	}
}

// TestLoadFillsDefaults confirms that a sparse config file inherits DefaultConfig values for
// every omitted field, which is what lets the CLI treat unchanged flags as config fallbacks
// without ambiguous zero-value handling.
func TestLoadFillsDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sparse.yaml")
	if err := os.WriteFile(path, []byte("server:\n  port: 7000\n"), 0600); err != nil {
		t.Fatal(err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Server.Port != 7000 {
		t.Errorf("Server.Port = %d, want 7000 (from file)", got.Server.Port)
	}
	// Everything the file omitted must fall back to defaults.
	def := DefaultConfig()
	if got.Capture.Format != def.Capture.Format {
		t.Errorf("Capture.Format = %q, want default %q", got.Capture.Format, def.Capture.Format)
	}
	if got.Capture.SkipBinary != def.Capture.SkipBinary {
		t.Errorf("Capture.SkipBinary = %v, want default %v", got.Capture.SkipBinary, def.Capture.SkipBinary)
	}
	if got.Storage.Async.QueueSize != def.Storage.Async.QueueSize {
		t.Errorf("Storage.Async.QueueSize = %d, want default %d", got.Storage.Async.QueueSize, def.Storage.Async.QueueSize)
	}
}
