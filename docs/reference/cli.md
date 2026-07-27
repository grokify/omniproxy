# CLI Reference

## Commands

| Command | Description |
|---------|-------------|
| `serve` | Start forward proxy server |
| `reverse` | Start reverse proxy server |
| `daemon` | Run as a background daemon |
| `ca` | Manage CA certificates |
| `system` | Manage system proxy configuration |
| `config` | Manage configuration files |

## serve

Start the forward proxy server:

```bash
omniproxy serve [flags]
```

### Flags

```
Basic Flags:
  -p, --port int           Port to listen on (default 8080)
      --host string        Host to bind to (default "127.0.0.1")
  -v, --verbose            Enable verbose logging
      --mitm               Enable HTTPS MITM (default true)

Output Flags:
  -o, --output string      Output file for captured traffic
  -f, --format string      Output format: ndjson, json, har, ir (default "ndjson")
      --filter-header strings  Additional headers to filter
      --skip-binary        Skip capturing binary content (default true)

Database Flags:
      --db string          Database URL (sqlite://path or postgres://...)

Observability Flags:
      --metrics-port int   Port for metrics/health endpoints (0 = disabled)
      --metrics            Enable Prometheus metrics
      --traces             Enable distributed tracing
      --logs               Enable structured logs
      --otlp-endpoint      OTLP collector endpoint
      --otlp-insecure      Skip TLS for OTLP

Async Flags:
      --async-queue int    Async traffic queue size (default 10000)
      --async-batch int    Async batch size (default 100)
      --async-workers int  Number of async workers (default 2)

Filtering Flags:
      --include-host strings   Only capture requests to these hosts
      --exclude-host strings   Exclude requests to these hosts
      --include-path strings   Only capture requests matching these paths
      --exclude-path strings   Exclude requests matching these paths
      --include-method strings Only capture these HTTP methods
      --exclude-method strings Exclude these HTTP methods

Proxy Flags:
      --skip-host strings  Hosts to skip MITM for (cert pinning)
      --upstream string    Upstream proxy URL

Config:
      --config string      Path to config file
```

## reverse

Start the reverse proxy server:

```bash
omniproxy reverse [flags]
```

### Flags

```
Backend Flags:
  -b, --backend strings    Backend mapping: host=target or /path=target (required)

Local Development Flags:
      --static string      Serve static files from this directory as fallback
      --cors-origin string Add CORS headers to path-based backend responses

ACME Flags:
      --acme-email string  Email for Let's Encrypt registration
      --acme-cache string  Directory to cache certificates (default "~/.omniproxy/acme")
      --acme-staging       Use Let's Encrypt staging environment

Server Flags:
      --http-port int      HTTP port (default 80)
      --https-port int     HTTPS port (default 443)
      --redirect-http      Redirect HTTP to HTTPS (default true)
  -v, --verbose            Enable verbose logging

Client Certificate (mTLS) Flags:
      --client-ca strings  PEM file of CAs used to verify client certificates
      --client-auth string Client certificate mode: none, request, require-any,
                           verify-if-given, require-and-verify

Backend mTLS Flags:
      --backend-cert string PEM client certificate for mTLS backends
      --backend-key string  PEM private key for --backend-cert
      --backend-ca string   PEM CA bundle to verify backend certificates
      --backend-insecure    Skip backend certificate verification (dev only)

Output Flags:
  -o, --output string      Output file for captured traffic
  -f, --format string      Output format: ndjson, json, har, ir (default "ndjson")

Config:
      --config string      Path to config file
```

## ca

Manage CA certificates:

```bash
# Generate new CA
omniproxy ca generate [--cert path] [--key path] [--org name] [--cn name]

# Install CA to system trust store
omniproxy ca install [--cert path]

# Remove CA from system trust store
omniproxy ca uninstall

# Show CA information
omniproxy ca info
```

## system

Manage system proxy configuration:

```bash
# Enable system proxy
omniproxy system set [--host host] [--port port]

# Disable system proxy
omniproxy system unset

# Show current status
omniproxy system status
```

## config

Manage configuration files:

```bash
# Create default config file
omniproxy config init

# Show example configuration
omniproxy config show
```
