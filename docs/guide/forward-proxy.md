# Forward Proxy

The forward proxy intercepts HTTP and HTTPS traffic for capture and analysis.

## Basic Usage

```bash
omniproxy serve --output traffic.ndjson
```

## MITM (Man-in-the-Middle) Interception

HTTPS interception is enabled by default. OmniProxy generates certificates on-the-fly signed
by its CA, allowing it to decrypt and capture HTTPS traffic.

```bash
# Enable MITM (default)
omniproxy serve --mitm

# Disable MITM
omniproxy serve --mitm=false
```

## Skip Certificate Pinning

Some applications use certificate pinning. Use `--skip-host` to pass these through without
interception:

```bash
omniproxy serve --skip-host "*.pinned-app.com"
```

## Request Filtering

Filter which requests are captured:

```bash
# Only capture API traffic
omniproxy serve --include-host "api.example.com" --include-host "*.api.example.org"

# Exclude static assets
omniproxy serve --exclude-path "*.js" --exclude-path "*.css" --exclude-path "*.png"

# Capture only GET and POST requests
omniproxy serve --include-method GET --include-method POST
```

## Proxy Chaining

Forward traffic through an upstream proxy:

```bash
omniproxy serve --upstream http://corporate-proxy:8080
```

## All Serve Flags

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
```
