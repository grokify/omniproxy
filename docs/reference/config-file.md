# Configuration File Reference

## Full Schema

```yaml
# Server settings (serve command)
server:
  host: "127.0.0.1"          # Bind address
  port: 8080                  # Listen port
  verbose: false              # Verbose logging

# MITM settings (serve command)
mitm:
  enabled: true               # Enable HTTPS interception
  skipHosts:                  # Hosts to skip MITM for
    - "*.pinned-app.com"

# Reverse proxy settings (reverse command)
reverse:
  httpPort: 80                # HTTP port
  httpsPort: 443              # HTTPS port
  redirectHTTP: true          # Redirect HTTP to HTTPS
  acmeEmail: ""               # Let's Encrypt email
  acmeCache: "~/.omniproxy/acme"  # Certificate cache
  acmeStaging: false          # Use staging environment
  staticDir: ""               # Static file directory (fallback)
  
  # Frontend mTLS
  clientCAPaths:              # CA files for client verification
    - /path/to/ca.pem
  clientAuth: ""              # none|request|require-any|verify-if-given|require-and-verify
  
  # Backends
  backends:
    # Host-based backend
    - host: api.example.com
      target: http://localhost:3000
      stripPrefix: ""
      addHeaders:
        X-Custom: value
      healthCheck: /health
      tls:                    # Backend mTLS
        certFile: /path/to/cert.pem
        keyFile: /path/to/key.pem
        caFile: /path/to/ca.pem
        insecureSkipVerify: false
    
    # Path-based backend
    - pathPrefix: /api
      target: https://api.example.com
      corsOrigin: "*"

# Traffic capture settings
capture:
  output: ""                  # Output file path
  format: "ndjson"            # ndjson|json|har|ir
  includeHeaders: true        # Include headers in capture
  includeBody: true           # Include body in capture
  maxBodySize: 1048576        # Max body size (bytes)
  skipBinary: true            # Skip binary content
  filterHeaders:              # Headers to redact
    - authorization
    - cookie
    - set-cookie

# Request filtering
filter:
  includeHosts:               # Only capture these hosts
    - "api.example.com"
  excludeHosts:               # Exclude these hosts
    - "*.static.com"
  includePaths:               # Only capture these paths
    - "/api/*"
  excludePaths:               # Exclude these paths
    - "*.js"
    - "*.css"
  includeMethods:             # Only capture these methods
    - GET
    - POST
  excludeMethods: []          # Exclude these methods

# Observability settings
observability:
  metrics: false              # Enable Prometheus metrics
  metricsPort: 0              # Metrics endpoint port (0 = disabled)
  traces: false               # Enable distributed tracing
  logs: false                 # Enable structured logs
  otlp:
    endpoint: ""              # OTLP collector endpoint
    insecure: false           # Skip TLS for OTLP

# Database storage (serve command)
storage:
  databaseURL: ""             # sqlite://path or postgres://...
  async:
    queueSize: 10000          # Async queue size
    batchSize: 100            # Batch size
    workers: 2                # Worker count

# Upstream proxy (serve command)
upstream: ""                  # http://proxy:8080
```

## Backend Configuration

### Host-Based Backend

Routes by hostname:

```yaml
backends:
  - host: api.example.com     # Hostname to match
    target: http://localhost:3000
```

### Wildcard Backend

```yaml
backends:
  - host: "*.api.example.com"
    target: http://localhost:3000
```

### Path-Based Backend

Routes by URL path (v0.3.0+):

```yaml
backends:
  - pathPrefix: /api          # Path prefix to match
    target: https://api.example.com
    corsOrigin: "*"           # Add CORS headers
```

### Backend with mTLS

Present a client certificate to the backend:

```yaml
backends:
  - host: api.example.com
    target: https://internal:8443
    tls:
      certFile: /path/to/cert.pem
      keyFile: /path/to/key.pem   # Optional, defaults to certFile
      caFile: /path/to/ca.pem
      insecureSkipVerify: false
```

## Environment Variable Substitution

The config file does not support environment variable substitution. Use command-line flags
for sensitive values:

```bash
omniproxy serve --config config.yaml --db "$DATABASE_URL"
```
