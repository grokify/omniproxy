# Configuration

OmniProxy supports YAML configuration files for both `serve` and `reverse` commands.

## Using a Config File

```bash
omniproxy serve --config ~/.omniproxy/config.yaml
omniproxy reverse --config ~/.omniproxy/config.yaml
```

## Precedence

The config file is the base, and explicitly-set command-line flags override it. A flag left
at its default falls back to the config value.

## Generate a Config File

```bash
# Create default config file
omniproxy config init

# Show example configuration
omniproxy config show
```

## Example Configuration

```yaml
server:
  host: 127.0.0.1
  port: 8080
  verbose: false

mitm:
  enabled: true
  skipHosts:
    - "*.pinned-app.com"

reverse:
  httpPort: 80
  httpsPort: 443
  redirectHTTP: true
  acmeEmail: admin@example.com
  staticDir: ""
  clientCAPaths:
    - /etc/omniproxy/client-ca.pem
  clientAuth: require-and-verify
  backends:
    - host: app.example.com
      target: https://internal-svc:8443
      tls:
        certFile: /etc/certs/client.pem
        caFile: /etc/certs/internal-ca.pem
    - pathPrefix: /api
      target: https://api.example.com
      corsOrigin: "*"

capture:
  output: traffic.ndjson
  format: ndjson
  includeHeaders: true
  includeBody: true
  maxBodySize: 1048576
  skipBinary: true
  filterHeaders:
    - authorization
    - cookie
    - set-cookie

filter:
  includeHosts:
    - "api.example.com"
    - "*.example.org"
  excludePaths:
    - "*.js"
    - "*.css"
    - "*.png"

observability:
  metrics: false
  metricsPort: 0

storage:
  databaseURL: ""
  async:
    queueSize: 10000
    batchSize: 100
    workers: 2

upstream: ""
```

## Sections

| Section | Commands | Description |
|---------|----------|-------------|
| `server` | serve | Proxy server settings |
| `mitm` | serve | MITM interception settings |
| `reverse` | reverse | Reverse proxy settings |
| `capture` | both | Traffic capture settings |
| `filter` | both | Request filtering |
| `observability` | both | Metrics and tracing |
| `storage` | serve | Database storage |
| `upstream` | serve | Upstream proxy URL |
