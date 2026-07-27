# Traffic Capture

OmniProxy captures HTTP/HTTPS traffic in multiple formats for analysis.

## Output Formats

### NDJSON (default)

Newline-delimited JSON, one record per line:

```bash
omniproxy serve --output traffic.ndjson --format ndjson
```

Example output:

```json
{"request":{"method":"GET","url":"https://api.example.com/users","host":"api.example.com","path":"/users","scheme":"https"},"response":{"status":200},"startTime":"2024-12-30T10:00:00Z","durationMs":45.5}
```

### HAR

HTTP Archive format, compatible with browser DevTools:

```bash
omniproxy serve --output traffic.har --format har
```

Use Ctrl+C to gracefully shutdown and write the HAR file.

### IR

APISpecRift Intermediate Representation format:

```bash
omniproxy serve --output traffic.ir --format ir
```

For generating OpenAPI specs with [APISpecRift](https://github.com/grokify/apispecrift).

## Database Storage

### SQLite (Team Mode)

```bash
omniproxy serve --db sqlite://traffic.db
```

### PostgreSQL (Production Mode)

```bash
omniproxy serve --db postgres://user:pass@localhost/omniproxy
```

### Database URLs

```bash
# SQLite
sqlite://traffic.db              # Relative path
sqlite:///var/lib/omniproxy/data.db  # Absolute path
sqlite::memory:                  # In-memory (testing)
sqlite://data.db?cache=shared    # With options

# PostgreSQL
postgres://localhost/omniproxy
postgres://user:pass@localhost:5432/omniproxy
postgres://user:pass@localhost/omniproxy?sslmode=disable
postgresql://...                 # Alternative scheme
```

## Filtering

### Skip Binary Content

Binary content (images, videos, etc.) is skipped by default:

```bash
omniproxy serve --skip-binary        # Default
omniproxy serve --skip-binary=false  # Capture everything
```

### Filter Sensitive Headers

Sensitive headers are filtered by default (Authorization, Cookie, etc.):

```bash
# Add additional headers to filter
omniproxy serve --filter-header "X-Api-Key" --filter-header "X-Secret"
```

### Request Filtering

```bash
# Only capture API traffic
omniproxy serve --include-host "api.example.com"

# Exclude static assets
omniproxy serve --exclude-path "*.js" --exclude-path "*.css"

# Capture only specific methods
omniproxy serve --include-method GET --include-method POST
```

## Async Storage

Configure async batch processing for high-volume traffic:

```bash
omniproxy serve \
  --db postgres://user:pass@localhost/omniproxy \
  --async-queue 50000 \
  --async-batch 500 \
  --async-workers 4
```

| Flag | Description | Default |
|------|-------------|---------|
| `--async-queue` | Queue size | 10000 |
| `--async-batch` | Batch size | 100 |
| `--async-workers` | Worker count | 2 |

## Integration with APISpecRift

Generate OpenAPI specifications from captured traffic:

```bash
# Capture traffic in IR format
omniproxy serve --output traffic.ndjson --format ir

# Generate OpenAPI spec
apispecrift generate --input traffic.ndjson --output openapi.yaml
```
