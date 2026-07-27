# Metrics Reference

When running with `--metrics-port`, OmniProxy exposes Prometheus metrics and health endpoints.

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `/metrics` | Prometheus metrics |
| `/healthz` | Liveness probe (always returns 200 when running) |
| `/readyz` | Readiness probe (returns 200 when ready to accept traffic) |

## Enable Metrics

```bash
# Forward proxy
omniproxy serve --metrics-port 9090

# Reverse proxy
omniproxy reverse --metrics-port 9090
```

## Prometheus Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `omniproxy_requests_total` | Counter | Total HTTP requests processed |
| `omniproxy_request_duration_seconds` | Histogram | Request duration in seconds |
| `omniproxy_active_requests` | Gauge | Currently active requests |
| `omniproxy_certs_generated_total` | Counter | TLS certificates generated |
| `omniproxy_cert_cache_hits_total` | Counter | Certificate cache hits |
| `omniproxy_cert_cache_misses_total` | Counter | Certificate cache misses |
| `omniproxy_traffic_stored_total` | Counter | Traffic records stored |
| `omniproxy_traffic_store_errors_total` | Counter | Traffic store errors |
| `omniproxy_traffic_queue_depth` | Gauge | Async queue depth |

## Prometheus Configuration

```yaml
scrape_configs:
  - job_name: 'omniproxy'
    static_configs:
      - targets: ['localhost:9090']
```

## Health Checks

### Kubernetes

```yaml
livenessProbe:
  httpGet:
    path: /healthz
    port: 9090
  initialDelaySeconds: 5
  periodSeconds: 10

readinessProbe:
  httpGet:
    path: /readyz
    port: 9090
  initialDelaySeconds: 5
  periodSeconds: 10
```

### Docker Compose

```yaml
healthcheck:
  test: ["CMD", "wget", "--spider", "http://localhost:9090/healthz"]
  interval: 30s
  timeout: 5s
  retries: 3
```

## OpenTelemetry

OmniProxy also supports OTLP push for metrics, traces, and logs:

```bash
omniproxy serve \
  --metrics --traces --logs \
  --otlp-endpoint localhost:4317
```

### Config File

```yaml
observability:
  metrics: true
  metricsPort: 9090
  traces: true
  logs: true
  otlp:
    endpoint: localhost:4317
    insecure: false
```
