# Quick Start

## 1. Generate and Install CA Certificate

```bash
# Generate CA (first time only)
omniproxy ca generate

# Install CA into system trust store (may require sudo)
sudo omniproxy ca install
```

## 2. Start the Proxy

```bash
# Laptop mode - file output
omniproxy serve --output traffic.ndjson

# Team mode - SQLite database
omniproxy serve --db sqlite://traffic.db --metrics-port 9090

# Production mode - PostgreSQL
omniproxy serve --db postgres://user:pass@localhost/omniproxy --metrics-port 9090
```

## 3. Configure System to Use Proxy

```bash
# Automatically configure system proxy
omniproxy system set --port 8080

# Check current proxy status
omniproxy system status

# Disable system proxy
omniproxy system unset
```

## Next Steps

- [Forward Proxy Guide](../guide/forward-proxy.md) - HTTP/HTTPS interception
- [Reverse Proxy Guide](../guide/reverse-proxy.md) - Server-side proxy with ACME
- [Local Development](../guide/local-dev.md) - Frontend development setup
