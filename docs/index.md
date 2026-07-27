# OmniProxy

Universal HTTP/HTTPS proxy with MITM support for traffic capture and analysis.

## Features

- **Forward Proxy** - HTTP proxy for routing traffic
- **MITM Proxy** - HTTPS interception with automatic certificate generation
- **Reverse Proxy** - Server-side proxy with Let's Encrypt/ACME support
- **Mutual TLS (mTLS)** - Client certificate authentication, plus presenting client certificates to mTLS backends
- **Traffic Capture** - Export to NDJSON, HAR, or IR formats
- **Database Storage** - SQLite (team mode) or PostgreSQL (production mode)
- **Request Filtering** - Include/exclude by host, path, or method
- **Binary Detection** - Automatically skip binary content (images, videos, etc.)
- **Proxy Chaining** - Forward through upstream proxy
- **Observability** - Prometheus metrics, distributed tracing, and structured logs via OpenTelemetry
- **System Proxy Configuration** - Automatic setup for macOS, Windows, and Linux
- **Config File Support** - YAML configuration files
- **Pure Go CA** - No OpenSSL dependency, uses Go's crypto libraries
- **Docker Support** - Multi-stage Dockerfile with health checks

## Deployment Modes

OmniProxy supports three deployment modes with the same binary:

| Mode | Storage | Use Case | Command |
|------|---------|----------|---------|
| **Laptop** | File (NDJSON) | Individual developer | `omniproxy serve --output traffic.ndjson` |
| **Team** | SQLite | Small team, shared server | `omniproxy serve --db sqlite://traffic.db` |
| **Production** | PostgreSQL | Enterprise, multi-tenant | `omniproxy serve --db postgres://...` |

## Quick Start

```bash
# Install
go install github.com/grokify/omniproxy/cmd/omniproxy@latest

# Generate and install CA certificate
omniproxy ca generate
sudo omniproxy ca install

# Start the proxy
omniproxy serve --output traffic.ndjson
```

See the [Getting Started](getting-started/installation.md) guide for detailed instructions.

## Platform Support

| Platform | Proxy Config | CA Install |
|----------|--------------|------------|
| macOS    | networksetup | Keychain   |
| Windows  | Registry     | certutil   |
| Linux    | GNOME/KDE/env | ca-certificates |

## License

MIT License - see [LICENSE](https://github.com/grokify/omniproxy/blob/main/LICENSE) for details.
