# Installation

## From Source

Requires Go 1.21 or later.

```bash
go install github.com/grokify/omniproxy/cmd/omniproxy@latest
```

## Docker

```bash
# Build
docker build -t omniproxy .

# Run
docker run -p 8080:8080 -p 9090:9090 omniproxy serve --host 0.0.0.0

# Or use docker-compose
docker-compose up
```

## Verify Installation

```bash
omniproxy --version
omniproxy --help
```
