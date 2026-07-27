# Reverse Proxy

The reverse proxy sits in front of backend servers and handles TLS termination with automatic
certificate management via Let's Encrypt/ACME.

## Basic Usage

```bash
sudo omniproxy reverse \
  --backend "api.example.com=http://localhost:3000" \
  --acme-email admin@example.com
```

!!! note
    Running on ports 80 and 443 typically requires root/sudo.

## Multiple Backends

Route different hostnames to different backends:

```bash
sudo omniproxy reverse \
  --backend "api.example.com=http://localhost:3000" \
  --backend "web.example.com=http://localhost:8080" \
  --acme-email admin@example.com
```

## Wildcard Backends

Match hostnames with wildcards:

```bash
sudo omniproxy reverse \
  --backend "*.api.example.com=http://localhost:3000" \
  --acme-email admin@example.com
```

When patterns overlap (e.g., `*.example.com` and `*.api.example.com`), the most specific
pattern wins.

## ACME Staging

Use Let's Encrypt's staging environment for testing (avoids rate limits):

```bash
sudo omniproxy reverse \
  --backend "api.example.com=http://localhost:3000" \
  --acme-staging
```

## Traffic Capture

Capture proxied requests:

```bash
sudo omniproxy reverse \
  --backend "api.example.com=http://localhost:3000" \
  --output traffic.ndjson
```

## All Reverse Flags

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
      --client-auth string Client certificate mode

Backend mTLS Flags:
      --backend-cert string PEM client certificate for mTLS backends
      --backend-key string  PEM private key for --backend-cert
      --backend-ca string   PEM CA bundle to verify backend certificates
      --backend-insecure    Skip backend certificate verification (dev only)

Output Flags:
  -o, --output string      Output file for captured traffic
  -f, --format string      Output format: ndjson, json, har, ir (default "ndjson")
```
