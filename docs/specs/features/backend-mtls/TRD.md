# Backend mTLS — Technical Requirements Document

- **Feature:** Present a client certificate to HTTPS backends that require mutual TLS.
- **Status:** Delivered.
- **Package:** `pkg/reverseproxy`, `pkg/config`, `cmd/omniproxy`.

## Architecture

The reverse proxy builds one `httputil.ReverseProxy` per backend. Backend mTLS attaches a
dedicated `http.Transport` to that proxy when TLS options are configured; otherwise the
backend continues to use the default transport.

```
Backend.TLS (*BackendTLS) ──> transport() ──> http.Transport{ TLSClientConfig }
                                                     │
                             httputil.ReverseProxy.Transport
```

This is the mirror of frontend client authentication. Frontend auth verifies certificates
presented by callers via the listener's `tls.Config` (`ClientAuth` / `ClientCAs`); backend
mTLS presents a certificate to upstreams via each proxy's transport `TLSClientConfig`.

## Data Model

`pkg/reverseproxy/backendtls.go`:

```go
type BackendTLS struct {
    CertFile           string // PEM client certificate to present to the backend
    KeyFile            string // PEM key for CertFile; if empty, read from CertFile
    CAFile             string // PEM CA bundle to verify the backend server certificate
    InsecureSkipVerify bool   // skip backend server verification (dev only)
}
```

Added to `reverseproxy.Backend` as `TLS *BackendTLS`, and mirrored in `config.BackendConfig`
as `TLS *BackendTLSConfig` with the same fields and `yaml` tags (`certFile`, `keyFile`,
`caFile`, `insecureSkipVerify`).

## Behavior

### Transport construction — `(*BackendTLS).transport()`

1. Start from `http.DefaultTransport.(*http.Transport).Clone()` to preserve pooling, timeouts,
   and environment proxy support.
2. Build `tls.Config{ MinVersion: TLS 1.2, InsecureSkipVerify: b.InsecureSkipVerify }`.
3. If a certificate is configured, load it with `tls.LoadX509KeyPair`; a key file defaults to
   the certificate file when omitted (combined PEM). A key without a certificate is an error.
4. If a CA file is configured, append it to a fresh `x509.CertPool` used as `RootCAs`; a file
   containing no valid PEM is an error rather than an empty (silently failing) pool.
5. Assign the `tls.Config` to `transport.TLSClientConfig`.

### Validation — `(*BackendTLS).validateForTarget(target)`

TLS options set against a non-`https://` target are rejected at startup, since they could
never take effect — a silent no-op on a security control is worse than a hard failure. Scheme
comparison is case-insensitive.

### Wiring — `reverseproxy.New()`

For each backend: call `validateForTarget`, and when `configured()` is true, build the
transport and assign it to `proxy.Transport`. Errors are wrapped with the backend host for
attribution.

### `configured()`

Reports whether any field is set (including a nil receiver), so the common no-TLS path skips
transport construction entirely.

## Interfaces

### CLI (`cmd/omniproxy/reverse.go`)

| Flag | Field |
|------|-------|
| `--backend-cert` | `CertFile` |
| `--backend-key` | `KeyFile` |
| `--backend-ca` | `CAFile` |
| `--backend-insecure` | `InsecureSkipVerify` |

Flags are global: they populate `Backend.TLS` for every backend, mirroring `--strip-prefix`.
Per-backend configuration is available via the config file. When verification is disabled or a
certificate is presented, startup output reports it, with an explicit warning for
`--backend-insecure`.

### Config file (`pkg/config`)

```yaml
reverse:
  backends:
    - host: app.example.com
      target: https://internal-svc:8443
      tls:
        certFile: /etc/certs/client.pem
        keyFile: /etc/certs/client-key.pem
        caFile: /etc/certs/internal-ca.pem
        insecureSkipVerify: false
```

The `reverse` command reads this via `--config` (added alongside the same flag on `serve`).
The config file is the base and explicitly-set flags override it; backends come from the
config file unless `--backend` is given, since per-backend TLS can only be expressed there.
The merge logic lives in `cmd/omniproxy/configmerge.go`.

## Security

- `InsecureSkipVerify` carries a single `//nolint:gosec` exception at its opt-in site in
  `transport()`; it is off by default and surfaced at startup.
- No CRL/OCSP checking of backend server certificates; `crypto/tls` provides none by default.
- The presented private key is loaded from disk at startup; permissions are the operator's
  responsibility.

## Testing

`pkg/reverseproxy/backendtls_test.go`:

- Unit: `configured()`, `validateForTarget()`, and `transport()` error paths (key without
  cert, missing cert file, CA with no valid PEM).
- End-to-end against an `httptest` backend configured with `RequireAndVerifyClientCert`:
  - certless proxy is refused (502),
  - valid client certificate reaches the backend (200),
  - `InsecureSkipVerify` reaches a backend with an untrusted server certificate,
  - a mismatched CA fails server verification (502).
- Startup rejection of TLS options on an `http://` target.

## Alternatives Considered

- **Shared transport across backends.** Rejected: per-backend certificates and CAs require
  per-backend transports.
- **Lazy transport construction at first request.** Rejected: configuration errors should fail
  at startup (NFR3).
