# Backend mTLS — Product Requirements Document

- **Feature:** Present a client certificate to HTTPS backends that require mutual TLS.
- **Status:** Delivered.
- **Related:** Frontend client authentication (`--client-ca` / `--client-auth`), the mirror capability that verifies certificates presented *by* callers.

## Summary

The reverse proxy can present a client certificate when connecting to a backend that enforces
mutual TLS, and can verify the backend's server certificate against a private CA. This lets
OmniProxy sit in front of services deployed in mTLS-enforced environments while exposing plain
HTTP/HTTPS to browsers and API clients.

## Problem

Many enterprise and internal services require mutual TLS on every connection — service meshes
(Istio, Linkerd), zero-trust networks, and internal APIs fronted by a private CA. Two
situations follow:

1. **Development.** A developer needs browser or tool access to such a service without
   importing a client certificate into every browser, curl invocation, and SDK.
2. **Edge termination.** An operator wants a single place that holds the client identity and
   speaks mTLS to the backend, while callers reach the proxy over ordinary TLS.

Before this feature, an `https://` backend was reached through `http.DefaultTransport`: system
trust roots only, and no way to present a client certificate. An mTLS backend was simply
unreachable.

```
Caller (HTTP/HTTPS) → omniproxy reverse → Backend (HTTPS + mTLS required)
```

## Goals

- Present a configured client certificate to HTTPS backends.
- Verify the backend server certificate against a configured private CA.
- Allow verification to be skipped for self-signed development backends, explicitly and
  visibly.
- Configure this per backend (config file) and globally (CLI flags).

## Non-Goals

- Per-identity authorization of callers (a frontend concern, tracked separately).
- Certificate revocation checking (CRL/OCSP) for backend server certificates.
- Automatic issuance or rotation of the client certificate presented to backends.
- Dynamic reconfiguration without a restart.

## Users and Use Cases

| User | Use case |
|------|----------|
| Developer | Browser access on `http://localhost:8080` to a self-signed mTLS service on `:9443`, using `--backend-insecure`. |
| Platform operator | Terminate caller TLS at the edge and speak mTLS to an internal service verified against the org's internal CA. |

## Requirements

### Functional

- **FR1** — Present a client certificate (PEM cert + key, or a combined file) to an HTTPS backend.
- **FR2** — Verify the backend server certificate against a configured CA bundle; fall back to
  the system trust store when none is configured.
- **FR3** — Optionally skip backend server certificate verification, off by default.
- **FR4** — Support global configuration via CLI flags and per-backend configuration via the
  config file.
- **FR5** — Reject at startup any TLS configuration applied to a non-`https://` target, since
  it can never take effect.

### Non-Functional

- **NFR1** — Preserve connection pooling and timeout behavior of the default transport.
- **NFR2** — The verification-skip path must be explicit in configuration and surfaced in
  startup output.
- **NFR3** — Configuration errors (missing files, malformed PEM) must fail loudly at startup,
  not at first request.

## Success Criteria

- A backend requiring client certificates is reachable only when a valid client certificate is
  configured, and refuses the proxy otherwise.
- A backend whose server certificate is signed by a configured private CA verifies; a
  mismatched CA fails.
- `--backend-insecure` reaches a backend with an otherwise-untrusted server certificate.
- All of the above are covered by end-to-end tests.

## Security Considerations

- `--backend-insecure` disables server authentication and must never be used in production; it
  is surfaced as a warning at startup.
- The private key for the presented certificate is read from disk at startup; file permissions
  are the operator's responsibility.
- No revocation checking is performed on backend server certificates. See [TRD](./TRD.md) and
  [ROADMAP](./ROADMAP.md).
