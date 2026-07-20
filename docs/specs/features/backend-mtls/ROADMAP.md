# Backend mTLS — Roadmap

- **Feature:** Present a client certificate to HTTPS backends that require mutual TLS.

## Delivered

- [x] `BackendTLS` transport with client certificate, custom CA, and insecure-skip-verify
- [x] Startup validation rejecting TLS options on non-`https://` targets
- [x] CLI flags: `--backend-cert`, `--backend-key`, `--backend-ca`, `--backend-insecure`
- [x] Per-backend `tls` block in the config file schema
- [x] Config-file loading in `reverse` and `serve` (`--config`), so the per-backend `tls`
      block takes effect; verified end-to-end presenting a distinct certificate per backend
- [x] End-to-end tests against a client-cert-requiring backend
- [x] README and spec documentation

## Follow-ups
- [ ] **Backend certificate revocation (CRL/OCSP).** Not performed today; revoked-but-unexpired
      backend server certificates are accepted. Keep backend certificate lifetimes short.
- [ ] **Client certificate rotation.** The presented certificate is loaded once at startup; a
      rotated certificate requires a restart. Consider reloading on change or on a signal.
- [ ] **Per-backend override of global flags.** CLI flags currently apply uniformly to every
      backend; the config file already allows per-backend values, but there is no CLI syntax to
      set one backend's certificate differently from another's.

## Related

- Frontend client authentication (`--client-ca` / `--client-auth`) — the mirror capability,
  documented in the project README under "Mutual TLS (mTLS)".
