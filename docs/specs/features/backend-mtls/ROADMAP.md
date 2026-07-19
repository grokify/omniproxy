# Backend mTLS — Roadmap

- **Feature:** Present a client certificate to HTTPS backends that require mutual TLS.

## Delivered

- [x] `BackendTLS` transport with client certificate, custom CA, and insecure-skip-verify
- [x] Startup validation rejecting TLS options on non-`https://` targets
- [x] CLI flags: `--backend-cert`, `--backend-key`, `--backend-ca`, `--backend-insecure`
- [x] Per-backend `tls` block in the config file schema
- [x] End-to-end tests against a client-cert-requiring backend
- [x] README and spec documentation

## Follow-ups

- [ ] **Consume `ReverseConfig` in the `reverse` command.** The command reads flags only, so
      the per-backend `tls` block (and all other reverse-proxy config fields) is inert until
      config-file loading is wired up. This is a pre-existing gap the feature inherits rather
      than introduces.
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
