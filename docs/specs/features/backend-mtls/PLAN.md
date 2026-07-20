# Backend mTLS — Implementation Plan

- **Feature:** Present a client certificate to HTTPS backends that require mutual TLS.
- **Status:** Delivered.

This plan records the implementation as executed. Each step maps to a topical commit and left
the tree building and passing tests.

## Steps

### 1. Transport and validation — `pkg/reverseproxy/backendtls.go`

- Add `BackendTLS` with `CertFile`, `KeyFile`, `CAFile`, `InsecureSkipVerify`.
- `configured()` — nil-safe check for any option set.
- `transport()` — clone `http.DefaultTransport`, load key pair (key defaults to cert file),
  build `RootCAs` from `CAFile`, honor `InsecureSkipVerify`.
- `validateForTarget()` — reject configured TLS on a non-`https://` target.
- Wire into `New()`: validate, then attach `proxy.Transport` when configured.

Commit: `feat(reverseproxy): present client certificates to mTLS backends`.

### 2. Config file support — `pkg/config/config.go`

- Add `BackendTLSConfig` and `BackendConfig.TLS *BackendTLSConfig` with `yaml` tags.

Commit: `feat(config): add backend TLS fields to reverse proxy config`.

### 3. CLI flags — `cmd/omniproxy/reverse.go`

- Add `--backend-cert`, `--backend-key`, `--backend-ca`, `--backend-insecure`.
- Populate `Backend.TLS` for every backend; print a startup warning when verification is
  disabled.

Commit: `feat(cmd): add backend mTLS flags to the reverse command`.

### 4. Tests — `pkg/reverseproxy/backendtls_test.go`

- Unit tests for `configured()`, `validateForTarget()`, `transport()` error paths.
- End-to-end tests against a `RequireAndVerifyClientCert` backend.
- Startup-rejection test for TLS on an `http://` target.

Commit: `test(reverseproxy): add backend mTLS tests`.

### 5. Config-file loading — `cmd/omniproxy/configmerge.go`

- Add `--config` to `reverse` and `serve`; merge `config.Config` into command options with
  flags overriding the file.
- Extract `registerReverseFlags`/`registerServeFlags` so the merge is testable against the
  real flag set.
- Backends come from the config file (with per-backend TLS) unless `--backend` is set.

Commits: `feat(cmd): load config files in the reverse and serve commands`,
`test(cmd): cover config-file precedence and per-backend TLS`.

### 6. Documentation

- README backend mTLS section (flags, examples, config, security note).
- This spec set under `docs/specs/features/backend-mtls/`.

Commit: `docs: document backend mutual TLS support` and the spec docs commit.

## Verification

- `go build ./... && go vet ./...` — clean.
- `go test ./...` — all packages pass; `pkg/reverseproxy` coverage 81.2%.
- `golangci-lint run` — no new findings beyond the pre-existing baseline; the single
  `InsecureSkipVerify` site carries a scoped `//nolint:gosec`.
- CLI manually exercised: TLS options on an `http://` target are rejected with a clear error.

## Follow-ups

See [ROADMAP](./ROADMAP.md). The most material is that `ReverseConfig` (and therefore the new
`tls` block) is not yet read by the `reverse` command.
