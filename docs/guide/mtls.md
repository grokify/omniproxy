# Mutual TLS (mTLS)

OmniProxy supports mutual TLS in both directions:

- **Frontend mTLS** - Verify client certificates from callers
- **Backend mTLS** - Present client certificates to backends

## Frontend mTLS

Verify client certificates presented to the reverse proxy:

```bash
omniproxy reverse \
  --backend "api.example.com=http://localhost:3000" \
  --client-ca /path/to/client-ca.pem \
  --client-auth require-and-verify
```

### Client Auth Modes

| Mode | Behavior |
|------|----------|
| `none` | No client certificate is requested (default) |
| `request` | Requests a certificate but neither requires nor verifies it |
| `require-any` | Requires a certificate but verifies it against nothing |
| `verify-if-given` | Verifies a certificate against the CAs, but admits clients offering none |
| `require-and-verify` | Requires a certificate and verifies it against the CAs |

### Identity Headers

Once verified, client identity is forwarded to backends:

| Header | Value |
|--------|-------|
| `X-Client-Cert-CN` | Subject common name |
| `X-Client-Cert-Subject` | Full subject distinguished name |
| `X-Client-Cert-Issuer` | Issuing CA distinguished name |
| `X-Client-Cert-Serial` | Certificate serial number |

These headers are stripped from inbound requests before being set.

## Backend mTLS

Present a client certificate to backends that require mutual TLS:

```bash
omniproxy reverse \
  --backend "api.example.com=https://internal-service:8443" \
  --backend-cert /path/to/client.pem \
  --backend-key /path/to/client-key.pem \
  --backend-ca /path/to/backend-ca.pem
```

### Per-Backend Certificates

Different certificates for different backends (config file only):

```yaml
reverse:
  backends:
    - host: api.example.com
      target: https://internal-a:8443
      tls:
        certFile: /path/to/client-a.pem
        keyFile: /path/to/client-a-key.pem
        caFile: /path/to/ca-a.pem
    - host: other.example.com
      target: https://internal-b:8443
      tls:
        certFile: /path/to/client-b.pem
        keyFile: /path/to/client-b-key.pem
        caFile: /path/to/ca-b.pem
```

### Development Mode

Skip backend certificate verification (insecure, development only):

```bash
omniproxy reverse \
  --backend "localhost:8443=https://localhost:9443" \
  --backend-cert /path/to/client.pem \
  --backend-insecure
```

## Security Notes

- **`--redirect-http` must stay enabled** when using client authentication
- Verification is authentication, not authorization - any certificate signed by the configured CAs is accepted
- No revocation checking (CRL/OCSP) - keep client certificate lifetimes short

## Testing

Test a configured endpoint with cURL:

```bash
curl --cert client.pem --key client-key.pem https://api.example.com/
```
