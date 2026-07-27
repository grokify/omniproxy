# Local Development

OmniProxy v0.3.0 adds features specifically for frontend development: path-based routing, CORS
support, static file serving, and HTTP-only mode.

## Complete Example

```bash
omniproxy reverse \
  --http-port 3000 \
  --backend "/api=https://api.example.com" \
  --static ./dist \
  --cors-origin "*"
```

This setup:

1. Serves `./dist` on `http://localhost:3000/`
2. Proxies `/api/*` requests to `https://api.example.com/*`
3. Adds CORS headers to proxied responses
4. Runs without TLS (no certificates)

## Path-Based Routing

Route requests by URL path instead of hostname:

```bash
omniproxy reverse \
  --http-port 3000 \
  --backend "/api=https://api.example.com" \
  --backend "/auth=https://auth.example.com"
```

Path-based backends:

- Take priority over host-based backends
- Strip the path prefix before forwarding (`/api/users` becomes `/users`)
- Set the outbound `Host` header to the target's hostname
- Support longest-prefix matching

## Static File Fallback

Serve static files when no backend matches:

```bash
omniproxy reverse \
  --backend "/api=https://api.example.com" \
  --static ./dist
```

This is ideal for single-page applications (SPAs) where the frontend is served from a
directory and API requests are proxied.

## CORS Support

Add CORS headers to path-based backend responses:

```bash
omniproxy reverse \
  --backend "/api=https://api.example.com" \
  --cors-origin "*"
```

The `--cors-origin` flag:

- Adds `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, and `Access-Control-Max-Age` headers
- Handles OPTIONS preflight requests automatically
- Only applies to path-based backends

## HTTP-Only Mode

Omitting `--acme-email` skips TLS setup entirely:

```bash
omniproxy reverse \
  --http-port 3000 \
  --backend "/api=https://api.example.com"
```

No certificates are required for localhost development.

## Configuration File

These options are also available in the config file:

```yaml
reverse:
  httpPort: 3000
  staticDir: ./dist
  backends:
    - pathPrefix: /api
      target: https://api.example.com
      corsOrigin: "*"
    - pathPrefix: /auth
      target: https://auth.example.com
      corsOrigin: "*"
```

Run with:

```bash
omniproxy reverse --config config.yaml
```
