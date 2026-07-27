# Docker Deployment

## Build Image

```bash
docker build -t omniproxy .
```

The included multi-stage Dockerfile creates a minimal image.

## Run Container

### Forward Proxy with File Output

```bash
docker run -p 8080:8080 -v $(pwd)/data:/data omniproxy serve \
  --host 0.0.0.0 \
  --output /data/traffic.ndjson
```

### Forward Proxy with SQLite

```bash
docker run -p 8080:8080 -p 9090:9090 -v $(pwd)/data:/data omniproxy serve \
  --host 0.0.0.0 \
  --db sqlite:///data/traffic.db \
  --metrics-port 9090
```

### Reverse Proxy

```bash
docker run -p 80:80 -p 443:443 omniproxy reverse \
  --backend "api.example.com=http://host.docker.internal:3000" \
  --acme-email admin@example.com
```

## Docker Compose

### Forward Proxy

```yaml
version: '3.8'
services:
  omniproxy:
    build: .
    ports:
      - "8080:8080"
      - "9090:9090"
    volumes:
      - ./data:/data
    command:
      - serve
      - --host=0.0.0.0
      - --db=sqlite:///data/traffic.db
      - --metrics-port=9090
    healthcheck:
      test: ["CMD", "wget", "--spider", "http://localhost:9090/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
```

### Reverse Proxy with PostgreSQL

```yaml
version: '3.8'
services:
  omniproxy:
    build: .
    ports:
      - "80:80"
      - "443:443"
      - "9090:9090"
    volumes:
      - ./acme:/root/.omniproxy/acme
    command:
      - reverse
      - --backend=api.example.com=http://backend:3000
      - --acme-email=admin@example.com
      - --metrics-port=9090
    depends_on:
      - backend

  backend:
    image: your-backend-image
    ports:
      - "3000:3000"
```

### Local Development

```yaml
version: '3.8'
services:
  omniproxy:
    build: .
    ports:
      - "3000:3000"
    volumes:
      - ./dist:/app/dist:ro
    command:
      - reverse
      - --http-port=3000
      - --backend=/api=https://api.example.com
      - --static=/app/dist
      - --cors-origin=*
```

## Volume Mounts

| Path | Description |
|------|-------------|
| `/data` | Traffic database/output files |
| `/root/.omniproxy/ca` | CA certificate and key |
| `/root/.omniproxy/acme` | ACME certificate cache |

## Environment Variables

OmniProxy uses command-line flags rather than environment variables. Use shell expansion:

```bash
docker run omniproxy serve --db "$DATABASE_URL"
```
