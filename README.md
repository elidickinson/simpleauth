# Simple Auth

> **Fork Improvements**
>
> This fork enhances the original with:
>
> * **Config File** - Structured TOML configuration, no shell escaping hell
> * **Container-First** - Native Dokploy support with comprehensive deployment docs
> * **Hardened Security** - HttpOnly, Secure, and SameSite cookies; cache controls; anti-indexing headers
> * **Better UX** - Mobile-responsive login with descriptive error messages and clear status codes
> * **Health Endpoint** - `/health` endpoint reports minimal service status for monitoring

This is a stateless forward-auth provider. Tested with Caddy, works with Traefik.

# Theory of Operation

Issues cryptographically signed authentication tokens stored in HTTP-only cookies. Validates via HMAC and expiration. Supports HTTP Basic auth and a built-in login form.

# Building the Image

```sh
git clone https://git.woozle.org/neale/simpleauth.git
cd simpleauth
docker build -t simpleauth .
```

# Configuration

Simpleauth uses a TOML configuration file (default: `/etc/simpleauth/config.toml`). You can override the path with `--config`.

```sh
simpleauth --config /path/to/config.toml
```

## Example Config

See `config.example.toml`. Minimal example:

```toml
[server]
listen = ":8080"
lifespan = "168h"
html_path = "web"
# Required: your reverse proxy's direct peer address or CIDR. Use your container
# network's pinned subnet when the proxy runs in its own container (see below).
trusted_proxies = ["172.28.0.0/16"]

[security]
secret_file = "/run/secrets/simpleauth.key"

[users]
file = "/run/secrets/passwd"

[ip_allowlist]
# users = ["admin"]   # uncomment to enable IP allowlisting
# ttl = "24h"
```

## Secrets

Two ways to provide the signing secret:

1. **File** (recommended): `security.secret_file = "/run/secrets/simpleauth.key"`
   - Mount a Docker secret or Kubernetes secret as a file
   - Must be at least 64 raw bytes

2. **Environment variable**: `security.secret_env = "SIMPLEAUTH_SECRET"`
   - Value must be base64-encoded, decodes to ≥64 bytes

## Users

Two ways to define users:

1. **File** (username:hash lines, recommended): `users.file = "/run/secrets/passwd"`
   ```
   admin:$2a$12$...
   user2:$2a$12$...
   ```
   Hashes are bcrypt. Generate with `go run ./cmd/crypt username` (you'll be prompted for the password; nothing echoes), or use `htpasswd -B` — `$2y$`/`$2b$` hashes (htpasswd, passlib) work as-is. Anything that isn't a valid bcrypt hash (e.g. old `$5$` sha256-crypt) is rejected at startup with a line number.

2. **Inline** (for testing): `users.inline` array in TOML
   ```toml
   [[users.inline]]
   name = "admin"
   hash = "$2a$12$..."
   ```
   You can also use `plain = "password"` (hashed at startup) but don't commit this.

## IP Allowlist

If enabled, successful logins from users in `ip_allowlist.users` cause their IP to be allowlisted for `ip_allowlist.ttl` (default 24h). Subsequent requests from that IP bypass authentication.

Configure the proxy to set `server.client_ip_header` (default `X-Simpleauth-Client-IP`) to exactly one client IP. Simpleauth ignores client IP headers from untrusted peers, invalid IPs, and comma-separated multi-value headers.

Getting `server.trusted_proxies` right matters most here: it is required and must not be empty, because otherwise every request appears to come from the proxy itself — which would allowlist the proxy and authenticate all traffic as the allowlisted user. Entries may be bare addresses or CIDR ranges. Container addresses are assigned dynamically and change when containers are recreated, so when the proxy runs in its own container, pin the network subnet and trust that range rather than a single address:

```yaml
networks:
  edge:
    ipam:
      config:
        - subnet: 172.28.0.0/16
```

Note that trusting a range means any container on that network can assert a client IP.

```toml
[server]
trusted_proxies = ["172.28.0.0/16"]  # ["127.0.0.1/32"] if the proxy isn't containerized
client_ip_header = "X-Simpleauth-Client-IP"

[ip_allowlist]
users = ["admin", "ops"]
ttl = "24h"
```

## All Server Options

| Config Path | Default | Description |
|-------------|---------|-------------|
| `server.listen` | `:8080` | Bind address |
| `server.lifespan` | `2400h` | Cookie validity (e.g. `24h`, `168h`/`7d`, `720h`/`30d`) |
| `server.cookie_name` | `__Http-simpleauth-token` | Cookie name |
| `server.html_path` | `web` | Directory containing `login.html` |
| `server.verbose` | `false` | Enable debug logging |
| `server.client_ip_header` | `X-Simpleauth-Client-IP` | Header to read client IP from when direct peer is trusted |
| `server.trusted_proxies` | (required) | Direct proxy IPs/CIDRs allowed to provide `server.client_ip_header`; must not be empty |

Serve simpleauth over HTTPS. The default cookie name's `__Http-` prefix requires the `Secure` flag set from a secure page, so browsers that support the prefix silently discard the session cookie over plain HTTP (except `localhost`), causing a login loop with no server-side error. Terminating TLS at a proxy satisfies this.

# Docker Deployment

```sh
# Generate a secret (keep it safe!)
# For file-based secret (security.secret_file): raw 64 bytes
openssl rand 64 > simpleauth.key

# For env-based secret (security.secret_env): base64-encoded
openssl rand -base64 64  # copy this output to SIMPLEAUTH_SECRET env var

go run ./cmd/crypt admin > passwd   # prompts for the password with echo off

# Run with file-based config (simplest for Docker Compose)
docker run -d \
  -p 8080:8080 \
  -v $(pwd)/config.toml:/etc/simpleauth/config.toml:ro \
  -v $(pwd)/simpleauth.key:/run/secrets/simpleauth.key:ro \
  -v $(pwd)/passwd:/run/secrets/passwd:ro \
  simpleauth
```

Or use an environment variable for the secret only (12-factor secret management):

```toml
# config.toml
[security]
secret_env = "SIMPLEAUTH_SECRET"

[users]
file = "/run/secrets/passwd"
```

```sh
docker run -d \
  -p 8080:8080 \
  -e SIMPLEAUTH_SECRET="$(cat simpleauth.key | base64)" \
  -v $(pwd)/config.toml:/etc/simpleauth/config.toml:ro \
  -v $(pwd)/passwd:/run/secrets/passwd:ro \
  simpleauth
```

**Migrating from environment variables?** Use `./scripts/migrate-env-to-config.sh` to generate a `config.toml` from your existing `SIMPLEAUTH_*` env vars (see [Dokploy Deployment](#dokploy-deployment) for a complete walkthrough).

# Dokploy Deployment

1. Create your config.toml (see example)
2. Upload it as a **Dokploy file** or mount from a volume
3. Set environment variables only for secrets if desired:
   - `SIMPLEAUTH_SECRET` (base64) — maps to `security.secret_env` in config
4. Point the app to your config file via command: `--config /path/to/config.toml`

# Health Endpoint

`GET /health` returns JSON (unauthenticated):

```json
{
  "status": "healthy"
}
```

# Caddy Integration

Use Caddy 2.11.2 or newer. Older Caddy versions have a `forward_auth copy_headers` issue where client-supplied identity headers may not be stripped before copied auth headers are applied.

```caddyfile
private.example.com {
  route {
    header {
      request -X-Simpleauth-*
    }

    forward_auth localhost:8080 {
      uri /
      header_up Host {hostport}
      header_up X-Simpleauth-Client-IP {client_ip}
      copy_headers X-Simpleauth-Username
    }

    respond "Hello, {http.request.header.X-Simpleauth-Username}!"
  }
}
```

Domain-scoped cookies (share across subdomains):

```caddyfile
route {
  header {
    request -X-Simpleauth-*
  }

  forward_auth localhost:8080 {
    uri /
    header_up Host {hostport}
    header_up X-Simpleauth-Client-IP {client_ip}
    copy_headers X-Simpleauth-Username
    header_up X-Simpleauth-Domain example.com
  }
}
```

**Note:** `forward_auth` uses Caddy's `reverse_proxy` transport, so set `header_up Host {hostport}` to preserve the original request host and port for Simpleauth. `X-Simpleauth-Domain` and `X-Simpleauth-Client-IP` are trusted from your reverse proxy only. Ensure Simpleauth is not directly exposed to the internet. If Caddy itself is behind another proxy or CDN, configure Caddy's global `trusted_proxies` and `trusted_proxies_strict` so `{client_ip}` cannot be spoofed.

Filter cookie from backend requests:

```caddyfile
reverse_proxy backend:8080 {
  header_up request_header Cookie ([^|;]?)__Http-simpleauth-token=[^;]*(;|$) "$1"
}
```

# Security Headers

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-Robots-Tag: noindex`
- `Cache-Control: no-store, no-cache, must-revalidate`

# Authentication Flow

| Code | State | Action |
|------|-------|--------|
| 200 | Valid | Forward to backend |
| 418 | Login success | Set cookie, browser reloads |
| 401 | Failure | Show login form |
| 429 | Too many failed Basic Auth attempts | Show login form |

We use 418 (I'm a teapot) on login success so the Set-Cookie header reaches the browser without the forward-auth proxy swallowing it.

# Project Home

https://git.woozle.org/neale/simpleauth

# Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history and migration notes.
