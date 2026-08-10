# Dokploy Deployment Guide

Deploy Simpleauth on Dokploy using a TOML configuration file — no shell escaping, clear structure.

## Migrating from Environment Variables

If you're upgrading from an older deployment that used `SIMPLEAUTH_*` environment variables, use the migration script to generate a `config.toml`:

```bash
# Clone the repo and run the migration script with your existing env
cd simpleauth
./scripts/migrate-env-to-config.sh > config.toml
```

The script reads all `SIMPLEAUTH_*` variables from your environment and produces a complete `config.toml`. It validates:

- Exactly one secret source (`SIMPLEAUTH_SECRET` or `SIMPLEAUTH_SECRET_FILE`)
- At least one users source (`SIMPLEAUTH_USERS` or `SIMPLEAUTH_PASSWORD_FILE`)
- Proper `user:hash` format for inline users
- Values safe for TOML (no single quotes)

**Note:** The script emits `secret_env = "SIMPLEAUTH_SECRET"` when `SIMPLEAUTH_SECRET` is set, meaning your secret stays in Dokploy's environment — no need to move it to a file.

Review the generated `config.toml`, then proceed with the Dokploy file upload steps below.

## Quick Start

### 1. Prepare Configuration Files Locally

Generate secrets and create config:

```bash
# Generate a random 64-byte secret (raw bytes for secret_file)
openssl rand 64 > simpleauth.key

# Create a user
go run ./cmd/crypt admin > passwd   # prompts for the password with echo off

# Option A: Start from scratch
cat > config.toml <<'EOF'
[server]
listen = ":8080"
lifespan = "168h"
# Required: Caddy/Traefik's direct peer address or CIDR. In Swarm this is the
# overlay network range, not 127.0.0.1.
trusted_proxies = ["10.0.0.0/24"]

[security]
secret_file = "/run/secrets/simpleauth.key"

[users]
file = "/run/secrets/passwd"

[ip_allowlist]
# users = ["admin"]   # optional: uncomment to enable IP allowlisting
# ttl = "24h"
EOF

# Option B: Migrate from existing env vars
./scripts/migrate-env-to-config.sh > config.toml
```

### 2. Create New Application in Dokploy

- Click "Create Application"
- Choose "Docker Image"
- Image: `simpleauth`
- Tag: `latest`

### 3. Upload Configuration Files

In Dokploy, add three **files** (not environment variables):

**File 1: `/etc/simpleauth/config.toml`**
Paste the contents of your local `config.toml`.

**File 2: `/run/secrets/simpleauth.key`**
Paste the contents of `simpleauth.key` (raw bytes, NOT base64).

**File 3: `/run/secrets/passwd`**
Paste the contents of `passwd` (bcrypt hashes: `admin:$2a$12$...`; `htpasswd -B`'s `$2y$` also works).

Alternatively, use **Dokploy file secrets** to mount these files securely.

### 4. Command Line Arguments

In the application settings, set the command:

```
--config /etc/simpleauth/config.toml
```

### 5. Port Mapping

- Container Port: `8080`
- Host Port: `8080` (or your choice)

### 6. Deploy

Click "Deploy". That's it — no env var escaping issues.

## Alternative: Environment Variable for Secret (12-factor)

If you prefer to keep the secret in Dokploy's environment variables UI:

**config.toml:**
```toml
[security]
secret_env = "SIMPLEAUTH_SECRET"

[users]
file = "/run/secrets/passwd"
```

**Dokploy environment variable:**
```
SIMPLEAUTH_SECRET = <paste base64 of your 64-byte key>
```

No dollar sign escaping needed anywhere.

## Configuration Reference

See `config.example.toml` for all options:

| Config Path | Default | Description |
|-------------|---------|-------------|
| `server.listen` | `:8080` | Bind address |
| `server.lifespan` | `2400h` | Token validity (e.g. `24h`, `7d`) |
| `server.cookie_name` | `__Http-simpleauth-token` | Cookie name |
| `server.html_path` | `web` | Path to HTML templates |
| `server.verbose` | `false` | Debug logging |
| `server.client_ip_header` | `X-Simpleauth-Client-IP` | Header to read client IP from when direct peer is trusted |
| `server.trusted_proxies` | (required) | Direct proxy IPs/CIDRs allowed to provide `server.client_ip_header`; must not be empty |
| `security.secret_file` | (none) | Path to raw 64-byte secret file |
| `security.secret_env` | (none) | Env var name containing base64 secret |
| `users.file` | (none) | Path to users file (username:bcrypt-hash lines) |
| `users.inline` | (none) | Inline user definitions in TOML |
| `ip_allowlist.users` | `[]` | Usernames to auto-allowlist by IP |
| `ip_allowlist.ttl` | `24h` | How long IP stays allowlisted |

## Health Monitoring

Health check at `/health`:

```bash
curl http://your-app:8080/health
# {"status":"healthy"}
```

Dokploy can poll this endpoint for service health.

## Production Best Practices

- **Secret**: generate with `openssl rand -base64 64`, store as file (mounted secret) or env var
- **Passwords**: use `go run ./cmd/crypt` to generate bcrypt hashes; store in a file
- **Token lifespan**: `168h` (7 days) is reasonable; shorter for high-security
- **IP allowlist**: enable only if you have static IPs for privileged users
- **Trusted proxies**: `server.trusted_proxies` is required and must name Caddy/Traefik's peer IP or CIDR; also send `X-Simpleauth-Client-IP {client_ip}`. Task addresses change on redeploy, so trust the overlay network range rather than one address
- **Verbose logging**: `false` in production

## Troubleshooting

### "Config error: unknown config keys"

You have a typo in `config.toml`. The validator rejects unknown keys. Fix the key name.

### "Secret error: ... must be ≥64 bytes"

Your secret file or base64 value is too short. Generate a new one with `openssl rand -base64 64`.

### "Users error: invalid line N in passwd file"

Your `passwd` file has malformed content. Each line must be `username:hash`. Use `go run ./cmd/crypt` to generate valid entries.

### Health check shows "unhealthy"

Check container logs for startup/configuration errors.

### Container fails to start

1. Verify file mounts in Dokploy: paths must match config exactly
2. Check container logs: `docker logs <container>` or Dokploy logs tab
3. Ensure config TOML syntax is valid (use a linter)

## Domain Scoping (Multi-Subdomain Auth)

To share auth cookies across `app.example.com` and `api.example.com`, configure your reverse proxy to send `X-Simpleauth-Domain`:

**Caddy:**
```caddyfile
route {
  header {
    request -X-Simpleauth-*
  }

  forward_auth localhost:8080 {
    uri /
    header_up Host {hostport}
    header_up X-Simpleauth-Client-IP {client_ip}
    header_up X-Simpleauth-Domain example.com
  }
}
```

Use Caddy 2.11.2 or newer. The `request -X-Simpleauth-*` rule strips client-supplied Simpleauth headers before `forward_auth` sets trusted values. Because `forward_auth` uses Caddy's `reverse_proxy` transport, set `header_up Host {hostport}` to preserve the original request host and port for Simpleauth.

Configure `server.trusted_proxies` in Simpleauth with Caddy's direct peer IP or CIDR. It is required and startup fails if it is empty.
