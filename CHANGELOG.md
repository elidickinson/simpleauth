# Changelog

## v0.4.0 — bcrypt password hashing (breaking change)

**2026-08-10**

### Breaking changes

- **`server.trusted_proxies` is now required and must not be empty.** Without it every request appears to originate from the reverse proxy, which allowlisted the proxy itself (authenticating all traffic as the allowlisted user) and collapsed rate limiting onto a single shared bucket. Entries may be bare IPs or CIDR ranges; pin your container network's subnet and trust that range, since container addresses change when containers are recreated.
- **SHA256-crypt hashes (`$5$`) no longer supported.** Passwords are now verified with bcrypt via the maintained `golang.org/x/crypto` (the unmaintained `GehirnInc/crypt` dependency was dropped).
- Existing `$5$` hashes must be re-generated: `go run ./cmd/crypt username password`, or use `htpasswd -B`.
- Docker image base bumped from Go 1.21 (EOL) to Go 1.25.

### Improvements

- `$2y$`/`$2b$` hashes (htpasswd `-B`, passlib, etc.) work as-is — standard tools can generate hashes. (x/crypto/bcrypt only checks the major version byte.)
- Non-bcrypt or corrupt hashes are rejected at startup with a line number, instead of loading and silently denying authentication at runtime.
- Basic-auth rate limiting is now per source IP (was per IP+username): attackers can no longer bypass it by rotating usernames. Unknown-username attempts don't count against the limit.
- Hash generation no longer silently falls back to 5,000 rounds; bcrypt cost 12 is explicit and fixed.
- `cmd/crypt` prompts for the password (echo off) or reads it via `-password-stdin`, instead of taking it as an argv that leaks into shell history / `ps`.
- Inline `plain` passwords are now hashed with bcrypt at startup (previously sha256-crypt).

### Migration

For each user, re-generate the hash and update your `users.file` or `users.inline`:

```sh
go run ./cmd/crypt admin yourpassword >> passwd
# or: htpasswd -nB -C 12 admin >> passwd
```
`htpasswd` output is `$2y$` — fine to use as-is. A stale `$5$` hash fails fast at startup: `non-bcrypt hash for user X (regenerate with 'go run ./cmd/crypt')`.

## v0.3.0 — Config file migration (breaking change)

**2026-04-18**

### Breaking changes

- **All `SIMPLEAUTH_*` environment variables removed** except those referenced via `security.secret_env`.
- Configuration is now via TOML file (`--config` flag, default `/etc/simpleauth/config.toml`).
- Old env vars (`SIMPLEAUTH_LISTEN`, `SIMPLEAUTH_LIFESPAN`, `SIMPLEAUTH_USERS`, `SIMPLEAUTH_IP_ALLOWLIST_USERS`, etc.) no longer have any effect.

### Migration

| Old env var | New config path |
|-------------|-----------------|
| `SIMPLEAUTH_LISTEN` | `server.listen` |
| `SIMPLEAUTH_LIFESPAN` | `server.lifespan` |
| `SIMPLEAUTH_COOKIE_NAME` | `server.cookie_name` |
| `SIMPLEAUTH_HTML_PATH` | `server.html_path` |
| `SIMPLEAUTH_VERBOSE` | `server.verbose` |
| `SIMPLEAUTH_SECRET` | `security.secret_env` (value is the env var name) |
| `SIMPLEAUTH_SECRET_FILE` | `security.secret_file` |
| `SIMPLEAUTH_USERS` | `users.inline` (or `users.file`) |
| `SIMPLEAUTH_PASSWORD_FILE` | `users.file` |
| `SIMPLEAUTH_IP_ALLOWLIST_USERS` | `ip_allowlist.users` |
| `SIMPLEAUTH_IP_TTL` | `ip_allowlist.ttl` |

Steps:
1. Create a `config.toml` (see `config.example.toml`).
2. Move user definitions to either `users.file` (htpasswd format) or `users.inline`.
3. Move server settings to `server.*`.
4. Move IP allowlist to `ip_allowlist.users` and `ip_allowlist.ttl`.
5. Provide secret via `security.secret_file` (recommended) or `security.secret_env`.
6. Pass `--config /path/to/config.toml` to the binary (or mount at default path).

### Improvements

- No more shell escaping issues with `$` in password hashes.
- Strict config validation: unknown keys, malformed users, missing secrets all fail fast.
- Clearer error messages for misconfiguration.
- Security headers now explicitly set (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- Inline user support with optional plaintext passwords (hashed at startup, dev-only).
