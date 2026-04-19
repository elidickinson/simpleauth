# Changelog

## v0.3.0 — Config file migration (breaking change)

**2026-04-18**

### Breaking changes

- **All `SIMPLEAUTH_*` environment variables removed** except those referenced via `security.secret_env`.
- Configuration is now via TOML file (`--config` flag, default `/etc/simpleauth/config.toml`).
- Old env vars (`SIMPLEAUTH_LISTEN`, `SIMPLEAUTH_LIFESPAN`, `SIMPLEAUTH_USERS`, `SIMPLEAUTH_IP_ALLOWLIST_USERS`, etc.) no longer have any effect.

### Migration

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
