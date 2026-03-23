# Simple Auth

> **Fork Improvements**
>
> This fork enhances the original with:
>
> * **Environment Variable Config** - Deploy via `SIMPLEAUTH_SECRET` and `SIMPLEAUTH_USERS` without file mounts
> * **Container-First** - Native Dokploy support with comprehensive deployment docs
> * **Hardened Security** - HttpOnly, Secure, and SameSite cookies; cache controls; anti-indexing headers
> * **Better UX** - Mobile-responsive login with descriptive error messages and clear status codes
> * **Health Endpoint** - `/health` endpoint reports configuration status for monitoring

This is a stateless forward-auth provider.
I tested it with Caddy, but it should work fine with Traefik.

# Theory of Operation

This issues cryptographically signed authentication tokens to the client.
JavaScript stores the token in an HTTP-only cookie.

When a client presents an authentication token in a cookie,
they are allowed in if the token was properly signed,
and has not expired.

Authentication tokens consist of:

* Username
* Expiration date
* Hashed Message Authentication Code (HMAC)

Simpleauth also works with HTTP Basic authentication and provides a built-in login form.

# Building the Image

```sh
# Clone the repository
git clone https://github.com/your-username/simpleauth.git
cd simpleauth

# Build the Docker image
docker build -t simpleauth .
```

# Setup

Simpleauth needs two (2) files:

* A secret key, to sign authentication tokens
* A list of usernames and hashed passwords

## Create password file

**Option 1: File-based**

```sh
alias sacrypt="docker run --rm --entrypoint=/crypt simpleauth"  # or: go build -o crypt ./cmd/crypt
SAPASSWD=/run/secrets/passwd
: > $SAPASSWD
sacrypt user1 password1 >> $SAPASSWD
sacrypt user2 password2 >> $SAPASSWD
```

**Option 2: Environment variable**

```bash
# Generate hashes with: go run ./cmd/crypt username password
SIMPLEAUTH_USERS='admin:hash1,user2:hash2'
```

**Important:** Hashes contain `$` symbols that must be escaped in shell environments. Wrap the value in single quotes to prevent variable expansion.

Note on escaping in Dokploy:
```bash
# In Dokploy environment variables UI
SIMPLEAUTH_USERS='eli:$5$YqH7sB4YZa7KOuG/$R8TkMFI5wi9BffSHr.8anWVCKPRkEEKM2t6k.jji/v7'
```
## IP Allowlist

Users in `SIMPLEAUTH_IP_ALLOWLIST_USERS` have their IP allowlisted on successful login. Requests from that IP bypass auth for `SIMPLEAUTH_IP_TTL` (default: 24h).

```bash
SIMPLEAUTH_IP_ALLOWLIST_USERS="admin,devops"
SIMPLEAUTH_IP_TTL="24h"
```

## Run it

```sh
docker run --name=simpleauth --detach --restart=always --port 8080:8080 \
  -e SIMPLEAUTH_SECRET="base64-secret" \
  -e SIMPLEAUTH_USERS="admin:hash1,user2:hash2" \
  -e SIMPLEAUTH_IP_ALLOWLIST_USERS="admin" \
  simpleauth
```

## Dokploy Deployment

Dokploy makes deployment simple with environment variables:

1. **Create a new application** in Dokploy
2. **Set these environment variables:**
   - `SIMPLEAUTH_SECRET`: Your base64-encoded 64-byte secret (generate with `openssl rand -base64 64`)
   - `SIMPLEAUTH_USERS`: Your users in format `user1:password1,user2:password2`
   - `SIMPLEAUTH_LISTEN`: `:8080` (or your preferred port)
   - `SIMPLEAUTH_COOKIE_NAME`: Custom cookie name (optional, defaults to `__Http-simpleauth-token`)
3. **Deploy the application** using the Docker image: `simpleauth`

**Example Dokploy environment setup:**
```
SIMPLEAUTH_SECRET = SGVsbG9Xb3JsZEhlbGxvV29ybGQxMjM0NTY3ODkwYWJjZGVmZ2hpams=...
SIMPLEAUTH_USERS = admin:securePassword123,developer:devPass456
SIMPLEAUTH_LISTEN = :8080
```

The health endpoint is available at `/health` for monitoring your deployment status.

## Environment Variables

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `SIMPLEAUTH_SECRET` | (none) | **Yes** | Base64-encoded secret key |
| `SIMPLEAUTH_USERS` | (none) | No | Users: `user1:hash1,user2:hash2` (use `go run ./cmd/crypt` to generate) |
| `SIMPLEAUTH_LISTEN` | `:8080` | No | Bind address |
| `SIMPLEAUTH_LIFESPAN` | `2400h` | No | Token validity (e.g., `24h`, `168h`) |
| `SIMPLEAUTH_COOKIE_NAME` | `__Http-simpleauth-token` | No | Cookie name |
| `SIMPLEAUTH_PASSWORD_FILE` | `/run/secrets/passwd` | No | Password file path |
| `SIMPLEAUTH_SECRET_FILE` | `/run/secrets/simpleauth.key` | No | Secret file path |
| `SIMPLEAUTH_IP_ALLOWLIST_USERS` | (none) | No | Users to allowlist by IP |
| `SIMPLEAUTH_IP_TTL` | `24h` | No | IP allowlist duration |

Command-line flags (`-listen`, `-lifespan`, `-passwd`, `-secret`, etc.) are also supported. Environment variables take precedence.

### Security Headers

Simpleauth automatically adds several security headers:
- **X-Content-Type-Options: nosniff** - Prevents MIME-type sniffing
- **X-Frame-Options: DENY** - Prevents clickjacking attacks
- **X-Robots-Tag: noindex** - Prevents search engine indexing
- **Cache-Control: no-store, no-cache, must-revalidate** - Prevents caching of auth responses

## Authentication Flow

Simpleauth uses HTTP status codes to indicate authentication state:

| Status Code | Authentication State | What Happens |
|-------------|----------------------|--------------|
| **200** | Valid token or basic auth | Forward proxy continues to destination |
| **418** | Login form success | Browser receives Set-Cookie, reloads page |
| **401** | Authentication failed | Shows login form or returns error |

**Flow:**
1. **First request** → No cookie → 401 + login form
2. **Login submit** → Form POST → 418 + Set-Cookie if credentials valid
3. **Browser reload** → Has cookie → 200 → Access granted
4. **Cookie expires** → Back to step 1

The built-in login form automatically handles the cookie flow and provides user feedback on failed attempts.

### Why We Use HTTP 418 for Login Success

Simpleauth returns HTTP 418 for successful login. The code must not be 200 OK or any 2XX status - forward auth proxies would forward the request to the destination without returning the Set-Cookie header to the browser. This would create an infinite authentication loop since the cookie is never set.

[HTTP 418 I'm a teapot(https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/418) is not commonly used for anything and will allow the browser to receive the Set-Cookie header.

## Make your web server use it

### Caddy

You'll want a `forward-auth` section like this:

```
private.example.com {
  forward_auth localhost:8080 {
    uri /
    copy_headers X-Simpleauth-Username
  }
  respond "Hello, friend!"
}
```

The `copy_headers` directive tells Caddy to pass
Simpleauth's `X-Simpleauth-Username` header
along in the HTTP request.
If you are reverse proxying to some other app,
it can look at this header to determine who's logged in.

**Optional: Domain-scoped cookies**

If you want the authentication cookie to work across multiple subdomains on the same domain
(e.g., both `app.example.com` and `api.example.com`), add the `header_up` directive:

```
private.example.com {
  forward_auth localhost:8080 {
    uri /
    copy_headers X-Simpleauth-Username
    header_up X-Simpleauth-Domain example.com    # Share cookie across all of example.com
  }
  respond "Hello, friend!"
}
```

This tells simpleauth to set the cookie's domain attribute,
allowing it to be shared across all subdomains of `example.com`.
Without this, the cookie is scoped only to the specific hostname.

**Prevent cookie leakage to backends**

When using `reverse_proxy` to forward requests to your backend application,
you should filter out the simpleauth cookie to prevent it from being sent to your backend:

```
private.example.com {
  forward_auth localhost:8080 {
    uri /
    copy_headers X-Simpleauth-Username
  }
  
  reverse_proxy backend:8080 {
    header_up Host {upstream_hostport}
    header_down request_header Cookie ([^|;]?)__Http-simpleauth-token=[^;]*(;|$) "$1"
  }
}
```

The `header_down` directive with the regex `([^|;]?)__Http-simpleauth-token=[^;]*(;|$)` removes the simpleauth authentication cookie from requests sent to your backend, preventing unnecessary cookie data from reaching your application.

# Project Home

The canonical home for this project is
https://git.woozle.org/neale/simpleauth

**Note:** This is a fork with enhanced features
