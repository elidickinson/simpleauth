package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"git.woozle.org/neale/simpleauth/pkg/ipallow"
	"git.woozle.org/neale/simpleauth/pkg/token"
	"golang.org/x/crypto/bcrypt"
)

// testSecret is a 64-byte secret for testing.
var testSecret = []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

// setupGlobals initializes the package-level globals for testing.
// Returns a cleanup function that restores the previous state.
func setupGlobals(t *testing.T) func() {
	t.Helper()

	// Save previous state
	prevSecret := secret
	prevCookieName := cookieName
	prevLifespan := lifespan
	prevPasswords := cryptedPasswords
	prevLoginHtml := loginHtml
	prevVerbose := verbose
	prevIPAllowlist := ipAllowlist
	prevIPAllowlistUsers := ipAllowlistUsers
	prevClientIPHeader := clientIPHeader
	prevTrustedProxies := trustedProxies
	prevAuthFailures := authFailures

	// Generate a bcrypt hash for "testuser" / "testpass"
	hash, err := bcrypt.GenerateFromPassword([]byte("testpass"), bcryptCost)
	if err != nil {
		t.Fatal(err)
	}

	secret = testSecret
	cookieName = DefaultCookieName
	lifespan = 24 * time.Hour
	cryptedPasswords = map[string]string{"testuser": string(hash)}
	loginHtml = []byte("<html>login</html>")
	verbose = false
	ipAllowlist = nil
	ipAllowlistUsers = nil
	clientIPHeader = "X-Simpleauth-Client-IP"
	trustedProxies = nil
	authFailures = make(map[string][]time.Time)

	return func() {
		secret = prevSecret
		cookieName = prevCookieName
		lifespan = prevLifespan
		cryptedPasswords = prevPasswords
		loginHtml = prevLoginHtml
		verbose = prevVerbose
		ipAllowlist = prevIPAllowlist
		ipAllowlistUsers = prevIPAllowlistUsers
		clientIPHeader = prevClientIPHeader
		trustedProxies = prevTrustedProxies
		authFailures = prevAuthFailures
	}
}

// TestClientIP tests IP extraction from request headers and RemoteAddr.
// A declared proxy that fails to identify the client is an error, not a
// fallback to the proxy's own address.
func TestClientIP(t *testing.T) {
	tests := []struct {
		name       string
		headerIP   string
		remoteAddr string
		trusted    bool
		want       string
		wantErr    bool
	}{
		{"trusted proxy header takes priority", "10.0.0.1", "192.168.1.1:12345", true, "10.0.0.1", false},
		{"untrusted proxy header ignored", "10.0.0.1", "192.168.1.1:12345", false, "192.168.1.1", false},
		{"direct client, no header", "", "192.168.1.1:12345", false, "192.168.1.1", false},
		{"IPv6 RemoteAddr", "", "[::1]:12345", false, "::1", false},
		{"no port in RemoteAddr", "", "192.168.1.1", false, "192.168.1.1", false},
		{"trusted proxy sent no header", "", "192.168.1.1:12345", true, "", true},
		{"trusted proxy sent multi-value header", "10.0.0.1, 10.0.0.2", "192.168.1.1:12345", true, "", true},
		{"trusted proxy sent invalid header", "not-an-ip", "192.168.1.1:12345", true, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cleanup := setupGlobals(t)
			defer cleanup()
			if tc.trusted {
				_, ipNet, err := net.ParseCIDR("192.168.1.1/32")
				if err != nil {
					t.Fatal(err)
				}
				trustedProxies = []*net.IPNet{ipNet}
			}
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.headerIP != "" {
				req.Header.Set(clientIPHeader, tc.headerIP)
			}
			got, err := clientIP(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("clientIP() = %q, nil error; want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("clientIP() error = %v, want nil", err)
			}
			if got != tc.want {
				t.Errorf("clientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestProxyMisconfiguredRejectsRequest verifies that a declared proxy which
// doesn't identify the client gets a 500 with a visible explanation, rather
// than silently attributing every request to the proxy.
func TestProxyMisconfiguredRejectsRequest(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()
	_, ipNet, err := net.ParseCIDR("172.28.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	trustedProxies = []*net.IPNet{ipNet}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "172.28.0.9:40000"
	req.SetBasicAuth("testuser", "testpass") // correct credentials
	req.Header.Set("X-Simpleauth-Login", "true")
	w := httptest.NewRecorder()
	rootHandler(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", w.Code)
	}
	if body := w.Body.String(); !strings.Contains(body, clientIPHeader) {
		t.Errorf("body does not name the missing header: %q", body)
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Error("issued a cookie despite rejecting the request")
	}
	if len(authFailures) != 0 {
		t.Errorf("recorded rate-limiter state for an unattributable request: %v", authFailures)
	}
}

// TestLoginReturns418WithCookie tests the forward-auth login contract:
// successful Basic Auth + X-Simpleauth-Login → 418 + Set-Cookie.
func TestLoginReturns418WithCookie(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	req := httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("testuser", "testpass")
	req.Header.Set("X-Simpleauth-Login", "true")
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusTeapot {
		t.Errorf("status = %d, want %d (418 Teapot)", w.Code, http.StatusTeapot)
	}
	setCookie := w.Header().Get("Set-Cookie")
	if setCookie == "" {
		t.Fatal("no Set-Cookie header")
	}
	if !strings.Contains(setCookie, cookieName+"=") {
		t.Errorf("Set-Cookie missing cookie name %q: %s", cookieName, setCookie)
	}
}

// TestAuthenticatedRequestReturns200 tests the forward-auth pass-through:
// valid cookie without X-Simpleauth-Login → 200.
func TestAuthenticatedRequestReturns200(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	tok := token.New(secret, "testuser", time.Now().Add(1*time.Hour))
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok.String()})
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
	if got := w.Header().Get("X-Simpleauth-Username"); got != "testuser" {
		t.Errorf("X-Simpleauth-Username = %q, want %q", got, "testuser")
	}
}

// TestUnauthenticatedRequestReturns401 tests that requests with no credentials
// get 401.
func TestUnauthenticatedRequestReturns401(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	req := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

// TestBadBasicAuthBlocksFallthrough is a regression test for the security fix:
// bad Basic Auth credentials from an allowlisted IP must return 401,
// not fall through to IP allowlist auth.
func TestBadBasicAuthBlocksFallthrough(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	// Enable IP allowlist and pre-add the client IP
	ipAllowlist = ipallow.New(1 * time.Hour)
	defer ipAllowlist.Stop()
	ipAllowlistUsers = map[string]bool{"testuser": true}
	ipAllowlist.Add("192.168.1.100", "testuser")

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.168.1.100:12345"
	req.SetBasicAuth("testuser", "wrongpassword")
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 — bad Basic Auth must not fall through to IP allowlist", w.Code)
	}
}

func TestBasicAuthRateLimit(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	for i := 0; i < authFailureLimit; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.10:12345"
		req.SetBasicAuth("testuser", "wrongpassword")
		w := httptest.NewRecorder()

		rootHandler(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, w.Code)
		}
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	req.SetBasicAuth("testuser", "wrongpassword")
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", w.Code)
	}
}

func TestBasicAuthSuccessDoesNotClearFailureCount(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	for i := 0; i < authFailureLimit-1; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.20:12345"
		req.SetBasicAuth("testuser", "wrongpassword")
		w := httptest.NewRecorder()
		rootHandler(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("failed attempt %d status = %d, want 401", i+1, w.Code)
		}
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.20:12345"
	req.SetBasicAuth("testuser", "testpass")
	req.Header.Set("X-Simpleauth-Login", "true")
	w := httptest.NewRecorder()
	rootHandler(w, req)
	if w.Code != http.StatusTeapot {
		t.Fatalf("successful login status = %d, want 418", w.Code)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.20:12345"
	req.SetBasicAuth("testuser", "wrongpassword")
	w = httptest.NewRecorder()
	rootHandler(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("final allowed failed attempt status = %d, want 401", w.Code)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.20:12345"
	req.SetBasicAuth("testuser", "wrongpassword")
	w = httptest.NewRecorder()
	rootHandler(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited attempt status = %d, want 429", w.Code)
	}
}

// TestRateLimitIsPerIP verifies the limiter keys on client IP alone: rotating
// usernames does not reset the count, and unknown-username attempts (which
// cannot succeed) do not consume the budget.
func TestRateLimitIsPerIP(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	// Unknown-username attempts must not count: exceed the limit with them,
	// a real user's good password must still get in.
	for i := 0; i < authFailureLimit+3; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.30:12345"
		req.SetBasicAuth("nosuchuser", "whatever")
		w := httptest.NewRecorder()
		rootHandler(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unknown-user attempt %d status = %d, want 401", i+1, w.Code)
		}
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.30:12345"
	req.SetBasicAuth("testuser", "testpass")
	req.Header.Set("X-Simpleauth-Login", "true")
	w := httptest.NewRecorder()
	rootHandler(w, req)
	if w.Code != http.StatusTeapot {
		t.Fatalf("good password after unknown-username noise: status = %d, want 418", w.Code)
	}

	// Rotating usernames must not reset the limit: spread failures across
	// distinct known usernames from one IP, then a further attempt must be 429.
	cryptedPasswords["user2"], _ = hashPassword("pw2")
	cryptedPasswords["user3"], _ = hashPassword("pw3")
	users := []string{"testuser", "user2", "user3", "testuser", "user2"}
	for i, u := range users {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.40:12345"
		req.SetBasicAuth(u, "wrongpassword")
		w := httptest.NewRecorder()
		rootHandler(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d (%s) status = %d, want 401", i+1, u, w.Code)
		}
	}
	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.40:12345"
	req.SetBasicAuth("user3", "pw3") // even a correct password is throttled now
	w = httptest.NewRecorder()
	rootHandler(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("after rotating usernames: status = %d, want 429", w.Code)
	}
}

// TestIPAllowlistRoundTrip tests the full IP allowlist flow:
// 1. Login as an allowlist user → IP gets stored
// 2. Subsequent request from same IP with no credentials → 200
func TestIPAllowlistRoundTrip(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	ipAllowlist = ipallow.New(1 * time.Hour)
	defer ipAllowlist.Stop()
	ipAllowlistUsers = map[string]bool{"testuser": true}

	// Step 1: Login
	loginReq := httptest.NewRequest("GET", "/", nil)
	loginReq.RemoteAddr = "10.0.0.42:9999"
	loginReq.SetBasicAuth("testuser", "testpass")
	loginReq.Header.Set("X-Simpleauth-Login", "true")
	loginW := httptest.NewRecorder()

	rootHandler(loginW, loginReq)

	if loginW.Code != http.StatusTeapot {
		t.Fatalf("login status = %d, want 418", loginW.Code)
	}

	// Step 2: Request from same IP, no credentials
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.42:9999"
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 — allowlisted IP should pass", w.Code)
	}
	if got := w.Header().Get("X-Simpleauth-Username"); got != "testuser" {
		t.Errorf("X-Simpleauth-Username = %q, want %q", got, "testuser")
	}
}

// TestIPAllowlistRoundTripBehindTrustedProxy verifies that a trusted proxy's
// configured client IP header is used for the allowlist instead of the proxy IP.
func TestIPAllowlistRoundTripBehindTrustedProxy(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	_, proxyNet, err := net.ParseCIDR("192.168.1.1/32")
	if err != nil {
		t.Fatal(err)
	}
	trustedProxies = []*net.IPNet{proxyNet}

	ipAllowlist = ipallow.New(1 * time.Hour)
	defer ipAllowlist.Stop()
	ipAllowlistUsers = map[string]bool{"testuser": true}

	loginReq := httptest.NewRequest("GET", "/", nil)
	loginReq.RemoteAddr = "192.168.1.1:9999"
	loginReq.Header.Set(clientIPHeader, "10.0.0.42")
	loginReq.SetBasicAuth("testuser", "testpass")
	loginReq.Header.Set("X-Simpleauth-Login", "true")
	loginW := httptest.NewRecorder()

	rootHandler(loginW, loginReq)

	if loginW.Code != http.StatusTeapot {
		t.Fatalf("login status = %d, want 418", loginW.Code)
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.168.1.1:8888"
	req.Header.Set(clientIPHeader, "10.0.0.42")
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 — allowlisted proxied client IP should pass", w.Code)
	}
	if got := w.Header().Get("X-Simpleauth-Username"); got != "testuser" {
		t.Errorf("X-Simpleauth-Username = %q, want %q", got, "testuser")
	}

	untrustedClientReq := httptest.NewRequest("GET", "/", nil)
	untrustedClientReq.RemoteAddr = "192.168.1.1:7777"
	untrustedClientReq.Header.Set(clientIPHeader, "10.0.0.99")
	untrustedClientW := httptest.NewRecorder()

	rootHandler(untrustedClientW, untrustedClientReq)

	if untrustedClientW.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 — different proxied client IP should not pass", untrustedClientW.Code)
	}
}

// TestIPAllowlistIgnoresClientIPHeaderFromUntrustedPeer verifies that direct
// clients cannot spoof an allowlisted IP with the configured client IP header.
func TestIPAllowlistIgnoresClientIPHeaderFromUntrustedPeer(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	_, proxyNet, err := net.ParseCIDR("192.168.1.1/32")
	if err != nil {
		t.Fatal(err)
	}
	trustedProxies = []*net.IPNet{proxyNet}

	ipAllowlist = ipallow.New(1 * time.Hour)
	defer ipAllowlist.Stop()
	ipAllowlistUsers = map[string]bool{"testuser": true}
	ipAllowlist.Add("10.0.0.42", "testuser")

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "203.0.113.10:9999"
	req.Header.Set(clientIPHeader, "10.0.0.42")
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 — untrusted peers must not spoof client IP header", w.Code)
	}
}

// TestIPAllowlistNotTriggeredForRegularUser verifies that logging in as a
// non-allowlist user does NOT add the IP to the allowlist.
func TestIPAllowlistNotTriggeredForRegularUser(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	// Add a second user that is NOT in the allowlist users set
	hash, _ := bcrypt.GenerateFromPassword([]byte("otherpass"), bcryptCost)
	cryptedPasswords["otheruser"] = string(hash)

	ipAllowlist = ipallow.New(1 * time.Hour)
	defer ipAllowlist.Stop()
	ipAllowlistUsers = map[string]bool{"testuser": true}

	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.99:9999"
	req.SetBasicAuth("otheruser", "otherpass")
	req.Header.Set("X-Simpleauth-Login", "true")
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusTeapot {
		t.Fatalf("login status = %d, want 418", w.Code)
	}
	if ipAllowlist.Len() != 0 {
		t.Errorf("allowlist len = %d, want 0 — regular user should not trigger allowlisting", ipAllowlist.Len())
	}
}

// TestExpiredCookieReturns401 verifies that a validly-signed but expired
// token cookie is rejected.
func TestExpiredCookieReturns401(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	tok := token.New(secret, "testuser", time.Now().Add(-1*time.Hour))
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok.String()})
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 — expired cookie must not authenticate", w.Code)
	}
}

// TestLoginCookieRoundTrip verifies the full login→cookie→auth cycle:
// the Set-Cookie from a login response is accepted on a subsequent request.
func TestLoginCookieRoundTrip(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	// Step 1: Login to get a cookie
	loginReq := httptest.NewRequest("GET", "/", nil)
	loginReq.SetBasicAuth("testuser", "testpass")
	loginReq.Header.Set("X-Simpleauth-Login", "true")
	loginW := httptest.NewRecorder()

	rootHandler(loginW, loginReq)

	if loginW.Code != http.StatusTeapot {
		t.Fatalf("login status = %d, want 418", loginW.Code)
	}

	// Extract the cookie value from Set-Cookie header
	setCookie := loginW.Header().Get("Set-Cookie")
	// Parse just the value: "__Http-simpleauth-token=VALUE; Path=/; ..."
	val := strings.TrimPrefix(setCookie, cookieName+"=")
	val = val[:strings.Index(val, ";")]

	// Step 2: Use that cookie (no Basic Auth)
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: val})
	w := httptest.NewRecorder()

	rootHandler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 — login cookie should authenticate", w.Code)
	}
	if got := w.Header().Get("X-Simpleauth-Username"); got != "testuser" {
		t.Errorf("X-Simpleauth-Username = %q, want %q", got, "testuser")
	}
}

// TestHealthHandler verifies the health endpoint returns valid JSON
// with expected status based on config.
func TestHealthHandler(t *testing.T) {
	cleanup := setupGlobals(t)
	defer cleanup()

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	healthHandler(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
	var body map[string]interface{}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["status"] != "healthy" {
		t.Errorf("status = %q, want %q", body["status"], "healthy")
	}
	for _, key := range []string{"users", "secret_set", "uptime", "allowlisted_ips", "errors"} {
		if _, ok := body[key]; ok {
			t.Errorf("health response includes %q, want omitted", key)
		}
	}
}

// TestValidate covers Config.Validate error cases.
func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid file-based config",
			cfg: Config{
				Server:   ServerConfig{Listen: ":8080", Lifespan: "1h", CookieName: "test", HTMLPath: "web", Verbose: false, TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: false,
		},
		{
			name: "valid inline users",
			cfg: Config{
				Server:   ServerConfig{Listen: ":8080", Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{Inline: []UserEntry{{Name: "admin", Hash: "$5$test"}}},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: false,
		},
		{
			name: "no users source",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "both secret_file and secret_env set",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key", SecretEnv: "SOME_ENV"},
			},
			wantErr: true,
		},
		{
			name: "secret_env set but env var empty",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretEnv: "MISSING_ENV"},
			},
			wantErr: true,
		},
		{
			name: "both secret_file and secret_env unset",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{},
			},
			wantErr: true,
		},
		{
			name: "invalid lifespan",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "bad", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "negative lifespan",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "-1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "ip_allowlist.ttl without users",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				IPAllow:  IPAllowConfig{TTL: "24h"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "ip_allowlist invalid ttl",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				IPAllow:  IPAllowConfig{Users: []string{"admin"}, TTL: "bad"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "ip_allowlist negative ttl",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"127.0.0.1/32"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				IPAllow:  IPAllowConfig{Users: []string{"admin"}, TTL: "-1h"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "invalid trusted proxy",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"not-a-cidr"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "empty trusted_proxies",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h"},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: true,
		},
		{
			name: "trusted_proxies accepts a CIDR range",
			cfg: Config{
				Server:   ServerConfig{Lifespan: "1h", TrustedProxies: []string{"172.28.0.0/16", "::1"}},
				Users:    UsersConfig{File: "/etc/passwd"},
				Security: SecurityConfig{SecretFile: "/etc/key"},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Ensure env var conditions are correctly set for the test
			if tt.cfg.Security.SecretEnv == "MISSING_ENV" {
				t.Setenv("MISSING_ENV", "")
			}
			err := tt.cfg.Validate()
			if tt.wantErr {
				if err == nil {
					t.Fatal("Validate() = nil, want error")
				}
			} else {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				if tt.name == "valid file-based config" {
					if tt.cfg.Server.Listen != ":8080" {
						t.Errorf("server.listen default not applied: got %q", tt.cfg.Server.Listen)
					}
				}
			}
		})
	}
}

// TestGetPasswords_Inline exercises all inline user entry branches.
func TestGetPasswords_Inline(t *testing.T) {
	validHash, err := bcrypt.GenerateFromPassword([]byte("hunter2"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	// Helper to avoid leaking plaintext into error messages
	cfg := &Config{
		Users: UsersConfig{
			Inline: []UserEntry{
				{Name: "admin", Hash: string(validHash)},
				{Name: "dev", Plain: "plainpass"},
			},
		},
	}
	passwords, err := cfg.getPasswords()
	if err != nil {
		t.Fatalf("getPasswords() = %v, want nil", err)
	}
	if len(passwords) != 2 {
		t.Fatalf("got %d passwords, want 2", len(passwords))
	}
	if passwords["admin"] != string(validHash) {
		t.Errorf("admin hash changed on load: got %q", passwords["admin"])
	}
	// dev's plaintext should be hashed (not stored as plain)
	if passwords["dev"] == "plainpass" {
		t.Error("dev password stored in plaintext, not hashed")
	}
	if passwords["dev"] == "" {
		t.Error("dev password not hashed properly")
	}

	// Error cases: each must produce an error
	errorCases := []struct {
		name string
		ue   UserEntry
	}{
		{"empty name", UserEntry{Name: "", Hash: "x"}},
		{"both set", UserEntry{Name: "a", Hash: "h", Plain: "s3cr3t"}},
		{"neither set", UserEntry{Name: "b"}},
		{"non-bcrypt hash", UserEntry{Name: "c", Hash: "x"}},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Users: UsersConfig{Inline: []UserEntry{tc.ue}}}
			_, err := cfg.getPasswords()
			if err == nil {
				t.Fatalf("getPasswords(%+v) = nil, want error", tc.ue)
			}
			// Ensure no plaintext password appears in the error message
			if tc.ue.Plain != "" && strings.Contains(err.Error(), tc.ue.Plain) {
				t.Fatalf("plaintext password leaked in error for %+v: %v", tc.ue, err)
			}
		})
	}
}

// TestLoadPasswordsFromFile tests the htpasswd-format file parser:
// comments, blank lines, and username:hash splitting.
func TestLoadPasswordsFromFile(t *testing.T) {
	tmp := t.TempDir()
	passwd := path.Join(tmp, "passwd")
	content := `# Comment line
# Another comment
admin:$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345
user2:$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345

user3:$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345
`
	if err := os.WriteFile(passwd, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := loadPasswordsFromFile(passwd)
	if err != nil {
		t.Fatalf("loadPasswordsFromFile: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d users, want 3", len(got))
	}
	want := "$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	for _, u := range []string{"admin", "user2", "user3"} {
		if got[u] != want {
			t.Errorf("%s hash = %q, want %q", u, got[u], want)
		}
	}
}

// TestBcryptMinorVersions verifies $2y$/$2b$ hashes (htpasswd -B, passlib)
// verify as-is: x/crypto/bcrypt checks only the major version, so no
// normalization is needed and none is done.
func TestBcryptMinorVersions(t *testing.T) {
	hash2a, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	payload := string(hash2a)[4:]

	cleanup := setupGlobals(t)
	defer cleanup()

	for _, minor := range []string{"a", "b", "y"} {
		cryptedPasswords["u"+minor] = "$2" + minor + "$" + payload
		if !authenticationValid("u"+minor, "pw") {
			t.Errorf("$2%s$ hash failed to verify", minor)
		}
		if authenticationValid("u"+minor, "wrong") {
			t.Errorf("$2%s$ hash accepted wrong password", minor)
		}
	}
}

// TestLoadPasswordsRejectsBadHashes verifies loadPasswordsFromFile fails fast
// on non-bcrypt or corrupt hashes at startup with a line number, instead of
// loading them and denying authentication silently at runtime.
func TestLoadPasswordsRejectsBadHashes(t *testing.T) {
	good, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{"sha256-crypt", "admin:$5$rounds=535000$salt$hash\n", "non-bcrypt hash for user admin"},
		{"truncated bcrypt", "admin:$2a$12$short\n", "non-bcrypt hash for user admin"},
		{"garbage", "admin:notahash\n", "non-bcrypt hash for user admin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			passwd := path.Join(t.TempDir(), "passwd")
			if err := os.WriteFile(passwd, []byte("# ok first line\n"+tc.content), 0644); err != nil {
				t.Fatal(err)
			}
			_, err := loadPasswordsFromFile(passwd)
			if err == nil {
				t.Fatalf("loadPasswordsFromFile(%q) = nil error, want non-bcrypt rejection", tc.content)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
			if !strings.Contains(err.Error(), "line 2") {
				t.Errorf("error %q does not report line number 2", err.Error())
			}
		})
	}

	// A valid bcrypt hash in the file loads fine (sanity check).
	passwd := path.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("good:"+string(good)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPasswordsFromFile(passwd); err != nil {
		t.Errorf("loadPasswordsFromFile(valid bcrypt) = %v, want nil", err)
	}

	// Inline $5$ hashes are likewise rejected at load.
	cfg := &Config{Users: UsersConfig{Inline: []UserEntry{{Name: "u", Hash: "$5$rounds=535000$salt$hash"}}}}
	if _, err := cfg.getPasswords(); err == nil {
		t.Error("getPasswords with inline $5$ hash = nil error, want rejection")
	}
}
