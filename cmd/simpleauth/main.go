package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"git.woozle.org/neale/simpleauth/pkg/ipallow"
	"git.woozle.org/neale/simpleauth/pkg/token"
	"github.com/GehirnInc/crypt"
	_ "github.com/GehirnInc/crypt/sha256_crypt"
)

const DefaultCookieName = "__Http-simpleauth-token"

var (
	secret           []byte
	cookieName       string
	ipAllowlist      *ipallow.Allowlist // nil if feature disabled
	ipAllowlistUsers map[string]bool    // usernames that trigger IP allowlisting
)

// getEnvWithFallback returns environment value or fallback to default
func getEnvWithFallback(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// getSecret loads secret from environment variable or file
func getSecret(secretPath string) ([]byte, error) {
	// Try environment variable first
	if secretEnv := os.Getenv("SIMPLEAUTH_SECRET"); secretEnv != "" {
		decodedSecret, err := base64.StdEncoding.DecodeString(secretEnv)
		if err != nil {
			return nil, fmt.Errorf("invalid SIMPLEAUTH_SECRET: %w", err)
		}
		if len(decodedSecret) < 64 {
			return nil, fmt.Errorf("SIMPLEAUTH_SECRET must be at least 64 bytes (got %d)", len(decodedSecret))
		}
		return decodedSecret[:64], nil
	}

	// Try to read from file
	if _, err := os.Stat(secretPath); err != nil {
		return nil, fmt.Errorf("secret not configured (no SIMPLEAUTH_SECRET env var and no file at %s): %w", secretPath, err)
	}

	content, err := os.ReadFile(secretPath)
	if err != nil {
		return nil, err
	}
	if len(content) < 64 {
		return nil, fmt.Errorf("secret file at %s must be at least 64 bytes (got %d)", secretPath, len(content))
	}
	return content[:64], nil
}

// loadPasswordsFromEnv loads passwords from SIMPLEAUTH_USERS env var
// Format: SIMPLEAUTH_USERS="user1:password1,user2:password2"
func loadPasswordsFromEnv() (map[string]string, error) {
	passwords := make(map[string]string)
	users := os.Getenv("SIMPLEAUTH_USERS")
	if users == "" {
		return passwords, nil
	}

	pairs := strings.Split(users, ",")
	for _, pair := range pairs {
		parts := strings.SplitN(pair, ":", 2)
		if len(parts) != 2 {
			log.Printf("Warning: invalid user format '%s', expected 'username:password'", pair)
			continue
		}
		username := strings.ToLower(strings.TrimSpace(parts[0]))
		hash := strings.TrimSpace(parts[1])
		passwords[username] = hash
	}
	return passwords, nil
}

// getPasswords loads passwords from file or environment variable
func getPasswords(passwordPath string, usersEnv string) (map[string]string, error) {
	// If environment variable is set, use it
	if usersEnv != "" {
		passwords, err := loadPasswordsFromEnv()
		if err != nil {
			return nil, err
		}
		return passwords, nil
	}

	// Otherwise use password file
	if _, err := os.Stat(passwordPath); err != nil {
		return nil, err
	}

	f, err := os.Open(passwordPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	passwords := make(map[string]string)
	for scanner.Scan() {
		line := scanner.Text()
		// Skip empty lines and comments
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			username := strings.ToLower(parts[0])
			hash := parts[1]
			passwords[username] = hash
		} else {
			log.Printf("Warning: invalid password file line '%s' (expected 'username:hash')", line)
		}
	}
	return passwords, scanner.Err()
}

var startTime = time.Now()
var lifespan time.Duration
var cryptedPasswords map[string]string
var loginHtml []byte
var verbose bool

func debugf(fmt string, v ...any) {
	if verbose {
		log.Printf(fmt, v...)
	}
}

// clientIP extracts the client IP from the request.
// X-Real-IP is trusted because this runs behind a reverse proxy (Caddy)
// that overwrites it on every forward-auth subrequest.
func clientIP(req *http.Request) string {
	if ip := req.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

func authenticationValid(username, password string) bool {
	c := crypt.SHA256.New()
	if crypted, ok := cryptedPasswords[username]; ok {
		debugf("verifying password for username:%v", username)
		if err := c.Verify(crypted, []byte(password)); err == nil {
			debugf("password verification succeeded for username:%v", username)
			return true
		} else {
			debugf("password verification failed for username:%v error:%v", username, err)
			if strings.Contains(err.Error(), "invalid salt") {
				debugf("INVALID SALT FORMAT: This usually means dollar signs in hash were not wrapped in single quotes in the environment variable")
			}
		}
	} else {
		debugf("no hash found for username:%v", username)
	}
	return false
}

func usernameIfAuthenticated(req *http.Request) string {
	if authUsername, authPassword, ok := req.BasicAuth(); ok {
		authUsername = strings.ToLower(authUsername)
		valid := authenticationValid(authUsername, authPassword)
		debugf("basic auth valid:%v username:%v", valid, authUsername)
		if valid {
			return authUsername
		}
		// Explicit credentials were provided but failed — don't fall through
		// to weaker auth methods (cookie, IP allowlist)
		return ""
	}

	ncookies := 0
	for _, cookie := range req.Cookies() {
		if cookie.Name != cookieName {
			continue
		}
		ncookies++
		t, err := token.ParseString(cookie.Value)
		if err != nil {
			debugf("cookie %d parse error: %v", ncookies, err)
			continue
		}
		valid := t.Valid(secret)
		debugf("cookie %d valid:%v username:%v", ncookies, valid, t.Username)
		if valid {
			return t.Username
		}
	}
	if ncookies == 0 {
		debugf("no cookies")
	}

	// Check IP allowlist
	if ipAllowlist != nil {
		ip := clientIP(req)
		if username := ipAllowlist.Check(ip); username != "" {
			debugf("ip allowlist match ip:%s username:%s", ip, username)
			return username
		}
	}

	return ""
}

func rootHandler(w http.ResponseWriter, req *http.Request) {
	var status string
	username := usernameIfAuthenticated(req)
	login := req.Header.Get("X-Simpleauth-Login") == "true"

	if username == "" {
		status = "failed"
		debugf("authentication failed")
	} else {
		status = "succeeded"
		debugf("authentication succeeded for username:%v", username)
		w.Header().Set("X-Simpleauth-Username", username)

		if login {
			// Send back a token as a Set-Cookie header
			t := token.New(secret, username, time.Now().Add(lifespan))

			// Build Set-Cookie header with standard attributes
			cookieValue := fmt.Sprintf("%s=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=%d",
				cookieName, t.String(), int(lifespan.Seconds()))

			// Add domain if Caddy specified one (via header_up)
			if domain := req.Header.Get("X-Simpleauth-Domain"); domain != "" {
				cookieValue += fmt.Sprintf("; Domain=%s", domain)
			}

			w.Header().Set("Set-Cookie", cookieValue)

			// Add client IP to allowlist if this user triggers it
			if ipAllowlist != nil && ipAllowlistUsers[username] {
				ip := clientIP(req)
				ipAllowlist.Add(ip, username)
				log.Printf("ip allowlisted ip:%s username:%s", ip, username)
			}
		} else {
			// This is the only time simpleauth returns 200
			// That will cause Caddy to proceed with the original request
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
			http.Error(w, "Success", http.StatusOK)
			return
		}
		// Fall through to the 401 response, though,
		// so that Caddy will send our response back to the client,
		// which needs these headers to set the cookie and try again.
	}

	// Log authentication attempt in verbose mode
	if verbose {
		addr := clientIP(req)
		forwardedFor := req.Header.Get("X-Forwarded-For")
		debugf("auth attempt - client:%s forwarded:%s method:%s path:%s login:%v status:%s",
			addr, forwardedFor, req.Method, req.URL.Path, login, status)
	}

	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("X-Simpleauth-Authentication", status)
	// Prevent search engine indexing
	w.Header().Set("X-Robots-Tag", "noindex")
	// Prevent caching of authentication responses
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")

	// Return appropriate status code
	if username != "" && login {
		// Authentication succeeded in login mode - return 418 with Set-Cookie
		w.WriteHeader(http.StatusTeapot)
	} else {
		// Authentication failed - return 401
		w.WriteHeader(http.StatusUnauthorized)
	}

	w.Write(loginHtml)
}

// healthHandler returns health status for monitoring
func healthHandler(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	// Check if we have users and secret configured
	status := map[string]interface{}{
		"status":     "healthy",
		"users":      len(cryptedPasswords),
		"secret_set": len(secret) >= 64,
		"uptime":     time.Since(startTime).String(), // Actual uptime
	}

	if ipAllowlist != nil {
		status["allowlisted_ips"] = ipAllowlist.Len()
	}

	var errors []string
	if len(cryptedPasswords) == 0 {
		errors = append(errors, "no users configured")
	}
	if len(secret) < 64 {
		errors = append(errors, "secret not properly configured")
	}
	if len(errors) > 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		status["status"] = "unhealthy"
		status["errors"] = errors
	}

	json.NewEncoder(w).Encode(status)
}

func main() {
	// Support both flags and environment variables
	listen := flag.String(
		"listen",
		getEnvWithFallback("SIMPLEAUTH_LISTEN", ":8080"),
		"Bind address for incoming HTTP connections",
	)
	lifespanStr := flag.String(
		"lifespan",
		getEnvWithFallback("SIMPLEAUTH_LIFESPAN", "2400h"),
		"How long an issued token is valid (e.g., 100h, 30d)",
	)
	passwordPath := flag.String(
		"passwd",
		getEnvWithFallback("SIMPLEAUTH_PASSWORD_FILE", "/run/secrets/passwd"),
		"Path to a file containing passwords",
	)
	secretPath := flag.String(
		"secret",
		getEnvWithFallback("SIMPLEAUTH_SECRET_FILE", "/run/secrets/simpleauth.key"),
		"Path to a file containing some sort of secret, for signing requests",
	)
	htmlPath := flag.String(
		"html",
		getEnvWithFallback("SIMPLEAUTH_HTML_PATH", "web"),
		"Path to HTML files",
	)
	flag.BoolVar(
		&verbose,
		"verbose",
		os.Getenv("SIMPLEAUTH_VERBOSE") == "true",
		"Print verbose logs, for debugging",
	)
	flag.Parse()

	// Set cookie name from environment variable or use default
	cookieName = getEnvWithFallback("SIMPLEAUTH_COOKIE_NAME", DefaultCookieName)

	// Parse lifespan duration
	var err error
	lifespan, err = time.ParseDuration(*lifespanStr)
	if err != nil {
		log.Fatalf("Invalid lifespan duration: %v", err)
	}

	// Load passwords from file or environment
	usersEnv := os.Getenv("SIMPLEAUTH_USERS")
	cryptedPasswords, err = getPasswords(*passwordPath, usersEnv)
	if err != nil {
		log.Fatal(err)
	}

	// Load HTML
	loginHtml, err = os.ReadFile(path.Join(*htmlPath, "login.html"))
	if err != nil {
		log.Fatal(err)
	}

	// Load secret from environment variable or file
	secret, err = getSecret(*secretPath)
	if err != nil {
		log.Fatal(err)
	}

	if verbose {
		log.Printf("Loaded %d users", len(cryptedPasswords))
		if usersEnv != "" {
			log.Println("Using environment variable for users")
		} else {
			log.Printf("Using password file: %s", *passwordPath)
		}
		if os.Getenv("SIMPLEAUTH_SECRET") != "" {
			log.Println("Using SIMPLEAUTH_SECRET environment variable")
		} else {
			log.Printf("Using secret file: %s", *secretPath)
		}
	}

	// IP allowlist configuration
	if ipUsers := os.Getenv("SIMPLEAUTH_IP_ALLOWLIST_USERS"); ipUsers != "" {
		ipTTLStr := getEnvWithFallback("SIMPLEAUTH_IP_TTL", "24h")
		ipTTL, err := time.ParseDuration(ipTTLStr)
		if err != nil {
			log.Fatalf("Invalid SIMPLEAUTH_IP_TTL: %v", err)
		}
		if ipTTL <= 0 {
			log.Fatalf("SIMPLEAUTH_IP_TTL must be positive (got %s)", ipTTL)
		}

		ipAllowlistUsers = make(map[string]bool)
		for _, u := range strings.Split(ipUsers, ",") {
			u = strings.ToLower(strings.TrimSpace(u))
			if u == "" {
				continue
			}
			if _, ok := cryptedPasswords[u]; !ok {
				log.Fatalf("SIMPLEAUTH_IP_ALLOWLIST_USERS references unknown user: %s", u)
			}
			ipAllowlistUsers[u] = true
		}

		ipAllowlist = ipallow.New(ipTTL)
		log.Printf("IP allowlist enabled for users: %s (TTL: %s)", ipUsers, ipTTL)
	}

	http.HandleFunc("/", rootHandler)
	http.HandleFunc("/health", healthHandler)

	fmt.Println("listening on", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}
