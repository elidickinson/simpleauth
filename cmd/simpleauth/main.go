package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"git.woozle.org/neale/simpleauth/pkg/ipallow"
	"git.woozle.org/neale/simpleauth/pkg/token"
	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/bcrypt"
)

// DefaultCookieName uses the real "__Http-" cookie prefix: browsers enforce
// Secure + HttpOnly for it, preventing JavaScript from setting or overwriting
// the cookie (unlike the more common __Host- prefix, __Http- allows a Domain
// attribute, which the optional X-Simpleauth-Domain feature needs).
const DefaultCookieName = "__Http-simpleauth-token"

// bcryptCost is the bcrypt work factor for hashing inline plaintext passwords at startup.
const bcryptCost = 12

const (
	authFailureLimit  = 5
	authFailureWindow = 5 * time.Minute
)

var (
	secret           []byte
	cookieName       string
	ipAllowlist      *ipallow.Allowlist
	ipAllowlistUsers map[string]bool
)

type Config struct {
	Server   ServerConfig   `toml:"server"`
	Users    UsersConfig    `toml:"users"`
	IPAllow  IPAllowConfig  `toml:"ip_allowlist"`
	Security SecurityConfig `toml:"security"`
}

type ServerConfig struct {
	Listen         string        `toml:"listen"`
	Lifespan       string        `toml:"lifespan"`
	lifespan       time.Duration // parsed in Validate; valid after Validate()
	CookieName     string        `toml:"cookie_name"`
	HTMLPath       string        `toml:"html_path"`
	Verbose        bool          `toml:"verbose"`
	ClientIPHeader string        `toml:"client_ip_header"`
	TrustedProxies []string      `toml:"trusted_proxies"`
	trustedProxies []*net.IPNet  // parsed in Validate; valid after Validate()
}

type UsersConfig struct {
	File   string      `toml:"file"`
	Inline []UserEntry `toml:"inline,omitempty"`
}

type UserEntry struct {
	Name  string `toml:"name"`
	Hash  string `toml:"hash"`
	Plain string `toml:"plain,omitempty"`
}

type IPAllowConfig struct {
	Users []string      `toml:"users"`
	TTL   string        `toml:"ttl"`
	ttl   time.Duration // parsed in Validate; valid after Validate()
}

type SecurityConfig struct {
	SecretFile string `toml:"secret_file,omitempty"`
	SecretEnv  string `toml:"secret_env,omitempty"`
}

func loadConfig(path string) (*Config, error) {
	if path == "" {
		path = "/etc/simpleauth/config.toml"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}
	var cfg Config
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return nil, fmt.Errorf("parsing TOML %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("unknown config keys: %v", undecoded)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	// Server defaults
	if c.Server.Listen == "" {
		c.Server.Listen = ":8080"
	}
	if c.Server.Lifespan == "" {
		c.Server.Lifespan = "2400h"
	}
	var err error
	c.Server.lifespan, err = time.ParseDuration(c.Server.Lifespan)
	if err != nil {
		return fmt.Errorf("invalid server.lifespan %q: %w", c.Server.Lifespan, err)
	}
	if c.Server.lifespan <= 0 {
		return fmt.Errorf("server.lifespan must be positive")
	}
	if c.Server.CookieName == "" {
		c.Server.CookieName = DefaultCookieName
	}
	if c.Server.HTMLPath == "" {
		c.Server.HTMLPath = "web"
	}
	if c.Server.ClientIPHeader == "" {
		c.Server.ClientIPHeader = "X-Simpleauth-Client-IP"
	}
	// Every request arrives from the reverse proxy, so without this the proxy's own
	// address stands in for every client: rate limiting collapses to one shared
	// bucket and ip_allowlist would allowlist the proxy itself.
	if len(c.Server.TrustedProxies) == 0 {
		return fmt.Errorf("server.trusted_proxies must list the reverse proxy's direct peer IP or CIDR (e.g. [\"127.0.0.1/32\"] same-host, or the Docker network CIDR when containerized)")
	}
	c.Server.trustedProxies = nil
	for _, cidr := range c.Server.TrustedProxies {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			return fmt.Errorf("server.trusted_proxies contains empty entry")
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			if ip := net.ParseIP(cidr); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				ipNet = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
			} else {
				return fmt.Errorf("invalid server.trusted_proxies entry %q: %w", cidr, err)
			}
		}
		c.Server.trustedProxies = append(c.Server.trustedProxies, ipNet)
	}

	// Users: require at least one source
	if c.Users.File == "" && len(c.Users.Inline) == 0 {
		return fmt.Errorf("at least one of users.file or users.inline must be set")
	}

	// IP allowlist: enabled if users list non-empty
	if len(c.IPAllow.Users) == 0 && c.IPAllow.TTL != "" {
		return fmt.Errorf("ip_allowlist.ttl set but no users configured")
	}
	if len(c.IPAllow.Users) > 0 {
		if c.IPAllow.TTL == "" {
			c.IPAllow.TTL = "24h"
		}
		c.IPAllow.ttl, err = time.ParseDuration(c.IPAllow.TTL)
		if err != nil {
			return fmt.Errorf("invalid ip_allowlist.ttl %q: %w", c.IPAllow.TTL, err)
		}
		if c.IPAllow.ttl <= 0 {
			return fmt.Errorf("ip_allowlist.ttl must be positive")
		}
	}

	// Secret: exactly one of file or env must be set
	hasFile := c.Security.SecretFile != ""
	hasEnv := c.Security.SecretEnv != ""
	if hasFile == hasEnv {
		return fmt.Errorf("exactly one of security.secret_file or security.secret_env must be set (got file=%q env=%q)", c.Security.SecretFile, c.Security.SecretEnv)
	}
	if hasEnv {
		if val := os.Getenv(c.Security.SecretEnv); val == "" {
			return fmt.Errorf("security.secret_env %q is set but environment variable is empty or unset", c.Security.SecretEnv)
		}
	}

	return nil
}

func (c *Config) getSecret() ([]byte, error) {
	if c.Security.SecretEnv != "" {
		val := os.Getenv(c.Security.SecretEnv)
		decoded, err := base64.StdEncoding.DecodeString(val)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 in env %s: %w", c.Security.SecretEnv, err)
		}
		if len(decoded) < 64 {
			return nil, fmt.Errorf("secret from env %s must be ≥64 bytes (got %d)", c.Security.SecretEnv, len(decoded))
		}
		return decoded[:64], nil
	}
	// secret_file
	data, err := os.ReadFile(c.Security.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("reading secret file %s: %w", c.Security.SecretFile, err)
	}
	if len(data) < 64 {
		return nil, fmt.Errorf("secret file %s must be ≥64 bytes (got %d)", c.Security.SecretFile, len(data))
	}
	return data[:64], nil
}

func (c *Config) getPasswords() (map[string]string, error) {
	passwords := make(map[string]string)

	// Inline users
	for _, u := range c.Users.Inline {
		name := strings.ToLower(strings.TrimSpace(u.Name))
		if name == "" {
			return nil, fmt.Errorf("inline user entry missing name")
		}
		switch {
		case u.Plain != "" && u.Hash != "":
			return nil, fmt.Errorf("inline user %s has both plain and hash set (choose one)", name)
		case u.Plain != "":
			hash, err := hashPassword(u.Plain)
			if err != nil {
				return nil, fmt.Errorf("hashing inline user %s: %w", name, err)
			}
			passwords[name] = hash
		case u.Hash != "":
			if _, err := bcrypt.Cost([]byte(u.Hash)); err != nil {
				return nil, fmt.Errorf("inline user %s has non-bcrypt hash (regenerate with 'go run ./cmd/crypt')", name)
			}
			passwords[name] = u.Hash
		default:
			return nil, fmt.Errorf("inline user %s has neither plain nor hash set", name)
		}
	}

	// File users (no override of inline)
	if c.Users.File != "" {
		fileMap, err := loadPasswordsFromFile(c.Users.File)
		if err != nil {
			return nil, err
		}
		for name, hash := range fileMap {
			if _, exists := passwords[name]; !exists {
				passwords[name] = hash
			}
		}
	}

	if len(passwords) == 0 {
		return nil, fmt.Errorf("no users configured (users.file may be empty and users.inline missing valid entries)")
	}
	return passwords, nil
}

func loadPasswordsFromFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	passwords := make(map[string]string)
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid line %d in passwd file: missing ':' separator", lineNum)
		}
		username := strings.ToLower(strings.TrimSpace(parts[0]))
		hash := strings.TrimSpace(parts[1])
		if username == "" || hash == "" {
			return nil, fmt.Errorf("invalid line %d in passwd file: empty username or hash", lineNum)
		}
		if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return nil, fmt.Errorf("line %d in passwd file: non-bcrypt hash for user %s (regenerate with 'go run ./cmd/crypt')", lineNum, username)
		}
		passwords[username] = hash
	}
	return passwords, scanner.Err()
}

func hashPassword(plain string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

var startTime = time.Now()
var lifespan time.Duration
var cryptedPasswords map[string]string
var loginHtml []byte
var verbose bool
var clientIPHeader string
var trustedProxies []*net.IPNet
var authFailures = make(map[string][]time.Time)
var authFailuresMu sync.Mutex

func debugf(format string, v ...any) {
	if verbose {
		log.Printf(format, v...)
	}
}

func remoteIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

func trustedProxy(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, proxy := range trustedProxies {
		if proxy.Contains(parsed) {
			return true
		}
	}
	return false
}

// clientIP returns the address requests are attributed to. A direct peer that
// isn't a declared proxy is the client itself. A declared proxy must supply
// exactly one client IP; anything else leaves every request looking like it
// came from the proxy, so it is reported rather than guessed at.
func clientIP(req *http.Request) (string, error) {
	remote := remoteIP(req)
	if !trustedProxy(remote) {
		return remote, nil
	}
	headerValue := strings.TrimSpace(req.Header.Get(clientIPHeader))
	switch {
	case headerValue == "":
		return "", fmt.Errorf("trusted proxy %s sent no %s header", remote, clientIPHeader)
	case strings.Contains(headerValue, ","):
		return "", fmt.Errorf("trusted proxy %s sent multi-value %s header %q", remote, clientIPHeader, headerValue)
	}
	ip := net.ParseIP(headerValue)
	if ip == nil {
		return "", fmt.Errorf("trusted proxy %s sent invalid %s header %q", remote, clientIPHeader, headerValue)
	}
	return ip.String(), nil
}

func authenticationValid(username, password string) bool {
	hash, ok := cryptedPasswords[username]
	if !ok {
		debugf("no hash found for username:%v", username)
		return false
	}
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err == nil {
		debugf("password verification succeeded for username:%v", username)
		return true
	}
	debugf("password verification failed for username:%v error:%v", username, err)
	return false
}

func authRateLimited(key string) bool {
	now := time.Now()
	cutoff := now.Add(-authFailureWindow)

	authFailuresMu.Lock()
	defer authFailuresMu.Unlock()

	failures := authFailures[key][:0]
	for _, failure := range authFailures[key] {
		if failure.After(cutoff) {
			failures = append(failures, failure)
		}
	}
	if len(failures) == 0 {
		delete(authFailures, key)
		return false
	}
	authFailures[key] = failures
	return len(failures) >= authFailureLimit
}

func recordAuthFailure(key string) {
	now := time.Now()
	cutoff := now.Add(-authFailureWindow)

	authFailuresMu.Lock()
	for k, failures := range authFailures {
		kept := failures[:0]
		for _, failure := range failures {
			if failure.After(cutoff) {
				kept = append(kept, failure)
			}
		}
		if len(kept) == 0 {
			delete(authFailures, k)
		} else {
			authFailures[k] = kept
		}
	}
	authFailures[key] = append(authFailures[key], now)
	authFailuresMu.Unlock()
}

func usernameIfAuthenticated(req *http.Request, clientIP string) (string, bool) {
	if authUsername, authPassword, ok := req.BasicAuth(); ok {
		authUsername = strings.ToLower(authUsername)
		key := clientIP
		if authRateLimited(key) {
			debugf("basic auth rate limited username:%v", authUsername)
			return "", true
		}
		if authenticationValid(authUsername, authPassword) {
			debugf("basic auth succeeded username:%v", authUsername)
			return authUsername, false
		}
		// Count failures for real users only; unknown-username attempts can't
		// succeed, so don't let username-guessing burn the shared per-IP budget.
		if _, known := cryptedPasswords[authUsername]; known {
			recordAuthFailure(key)
		}
		debugf("basic auth failed username:%v", authUsername)
		return "", false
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
			return t.Username, false
		}
	}
	if ncookies == 0 {
		debugf("no cookies")
	}

	if ipAllowlist != nil {
		if username := ipAllowlist.Check(clientIP); username != "" {
			debugf("ip allowlist match ip:%s username:%s", clientIP, username)
			return username, false
		}
	}
	return "", false
}

// proxyMisconfigured reports a proxy that did not identify the client. The
// detail (which proxy, what it sent) goes to the log rather than the response,
// so the reply doesn't expose internal addresses to whoever is browsing.
func proxyMisconfigured(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Robots-Tag", "noindex")
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, "<!doctype html><title>Configuration error</title>"+
		"<h1>Configuration error</h1>"+
		"<p>The reverse proxy in front of this site is not sending the "+
		"<code>%s</code> header, so requests cannot be identified. "+
		"Logins are refused until this is fixed.</p>"+
		"<p>If you administer this site, see the server log for details.</p>\n",
		html.EscapeString(clientIPHeader))
}

func rootHandler(w http.ResponseWriter, req *http.Request) {
	ip, err := clientIP(req)
	if err != nil {
		log.Printf("rejecting request: %v (check the proxy sets %s to one client IP)", err, clientIPHeader)
		proxyMisconfigured(w)
		return
	}

	var status string
	username, rateLimited := usernameIfAuthenticated(req, ip)
	login := req.Header.Get("X-Simpleauth-Login") == "true"

	if username == "" {
		status = "failed"
		debugf("authentication failed")
	} else {
		status = "succeeded"
		debugf("authentication succeeded for username:%v", username)
		w.Header().Set("X-Simpleauth-Username", username)

		if login {
			t := token.New(secret, username, time.Now().Add(lifespan))
			cookieValue := fmt.Sprintf("%s=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=%d",
				cookieName, t.String(), int(lifespan.Seconds()))
			if domain := req.Header.Get("X-Simpleauth-Domain"); domain != "" {
				// Sanitize: reject domains containing semicolons or control chars
				if strings.ContainsAny(domain, ";\r\n\t ") {
					log.Printf("warning: invalid X-Simpleauth-Domain %q (contains illegal characters), ignoring", domain)
				} else {
					cookieValue += fmt.Sprintf("; Domain=%s", domain)
				}
			}
			w.Header().Set("Set-Cookie", cookieValue)
			if ipAllowlist != nil && ipAllowlistUsers[username] {
				ipAllowlist.Add(ip, username)
				log.Printf("ip allowlisted ip:%s username:%s", ip, username)
			}
		} else {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Robots-Tag", "noindex")
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	if verbose {
		forwardedFor := req.Header.Get("X-Forwarded-For")
		debugf("auth attempt - client:%s forwarded:%s method:%s path:%s login:%v status:%s",
			ip, forwardedFor, req.Method, req.URL.Path, login, status)
	}

	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("X-Simpleauth-Authentication", status)
	w.Header().Set("X-Robots-Tag", "noindex")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")

	if rateLimited {
		w.WriteHeader(http.StatusTooManyRequests)
	} else if username != "" && login {
		w.WriteHeader(http.StatusTeapot)
	} else {
		w.WriteHeader(http.StatusUnauthorized)
	}
	w.Write(loginHtml)
}

func healthHandler(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Robots-Tag", "noindex")
	status := map[string]interface{}{
		"status": "healthy",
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
	}
	json.NewEncoder(w).Encode(status)
}

func main() {
	configPath := flag.String("config", "/etc/simpleauth/config.toml", "Path to config.toml")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatal("Config error: ", err)
	}

	// Durations already parsed and validated in cfg.Validate()
	lifespan = cfg.Server.lifespan
	cookieName = cfg.Server.CookieName
	verbose = cfg.Server.Verbose
	clientIPHeader = cfg.Server.ClientIPHeader
	trustedProxies = cfg.Server.trustedProxies

	secret, err = cfg.getSecret()
	if err != nil {
		log.Fatal("Secret error: ", err)
	}

	cryptedPasswords, err = cfg.getPasswords()
	if err != nil {
		log.Fatal("Users error: ", err)
	}

	loginHtml, err = os.ReadFile(path.Join(cfg.Server.HTMLPath, "login.html"))
	if err != nil {
		log.Fatal("HTML error: ", err)
	}

	// IP allowlist: enabled if users list non-empty
	if len(cfg.IPAllow.Users) > 0 {
		ipTTL := cfg.IPAllow.ttl
		ipAllowlistUsers = make(map[string]bool)
		for _, u := range cfg.IPAllow.Users {
			u = strings.ToLower(strings.TrimSpace(u))
			if u == "" {
				log.Fatal("ip_allowlist.users contains empty entry")
			}
			if _, ok := cryptedPasswords[u]; !ok {
				log.Fatalf("ip_allowlist.users references unknown user: %s", u)
			}
			ipAllowlistUsers[u] = true
		}
		ipAllowlist = ipallow.New(ipTTL)
		log.Printf("IP allowlist enabled for users: %v (TTL: %s)", cfg.IPAllow.Users, cfg.IPAllow.TTL)
	}

	sourceDesc := cfg.Users.File
	if sourceDesc == "" && len(cfg.Users.Inline) > 0 {
		sourceDesc = "inline users"
	}
	log.Printf("Loaded %d user(s) from %s", len(cryptedPasswords), sourceDesc)
	if verbose && len(cfg.Users.Inline) > 0 {
		log.Printf("Note: inline plaintext passwords are hashed at startup (dev only)")
	}

	http.HandleFunc("/", rootHandler)
	http.HandleFunc("/health", healthHandler)

	server := &http.Server{
		Addr:              cfg.Server.Listen,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	fmt.Println("listening on", cfg.Server.Listen)
	log.Fatal(server.ListenAndServe())
}
