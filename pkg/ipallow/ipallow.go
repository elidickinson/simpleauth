package ipallow

import (
	"sync"
	"time"
)

type entry struct {
	Username string
	Expiry   time.Time
}

// Allowlist maintains an in-memory set of IP addresses that are
// pre-authenticated, each with a TTL. Thread-safe.
type Allowlist struct {
	mu       sync.RWMutex
	entries  map[string]entry
	ttl      time.Duration
	stop     chan struct{}
	stopOnce sync.Once
}

// New creates an Allowlist with the given TTL and starts a background
// goroutine that purges expired entries every minute.
func New(ttl time.Duration) *Allowlist {
	a := &Allowlist{
		entries: make(map[string]entry),
		ttl:     ttl,
		stop:    make(chan struct{}),
	}
	go a.cleanup()
	return a
}

// Add adds or refreshes an IP in the allowlist.
func (a *Allowlist) Add(ip, username string) {
	a.mu.Lock()
	a.entries[ip] = entry{Username: username, Expiry: time.Now().Add(a.ttl)}
	a.mu.Unlock()
}

// Check returns the username for an allowlisted IP, or "" if not found or expired.
func (a *Allowlist) Check(ip string) string {
	a.mu.RLock()
	e, ok := a.entries[ip]
	expired := time.Now().After(e.Expiry)
	a.mu.RUnlock()
	if !ok || expired {
		return ""
	}
	return e.Username
}

// Len returns the number of entries (including any not yet purged).
func (a *Allowlist) Len() int {
	a.mu.RLock()
	n := len(a.entries)
	a.mu.RUnlock()
	return n
}

// Stop terminates the background cleanup goroutine. Safe to call multiple times.
func (a *Allowlist) Stop() {
	a.stopOnce.Do(func() { close(a.stop) })
}

func (a *Allowlist) cleanup() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			a.mu.Lock()
			now := time.Now()
			for ip, e := range a.entries {
				if now.After(e.Expiry) {
					delete(a.entries, ip)
				}
			}
			a.mu.Unlock()
		case <-a.stop:
			return
		}
	}
}
