package ipallow

import (
	"testing"
	"time"
)

func TestAddAndCheck(t *testing.T) {
	a := New(1 * time.Hour)
	defer a.Stop()

	a.Add("192.168.1.1", "alice")
	if got := a.Check("192.168.1.1"); got != "alice" {
		t.Errorf("Check = %q, want %q", got, "alice")
	}
}

func TestCheckMiss(t *testing.T) {
	a := New(1 * time.Hour)
	defer a.Stop()

	if got := a.Check("10.0.0.1"); got != "" {
		t.Errorf("Check unknown IP = %q, want empty", got)
	}
}

func TestExpiry(t *testing.T) {
	a := New(10 * time.Millisecond)
	defer a.Stop()

	a.Add("192.168.1.1", "alice")
	time.Sleep(20 * time.Millisecond)

	if got := a.Check("192.168.1.1"); got != "" {
		t.Errorf("Check expired IP = %q, want empty", got)
	}
}

func TestLen(t *testing.T) {
	a := New(1 * time.Hour)
	defer a.Stop()

	a.Add("10.0.0.1", "alice")
	a.Add("10.0.0.2", "bob")
	if got := a.Len(); got != 2 {
		t.Errorf("Len = %d, want 2", got)
	}
}

func TestAddRefreshes(t *testing.T) {
	a := New(50 * time.Millisecond)
	defer a.Stop()

	a.Add("192.168.1.1", "alice")
	time.Sleep(30 * time.Millisecond)
	// Re-add to refresh TTL
	a.Add("192.168.1.1", "alice")
	time.Sleep(30 * time.Millisecond)

	if got := a.Check("192.168.1.1"); got != "alice" {
		t.Errorf("Check after refresh = %q, want %q", got, "alice")
	}
}
