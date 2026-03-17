package token

import (
	"testing"
	"time"
)

func TestToken(t *testing.T) {
	secret := []byte("bloop")
	username := "rodney"
	token := New(secret, username, time.Now().Add(10*time.Second))

	if token.Username != username {
		t.Error("Wrong username")
	}
	if !token.Valid(secret) {
		t.Error("Not valid")
	}

	tokenStr := token.String()
	if nt, err := ParseString(tokenStr); err != nil {
		t.Error("ParseString", err)
	} else if nt.Username != token.Username {
		t.Error("Decoded username wrong")
	}
}

func TestExpired(t *testing.T) {
	secret := []byte("bloop")
	username := "rodney"
	token := New(secret, username, time.Now().Add(-10*time.Second))

	if token.Valid(secret) {
		t.Error("Expired token still valid")
	}
}

func TestWrongSecret(t *testing.T) {
	secretA := []byte("secret-a")
	secretB := []byte("secret-b")
	tok := New(secretA, "rodney", time.Now().Add(10*time.Second))

	if tok.Valid(secretB) {
		t.Error("Token valid with wrong secret")
	}
	if !tok.Valid(secretA) {
		t.Error("Token invalid with correct secret")
	}
}

func TestParseStringMalformed(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"invalid base64", "not-valid-base64!@#$"},
		{"truncated gob", "AAAA"},
		{"empty string", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := ParseString(tc.input)
			if err == nil {
				// If ParseString didn't error, the token must not validate
				if tok.Valid([]byte("any-secret")) {
					t.Error("Malformed input produced a valid token")
				}
			}
		})
	}
}

func TestNilMacNotValid(t *testing.T) {
	tok := T{
		Username:   "rodney",
		Expiration: time.Now().Add(10 * time.Second),
		Mac:        nil,
	}
	if tok.Valid([]byte("any-secret")) {
		t.Error("Token with nil Mac should not be valid")
	}
}
