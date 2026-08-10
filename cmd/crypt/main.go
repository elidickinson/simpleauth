// Command crypt generates bcrypt password hashes for simpleauth users files.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

// cost matches the simpleauth server's bcryptCost (cmd/simpleauth/main.go).
const cost = 12

const maxPasswordLen = 72 // bcrypt truncates beyond this; reject instead

func main() {
	fromStdin := flag.Bool("password-stdin", false, "read the password from stdin (for scripts)")
	fromTTY := flag.Bool("password", false, "prompt for the password with echo off (default when stdin is a terminal)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: crypt [-password | -password-stdin] USERNAME > passwd\n"+
			"  Generate a bcrypt password hash for USERNAME.\n\n"+
			"  With no flags and a terminal, prompts for the password with echo off.\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if len(flag.Args()) != 1 {
		flag.Usage()
		log.Fatal("exactly one USERNAME is required")
	}
	username := flag.Args()[0]
	if strings.Contains(username, ":") {
		log.Fatal("USERNAME must not contain ':'")
	}
	if *fromStdin && *fromTTY {
		log.Fatal("choose -password or -password-stdin, not both")
	}

	password, err := readPassword(*fromStdin, term.IsTerminal(int(os.Stdin.Fd())) || *fromTTY)
	if err != nil {
		log.Fatal(err)
	}
	if password == "" {
		log.Fatal("password must not be empty")
	}
	if len(password) > maxPasswordLen {
		log.Fatalf("password is %d bytes, bcrypt supports at most %d", len(password), maxPasswordLen)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s:%s\n", username, hash)
}

// readPassword returns the password without echoing it. useTTY decides the
// mechanism: a terminal prompt on /dev/tty (so the operator sees it even when
// stdin is redirected), otherwise the first line of stdin.
func readPassword(fromStdin, ttyOK bool) (string, error) {
	if !fromStdin && ttyOK {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return "", fmt.Errorf("no controlling terminal; use -password-stdin and pipe the password: %w", err)
		}
		defer tty.Close()
		fmt.Fprint(tty, "Password: ")
		pw, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprint(tty, "\n")
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(pw), nil
	}
	if !fromStdin && !ttyOK {
		return "", fmt.Errorf("stdin is not a terminal; use -password-stdin and pipe the password")
	}
	sc := bufio.NewScanner(os.Stdin)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		return "", fmt.Errorf("no password on stdin")
	}
	return strings.TrimRight(sc.Text(), "\r"), nil
}
