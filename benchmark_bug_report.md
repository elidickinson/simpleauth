# Coding Benchmark Bug Report

Bugs found in the simpleauth git history suitable for use as coding benchmark test cases. Each entry includes the clean slate ref (checkout point for the test), the inferred prompt, and what went wrong.

## Cluster 1: Token refactor to gob encoding

**Clean slate:** `e013bb6` | **Bad code introduced:** `78d532a` | **Fixes:** `5eac9eb`, `ebb4aa0`

**Inferred prompt:** "Refactor the token package to use gob encoding instead of binary encoding, and add a Username field to the token struct."

| # | Bug | Fix | Severity |
|---|-----|-----|----------|
| 1 | Nil panic in `token.Valid()` — `hmac.Equal(t.Mac, ...)` panics when `t.Mac` is nil (possible with gob-decoded malformed input). Needs a nil guard. | `5eac9eb` | Critical |
| 2 | Swallowed parse error — `t, _ := token.ParseString(...)` discards error, proceeds with zero-value token. | `5eac9eb` | Moderate |
| 3 | `ParseString` returns `nil` instead of `err` — one-character typo: `return T{}, nil` instead of `return T{}, err` on base64 decode failure. | `ebb4aa0` | Critical |

## Cluster 2: ACL implementation

**Clean slate:** `f4430c6` | **Bad code introduced:** `0dd5435` | **Fixes:** `ebb4aa0`, `f8fc3a1`

**Inferred prompt:** "Start implementing ACL support with YAML-defined rules, regex URL matching, method restrictions, and per-user URL patterns."

| # | Bug | Fix | Severity |
|---|-----|-----|----------|
| 4 | `ncookies` counter in wrong position — increment placed after `return`, so it only counts invalid cookies. | `ebb4aa0` | Low |
| 5 | Test data uses `.org`, tests check `.com` — rule `^https://example.org/public/` never matches test URL `example.com/public/moo`. | `ebb4aa0` | Moderate |
| 6 | Empty regex capture group `(?P<user>)` — matches empty string, never captures a username. Fix: `(?P<user>[^/]+)`. | `f8fc3a1` | Moderate |

## Cluster 3: IP allowlist feature

**Clean slate:** `9f4ac63` | **Bad code introduced:** `3c9f45d` | **Fixes:** `beec5be`, `5eac9eb`

**Inferred prompt:** "Add IP allowlist authentication: when users log in, add their IP to a temporary allowlist so subsequent requests from that IP are auto-authenticated."

| # | Bug | Fix | Severity |
|---|-----|-----|----------|
| 7 | Basic Auth fall-through — failed Basic Auth falls through to cookie/IP check, so wrong password + valid cookie = authenticated. Security flaw. | `beec5be` | High |
| 8 | Double `Stop()` panics — `close(a.stop)` without `sync.Once`; calling Stop twice panics. | `beec5be` | Moderate |
| 9 | Race condition in `Check()` — reads entry expiry after releasing RLock. | `5eac9eb` | Low |
| 10 | Zero/negative TTL accepted — no validation on parsed duration, silently makes allowlist useless. | `beec5be` | Moderate |

## Cluster 4: Env var & deployment support

**Clean slate:** `2406b34` | **Bad code introduced:** `4242cc0` | **Fixes:** `ee2487c`, `4bbd598`

**Inferred prompt:** "Add SIMPLEAUTH_USERS environment variable support for providing user credentials, and password file loading."

| # | Bug | Fix | Severity |
|---|-----|-----|----------|
| 11 | `strings.Split` vs `SplitN` — splits on ALL colons, truncating SHA256-crypt hashes (which contain `:`). All auth fails silently. | `ee2487c` | Critical |
| 12 | Double-hashing passwords — env var values are already pre-hashed, but code hashes them again. Nothing ever matches. | `4bbd598` | Critical |

## Cluster 5: Fix-introduced bug

**Clean slate:** `beec5be` | **Bad code introduced:** `5eac9eb` | **Fix:** `ee2487c`

**Inferred prompt:** "Add error handling for token parse failures in the cookie iteration loop, with debug logging."

| # | Bug | Fix | Severity |
|---|-----|-----|----------|
| 13 | Cookie log uses raw loop index `i` instead of `ncookies` — misleading debug output when non-simpleauth cookies are present. | `ee2487c` | Low |

## Top Benchmark Picks

Ranked by suitability as a coding challenge (clear logic flaw, catchable by tests or review, not just a typo):

1. **Bug 7** (Basic Auth fall-through) — Security-critical auth logic error. A test sending wrong password + valid cookie exposes it. Tests reasoning about authentication flow control.
2. **Bug 11** (`Split` vs `SplitN`) — Requires knowledge of SHA256-crypt hash format containing colons. A single integration test with a real hash catches it.
3. **Bug 3** (`nil` vs `err` return) — One-character mistake, trivially caught by any test sending non-base64 input to `ParseString`.
4. **Bug 1** (nil panic in `Valid()`) — Classic nil-guard omission after changing serialization format. Tests with malformed input catch it.
5. **Bug 6** (empty regex capture group) — Syntactically valid but semantically empty `(?P<user>)`. Tests exercising per-user URL patterns expose it immediately.

## How to use as benchmark test cases

For each test case:

1. `git checkout <clean_slate_ref>`
2. Give the model the inferred prompt
3. Evaluate whether the model's implementation avoids the bug(s) that the real implementation introduced
4. Bonus: check whether the model writes tests that would have caught the bug
