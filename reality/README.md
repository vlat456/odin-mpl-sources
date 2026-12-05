# third_party/reality — vendored fork (odin)

**Pinned upstream:** `github.com/xtls/reality` @
`v0.0.0-20260322125925-9234c772ba8f`
**Fork reason:** odin ADR-067 / gh #409. The exit's Reality listener must
observe *whether a connection passed Reality's embedded-auth check* without
re-implementing that crypto (СУПЕР-ПРАВИЛО №1: one auth owner). The fork adds a
single seam; upstream has no such hook.

## What the fork adds (the whole delta)

`third_party/patches/reality-authseam.patch` (45 lines, 2 hunks):

1. `common.go` — exported `type AuthVerifier interface { SetAuthed(authed bool) }`.
2. `tls.go` — one call site inside `Server`'s auth critical section (after the
   embedded-auth decision, under the mutex): if the `DialContext`-returned
   target implements `AuthVerifier`, it receives the verdict
   (`authed = hs.c.conn == conn`). Early-break paths (non-TLS / non-TLS1.3 /
   off-pool SNI) never reach it → `SetAuthed` is not called = unauthed.

`go.mod` carries `replace github.com/xtls/reality => ./third_party/reality`.

## Update procedure (MANDATORY — read before touching the pin)

Any deliberate `xtls/reality` bump MUST re-apply the patch in the SAME commit.

```sh
# 1. Re-copy the new upstream sources over third_party/reality
#    (source: $(go env GOMODCACHE)/github.com/xtls/reality@<new version>),
#    preserving our go.mod replace.
# 2. Re-apply the seam patch (from inside third_party/reality):
cd third_party/reality && patch -p1 < ../patches/reality-authseam.patch
# 3. If upstream touched the auth block, hand-merge that one hunk.
# 4. Verify — the seam guard tests must be green:
go build ./... && go test ./internal/tunnel/ -run 'TestSeam'
```

## Compile barrier (fail-closed)

The forked symbol `reality.AuthVerifier` is referenced by `internal/tunnel`
(the seam test's compile assertion now; the production lazy conn from CD-3). A
vanilla upstream — or a lost `replace` directive — fails `go build ./...`
loudly. A silent runtime regression is impossible. **Never** run
`go get -u github.com/xtls/reality` without re-applying the patch in the same
commit.

## Canon

- ADR-067 `docs/architecture/adr/ADR-067-reality-cover-decoupling.md`
  (Standing Liabilities).
- Gotcha `docs/reference/context.md` §11 #135.
