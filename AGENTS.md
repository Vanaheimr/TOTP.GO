# TOTP.GO

Go implementation (`module github.com/Vanaheimr/TOTP.GO`, `package totp`) of the
Open Charging Technology TOTP token format v1.0 and HTTP authentication binding v1.0.

## Frozen format rules

- **Never "improve" token derivation.** Modulo bias (`% len(alphabetRunes)`),
  hash-as-ring-buffer (`(offset + i) % len(digest)`), and unsigned 64-bit slot
  wraparound (`slot - 1` at slot 0 → `math.MaxUint64`) are frozen by deployed
  verifiers.
- **Zero external dependencies.** Keep `go.mod` free of third-party dependencies
  (Go 1.24+ stdlib provides `crypto/sha3`, `crypto/hmac`, `crypto/subtle`, and
  `crypto/tls`).
- **Exact specification whitespace.** Use `whitespace.go` (the 24 spec whitespace
  characters; never `unicode.IsSpace`, which trims U+0085). Reject U+0085 and
  U+FEFF wherever they appear.
- **Vendored vectors (`tests/vectors/*.json`)** are mirrored from
  `OpenChargingTechnology/Whitepapers` via `generate-test-vectors.py --mirror`.
  Never edit the JSON files by hand.

## Build & test

```bash
go vet ./...
go test -race -v ./...
```
