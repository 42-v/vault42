# Test Coverage Report

Generated: 2026-12-24 | Tests: 5582 | Total: 99.67% statement coverage

Measured across the full suite (unit + attack + fuzz + integration +
compliance) against `./internal/...`. Regenerate with `scripts/coverage.sh`.

## Package Summary

| Package | Coverage |
|---------|----------|
| `internal/useragent` | 100.00% |
| `internal/server` | 100.00% |
| `internal/seed` | 100.00% |
| `internal/sanitize` | 100.00% |
| `internal/revocation` | 100.00% |
| `internal/redis` | 100.00% |
| `internal/rbac` | 100.00% |
| `internal/outbound` | 100.00% |
| `internal/model` | 100.00% |
| `internal/migrate` | 100.00% |
| `internal/middleware` | 100.00% |
| `internal/metrics` | 100.00% |
| `internal/kms` | 100.00% |
| `internal/ipintel` | 100.00% |
| `internal/httputil` | 100.00% |
| `internal/honeypot` | 100.00% |
| `internal/frontend` | 100.00% |
| `internal/forwarded` | 100.00% |
| `internal/dpop` | 100.00% |
| `internal/deferwork` | 100.00% |
| `internal/config` | 100.00% |
| `internal/cli` | 100.00% |
| `internal/cache` | 100.00% |
| `internal/audit` | 100.00% |
| `internal/alert` | 100.00% |
| `internal/repository/postgres` | 99.93% |
| `internal/adminapi` | 99.88% |
| `internal/oauth2` | 99.75% |
| `internal/handler` | 99.75% |
| `cmd/admin-gateway` | 99.73% |
| `cmd/bridge` | 99.70% |
| `internal/email` | 99.64% |
| `internal/keystore` | 99.63% |
| `internal/service` | 99.36% |
| `internal/jwt` | 99.36% |
| `cmd/recover` | 98.56% |
| `cmd/vault` | 98.55% |
| `internal/crypto` | 98.41% |
| `internal/firstboot` | 96.88% |

## Uncovered Functions

| Function | File |
|----------|------|
| `main` | cmd/recover/main.go:166 |

## Low Coverage (1-74%)

| Function | File | Coverage |
|----------|------|----------|
| `hardenProcess` | cmd/recover/harden_linux.go:23 | 66.7% |
