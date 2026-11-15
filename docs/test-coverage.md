# Test Coverage Report

Generated: 2026-11-03 | Tests: 5147 | Total: 99.42% statement coverage

Measured across the full suite (unit + attack + fuzz + integration +
compliance) against `./internal/...`. Regenerate with `scripts/coverage.sh`.

## Package Summary

| Package | Coverage |
|---------|----------|
| `internal/useragent` | 100.00% |
| `internal/server` | 100.00% |
| `internal/seed` | 100.00% |
| `internal/sanitize` | 100.00% |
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
| `internal/frontend` | 100.00% |
| `internal/dpop` | 100.00% |
| `internal/deferwork` | 100.00% |
| `internal/cli` | 100.00% |
| `internal/cache` | 100.00% |
| `internal/audit` | 100.00% |
| `internal/alert` | 100.00% |
| `internal/adminapi` | 99.84% |
| `internal/config` | 99.79% |
| `internal/oauth2` | 99.74% |
| `cmd/admin-gateway` | 99.72% |
| `internal/handler` | 99.64% |
| `internal/honeypot` | 99.53% |
| `internal/jwt` | 99.30% |
| `internal/service` | 99.29% |
| `internal/keystore` | 99.25% |
| `internal/repository/postgres` | 99.06% |
| `internal/email` | 99.03% |
| `cmd/vault` | 98.45% |
| `internal/crypto` | 98.39% |
| `cmd/bridge` | 98.37% |
| `cmd/recover` | 98.15% |
| `internal/firstboot` | 96.88% |

## Uncovered Functions

| Function | File |
|----------|------|
| `main` | cmd/recover/main.go:134 |

## Low Coverage (1-74%)

| Function | File | Coverage |
|----------|------|----------|
| `hardenProcess` | cmd/recover/harden_linux.go:23 | 66.7% |
