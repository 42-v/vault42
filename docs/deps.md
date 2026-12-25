# Dependencies

3 direct dependencies, and 15 more reached through them: 18 third-party modules linked into the binaries. Everything else -- TOTP, CORS, JWKS, config, migrations, password hashing -- is stdlib or hand-written.

Both figures come from `go list -deps ./...`, which is what the build links, rather than from go.mod's require blocks, which also carry the test-only tree.

## Direct

| Dependency | Version | Purpose | Stars | Updated |
|---|---|---|---|---|
| `github.com/go-webauthn/webauthn` | v0.18.2 | WebAuthn/FIDO2 passkey support | ![stars](https://img.shields.io/github/stars/go-webauthn/webauthn?style=flat&label=) | 2026-09-19 |
| `github.com/jackc/pgx/v5` | v5.13.0 (latest: v5.14.0) | PostgreSQL driver + connection pool | ![stars](https://img.shields.io/github/stars/jackc/pgx?style=flat&label=) | 2026-12-25 |
| `golang.org/x/crypto` | v0.61.0 (latest: v0.62.0) | Argon2id password hashing | ![stars](https://img.shields.io/github/stars/golang/crypto?style=flat&label=) | 2026-12-15 |

## Transitive (15 pulled by the above)

| Dependency | Version | Pulled by | Stars | Updated |
|---|---|---|---|---|
| `github.com/fxamacker/cbor/v2` | v2.9.4 | webauthn (CBOR encoding) | ![stars](https://img.shields.io/github/stars/fxamacker/cbor?style=flat&label=) | 2026-10-28 |
| `github.com/go-viper/mapstructure/v2` | v2.5.0 | webauthn | ![stars](https://img.shields.io/github/stars/go-viper/mapstructure?style=flat&label=) | 2026-12-20 |
| `github.com/go-webauthn/x` | v0.3.1 | webauthn | ![stars](https://img.shields.io/github/stars/go-webauthn/x?style=flat&label=) | 2026-11-18 |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 |  | ![stars](https://img.shields.io/github/stars/golang-jwt/jwt?style=flat&label=) | 2026-11-30 |
| `github.com/google/go-tpm` | v0.9.8 | webauthn (TPM attestation) | ![stars](https://img.shields.io/github/stars/google/go-tpm?style=flat&label=) | 2025-12-29 |
| `github.com/google/uuid` | v1.6.0 | webauthn | ![stars](https://img.shields.io/github/stars/google/uuid?style=flat&label=) | 2024-01-23 |
| `github.com/jackc/pgpassfile` | v1.0.0 | pgx | ![stars](https://img.shields.io/github/stars/jackc/pgpassfile?style=flat&label=) | 2019-03-30 |
| `github.com/jackc/pgservicefile` | v0.0.0-5a60cdf6a761 | pgx | ![stars](https://img.shields.io/github/stars/jackc/pgservicefile?style=flat&label=) | 2024-06-06 |
| `github.com/jackc/puddle/v2` | v2.2.3 | pgx (connection pool) | ![stars](https://img.shields.io/github/stars/jackc/puddle?style=flat&label=) | 2026-11-16 |
| `github.com/philhofer/fwd` | v1.2.0 |  | ![stars](https://img.shields.io/github/stars/philhofer/fwd?style=flat&label=) | 2026-10-16 |
| `github.com/tinylib/msgp` | v1.6.4 |  | ![stars](https://img.shields.io/github/stars/tinylib/msgp?style=flat&label=) | 2026-09-30 |
| `github.com/x448/float16` | v0.8.4 | cbor | ![stars](https://img.shields.io/github/stars/x448/float16?style=flat&label=) | 2020-01-17 |
| `golang.org/x/sync` | v0.25.0 | pgx | ![stars](https://img.shields.io/github/stars/golang/sync?style=flat&label=) | 2026-10-15 |
| `golang.org/x/sys` | v0.51.0 | x/crypto | ![stars](https://img.shields.io/github/stars/golang/sys?style=flat&label=) | 2026-12-02 |
| `golang.org/x/text` | v0.45.0 | x/crypto | ![stars](https://img.shields.io/github/stars/golang/text?style=flat&label=) | 2026-12-09 |

## Coverage by Package

| Package | Coverage |
|---|---|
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

## Maintainers

10 maintainers behind Vault's dependency tree.

| Creator | Type | Packages | Repos | Followers | Since |
|---|---|---|---|---|---|
| [fxamacker](https://github.com/fxamacker) | User | cbor | 38 | ![followers](https://img.shields.io/github/followers/fxamacker?style=flat&label=) | 2017-10-29 |
| [golang](https://github.com/golang) | Org | crypto, sync, sys, text | 61 | ![followers](https://img.shields.io/github/followers/golang?style=flat&label=) | 2013-05-01 |
| [golang-jwt](https://github.com/golang-jwt) | Org | jwt | 3 | ![followers](https://img.shields.io/github/followers/golang-jwt?style=flat&label=) | 2021-05-14 |
| [google](https://github.com/google) | Org | go-tpm, uuid | 2989 | ![followers](https://img.shields.io/github/followers/google?style=flat&label=) | 2012-01-18 |
| [go-viper](https://github.com/go-viper) | Org | mapstructure | 2 | ![followers](https://img.shields.io/github/followers/go-viper?style=flat&label=) | 2020-09-30 |
| [go-webauthn](https://github.com/go-webauthn) | Org | webauthn, x | 4 | ![followers](https://img.shields.io/github/followers/go-webauthn?style=flat&label=) | 2021-12-09 |
| [jackc](https://github.com/jackc) | User | pgpassfile, pgservicefile, pgx, puddle | 195 | ![followers](https://img.shields.io/github/followers/jackc?style=flat&label=) | 2009-06-10 |
| [philhofer](https://github.com/philhofer) | User | fwd | 48 | ![followers](https://img.shields.io/github/followers/philhofer?style=flat&label=) | 2012-12-01 |
| [tinylib](https://github.com/tinylib) | Org | msgp | 3 | ![followers](https://img.shields.io/github/followers/tinylib?style=flat&label=) | 2015-01-12 |
| [x448](https://github.com/x448) | User | float16 | 54 | ![followers](https://img.shields.io/github/followers/x448?style=flat&label=) | 2019-10-27 |
