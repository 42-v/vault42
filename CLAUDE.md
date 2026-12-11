# CLAUDE.md

## Project Overview

**Vault42** -- Production-grade Go JWT authentication/authorization microservice. PostgreSQL-backed, Kubernetes-deployed (Helm), HTTPS-only, single-origin. Full spec: `docs/spec.md`.

## Who works here

Every author pushes as the GitHub account `42-v`, so GitHub alone cannot say who made a pull request. The branch prefix says it. `scripts/check-origin.sh`, run by `.github/workflows/origin.yml` on every pull request into `main`, fails a PR whose commits disagree with its prefix and labels the PR with its author when they agree.

| Branch | Who | Every commit carries |
|---|---|---|
| `v/<topic>` | the maintainer, by hand | no Claude co-author |
| `local/<topic>` | a Claude session on the maintainer's machine | `Co-Authored-By: Claude <model> <noreply@anthropic.com>` |
| `tend/<topic>` | the tend loop, a local Claude session | the same trailer |
| `claude/<topic>` | a Claude session in the cloud (the Claude app, claude.ai/code) | the same trailer |
| `grok/<topic>` | the grok fleet | no Claude co-author |
| `dependabot/...` | Dependabot, and only a PR Dependabot opened | not checked; fixups from anyone land on its branches |

A commit GitHub made (a review suggestion applied, an edit in the web editor) is the maintainer's fixup and may sit on a Claude branch without the trailer. A pull request from a fork is an outside contributor's and passes as `by:external` whatever its branch is named. Forks and Dependabot run with a read-only token, so their PRs are checked but not labeled.

Rules for every session:

- **Work through a pull request.** Never push to `main` (it is protected), never merge, never push a tag: the maintainer merges, and releases are tag-driven (`CONTRIBUTING.md`).
- **Name the branch for who you are.** A cloud session's default `claude/` prefix is right; a session on the maintainer's machine uses `local/`.
- **End every commit with your own trailer**, naming the model you are, e.g. `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never copy another session's trailer.
- **This repository is public, and so is every branch and pull request pushed to it.** A vulnerability that can be exploited in a deployed vault42 is never pushed before the release that fixes it: not the fix, not a test that demonstrates it, not a commit message that names it. Stop and report it to the maintainer in the session; it is fixed on a branch that is pushed with the release (`SECURITY.md`, "How a security fix ships"). Hardening with nothing to exploit, tests, docs and tooling go through a normal pull request.
- **Say what you did not run.** The integration, compliance, honeypot and browser suites need a container runtime or a browser, which a cloud sandbox may not have, and "Suites CI cannot run" lists what CI only compiles. The PR description names the suites that ran and the ones that did not; a local session runs the rest and comments the result on the PR.
- **Some files are not published**: `.claude/`, `docs/TODO.md`, the spec draft, the dated security audits, the security review and the localhost profile (`.gitignore`). A clone from GitHub does not have them, and no published file may link to one; a few code comments still cite `docs/spec-draft.md` or `docs/localhost-profile.md` by name.

## Slash Commands

These live in `.claude/commands/`, which is not published; in a clone from GitHub, run the scripts below directly.

| Command | What it does |
|---------|-------------|
| `/test [scope]` | Run tests -- all, single package, single test, `count`, `fuzz`, `browser` |
| `/check` | Build + vet (`scripts/check.sh`) |
| `/commit` | Pre-commit check + commit (`scripts/precommit.sh` → stage → commit) |
| `/security` | Security scans: gosec, govulncheck, staticcheck, hadolint |
| `/coverage` | Generate coverage report → `docs/test-coverage.md` |
| `/stats` | Code stats: files, lines, tests |
| `/deploy` | Deploy dev environment (`scripts/deploy-dev.sh`) |
| `/todo` | Show project TODO list (`docs/TODO.md`) |

## Scripts

| Script | Output | Use |
|---|---|---|
| `scripts/build-all.sh` | `All builds OK` | Full build: Go + Vue + Docker images. Copies web/dist → internal/frontend/dist for go:embed. |
| `scripts/generate-secrets.sh` | secrets dir | Generate all production secrets (master key, HMAC, admin token, DB/Redis passwords, pepper). |
| `scripts/setup-microk8s.sh` | running cluster | Bootstrap Vault42 on MicroK8s (RPi5/Ubuntu Core). Generates secrets, installs Helm chart. |
| `scripts/check.sh` | `OK` or error | Go build + vet. Run after any Go change. |
| `scripts/t.sh [args]` | test summary | Run tests. No args = all. |
| `scripts/tcount.sh` | `N passed, N failed` | Count tests, show failures. |
| `scripts/loc.sh` | file/line/test counts | Code stats. |
| `scripts/precommit.sh` | structured report | **Run before every commit.** Exit 0 = safe. |
| `scripts/deploy-dev.sh` | full dev cluster | Certs + build + helm install. Access: `https://vault.localhost` |
| `scripts/readme-gen.sh` | `README.md updated` | Regenerate the README badges and `docs/badges.json`. `scripts/precommit.sh` runs the full form, which needs a container runtime; `--metrics-only` recounts the figures counted from the tree without one, and `TestBadgeFiguresMatchTheRepository` fails until a change that moves them has been recounted. |
| `scripts/security-scan.sh` | scan results | gosec + govulncheck + staticcheck + hadolint. |
| `scripts/coverage.sh` | coverage report | Outputs `docs/test-coverage.md`. |
| `scripts/dotnet-coverage.sh` | coverage table + gate | Builds and tests `packages/dotnet/Vault42.sln` under coverlet and fails below the floor (100.00, no exclusions file). Runs on every pull request that touches `packages/dotnet/`. |
| `scripts/fuzz-all.sh` | per-target summary | Fuzz every target in the tree, discovered from source (`--fuzztime`, `--parallel`, `--list`). Nightly. Fails closed on a target that exits 0 without fuzzing. |
| `scripts/check-release-drift.sh` | tagged, or `::error` | Fail once the version `main` names has gone 72 hours without its tag. Nightly. |
| `scripts/ci-build-image.sh` | built image | Build an image for CI scanning, retrying registry timeouts but failing fast on real build errors. Used by the nightly scan. |
| `scripts/check-origin.sh <branch> <opened-by> <same-repo> <base> <head>` | the PR's label, or `::error` | Check that a branch's prefix matches its commits' Co-Authored-By trailers ("Who works here"). Run by `.github/workflows/origin.yml` on every pull request into `main`, from the base branch's copy. |

## Architecture

`cmd/vault/main.go` entry point (also hosts the `vault ...` admin CLI). `cmd/admin-gateway/` is the mTLS admin gateway; `cmd/bridge/` is a standalone honeypot bridge proxy (stdlib only, does not import `internal/`); `cmd/recover/` is the offline erasure-recovery tool. All business logic in `internal/` (not importable). Layers: `handler/` (HTTP) → `service/` (logic) → `repository/` (DB, pgx). Supporting: `jwt/` (stdlib-only RS256/ES256, parsing, claims), `crypto/` (argon2id, AES, HMAC, TOTP, JWKS, DPoP, shared signing key loading), `kms/` (KEK envelope-unwrap oracle behind `POST /kms/unwrap`; per-kid KEKs via HKDF-SHA256, oracle-resistant), `middleware/` (auth, CORS, rate limit, fingerprint, IP access/geo-fencing, admin token, DPoP, RequireScope, LiveAccount), `adminapi/` (admin gateway HTTP layer), `rbac/` (admin role/permission checks), `cache/` (Redis/memory/Postgres), `config/`, `migrate/`, `oauth2/`, `email/` (go:embed HTML templates, SMTP + SendGrid adapters, per-app white-label), `audit/` (append-only event log + `retention.go`, the Art. 5(1)(e) purge sweeper), `cli/`, `seed/` (declarative JSON seeding for clients + users), `frontend/` (embedded Vue SPA), `honeypot/` (threat observation), `keystore/` (DB-backed signing key management with AES-256-GCM encryption at rest), `metrics/` (hand-rolled Prometheus text exposition). Frontend: `packages/vue/` (@vault42/vue composables + i18n plugin, 38 locales), `web/` (Vue 3 + Vite + Tailwind SPA).

Full details: `docs/architecture.md` | Config reference: `docs/config.md` | API reference: `docs/api.md`

## Key Design Rules

**Dependencies -- Minimal by design.** 3 direct deps: pgx, go-webauthn, x/crypto. Test-only: testcontainers and yaml.v3 (main module), chromedp (separate module `tests/browser/go.mod`). Everything else is stdlib or hand-rolled. Do NOT add dependencies without explicit approval.

**Stdlib replacements:** `internal/jwt` (JWT signing/parsing/validation), `internal/redis` (Redis RESP client + connection pool), `net/http.ServeMux` (router), `os.Getenv`+`os.ReadFile` (config), explicit functions (validation), `crypto/hmac` (TOTP), hand-rolled CORS/migrations/JWKS.

**Tokens:** Access = RS256 JWT, 5-15 min TTL, fingerprint-bound. Refresh = SHA256-hashed in Postgres, single-use, family tracking (replay → nuke family). Algorithm whitelist: RS256 only. Two signing key modes: file-based (`SIGNING_KEY_FILE`, default) or DB-backed (`VAULT_KEY_ROTATION_DB=true`) with encrypted storage and multi-pod refresh.

**Secrets:** All use `_FILE` suffix (path to file, not the value). With `VAULT_SECRET_FILE_CONSUME=true` the file is zeroed and removed after read (opt-in; default leaves it intact so a writable keyfile survives restarts). Master key exists only in process memory.

**DB roles:** `vault_mig` (DDL, startup only), `vault_app` (main API, column-level least privilege -- no UPDATE on user immutable fields, read-only on clients; `admin_config` is `SELECT, INSERT, UPDATE` for the first-boot token claim, AR-21), `vault_admin` (admin gateway -- column-level UPDATE on users limited to lock/unlock). Role escalation trigger on `auth.admin_users` prevents privilege escalation via SQL injection. Audit log is append-only at DB level.

**Cache:** Pluggable via `CACHE_BACKEND`: redis (prod), memory (dev), postgres (fallback). Auth never fails because cache is down.

**Profiles:** `production` (full), `embedded` (RPi5, ~60MB RAM), `dev` (extends production -- debug logging, auto-migrate, permissive CORS, 24h refresh TTL, 5s shutdown), `honeypot` (extends production -- debug logging, auto-migrate, embedded frontend, trap user detection + webhook alerts).

**Metrics:** Prometheus-compatible `/metrics` endpoint (`VAULT_METRICS_ENABLED=false` by default). Hand-rolled text exposition format in `internal/metrics/`. Exposes: argon2 semaphore (active/max/rejected), login (attempts/success/failed), token (issued/refreshed). On its own listener; the chart fences it with `metrics.networkPolicy.from`, and an empty list admits any pod (AR-20).

**Key Rotation:** Two modes: file-based (default, backward compatible via `SIGNING_KEY_FILE`) and DB-backed (`VAULT_KEY_ROTATION_DB=true`). DB mode stores keys encrypted (AES-256-GCM, kid as AAD) in PostgreSQL, all pods refresh every 60s. Key management (rotate, list, revoke) is performed exclusively via the admin gateway (`cmd/admin-gateway/`). Retired keys remain in JWKS for `VAULT_KEY_RETENTION_PERIOD` (default 1h).

**Registration:** `VAULT_REGISTRATION_ENABLED` (default: `true`) gates `POST /auth/register`. When `false`, returns 403 `registration_disabled`. `GET /auth/capabilities` exposes `registration_enabled`, `mfa_required`, and configured `oauth_providers` -- public, no auth. Admin gateway supports `VAULT_SEED_FILE` for declarative admin user seeding (same file as vault42, reads `admins[]` array).

**Branding:** Primary color `#00FF42` (neon green) on pure black (`#000000`). Set via `VAULT_PRIMARY_COLOR` (default: `#00FF42`). Email templates and Vue frontend follow this theme.

**Embedded frontend:** Vue SPA served from Go binary via `go:embed` (`internal/frontend/`). Off by default (`VAULT_SERVE_FRONTEND=false`). Enabled automatically in honeypot profile. Set `VAULT_SERVE_FRONTEND=true` to explicitly enable.

**Local dev:** Kubernetes + Helm. `scripts/deploy-dev.sh` does everything. Prerequisites: mkcert, docker, kubectl, helm, nginx-ingress.

## Security Invariants -- Never Violate

- **Constant-time comparison** (`crypto/subtle.ConstantTimeCompare`) for ALL secret/hash comparisons
- **User enumeration prevention**: identical responses for "user not found" and "wrong password"
- **No `kid` path traversal**: `kid` is UUID only, looked up from DB/memory
- **Ignore `jku`, `x5u`, `x5c` JWT headers entirely** -- keys from local JWKS only
- **Max JWT size**: 8KB enforced at parsing
- **Fingerprint**: SHA256(IP + User-Agent + Accept-Language + TLS-fingerprint)
- **Argon2id**: 46 MiB memory, 1 iteration, 1 parallelism (~150-200ms)
- **Limiter buckets**: every per-address limit and lockout counts `httputil.LimiterIP` (IPv4 exact, IPv6 `/64`), never the full address. `ClientIP` stays whole for fingerprint, audit and ipintel
- **Proxy headers read the last line**: a header a trusted proxy vouches for goes through `lastHeaderLine`, never `Header.Get`, which returns the client's own line behind a proxy that appends
- **Argon2id concurrency**: semaphore limits 4 concurrent operations (184 MiB peak); 503 server_busy when full -- dummy hash paths propagate ErrArgon2Overloaded (not discard) to prevent status-code-based user enumeration
- **Password min length**: 15 chars (NIST SP 800-63B Rev 4), no composition rules, HIBP breach check
- **PKCE S256 enforced** on all OAuth2 flows, strict redirect URI matching (no wildcards)
- **WebAuthn ceremony UV comes from the assertion**: `parsed.Response.AuthenticatorData.Flags.UserVerified()`, never the credential `ValidateLogin` returns (since go-webauthn 0.18 its `UserVerified` is the record's latched value). The UV downgrade gate and the AAL/`amr` decision both read it
- **HttpOnly + Secure + SameSite=Strict** cookies; Secure flag derived from TLS state (not profile)

## Privacy Invariants -- Never Violate

- **Erasure must delete, not rely on `ON DELETE CASCADE`.** Account erasure scrubs the user row with an `UPDATE` (foreign keys must stay valid), so the cascade on `totp_secrets` / `webauthn_credentials` / `backup_codes` **never fires**. Anything hanging off `user_id` has to be deleted explicitly in `ErasureService.DeleteAccount` or it survives the erasure. Adding a new user-linked table means adding it to that cascade *and* to `erasure_test.go`.
- **A repo method named `Delete*` may not delete.** `BackupCodeRepo.DeleteAllForUser` runs `UPDATE ... SET used=true` (the regeneration path); erasure must call `PurgeAllForUser`. Check the SQL before trusting a name, and assert erasure with a **row count against a real Postgres** — a mock that records "the method was called" passes whether or not the row is gone.
- **Tombstone before you purge.** The erasure cascade spans eleven stores with no transaction. Scrub the user row *first*: a mid-cascade failure must leave a dead account with data pending deletion, never a live account whose MFA has been destroyed. Every step is idempotent so the operation can be re-run.
- **Consent is only affirmative when the value actually changes.** `GET /user/identity` returns the bare bool, so clients round-trip it. Re-stamping any submitted value as `source=profile` would launder an imported (pre-ticked) flag into Art. 7 consent. Go through `ReconcileMarketingConsent`, never `StampMarketingConsent` directly from a handler.
- **`PUT /user/identity` is a full replace.** An omitted `marketing_emails` must preserve the stored `ConsentRecord`, or a save from a client without a checkbox destroys a recorded withdrawal.
- **A secret passed to a service must be copied.** `config.ZeroBytes` wipes the config slice in place; a service holding that same array ends up with 32 zero bytes — still a valid AES-256 key length, so it encrypts happily and the data is unrecoverable. Take the copies at the **top of `main`**, before any consumer, and pass those everywhere — `keystore.New`, `NewAuthService`, `NewAuthHandler`, `NewHandler` and the identity/blob/erasure services all retain the slice they are handed.
- **The integration suite does not test the DB privilege model.** `tests/integration` connects as the container owner (a superuser) AND `stripRoleGrants()` deletes every `GRANT`/`REVOKE` before applying migrations. So a missing grant is invisible: account erasure was dead in production (`vault_app` had no `UPDATE(email)` on `auth.users`, and Postgres rejects the whole statement if one target column is denied) while the suite stayed green. Any new SQL that writes a column or table must have its grant checked, and anything on the erasure path belongs in `TestVaultAppRolePrivileges`, which connects as the **real role** with the **real grants**.
- **Never store a consent flag without provenance.** Art. 7(1) requires the controller to *demonstrate* consent; a bare bool cannot. Use `IdentityData.StampMarketingConsent(granted, source, origin)`, never assign `MarketingEmails` directly.
- **`import` and `legacy` consent are not consent.** A migrated flag may be a default the user never saw (pre-ticked box, column default). `ConsentRecord.Affirmative()` is the only authority, and `IdentityService.MarketingAllowed` is the only sanctioned gate for a campaign sender. Both fail closed.
- **Audit entries are exempt from erasure** (Art. 17(3)(b)/(e)) and are therefore bounded by time instead: `VAULT_AUDIT_RETENTION_DAYS` + the sweeper. Do not add PII to an audit entry that the retention horizon would not eventually clear.
- **An access token outlives the erasure that invalidated it.** `middleware.Auth` validates
  signature, issuer, audience and type and never reads the database, so a token minted before
  `DELETE /user/account` keeps verifying for the rest of its TTL. Every route that can put
  personal data back onto a tombstoned row therefore runs `middleware.LiveAccount`, wired as the
  `authedWrite` / `confirmedWrite` route builders in `internal/server/server.go`. A new
  create-or-update route under `/user/` or `/auth/2fa/` must use one of those or be given a
  reason in `tests/spec/erasure_write_guard_test.go`, which fails the build otherwise. `DELETE
  /user/account` is deliberately NOT guarded: re-running an interrupted erasure is how it is
  finished, and its password check is skipped on a tombstone because the scrub removed the password.
  The challenge route builders carry the guard too: `middleware.AuthChallenge` accepts an access
  token as well, so a challenge route is reachable after erasure.
  That guard looks before the handler runs, so an erasure can land between it and the write. A
  service writing personal data takes `SetLiveCheck` and calls `undoIfErased` after the write.
- **`docs/PRIVACY.md` is a promise, not a description.** If it says the code does something, the code must do it. Changing erasure, retention or consent behaviour means updating it in the same commit.

## Testing

Ten layers: unit (`tests/unit/`, `internal/`), attack simulation (`tests/attack/`, 60+ vector files), compliance (`tests/compliance/`, NIST + OWASP + OpenSSF Scorecard checks, testcontainers), integration (`tests/integration/`, testcontainers), fuzz (29 targets: `tests/fuzz/` and beside their packages, swept nightly by `scripts/fuzz-all.sh`), browser (`tests/browser/`, separate go.mod, chromedp), honeypot E2E (`tests/honeypot/`, bridge + trap flows), frontend unit (`web/src/__tests__/`, Vitest + Vue Test Utils), frontend integration, and the .NET SDK suites (`packages/dotnet/tests/`, xunit, gated at 100.00% line coverage). Coverage is one canonical full-suite number (`scripts/coverage.sh` → `docs/test-coverage.md`); shared plumbing in `scripts/lib/coverage-env.sh` keeps the badge, `docs/badges.json`, and the report in sync. Needs a container runtime (auto-detects the rootless podman socket). Attack cheatsheet: `docs/cheatsheet.md`.

## Commit Guide

**Format**: `type(scope): description` -- [Conventional Commits](https://www.conventionalcommits.org/), enforced by commitlint.

**Types**: feat, fix, docs, style, refactor, perf, test, build, ci, chore, revert, security, compliance (`commitlint.config.js`).

**Rules**: imperative mood, no period, header at most 100 characters and body lines at most 100 (commitlint's conventional defaults; subject case is free). Stage specific files (never `git add .`). Never commit secrets/keys/creds.

**Workflow**: `scripts/precommit.sh` → verify OK → `git add <files>` → `git commit -m "type(scope): description"`.

## Documentation Sync

When making changes that affect public behavior (new features, config vars, middleware, API endpoints, security invariants), **you must update all affected docs in the same commit or PR**. Check each of these:

| Document | What to update |
|----------|---------------|
| `docs/config.md` | New/changed env vars, defaults, descriptions |
| `docs/architecture.md` | Middleware chain, package descriptions, request lifecycle |
| `docs/spec.md` | Feature specifications, config tables, protocol details |
| `docs/deployment-guide.md` | Deployment examples, Helm values, proxy/infra config |
| `docs/api.md` | New/changed HTTP endpoints, request/response schemas |
| `README.md` | Features list, architecture tree, security section |
| `CLAUDE.md` | Architecture summary, key design rules, security invariants |
| `docs/cheatsheet.md` | New attack vectors or test scenarios |
| `docs/admin-gateway.md` | Admin gateway RBAC, endpoints, config, deployment |
| `docs/security.md` | Accepted risks (AR-N entries) -- **all** accepted security tradeoffs go here |

Do NOT defer docs to a follow-up -- ship code and docs together.

## Known Gaps

The maintainer tracks them in `docs/TODO.md` (security hardening, missing features, code cleanup, v2 deferrals), which is not published. A gap you find goes in your PR description, or, if it is exploitable, to the maintainer as above.
