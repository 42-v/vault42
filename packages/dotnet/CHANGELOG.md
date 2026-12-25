# Vault42 .NET SDK — Changelog

## 1.4.1 — 2026-12-25

No changes to either package. The version follows the server.

## 1.4.0 — 2026-12-24

### Fixed -- security

- **`VaultAuthService` now binds the login to the tab that started it (V42C-16).**
  `LoginAsync` keeps 32 random bytes of state and a 32-byte PKCE verifier in
  `sessionStorage` and sends `app_state` and the verifier's S256 `code_challenge`;
  `HandleCallbackAsync` refuses a callback whose `state` is missing or differs (constant-time
  compare), clears both whatever the outcome, and sends `code_verifier` on the exchange. A
  code planted by a link the user did not start is no longer exchanged. This needs a Vault
  server that echoes `app_state` (1.4.0 and later); an older one never returns `state`, so
  every callback is refused.
- **The bearer token goes only to listed origins (V42C-15).** `AddVaultAuthorization`'s handler
  attaches the token, and refreshes on a 401, only for the Authority's origin and those in the new
  `ApiOrigins` option. An app that calls another API through it must list that origin.
- **The authority must be https (V42C-14).** `AddVaultAuth` throws for http, a bare host or any
  other scheme; http stays allowed on a loopback host.

## 1.3.0 — 2026-12-12

### Changed -- read before upgrading the Vault server past 1.2.0

- **Client-credentials tokens are no longer accepted by default.** The server now issues them
  with `token_type=client` where it used to issue `Bearer`, and `VaultAuthenticationHandler`
  accepts `Bearer` only. Until now a token from `POST /client/token` authenticated on any
  `[Authorize]` endpoint with `Identity.Name` set to a client id, and nothing separated it
  from a user. An API that service clients call directly opts in with
  `options.AcceptedTokenTypes.Add(VaultTokenTypes.Client)` and branches on
  `User.IsClientCredentials()`.

### Added

- **`VaultAuthenticationOptions.MintAudience`.** The handler could not validate a
  `POST /mint` token under any configuration: it pinned one audience and required
  `token_type=Bearer`, while `docs/relying-parties.md` told relying parties to accept both
  audiences. Set it to the server's `VAULT_MINT_AUDIENCE` to accept minted tokens. Type and
  audience are checked as a pair, so a minted token must carry the mint audience and every
  other token the Vault's own.
- **`VaultAuthenticationOptions.AcceptedTokenTypes`**, `VaultTokenTypes`, and the
  `GetTokenType()`, `IsClientCredentials()`, `IsMinted()` and `GetMintedBy()` extensions.
  `2fa_challenge` is refused even if it is added to the set.

## 1.0.1 — 2026-08-20

The first release of these packages that a pull request has ever built. Until now the
solution was compiled by exactly one thing, the release workflow, after the tag had
already been pushed; CI now builds and tests it on every change and gates it on coverage.

### Fixed

- **`ClaimsPrincipal.HasScope(...)` and `GetScopes()` returned false and empty for every
  token the Vault issues.** `VaultAuthenticationHandler` read the `roles` and `scopes`
  arrays out of `JwtSecurityToken.Claims`, which flattens a JSON array into one claim per
  element, so deserialising the first as `string[]` threw on every real token and the
  throw was swallowed as "non-array claim, skip". Scope-based authorization with this
  package denied everything. Both arrays are now read from the payload, where an array is
  still an array.
- **`MapRolesToClaims = false` was a no-op.** Roles reached the principal through
  `JwtSecurityTokenHandler.DefaultInboundClaimTypeMap` rather than through this package,
  so turning the option off changed nothing -- and an application that clears that map,
  the usual way to stop the library renaming claims, lost roles entirely. The option now
  removes what the inbound map added, and the handler's own mapping works with the map
  cleared.

### Removed

- `VaultErrorResponse`, which was declared, never referenced and never deserialised into.

### Tests

- 46 to 247 tests; 53.08% to 100.00% line coverage of the shipped source. The additions
  are behavioural: the authentication handler is driven through `AuthenticateAsync` and
  `ChallengeAsync` with real RS256 tokens against a real `VaultJwksManager`, the CS-13
  retry rules through `SendAsync` rather than through the private predicate, and
  `VaultAuthCallback` through a `Renderer`. Tokens carrying a `jku`, `x5u`, `x5c` or `jwk`
  header are assembled and signed by hand, because `SecurityTokenDescriptor.
  AdditionalHeaderClaims` is ignored by `JwtSecurityTokenHandler` and a test built that
  way would have passed whether or not the handler rejected the header.

### Dependencies

- Microsoft.CodeAnalysis.NetAnalyzers 10.0.203 to 10.0.400, Roslynator.Analyzers 4.15.0 to
  4.16.1, SonarAnalyzer.CSharp 10.24.0 to 10.32.0, Microsoft.SourceLink.GitHub 10.0.203 to
  10.0.400, Microsoft.IdentityModel.Tokens and System.IdentityModel.Tokens.Jwt 8.17.0 to
  8.22.0, the ASP.NET Core Components packages 10.0.7 to 10.0.11, Microsoft.NET.Test.Sdk
  18.5.0 to 18.9.0 and xunit.runner.visualstudio 3.1.5 to 4.0.0.

## 1.0.0 — 2026-08-14

Version lockstep with the vault42 server, and the first release whose published packages carry
their documentation.

Both packages move 0.2.0 to 1.0.0 because `scripts/version-bump.sh` propagates one VERSION across
the chart, the Vue package, the web app and both csproj files, and the release workflow packs and
pushes them from that same number. The gap between 0.2.0 and the server's version was not a
statement about SDK stability, it was drift.

### Added

- `GenerateDocumentationFile` on both `Vault42.AspNetCore` and `Vault42.Blazor`. The XML doc
  comments were already written and had never been shipped, so consumers got no IntelliSense from
  a package whose source was 82% documented.
- `VaultJwksManager` and `VaultFingerprintValidator` in `Vault42.AspNetCore`.
- Blazor auth surface: `VaultAuthService`, `VaultAuthCallback`, `VaultAuthorizationMessageHandler`
  and `VaultBlazorExtensions`, with `VaultAuthenticationStateProvider` extended to match.

### Notes

- `VaultAuthenticationHandler` requires `token_type=Bearer` on every access token (CS-4). The Go
  issuer has always emitted it; the handler used to accept its absence.
- The SDK tracks the HTTP API, which 1.0.0 freezes under the stability contract in `docs/spec.md`
  section 0. A breaking change to a route, field, error code, status code or environment variable
  now costs a major bump.

## 0.2.0 — 2026-04-25

Security re-audit ship. **Breaking** for net8 consumers; defense-in-depth + dependency uplift for everyone else. The audit findings this release closes are itemised under **Security** below.

### Breaking

- **Dropped `net8.0` target.** Both `Vault42.AspNetCore` and `Vault42.Blazor` now target `net10.0` only. Pin `0.1.x` for net8 consumers.
- **`RefreshTokenStorage` default changed** to `HttpOnlyCookieOnly` for `Vault42.Blazor`. Apps that depended on the old default (sessionStorage) must explicitly set `options.RefreshStorage = RefreshTokenStorage.SessionStorage` and accept the documented XSS risk. See README "RefreshStorage trade-offs".
- **`VaultAuthenticationOptions.RequireHttpsMetadata = true`** by default for `Vault42.AspNetCore`. `AddVault` now throws when `Authority` is non-HTTPS. Set `RequireHttpsMetadata = false` for local dev only.
- **`VaultAuthorizationMessageHandler` only auto-retries safe HTTP methods** (`GET`/`HEAD`/`OPTIONS`) on 401. Apps that relied on auto-retry of `POST`/`PATCH`/`DELETE` must handle the 401 themselves.

### Security

- Removed transitive HIGH-severity vuln `Microsoft.Bcl.Memory 9.0.0` (GHSA-73j8-2gch-69rq) by dropping net8.0 + bumping IdentityModel.
- Bumped `Microsoft.IdentityModel.Tokens` and `System.IdentityModel.Tokens.Jwt` 8.7.0 → 8.17.0.
- Bumped `Microsoft.AspNetCore.Components.Authorization`, `Components.Web`, `Extensions.Http` to 10.0.7.
- JWKS validator (`VaultJwksManager`) now rejects: keys with `use=enc`, keys with declared `alg ≠ RS256`, RSA modulus < 2048 bits, response bodies > `MaxJwksBytes` (default 1 MiB).
- JWKS HTTP client honours `JwksHttpTimeout` (default 10 s) instead of the framework default of 100 s.
- `VaultAuthenticationHandler.HandleChallengeAsync` uses boundary-aware path-prefix matching — `/login` no longer matches `/login-other-route`.
- `SecurityTokenException.Message` is no longer leaked into 401 `WWW-Authenticate` / `AuthenticateResult.Failure`. Validation reasons (`expired`, `bad signature`, etc.) are logged at debug; the response carries a generic `invalid_token`.
- Refresh tokens default to the `HttpOnly + Secure + SameSite=Strict` cookie path; refresh token never written to JS-readable storage unless explicitly opted in via `RefreshTokenStorage.SessionStorage`.
- `TokenRequest` JSON serialization now omits null fields (`refresh_token`, `code`, etc.) to support the cookie-only refresh flow.

### Packaging

- `<EnablePackageValidation>true</EnablePackageValidation>`.
- `<Deterministic>true</Deterministic>` + `<ContinuousIntegrationBuild>` (CI-gated) for reproducible builds.
- `Microsoft.SourceLink.GitHub` 10.0.203 (PrivateAssets=all) — symbol packages (`.snupkg`) embed source link to GitHub.
- `<EmbedUntrackedSources>true</EmbedUntrackedSources>`.
- Shared `packages/dotnet/README.md` shipped inside both `.nupkg` files via `<PackageReadmeFile>`.
- nuspec embeds `<repository url=... type=git commit=...>`.
- `<Authors>` corrected to `42-v`.

### Dev

- Test SDK `Microsoft.NET.Test.Sdk` bumped 17.12.0 → 18.5.0.
- `xunit.runner.visualstudio` bumped 2.8.2 → 3.1.5 (xunit kept on 2.9.3; v3 deferred).
- 17 new hardening tests under `Hardening/` (auth, JWKS, refresh storage, retry idempotency).
- All NuGet production dependencies signature-verified by `dotnet nuget verify --all` (NuGet.org Microsoft repository signature).

## 0.1.1 — prior release line

Initial release line; multi-target net8.0 + net10.0. See git history.
