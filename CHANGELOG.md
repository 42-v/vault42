# Changelog

## 1.4.1 (2026-12-25)

### Fixed

* **The web app lost its header links after signing out.** After Sign Out, Revoke All or a password
  change the header had no links until a reload, a sign-in without one still showed none, and another
  open tab on the home page kept its spinner. The header is now restored in every open tab.

* **`@vault42/vue`: a session restore could undo a newer sign-in.** `init()` or a token refresh still
  waiting for the server when the user signed in cleared the new session when it failed, or replaced
  it when it succeeded, including between the password and the second factor. A sign-out during a
  restore could bring the session back. A result from before the last sign-in or sign-out is now
  dropped, and the calls that change the refresh cookie run one after another, so a sign-in waits for
  a refresh that is already on its way. A sign-in call answered with 401 is no longer sent a second
  time.

* **The admin pages had no reachable menu on a narrow screen.** Below 768px the button that opens the
  sidebar was off the screen together with it, so the other pages and Logout could not be reached.

### Changed

* **Development dependencies.** glob 14.0.6 (GHSA-qxr8-q827-836c, GHSA-c6wh-w8c3-cv3g),
  postcss-selector-parser 7.1.8 (GHSA-67xj-gfww-g738) and semver 7.8.6 (GHSA-rfgr-cjwv-66j6). Only
  build, lint and test tools use them; nothing in a release artifact changes.

* **The browser end-to-end suite runs against the current web app again.** Its selectors predated the
  `vault42-` prefix. It also covers a reload, revoking all sessions with two tabs open, and a social
  sign-in callback nobody asked for. The admin specs match the admin pages again and can present the
  client certificate the gateway asks for (`ADMIN_CLIENT_CERT`, `ADMIN_CLIENT_KEY`).

## 1.4.0 (2026-12-25)

The fixes from the security review of 1.3.0, two additions, and the queued
dependency updates. Three migrations (053 to 055). Four changes can need work
from an operator or a client: JSON bodies must be labeled, Vault42.Blazor sends
the token only to listed origins, `SIGNING_KEY_FILE` may hold nothing but the
key, and a revoked admin has to leave the seed file before the upgrade. See
`docs/UPGRADING.md`.

### Added

* **A revocation feed for relying parties** (`GET /revocations`, off by default behind
  `VAULT_REVOCATION_FEED`). A service that verifies tokens against the JWKS had no way to learn of a
  ban or a sign-out before the token expired. The feed lists the accounts whose tokens stopped
  counting within the last token lifetime, for service clients holding the new scope
  `revocations:read`; `docs/relying-parties.md` section 3 has a client. Migration 055.

* **An admin's sessions can be ended without deleting the account** (V42C-3):
  `POST /admin/admins/{id}/sessions/revoke` (`admins:revoke`) and a Sign Out button on the Admins
  page. On the caller's own account the session in use stays.

### Fixed -- security

* **A blob upload could be replayed as a signing key (V42C-1).** Blobs and
  signing keys are sealed under one master key, so whoever could write
  `auth.signing_keys` as an application role could insert a row whose
  ciphertext was a blob they had uploaded, and JWKS published the key in it.
  `Refresh` now loads a row only when its kid is the one derived from its public
  key, and the PEM loader refuses bytes around the block. An active row that
  fails stops the refresh; a retired one is skipped and logged. **Breaking for a
  `SIGNING_KEY_FILE` with text around the key:** it stops the start.

* **Cache entries that grant something were not all sealed (V42C-2, V42C-21).**
  A writer on the cache backend could plant an `oauth_link:` record and attach
  their own provider identity to any account, or keep a banned user's token
  working through `acctstate:` and `clientactive:`. All three families are
  sealed under the server's HMAC secret like the reset and verification links.
  Links and entries written before the upgrade read as absent.

* **A mailed login code verified for another account (V42C-5).** The stored
  value covered the code alone, so a cache writer could copy their own entry
  over the victim's. It now covers the account and the challenge. A code mailed
  in the five minutes before an upgrade has to be sent again.

* **Smaller admin-plane findings.** The dashboard's "Revoke All" said admin
  sessions and signed out every user; it says so now (V42C-3). A rejected
  gateway request stored up to 1 MiB of caller-chosen path per audit row, without
  a limit; it is cut to 256 bytes and capped at 60 rows a minute per source
  (V42C-4). A revoked admin named in `VAULT_SEED_FILE` came back at the next
  restart with the seed password (V42C-6); its marker rows are written by the
  admin plane only (migration 054). The login refuses cross-site posts
  (V42C-8). A TOTP setup or verify in flight could undo or replace the owner's
  enrollment (V42C-9). `cannot_revoke_self` did not recognize the caller's own id
  in upper case, so the last `super_admin` could delete their account; the check
  now compares the UUIDs, and a revoke whose target cannot be read answers `500`
  and deletes nothing. A locked account answered without the Argon2 work, which
  told it apart from an unknown one (V42C-10). Rotating a client secret could
  undo a revoke that landed during it; it answers `409 client_not_active`
  (V42C-11).

* **`POST /client/token` refused a DPoP proof sent with HTTP Basic (V42C-13).**
  The client secret was read as an access token and the proof was asked for its
  hash. A standard proof now binds the token with either client authentication.

* **Vault42.Blazor sent the bearer token to any host (V42C-14, V42C-15).** The
  handler attaches it only to the Authority's origin and to those listed in the
  new `ApiOrigins` option, and `AddVaultAuth` refuses an authority that is not
  https (http on a loopback host stays allowed). **Breaking for an app that
  calls another API through the handler:** list its origin.

* **No admin could change their own password (V42C-7).** The first-boot log
  line and `docs/admin-gateway.md` told the operator to rotate the bootstrap
  `super_admin` password, and nothing on the admin plane could. `POST
  /admin/admins/me/password` (session, TOTP enrolled) and a form on the
  dashboard now change the caller's own password on the current password plus
  a current, unused TOTP code, with the 20-character floor `POST /admin/admins`
  uses. A wrong password or code is `403 invalid_credentials` and counts
  against the lockout budget; a locked account is refused. The change revokes
  every other session of the account, and a login that verified the old
  password but had not created its session yet is withdrawn. A sweep that
  fails after the change has committed is retried once and then reported as
  `200` with `other_sessions_revoked: false` rather than a 500. Audited as
  `admin_password_change`.

* **Small admin-plane gaps (V42C-20, part).** Admin usernames are now
  validated on creation (letters, digits, `._@-`, starting with a letter or
  digit, at most 64 bytes; `400 invalid_username`), and TOTP setup escapes the
  name in the `otpauth://` label, so a newline no longer reaches the process
  log and `?`/`#` no longer rewrite the URI. `RejectProxyHeaders` refuses every
  `X-Forwarded-*` header, as the docs said it did, and a proxy header present
  with an empty value. Logout is allowed before TOTP enrolment. Every dashboard
  page except login and TOTP setup renders the sidebar with Logout (it was
  keyed on a server-side admin the page shells never have), and the TOTP setup
  page has a Logout button.

* **Admin lockout raced (V42C-20).** The lockout check read the admin row
  before Argon2, so a burst of parallel logins all passed it and each got a
  full password check, past the `ADMIN_GW_MAX_FAILED_LOGINS` budget. Each
  attempt is now reserved on the counter before the check (one `UPDATE ...
  RETURNING`), an attempt past the budget is refused without one, and a right
  credential or an unchecked one (Argon2 busy) is refunded. A counter that
  cannot be written refuses the attempt with `503 server_busy` instead of
  falling back to an in-memory count. The password change reserves the same
  way.

* **Admin-plane gaps, the rest of V42C-20.** `POST /admin/users/import` checks
  each record's roles the way `PUT /admin/users/{id}/roles` does: catalog names
  only, at most 32 per record, duplicates collapsed (admin-tier names are still
  stripped). A record that breaks this is not imported and reports
  `unknown_role` or `too_many_roles`; a batch carrying roles with no catalog
  wired is `503 roles_catalog_unavailable`. The batch cap stays 1000 records.
  `GET /admin/audit` cuts the erasing admin's id in `account_erased` rows
  (`deleted_by: "admin:<id>"`) to `"admin"` for a caller without
  `admins:manage`, so the viewer tier no longer reads super_admin ids out of
  the trail; super_admin still sees it. `vault add-client`, `vault
  revoke-all-sessions` and `vault rotate-admin-token` now write the audit row
  the gateway writes for the same action (`admin_client_create`,
  `admin_session_revoke`, `admin_action`), with `actor: "cli"`, and exit
  non-zero when it cannot be written.

* **The app had no way to bind its own OAuth leg (V42C-16).** The server ran
  state and PKCE against the provider, but the leg from its callback back to
  the app carried neither, so an app could not tell a callback it started from
  one planted by a link (login CSRF), and a code read from the fragment was
  exchangeable by anyone on the same fingerprint. `GET /auth/oauth2/authorize`
  now takes an optional `app_state` (base64url, at most 128 characters), signed
  into the server state and echoed as `state` in every callback fragment, and
  an optional `code_challenge` with `code_challenge_method=S256` (`plain` is
  refused), stored with the exchange code; `POST /auth/oauth2/exchange` then
  requires the matching `code_verifier` and answers `400 invalid_code_verifier`
  otherwise, with the code spent; a verifier sent for a flow started without a
  challenge is refused the same way (RFC 9700 4.8.2), and every refusal writes
  an `oauth2_exchange_refused` audit row. Both are optional: a client that
  sends neither gets the flow it had. The Blazor SDK, `@vault42/vue` and the
  bundled web app send and check both, so a planted callback is refused there.

* **An app role could tombstone any signing-key kid (V42C-12).** 026's two
  `SECURITY DEFINER` tombstone trigger functions kept `EXECUTE` for `PUBLIC`,
  so `vault_app` or `vault_admin` could attach the record function to a
  temporary table of its own and write a permanent tombstone for any kid.
  Migration 053 revokes it; the triggers on `auth.signing_keys` still fire.

* **JSON routes read a body with no Content-Type (V42C-18, V42C-8).** Only
  the three HTML form encodings were refused, so a request that omitted the
  header was decoded and the routes relied on SameSite and the `__Host-`
  prefix for it. Every user-plane route that reads a JSON body (through the
  shared decoder, and the two WebAuthn finish routes) and the admin login now
  require `Content-Type: application/json`, parameters such as `charset`
  allowed, and answer `415 unsupported_media_type` otherwise. **Breaking for a
  client that posts JSON without the header** (for example `curl -d` without
  `-H`): the SPA, `@vault42/vue`, Vault42.Blazor and the admin dashboard
  already send it. `POST /client/token` (form), the blob uploads and the
  service-document PUT are not JSON routes and are unchanged.

* **A stranger's unverified signup locked the owner out of federated sign-in
  (V42C-19).** Anyone can register an address they do not own, and the owner's
  first sign-in through a provider that verified it was answered 409
  `email_already_registered`. A never-verified signup that has never signed in
  now yields: the row is taken over in place in one conditional statement
  (password removed, address verified, the earlier registrant's password
  history and verification link gone), the identity is linked, and a
  `registration` audit row records it. Only a provider trusted to offer a link
  takes a row over: a first-party one, or a generic OIDC provider restricted
  with `VAULT_OIDC_<NAME>_ALLOWED_EMAIL_DOMAINS`; an unrestricted generic
  provider, which can assert any address, still gets the 409. A verified
  account still gets the owner's link confirmation, and any other unverified
  row still gets the 409.

* **A verification link stored an unkeyed hash of the password hash.** 1.3.0
  bound each signup verification link to the password it was minted for by
  storing the SHA-256 of the stored Argon2id string in the cache: a fast,
  unkeyed function of password-derived material. The link now stores an
  HMAC-SHA-256 of that string under the server's HMAC secret, checked in
  constant time; the database update stays conditional on the exact hash that
  was checked, so a replaced password still verifies nothing. **Links minted by
  1.3.0 stop verifying on upgrade** and answer `invalid_or_expired_token` (they
  fail closed); they live at most 24 hours, and registering the address again
  mails a new link. See `docs/UPGRADING.md`.

* **Configuration refusals printed the values they refused.** The
  `VAULT_PASSWORD_MIN_LENGTH` floor refusal printed the configured minimum, and
  the `HMAC_SECRET_FILE`, `VAULT_PEPPER_FILE`, `MASTER_KEY_FILE` and
  `ADMIN_TOKEN_FILE` refusals printed the length of the secret. Each now states
  the setting and the rule in fixed text ("not set", "too short",
  "not 32 bytes"), and these errors end in the startup `log.Fatalf`.

* **The admin dashboard could not be used with a mouse.** Its confirmation
  dialog was hidden by a `style` attribute, which the gateway's own CSP makes a
  browser drop, so an invisible layer covered every page and took the clicks. The
  templates use stylesheet classes now.

* **A wrong admin password was reported as "Session expired".** The dashboard
  read every 401 as an ended session, the one from the login itself included.

* **The web app's home page showed "Unverified" after a reload.** It asked for the
  profile and the second-factor state before the session was restored and did not
  ask again. It waits for the session now, and shows no badge without a profile.

* **"Revoke All" left the sessions page looking signed in.** It ends the session in
  use too, so the web app now signs out and goes to the login page.

### Changed

* **The startup configuration line is an allow-list.** `cmd/vault` logs
  `Config.Summary()` instead of formatting the whole `Config`. Secrets appear as
  `set` or `<not set>` (previously `<redacted>` or `<not set>`), and a new
  `password_min_length=` field reports the minimum against its profile floor
  (`15 (the floor)`, `above 15`), not as the configured number.
  `Config.String()` still redacts for its other callers.

### Dependencies

* **vite 8.4.2.** The nightly security scan had failed since 2026-12-17 on
  CVE-2026-140097 (critical) in vite 8.3.5, the build tool of the web app and
  the Vue SDK. vite is not in the image or in the published package. The same
  job scans the Helm chart again: it had skipped it since the chart began to
  require `trustedProxies`.
* The Go module, npm, GitHub Actions and base image updates that were queued.
  The npm versions are the newest that were at least 12 days old.
* Not taken: StyleCop.Analyzers 1.3.180, whose new rules the code base does not
  meet, and Microsoft.Bcl.Cryptography and Microsoft.Extensions.Http 11.0.1. The
  .NET packages target net10.0, and requiring 11.x would move every .NET 10 app
  that uses them off the framework's own assemblies. They come with a net11.0
  target.

## 1.3.0 (2026-12-12)

Fixes from the security review of 1.1.3, carried onto 1.2.0. Six migrations (047 to 052), new
error codes and admin routes, and several changes a client, relying party or
operator can see; four of them are breaking (client-credentials tokens have
their own `token_type`, `DELETE /user/account` requires step-up, the
production profile requires `TRUSTED_PROXIES`, and a deployment without a
recovery key erases no account until its operator sets the erasure policy).
See `docs/UPGRADING.md`.

A minor release although those four break: each is the fix for a finding, and
`SECURITY.md` ("Versioning and compatibility") now says when a security fix may
change the public surface without a major bump.

### Fixed -- security

* **The app role could erase any account with no escrow (M-14).** `vault_app`
  and `vault_admin` hold `EXECUTE` on `auth.erase_user_identity()`, and 1.2.0's
  form (migration 046) still accepted a NULL escrow, so one statement per
  account retired it with no recoverable copy. Migration 052 makes the function
  refuse an erasure without an escrow record while `auth.erasure_policy` says
  one is required (the default, and neither app role can change it), and
  records each escrow row against the account it was written for. Breaking for
  deployments without a recovery key: see `docs/UPGRADING.md`.

* **`cmd/recover` called a forged escrow record verified (M-15).** The escrow
  is sealed with a public key, so a `bound` record proves only that it was not
  moved between rows. Every output line now carries `attribution`, `verified`
  only when the database shows the row was written by the erasure of the account
  it names (migration 052) and that account is tombstoned; `--require-verified`
  drops the rest.

* **One escrow row blinded `cmd/recover` (L-43).** A `deleted_at` of
  `infinity` or past year 9999, insertable by either app role and deletable by
  neither, ended every run with exit 1 and nothing recovered. It now costs that
  row only (exit 3), and a fatal run keeps what it wrote as `<out>.partial`.

* **Redis write access reset any password (M-24).** `reset:`, `verify:` and
  `confirm:` values were plain, so a planted entry reset a password, verified an
  address or passed step-up. They are now sealed with an HMAC under the server
  secret over key and value; unsealed entries read as absent. Links and step-up
  windows opened by the previous version must be requested again after upgrade.

* **Fail-closed limiters were not, on a pod booted without Redis (M-22).** The
  production profile fell back to a per-process memory cache and reported
  ready, so every limiter counted per pod and never answered 503. It now stays
  `not_ready` (503) and the fail-closed limiters answer 503 until Redis is first
  reached. Other profiles keep the fallback.

* **OIDC sign-in without an `id_token` skipped the nonce (L-30).** A generic
  OIDC provider's code exchange must now return an `id_token`; `iat` is required
  and may not be more than 2 minutes in the future; several audiences require
  `azp` equal to this client, and a foreign `azp` is refused.

* **The vault pod held the migration role's password (L-44).** The chart mounted
  the whole credentials Secret into the serving container. It now projects only
  the keys that container reads; migrations run in a `migrate` init container
  (`VAULT_MIGRATE_ONLY=true`) that alone mounts `db-mig-password`. The admin
  gateway projects only its own four keys.

* **Example values trusted every pod as a proxy (M-23).** The shipped
  `values-dev`, `values-local` and `values-bridge` files trusted `10.0.0.0/8`
  (bridge: all of RFC 1918) for `X-Forwarded-For`; they now use `10.42.0.0/16`
  with a comment to narrow it to the proxy itself.

* **`generate-secrets.sh` left secrets world-readable while it ran (L-72).** It
  now sets `umask 077` before creating anything and `chmod 700`s the output
  directory, so each file is 0600 from creation (0400 at the end, as before).

* **A request could keep itself out of the audit log.** A `User-Agent` that is
  not valid UTF-8, or a `%00` in an admin path, made PostgreSQL refuse the audit
  insert (22021, 22P05). Every call site discards that error, so the action
  completed with no row and no log line: failed and successful logins,
  `POST /mint`, `POST /kms/unwrap`, admin config writes, creating a
  `super_admin`. The audit repository now repairs every text column and every
  metadata string (U+FFFD for invalid bytes and for NUL) before the insert, and
  a row the server still refuses for a value in it (SQLSTATE class 22) is
  written once more without its optional columns, marked `audit_degraded`, with
  the refused values kept quoted in metadata. `auth.devices` and
  `auth.admin_sessions` took the same header and lost the same row; they are
  repaired the same way.
* **A failed audit write is logged and counted.** `ERROR: audit: entry not
  written` names the entry and the store's error, and
  `vault_audit_write_failures_total` counts it. Neither existed.
* **`POST /mint`, `POST /kms/unwrap` and the state-changing admin routes fail
  closed on the audit trail.** A minted token or an unwrapped key is withheld
  with `503 audit_unavailable` when its audit row cannot be written, in either
  logger mode. The admin gateway writes an `admin_request` row before a
  state-changing handler runs and refuses the request with the same answer when
  it cannot; an admin login whose `admin_login` row cannot be written is refused
  and its session revoked. See `docs/admin-gateway.md`.
* **Unauthenticated requests could crash `cmd/bridge` (GO-2026-6859).** A
  standard-library bug, reachable in the bridge: `concurrent map writes` when
  `BRIDGE_MAX_BODY_BYTES` was about 2 MiB or less. Nothing moves in this
  release: 1.2.0's toolchain (Go 1.27.5) already carries the fix. Listed here
  because the review found it reachable on 1.1.3.
* **A provider's token endpoint could write lines into the server log.** The
  refused response body was formatted into the exchange error verbatim, up to a
  megabyte of it, and the OAuth callback logs that error. The error now carries
  a 256-byte excerpt with control characters neutralized, quoted, and the three
  callback log lines pass the error through `SafeLogValue`.
* **A client-credentials token was a valid credential on every user route.**
  `POST /client/token` signed `token_type: Bearer` with `sub` set to the client
  id, which is what a user session looks like, so only "no user has this id"
  stood between a service credential and an account. Anything able to write
  `auth.clients` as `vault_app` could insert a row carrying a user's id and
  receive a token as that user: no password, no second factor, and a ban
  ignored. Client tokens are now `token_type: client`. User routes refuse
  that type and `/kms/unwrap`, `/mint` and `/service/documents/*` require it.
  **Breaking for a relying party that accepts client tokens.**
* **Client roles are validated.** `POST /client/token` signed the row's `role`
  verbatim, `super_admin` included. The seed loader, `vault add-client` and
  `POST /admin/clients` (`400 invalid_role`) now take `service` or `frontend`
  only, and an admin-tier name on an older row is not signed.
* **Federated sign-in issued `roles: ["user"]` whatever the account held.**
  With `VAULT_MFA_REQUIRED=false` and no second factor enrolled, a user whose
  role an admin had replaced got `user` back at every provider sign-in until
  the first refresh, and an elevated role went missing. The callback now
  computes roles as login, refresh and MFA completion do.
* **A user could sign any registered client's id into their own token** by
  naming it in the `POST /auth/login` body (`VAULT_MFA_REQUIRED=false`). The
  mint and service-document rate limiters keyed on that claim ahead of the
  scope check, so the user could hold a chosen service at 429, with the
  refusals audited under its id. The claim is now signed only when the login
  request authenticated as that client, the service routes refuse a user token
  before the limiter, and the limiter keys on the claim of a client token only.
* **A token with no `token_type` is refused.** The middleware read an absent
  claim as `Bearer`. Nothing issued such a token; one omission in a future
  issuer would have minted access tokens.
* **Logout, sign-out-everywhere, a password change and a password reset left
  every issued token working.** They revoked refresh tokens only, so an access
  token kept its full 15 minutes, the 5-minute step-up window opened by
  `POST /auth/confirm` survived the sign-out meant to end it (enough for a
  copied token to enrol its own TOTP and lock the owner out), and a
  `2fa_challenge` minted with the old password still completed into a new
  session. `auth.users.sessions_valid_after` (migration 048) is stamped by each
  of those events and by the admin lock, ban, forced reset and revoke-all;
  `middleware.ActiveAccount` compares it with the token's `iat` on every user
  route, behind a 10-second cache entry that the web server's own events delete,
  and uncached on second-factor, step-up and destructive routes. The `confirm:`
  key is deleted with it. The stamp is the start of the next clock second, so
  no token minted in the second of the event survives it, and logout,
  sign-out-everywhere and password change or reset wait for that second to end
  (under a second) before answering.
* **A banned or locked user's access token kept reading and writing until it
  expired.** The same gate refuses a banned, disabled, operator-locked or erased
  subject on every authenticated user route, and the write guard
  (`middleware.LiveAccount`) now refuses the first three uncached as well.
* **A revoked or deleted client kept using `/mint`, `/kms/unwrap` and
  `/service/documents` for the rest of its token's lifetime.**
  `middleware.ActiveClient` re-reads the client behind the scope gate: uncached
  on the two oracles, cached for 10 seconds on the document routes. A refusal on
  `/mint` is audited as `token_minted` with reason `client_revoked`.
* **`DELETE /user/account` allowed unlimited password guesses.** Its only bound
  was three an hour per source address. It now requires an open step-up window
  like the other destructive routes, sits behind the fail-closed per-user
  `pwconfirm` limiter, and counts wrong passwords against the `/auth/confirm`
  lockout (5 in 15 minutes). **Breaking for a client that deletes accounts:**
  call `POST /auth/confirm` first.
* **An unconfirmed TOTP secret completed a login.** `POST /auth/2fa/totp/verify`
  accepted a correct code for a secret that had been set up and never
  confirmed, on a `2fa_challenge` token, and issued the session. Anyone who
  held a session for a moment could plant a secret and answer the account's
  second factor from then on. Only a confirmed secret satisfies a challenge
  now (`404 totp_not_setup`, counted as a failed attempt); an unconfirmed one
  expires after 15 minutes, is discarded on logout, session revocation and
  any password change or reset, and starting a setup is audited (`2fa_setup`,
  `action: setup_started`).
* **A mailed login code belonged to the account, not to the login.** A code
  mailed for one challenge completed any other challenge for the same user. It
  is now keyed by the challenge's `jti`.
* **Second-factor guessing was never stopped, only slowed** (1,440 guesses a
  day, indefinitely). Failed TOTP, backup-code and mailed-code attempts are
  counted per account in PostgreSQL (`auth.mfa_lockouts`): every tenth failure
  locks the second factor for 15 min, 1 h, 4 h, 24 h, and the fiftieth locks it
  until a password reset (at most twice), a successful verification or an
  operator clears it. Wrong passwords never advance the count, so an address
  alone cannot be used to lock its owner out. New error `second_factor_locked`
  (429 with `Retry-After`, or 403 when terminal).
* **Whoever registered an address first kept its password.** A second
  registration for an unverified account was silently dropped, and the owner's
  eventual verification activated an account a stranger could sign in to. A
  registration over an account that was never verified and never used now
  replaces its password, profile fields and verification link; a completed
  password reset marks the address verified and retires any verification link;
  only the newest verification link works; and with `VAULT_MFA_REQUIRED=false`
  an account's first login is completed with a mailed code.
* **Two reset requests in parallel left two working reset links**, and one
  survived the other being used. Redemption honours only the link the account
  currently names, and a completed reset ends every outstanding link.
* **Two backup-code regenerations in parallel left twenty valid codes.** The
  old set is retired and the new one inserted in one transaction under a
  per-user advisory lock.
* **Password reset confirmation shared the request route's rate-limit bucket**
  (three requests from an address shut it out of confirming), and **a reset or
  change accepted the current password as the new one** when it had no history
  row. Confirmation has its own 3/hour bucket; the current hash is checked.
* **A provider's word was enough to attach its identity to an existing
  account.** The OAuth callback linked a provider identity to any account whose
  address the provider called verified, before any second factor and with no
  mail to the owner, and the link survived password resets. An existing account
  is now linked only through a single-use confirmation mailed to its address and
  redeemed in the browser that started the sign-in
  (`GET /auth/oauth2/link/confirm`); the callback answers
  `302 /oauth/callback#error=link_confirmation_required` whatever the account's
  state. A completed password reset removes every provider link before it
  writes the password (`500 social_unlink_failed`, password unchanged, if it
  cannot). Each provider can be held to a list of email domains
  (`VAULT_OIDC_<NAME>_ALLOWED_EMAIL_DOMAINS`,
  `VAULT_OAUTH_{GOOGLE,GITHUB,FACEBOOK}_ALLOWED_EMAIL_DOMAINS`). **A generic
  OIDC provider with no such list no longer offers to link an existing
  account** (same `link_confirmation_required` answer, but no mail): the
  confirmation is a consent prompt a lying IdP can lead the owner through. New accounts and existing
  links are unaffected.
* **An email-template override could branch on live data** and send what the
  guard never saw, because the guard judged one sample render. The guard now
  runs on every render; a refused override falls back to the built-in template,
  counts in `vault_email_override_refused_total` and writes an
  `email_override_refused` audit row (once per app and template per hour). A
  file in `VAULT_EMAIL_TEMPLATES_DIR` is judged for every message too, and a
  refused one is logged and counted (no audit row: there is no app to name).
  A subject is held to "no link, token or code" for the message being sent,
  with and without a logo configured. A
  bare host in text (`evil.example/123`, which mail clients autolink) is
  refused like a URL, and a URL-shaped run in text now ends only at whitespace,
  `"`, `<` or `>`, so a secret after brackets in a foreign path
  (`https://evil.example/(r){{.Token}}`) is refused too.
  `Subject` counts as a secret-bearing field.
* **`PUT`/`DELETE /admin/config/{key}` wrote and deleted any key,** including
  `admin_token_hash`, `hmac_secret_fingerprint` and
  `first_admin_bootstrapped_at`. Internal keys answer `403 reserved_key`; other
  keys must match `ADMIN_GW_CONFIG_KEY_ALLOWLIST` (default `ops.*`) or answer
  `403 key_not_allowed`. **Migration 050** stops `vault_app` overwriting the
  HMAC fingerprint or writing the bootstrap marker in the database.
* **One failed admin login after an expired lock re-locked the account,** and
  the lock also ended live admin sessions. The count restarts after expiry, the
  lock refuses logins only, and `POST /admin/admins/{id}/unlock` (`admins:create`)
  is new. Enrolling admin TOTP revokes the account's other sessions; a seed file
  is applied before the first-boot admin is created.
* **The admin gateway accepted client certificates without the `clientAuth`
  extended key usage.** It is now required
  (`ADMIN_GW_ALLOW_CLIENT_CERT_WITHOUT_EKU=true` admits leaves with no EKU at
  all), and `scripts/generate-admin-certs.sh` issues both EKUs.
* **Behind a proxy, every client shared one rate-limit bucket and one lockout
  counter.** With `TRUSTED_PROXIES` empty the peer address is the client, which
  behind an ingress is the ingress. The production profile now refuses to start
  with the key unset; `TRUSTED_PROXIES=none` says clients connect directly. A
  request carrying a forwarding header that is not read is counted in
  `vault_unread_forwarding_headers_total` and logged. **Breaking for production
  deployments that leave the key unset,** including the CLI subcommands, which
  run the same configuration check.
* **The vault and the bridge walked `X-Forwarded-For` differently.** Both now use
  `internal/forwarded`: a non-address entry ends the walk at the peer, and an
  all-trusted chain resolves to the leftmost entry. `BRIDGE_TRUSTED_PROXIES`
  (and the chart's `bridge.trustedProxies`) is parsed like `TRUSTED_PROXIES`
  and refuses an entry wider than an IPv4 /8 or an IPv6 /32, or with a leading
  zero, in every profile; with `0.0.0.0/0` one host could have the bridge flag
  any address, and with the /48 collapse any IPv6 /48. A bare address is now a
  /32. See `docs/UPGRADING.md`.
* **Bridge (deception proxy) hardening.** Decoy `GET`s cannot flag on their
  own, and a passive `GET` another site caused (cross-site `Sec-Fetch-Site`,
  foreign `Origin`/`Referer`) does not score at all; those headers are never
  consulted for the User-Agent, rate, decoy-POST or failed-login rules, so
  sending them does not opt a client out of flagging. Library User-Agents no
  longer flag; `/.well-known/*` always comes from the real vault and is never
  publicly cacheable; bridge state is keyed on the IPv6 /64; the flag table is
  capped at 20,000 (256 /64s per IPv6 /48, past which the whole /48 is flagged
  as one entry) and refuses new automatic flags when full instead of evicting
  live ones, logging and webhooking the refusal as `flag_refused`; flagged traffic
  has its own honeypot pool (`BRIDGE_HONEYPOT_MAX_INFLIGHT`, default 16) and body
  cap; readiness no longer depends on the honeypot; the bridge authenticates to
  Redis (`BRIDGE_REDIS_PASSWORD_FILE`) and refuses to start when Redis rejects
  its credentials.
* **Migrations.** Numbered after 1.2.0's 045 and 046. 047 keeps client and user
  ids apart and holds client roles to `service` / `frontend` (`vault_app` may no
  longer INSERT a user holding roles; 044 kept UPDATE of that column from it and
  INSERT wrote the same column). 048 adds `auth.users.sessions_valid_after`. 049
  adds `auth.mfa_lockouts`. 050 guards the boot-critical rows of
  `auth.admin_config`. 051 adds the one-row `auth.global_session_epoch` that
  admin revoke-all stamps instead of every account row. 052 makes 046's erasure
  function require an escrow (M-14, above). None changes an existing row.
* **The bridge's Redis client redials on the next command** after a failed one,
  as 1.2.0's does; the review's in-call retry was not taken. The flag table's
  cap is 20,000 (1.2.0 had 50,000) and refuses only automatic flags: an operator
  flag is always stored, so `POST /bridge/flag` no longer answers
  `503 flag_table_full`.

### Fixed

* **A panic in a deferred job or in the audit flush loop ended the process.**
  Neither goroutine serves a request, so nothing recovered it. Both now recover,
  log the stack and count it in `vault_background_panics_total`; the worker and
  the loop carry on.

### Added

* **`POST /admin/users/{id}/reset-mfa`** (`users:unenroll`, `super_admin`
  only): removes every second factor and the second-factor lock from an
  account and revokes its sessions, for an owner locked out by a lost or
  planted factor. Audited as `admin_user_mfa_reset`. `POST
  /admin/users/{id}/unlock` also clears the second-factor lock.
* **`POST /admin/admins/{id}/unlock`** and `GET /auth/oauth2/link/confirm`
  (see above). New configuration keys: `ADMIN_GW_CONFIG_KEY_ALLOWLIST`,
  `ADMIN_GW_ALLOW_CLIENT_CERT_WITHOUT_EKU`, the per-provider
  `*_ALLOWED_EMAIL_DOMAINS`, `BRIDGE_HONEYPOT_MAX_INFLIGHT`,
  `BRIDGE_REDIS_PASSWORD_FILE`; `TRUSTED_PROXIES=none`. New metrics:
  `vault_audit_write_failures_total`, `vault_background_panics_total`,
  `vault_unread_forwarding_headers_total`.

### Changed

* **`docs/relying-parties.md` states the `token_type` rule** and carries a
  verification example. It told every relying party to accept a set of
  audiences and never mentioned the claim, and a validator written that way
  accepts the `2fa_challenge` token, which is issued on the password alone.
* **`Vault42.AspNetCore`** gains `AcceptedTokenTypes` (default `Bearer`) and
  `MintAudience`, so it can validate `/mint` tokens, which the guide told
  relying parties to accept and the package could not.
* **Hardening:** `DeviceRepo.UpdateFriendlyName`, `UpdateLastSeen` and `Trust`
  carry `AND user_id = $n`, as `Delete` always has.
* **A login completed with a mailed code is `urn:vault42:aal:1`**, `amr`
  `["pwd","otp"]`, no `mfa`. It was stamped `aal:2` on mailbox control alone,
  which is also what resets the password. A relying party that requires
  `aal:2` now refuses users with no enrolled factor.

## 1.2.0 (2026-12-12)

A minor release: new routes in the SPA and new API in the Vue SDK, and two migrations: 045
keeps a federated login's `auth_time` on its refresh family, and 046 makes the erasure
tombstone write its own escrow and audit row. Beside them, a long security list, fixes to
password changes and resets, a JWT parser that read an unreadable time claim as absent, one
new metric and chart alert, and CI that fuzzes every target and notices an untagged release.
See `docs/UPGRADING.md` for what an operator, a client or an integrator can see.

### Fixed -- security

* **A refresh restated a federated login as fresh.** The OAuth callback dates
  the login token to the provider's `auth_time`, but a rotation stated the
  family's birth, which for a federated login is the callback. One refresh
  after a login answered out of an SSO session, a relying party's `max_age`
  check passed on a login older than it allows, by as much as the age of the
  provider's session. Migration 045 adds `auth.refresh_tokens.family_auth_time`,
  written by a family's first row and inherited by every rotation, never taken
  from the caller; a rotation states the earlier of it and the family's birth.
  An integration test as the real `vault_app` role proves the role can write it
  once and cannot rewrite it.
* **The erasure tombstone destroyed an account without recording it.**
  `auth.erase_user_identity()`, on which `vault_app` and `vault_admin` hold
  `EXECUTE`, only scrubbed the row; the escrow record and the `account_erased`
  audit row were separate statements in Go. Any statement reaching the database
  as either role could tombstone an account with no recoverable copy and no
  audit entry, the destruction 041 revoked as `DELETE`. Migration 046 has the
  function write the escrow and the audit row in the same transaction as the
  scrub, refuse an empty initiator or a partial escrow, and drops the
  two-argument form. An integration test as both real roles proves the record
  is written and every path around it is refused.
* **A provider could assert a login in the future.** The ID token reader only
  discards an `auth_time` past 2^40 s, so an instant hours ahead reached the
  login token as stated and passed every `max_age` check until it had come and
  gone. The callback now caps it at the moment the assertion arrived, on the
  token and on the family.
* **A JWT time claim that could not be read was treated as absent.** For
  `MapClaims`, the type the OIDC ID token is parsed into, `{"nbf":"2999-01-01"}`
  or `{"nbf":1e99}` verified as valid now, and without
  `WithExpirationRequired` an unreadable `exp` verified as never expiring.
  A present `exp`, `nbf` or `iat` that is not a number in the NumericDate range
  is now malformed, as it already was for `RegisteredClaims`.
* **Claim names were folded with `strings.ToLower`, not as encoding/json
  folds them.** `ſ` (U+017F) and the Kelvin sign fold to `S` and `K` there, so
  `{"iss":"a","iſs":"b"}` passed the duplicate-name refusal and set the issuer to
  `b`. The refusal now uses encoding/json's fold, and checks every object rather
  than only the top level, because `cnf.jkt`, the DPoP binding, is nested.
* **A recently used password was accepted under load.** The history check read
  only the boolean from each Argon2id comparison, so a comparison refused for
  capacity read as "no match", and the change went through whenever a slot freed
  up before the hash. It now answers 503 `server_busy`.
* **A password history that could not be read accepted every password.** The
  read error was discarded and the history was empty. It now refuses, as 500.
* **`POST /auth/confirm` skipped its lockout when the counter could not be
  read.** A cache error other than a missing key read as "no failures"; it now
  refuses, as the window write beside it already did.
* **`pnpm audit --audit-level high` failed the required Frontend check** on
  re2js (GHSA-gg6h-894w-4m9c), pulled in by markdownlint-cli 0.50. Override
  floors: re2js 2.8.7, and minimatch 11.0.1 (GHSA-g3hv-75wg-m249) and glob
  14.0.2 (GHSA-3g3m-2fjr-6pw4) for two moderate advisories published since
  1.1.3. All three are development tooling. `pnpm audit` reports no known
  vulnerabilities at any severity.
* **The frontend image's base had ten HIGH CVEs, and no newer build to move
  to.** The pinned nginx-unprivileged digest (Alpine 3.24.2), still what
  `alpine-slim` resolves to, carried CVE-2026-140044 in busybox, busybox-binsh
  and ssl_client; CVE-2026-107494 and CVE-2026-124709 in libcrypto3 and
  libssl3; CVE-2026-107891 in musl and musl-utils; and CVE-2026-85091 in zlib,
  all fixed by Alpine, and the nightly scan had been red on it since at least
  2026-11-29. `web/Dockerfile` keeps the digest and runs `apk upgrade` as root
  before returning to uid 101, and the nightly Trivy Frontend Image job now
  builds the image and scans that rather than the base.
* **The blob quota held per pod, not per owner.** Two pods could each read the total, decide an upload
  fit, and both store it: one owner held 4 blobs against a limit of 1 in the test that shows it. It is
  now a database lock, like the document store's. A named replacement that fails rolls back, where it
  logged that a blob was destroyed which was in fact still there.
* **A write could survive the erasure it raced.** A blob, identity or consent write that passed the
  live-account check before an erasure finished landed on the tombstone, with nothing left to purge it.
  It now takes itself back, and a sign-in country is only recorded for a live account.
* **An email template could reach a secret through the whole data.** `{{printf "%v" .}}` and
  `{{if eq (printf "%v" $) "..."}}` name no secret field, so the guard let them through. A subject
  could also carry the code or the reset link, into every mail log on the way.
* **A remote provider's discovery document could aim the vault at this machine.** A loopback
  endpoint was admitted under any issuer. It now needs a loopback issuer, or the host listed in
  `VAULT_OUTBOUND_ALLOWED_HOSTS`.
* **Rate limits and lockouts counted an IPv6 address, not a subscriber.** One `/64` was 2^64
  buckets, so no per-address limit ever fired for a client that changed its interface identifier.
  Every limiter and the per-source lockout now count the `/64`. IPv4 keys are unchanged byte for byte.
* **A password reset could be requested at will.** Anyone who knew an address could flood the
  mailbox and kill a link its owner was using. One link per account per 5 minutes now.
* **Headers a proxy vouches for were read from the client's line.** The geo-fence, the TLS
  fingerprint and `X-Vault-App` read `Header.Get`, the first line, behind a proxy that appends.
* **The bridge flagged real browsers and real backends.** Any web page could send a visitor to the
  honeypot for a day with a `fetch()` or an `<iframe>`, and the default User-Agents of Go, Python
  and Java were scored as automation on the routes a backend calls, so a relying party was served
  the honeypot's JWKS.
* **The bridge's flag table had no bound, and one hung Redis froze it.** It held its lock across a
  network call with no deadline, so every request stalled behind one flag.
* **An ingress in bridge mode skipped the bridge,** and any pod could reach the vault directly and
  set its own `X-Forwarded-For`.
* **An erased account was reachable through the 2FA routes,** which accept an access token as well
  as a challenge token, and a refused second factor wrote a device row holding an IP and a
  User-Agent before it read the account state.
* **An interrupted erasure could not be finished.** The scrub removes the password, so re-issuing
  `DELETE /user/account`, which is the documented way to finish it, could never pass the check.
* **The honeypot trap cookie could be told from a real one in one response:** it ignored the
  inactivity clamp. Alerts also named the bridge pod rather than the client, and a bracketed IPv6
  peer did not fit the column, so the row was lost.
* **A CRL signed by one configured CA could name another as its issuer,** and withdraw its
  revocations. An admin lockout could also be used to throw out a live super_admin session.
* **`VAULT_SECRET_FILE_CONSUME` destroyed key material on a config it then refused.**

### Fixed

* **A refused password cost the user the reset link.** The confirm spent the
  token before checking the new password, so a `password_breached`,
  `password_recently_used` or `server_busy` answer meant requesting another
  mail. The token is now looked up, the password checked and hashed, and only
  then consumed by the atomic get-and-delete that keeps it single use.
* **Link requests spent the confirm's rate limit.** One 3-per-hour bucket
  fronted both reset routes, so three link requests (one slow mail is enough to
  send three) left no attempt to finish the reset, and anyone behind the same
  address could spend it for a stranger. The confirm has its own bucket,
  `pwresetconfirm`, of 10 per hour.
* **A refused rotation that failed to revoke its family left no trace.** Replay,
  fingerprint anomaly, account state, session lifetime and inactivity refusals
  each discarded the revocation's error, so a family that stayed live, and a
  sibling token still rotating from it, were invisible. Each failure is now
  logged with the family and the refusal, counted, and recorded as
  `family_revoked` on the rotation-race `token_revoke` audit row.
* **A social sign-in owing a second factor reached an empty form.** The callback now names the
  factors that can finish it, mails a code to someone with none under `VAULT_MFA_REQUIRED`, and the
  form says so when nothing can. The form also has a way back now, and shows the backup code form
  to someone who holds nothing else, who used to get the same empty form.
* **One mistyped password ended the session in the Vue SDK.** A `401 invalid_password` looked like
  a dead token, so the client burned a refresh, replayed the attempt against the lockout, and
  dropped the token while the app still rendered as signed in.
* **Saving the Identity page erased the username, the state and the app's dynamic data,** because
  `PUT /user/identity` is a full replace. Choosing "Prefer not to say" failed every save: the server
  takes male, female or nothing, so the option is gone.
* **Deleting an identity or a stored file could only fail,** since both routes need a recent password
  and nothing asked for one, and the identity form then cleared as though it had worked.
* **Resending an emailed code went out anonymous the first time,** and its failure was swallowed.
* **The data export left out the countries signed in from and the consent record,** both of which
  are personal data this service holds.
* **A browser set to `zh-TW` or `zh-HK` got Simplified Chinese,** and `nb` or `nn` got English.
* **Blazor `LogoutAsync` did not end the session after a reload or an expiry,** having no token to
  authenticate the call with. It refreshes first.
* **Types in the Vue SDK that did not match the wire:** `RegisterResult` declared `user_id` and
  `email` and the server sends `status` and `message`; `UserProfile.updated_at` is never sent; the
  canonical `mfa_methods` and `total` were missing. A spec test now holds these to the Go structs.
* **`vault rotate-jwks` exited 1 after writing the key,** so a Job running it reported failure for a
  rotation that had worked.
* **Admin mutations reported success for ids that match nothing,** in the response and the audit log.
* **Config values with a trailing newline silently became the default.**
* **`SIGNING_KEY_FILE` set and unreadable booted on an ephemeral key.**
* **Admin key routes acted on a key nothing signed with** in file mode, and the gateway could create
  the key the vault was meant to import.
* **Chart:** the gateway was missing `VAULT_RECOVERY_PUBLIC_KEY_FILE`, so admin erasures wrote no
  escrow, and `VAULT_MAX_EMAIL_TEMPLATE_SIZE`; the honeypot could not reach its webhook; overlays
  named Services and labels that only existed under one release name.
* **A lost race in an admin import** was reported as imported, and wrote a consent row no user owned.
* **The WebAuthn sign count could move backwards,** blinding the next clone check.
* **The work a login queues behind its response had no deadline,** so a stuck database or mail
  server held it, and a shutdown waited on it.
* **Seeded addresses were not folded,** so a capitalised one could never log in, and the seed logged
  every address on every boot.

### Added

* **An account page in the SPA,** at `/account`: edit the display name, download your data, manage
  linked sign-ins and erase the account. Before this the routes existed and nothing reached them.
  `useAccount` and five client methods carry it in the Vue SDK.
* **The login page offers the providers the server has configured,** including OIDC ones under
  their own names, and no divider when there are none. It always drew GitHub, Google and Facebook.
* **DPoP in the Vue SDK:** `clientOptions: { dpop: true }` signs a proof for every request with a
  non-extractable key kept in IndexedDB. Off by default, including in the bundled SPA.
* **`vault_refresh_family_revoke_failures_total`** counts those families, and the
  chart's PrometheusRule gains `VaultRefreshFamilyRevokeFailed` (critical) on any
  increase over 15 minutes.

### Changed

* **1.1.3 sat untagged for a week, and nothing noticed.** The nightly now runs
  `scripts/check-release-drift.sh`, which fails once VERSION has gone 72 hours
  without its tag.
* **Every fuzz target is fuzzed.** 24 of the 29, among them OAuth state, PKCE,
  the JWT header parser and the outbound SSRF guard, only ever ran their seeds.
  `scripts/fuzz-all.sh` finds the targets from source and the nightly sweeps
  them; it fails closed on a pattern that fuzzes nothing.
* **The workflows are linted.** actionlint and zizmor run in the required Lint
  (non-Go) job. The release job no longer restores a pnpm cache, step outputs
  reach the shell through `env`, and five pin comments that named the wrong
  version are corrected.
* **Scanners:** gosec 2.30, which reads Go 1.27.3 export data, so the
  `GOTOOLCHAIN=go1.27.1` pin from 1.1.2 is gone; govulncheck 1.9.0;
  golangci-lint 2.15.0.
* **`local-ci.sh --at-tag` wrote its scratch tag to the real repository** when
  run from a linked worktree, because `.git` is a file there. Fixed, with a test.
* **Dependencies:** Go 1.27.5, for the seven standard-library advisories
  govulncheck reports against 1.27.3 (GO-2026-6859, 7037, 7038, 7039, 7049,
  7051, 7052: net/http, encoding/json, mime/multipart);
  klauspost/compress 1.20.2 (CVE-2026-116591, an indirect module); cdproto
  0.158.4 (browser suite); the npm-dev group, with cross-spawn, minimatch and ws
  raised past their advisories. .NET: the Blazor package's ASP.NET Core
  references move to 10.0.16 and IdentityModel to 8.25.0, and
  `Vault42.AspNetCore` now names Microsoft.Bcl.Cryptography 10.0.16 itself,
  because IdentityModel still resolves 10.0.2 (GHSA-jhxf-6qff-p2jg).
* **`docs/admin-gateway.md`** matches the code's RBAC tiers, routes and
  allowlist, and a spec test holds it there.
* **Tests that could not fail now can.** A mutation sweep found the TOTP seed could be stored in the
  clear, a reset link left reusable and erasure run scrub-last with the suite still green. Those
  compliance tests and the WebAuthn, OAuth and email-verify replays now drive the real handlers,
  and the CLI's exit codes are pinned command by command.
* **The register's blob citations name the right code.** ASVS V5.2.3 anchored its
  evidence on an unrelated comment, and CR-25 and `docs/COMPLIANCE.md` cited the
  plaintext and label wipes at lines holding other code, both since 1.0.4.

## 1.1.3 (2026-10-27)

A patch release: the Dependabot queue, and the Go point release that had
turned the nightly scan red. No routes, configuration keys or migrations
change. See `docs/UPGRADING.md`.

### Fixed -- security

* **Go 1.27.3.** GO-2026-6809 (CVE-2026-111943, HIGH): crypto/x509 now refuses
  to verify a chain through any of a list of known compromised intermediate
  certificates, for the hosts whose trust store has not caught up. It is
  reached from our code through WebAuthn login verification, and had the
  nightly govulncheck and all three image scans red since 2026-10-21. go.mod's
  toolchain, both modules and all three Dockerfiles move together.
* **`pnpm audit --audit-level high` failed the required Frontend check** on
  markdown-it (GHSA-gfr2-rv44-r23c) and happy-dom (GHSA-834v-8h66-3h79). Override
  floors: markdown-it 14.3.3 and katex 0.18.2 (GHSA-238p-pmpm-9mq7, low), both
  reached only through markdownlint-cli, and fast-uri 3.1.9 for four moderate
  and low advisories in the commitlint tooling. happy-dom, the test DOM, has no
  fixed 20.x release and moves to 21.0.4. `pnpm audit` reports no known
  vulnerabilities at any severity.

### Changed

* **Dependencies:** vue 3.5.44; cdproto 0.158.0 (browser suite); the npm-dev,
  NuGet and Actions groups; the nginx-unprivileged `alpine-slim` digest.

## 1.1.2 (2026-10-18)

A patch release: the Dependabot queue again, what had turned the nightly scan
and every pull request red, and the fixes from a full review of the tree at
1.1.1. No routes, configuration keys or migrations change. See
`docs/UPGRADING.md` for the three differences a client or integrator can see.

### Fixed -- security

* **Go 1.27.2.** Twelve standard-library advisories reached from our code
  (net/http, the HTTP/2 server and client, crypto/tls, and html/template
  GO-2026-6599/6600) had the nightly govulncheck and all three image scans red
  since 2026-10-13. go.mod's toolchain, both modules and all three Dockerfiles
  move together.
* **The frontend image is built on nginx-unprivileged `alpine-slim`.** Its base
  went red on CVE-2026-4775 (tiff), and the fresh `alpine` build arrived with
  CVE-2026-77214 (libexpat). Both, like the libexpat CVE in September, came from
  the image-filter/xslt/geoip/njs modules the full variant adds and nginx.conf
  never loads. The slim image carries 21 packages instead of 71 and scans clean
  on amd64 and arm64.
* **`pnpm audit --audit-level high` failed every pull request** on
  source-map-js (GHSA-68fv-2mgg-jv7q). Override floors: source-map-js 1.2.2,
  and smol-toml 1.9.0 and postcss-selector-parser 7.1.6 for two moderate
  advisories in the lint tooling.
* **Login CSRF.** A cross-site `<form enctype="text/plain">` can submit a
  valid JSON login body without a preflight, and the response to that
  top-level navigation may set the SameSite=Strict refresh cookie, signing the
  victim's browser in to the attacker's account. JSON request bodies labelled
  `text/plain`, `application/x-www-form-urlencoded` or `multipart/form-data`
  (or with a malformed Content-Type) are now refused, as is trailing data
  after the JSON value. A body with no Content-Type is still accepted.
* **An IdP-verified non-ASCII address could link to someone else's account.**
  `strings.ToLower` maps U+0130 to `i` and U+212A to `k`, so a verified
  `adm\u0130n@example.com` folded onto `admin@example.com` and the OAuth
  callback linked it. OAuth and admin import now refuse non-ASCII addresses.
* **A second password-reset request left the first link valid** for its hour,
  out of reach of the invalidation a completed reset or a password change
  performs. The superseded link is now retired.
* **A live 2FA challenge redeemed after an operator forced a password reset**
  (or on an unclaimed import). Completing the second factor now refuses both.
* **A backup-code-only account skipped MFA when that one read failed.** The
  status lookup now fails closed on it as it already did for TOTP and WebAuthn.
* **`POST /auth/confirm` and `POST /user/password` fell back to per-pod
  counters during a cache outage**, on a register entry claiming loginRL
  fronted them. They do not; the limiter now fails closed.
* **Admin TOTP codes were not single-use under concurrency.** Two logins with
  the same code both passed a check made against a stale read, and the
  unconditional write could move the floor backwards. The counter is now a
  compare-and-set and a lost race refuses the login.
* **Audit rows were lost when the client hung up.** Synchronous inserts ran on
  the request context, which net/http cancels on disconnect, after the action
  had already committed. They now run detached with a 5-second bound.
* **The honeypot webhook carried real passwords.** Body redaction matched four
  exact field names, so `Password`, `current_password`, `new_password` and
  `refresh_token` went out verbatim, as did the DPoP header. Bodies and headers
  are now allowlisted; `docs/PRIVACY.md` states what an alert carries.
* **The .NET resource-server handler accepted DPoP-bound tokens as Bearer.**
  `Vault42.AspNetCore` verifies no proofs, so a stolen sender-constrained token
  replayed there without its key. A token carrying `cnf` is now refused, and
  the claim's doc no longer says the server never sets it.

### Fixed

* **SMTP sends had no deadline.** The documented 30-second default did not
  exist and the conversation itself was unbounded, so a relay that accepted the
  connection and never answered held a deferwork worker indefinitely. The dial
  and the connection now carry the deadline.
* **The vault Deployment ignored `image.digest`.** It built `repository:tag`
  by hand; it now uses the chart's image helper like every other workload.
* **The release notes' cosign command accepted any workflow in the repository**
  as signer. It now names `release.yml` at the release tag, as SECURITY.md does.

### Changed

* **gosec loads the tree under Go 1.27.1.** gosec 2.28.0 and 2.29.0 bundle an
  x/tools that cannot read Go 1.27.2 export data, and under the new toolchain
  they still wrote a well-formed report: 127 frozen test findings became 79 and
  the production scan would have read "0 issues" over code it never analysed.
  The scans pin `GOTOOLCHAIN=go1.27.1` until a gosec release carries x/tools
  v0.52.0, and both checks now fail on a report whose packages did not load.
* **CI runs on `ubuntu-24.04`, not `ubuntu-latest`,** which moves to Ubuntu 26
  from 2026-10-19.
* **Dependencies:** x/crypto 0.58.0; chromedp 0.21.0 (browser suite, ported
  to its generic action API);
  vue-router 5.4.0; the npm-dev, NuGet and Actions groups.

## 1.1.1 (2026-10-05)

A patch release: the Dependabot queue, landed in one go, and what it was
blocked on. No routes, configuration keys or migrations change. See
`docs/UPGRADING.md` for the one operator-visible WebAuthn difference.

### Fixed -- security

* **The frontend image's base had two HIGH CVEs.** The pinned
  nginx-unprivileged digest (1.31.3, Alpine 3.24.1) carried CVE-2026-93990 in
  libexpat and CVE-2026-103111 in pcre2, and the nightly Trivy Frontend Base
  Image job had failed on it every night since 2026-09-24. It is repinned to
  1.31.6 on Alpine 3.24.2, which Trivy reports clean.
* **`pnpm audit --audit-level high` was failing on main**, which fails the
  required Frontend check for every pull request. brace-expansion's override
  floor rises to 5.0.12. braces has no patched release and was reached only
  through the Markdown linter, so the linter front end moves from
  markdownlint-cli2 to markdownlint-cli: the same markdownlint engine over the
  same 26 files, globbing through tinyglobby, with neither micromatch nor
  braces left in the lockfile. `pnpm audit` now reports no known
  vulnerabilities at any severity (AR-19, recorded as resolved).

### Fixed

* **The verify-email page could navigate a user who had already left it.** If
  the user moved on while verification was still in flight, the success path
  started its three-second countdown on the unmounted view and then pushed them
  to `/login` from wherever they had gone.

### Changed

* **Go 1.27.1.** go.mod's toolchain, both modules and all three Dockerfiles move
  together, as the toolchain parity gate requires.
* **Go dependencies:** pgx 5.11.0, go-webauthn 0.18.2, x/crypto 0.57.0. go-webauthn
  0.18 rejects an IP address as a relying-party ID, so a deployment whose
  `VAULT_ORIGIN` host is an IP now starts with the WebAuthn endpoints disabled
  and says so in the log. Browsers already refused such an ID.
* **WebAuthn reads a ceremony's user verification from its own assertion.**
  go-webauthn 0.18 changed the credential `ValidateLogin` returns: its
  `UserVerified` is now the record's latched value, not this ceremony's UV bit.
  Taken as-is, the upgrade would have let a PIN-protected key assert without its
  PIN (the downgrade gate compared the record with itself) and reported AAL1
  for a key enrolled without UV that did verify the user. The handler now takes
  the bit from the parsed authenticator data; the existing downgrade tests
  caught the first half and a new token-level test pins both. This never
  shipped.
* **Frontend toolchain:** vitest and @vitest/coverage-v8 5, Vue 3.5.43,
  vue-router 5.3.1, @types/node 26, and the npm-dev group (eslint, vite,
  happy-dom, @vue/test-utils, typescript-eslint, Playwright and others).
* **.NET SDK and CI:** the nuget-minor-patch group (10 updates) and the
  actions-minor-patch group (7 updates).
* **golangci-lint v2.14.0.** v2.6.2 cannot read Go 1.27's export data and
  failed typecheck on every package; v2.13.0 is the floor. The 38 findings the
  newer linters raise are fixed, two of them in shipped code:
  * The honeypot bridge routes through `ReverseProxy.Rewrite` instead of the
    deprecated `Director`. Rewrite differs from the Director it replaces in
    `Host`, query re-encoding and forwarding headers, so six tests pin what both
    upstreams receive. They passed against the Director before the change.
  * DPoP decodes a JWK's EC point with `ecdsa.ParseUncompressedPublicKey`
    instead of the deprecated coordinate fields. It accepts exactly the same
    JWKs: 1.3M comparisons against the old parser found no difference.

### Tests

* The `@vault42/vue` SDK now covers every branch, and its branch threshold rises
  from 99 to 100. The web app's rises from 98 to 99.
* A honeypot test that pinned the whole suppressed-alert count to the recovery
  alert failed intermittently, because a dispatch already in flight can carry
  part of the count. It now asserts that every suppressed alert is reported
  exactly once.
* `TestEveryRegisteredBooleanIsReadSomewhere` could not fail: the registry it
  checks was itself counted as a reader of every key it lists.
* The scripted Postgres backend in the repository tests answers a portal
  Describe, which pgx 5.11 now sends on the Exec path.

## 1.1.0 (2026-09-17)

The first minor since 1.0.0, and a minor because it adds routes and schema
rather than because enough had accumulated. Three new admin routes, four
migrations, and a security pass that had been sitting on unmerged branches since
2026-08-26: the merge queue stopped after #85 and nothing landed for three
weeks.

### Added

* **`PUT /admin/users/{id}/roles`** (migration 044). Roles reached `auth.users`
  only through the import's INSERT and could not be changed afterwards. The
  method replaces the set rather than granting or revoking one name, because the
  column is a `TEXT[]` the statement overwrites whole and a grant-one/revoke-one
  pair would be a read-modify-write from the handler -- two admins editing one
  user would silently lose an edit. `vault_admin` holds the column, and an
  integration test drives the refusal under `vault_app` to prove the application
  role cannot promote a user.

* **`POST /admin/users/{id}/ban` and `/unban`** (migration 043). The ban state
  itself is not new: login has answered `403 account_banned` since migration 004
  and the frontend has rendered it in every locale it ships. What is new is that
  an operator can set and lift it, and read it back on `GET /admin/users/{id}`.
  Banning revokes the account's live sessions; unbanning deliberately does not.

### Fixed -- security

* **An erased account can no longer write itself back.** `middleware.Auth` never
  reads the database, so an access token minted a moment before
  `DELETE /user/account` kept verifying for the rest of its TTL. Within that
  window the holder could put an identity profile back under the same pseudonym,
  upload blobs, set a password on the tombstoned row, or re-enrol TOTP, WebAuthn
  and backup codes behind a confirm window opened before the erasure ran -- after
  the erasure had reported success. Closed as `middleware.LiveAccount` in the
  route builders rather than as a check per handler, because the failure mode was
  omission: four handlers never had one and a route added next year would not
  either. A spec gate now fails the build for a new write route under `/user/` or
  `/auth/2fa/` that does not use a guarded builder.

* **A replayed refresh token is no longer filed as a logout.** Reuse detection
  emitted `token_revoke` at severity 0, the same class and score an ordinary
  logout writes, so the strongest evidence of session theft the service can
  produce ranked below a mistyped password and no alert rule could watch it
  without paging on every sign-out. It is now `refresh_token_replayed`, critical,
  alerting on the first occurrence, with a counter. The containment runs on a
  context detached from the request, because the request belongs to whoever
  presented the stolen token: on the plain request context an attacker contained
  their own replay by hanging up.

* **A redirect could downgrade the connection carrying a client secret.** The
  OIDC redirect hop is now held to the same destination policy as the first
  request, judged on the address actually dialled.

* **An issuer's JWKS could install an unbounded RSA modulus**, where its sibling
  import capped at 4096 bits.

* **One user behind a NAT could lock every other one out of 2FA.** The limiter is
  keyed per challenge rather than per source address.

* **`GET /admin/audit` served the admin roster out of the audit table.** The
  admin plane is excluded in SQL, before the limit.

* **A password-reset link outlived the account it was mailed for**, and could
  write a live hash onto an erased or banned row.

* **A mixed-case or space-padded address got no reset mail** while the
  anti-enumeration `200` said one had been sent. `auth.users.email` only ever
  holds a folded address; this was the one lookup that passed its input through
  raw.

* **`X-Request-ID` published the server's nanosecond clock** when `crypto/rand`
  failed.

* **The admin import width-checked nothing**, so one over-long batch tag failed
  all 1000 records under a `200 OK`.

* **`DELETE` on `auth.users` is off the application role.** Migration 001 granted
  it and nothing ever called it; erasure scrubs the row with an `UPDATE`.

* **The bridge Deployment mounted every key in the vault Secret** -- signing key,
  master key, HMAC secret, database password and pepper -- to read one file. It
  now projects only the admin token it consumes.

* **Six high-severity npm advisories** (four in `fast-uri`, one each in `js-yaml`
  and `smol-toml`) are cleared by raising the override floors. All three are
  build-time only and reach nothing in the shipped frontend.

* **The frontend base image** moves to the digest carrying `libcrypto3-3.5.8-r0`,
  `libexpat-2.8.4-r0` and `libuuid-2.42.3-r1`, which clears every HIGH finding
  Trivy reported against it. That scan had been failing since 2026-08-26.

### Fixed -- tests and gates

* **A gate asserted what a variable was named.** `EmailVerified: emailVerified`
  satisfied a check for the verified-email flag because the identifier contains
  the word, whatever the value was.

* **An unauthenticated-guard table could not fail**: its assertion was
  `code < 400`, so any error at all satisfied a claim about authentication.

* **The non-API route bound exempted every admin route it was meant to cover.**

* **The enumeration timing assertion went red on a loaded machine.** It is
  measured on the fastest quartile, which is the quantity the claim is about.

### Changed

* `@vault42/vue` emits its declarations with the compiler already in the build,
  dropping `vite-plugin-dts` and about 38 packages with it. The TOTP QR is
  encoded without a command-line argument parser in a browser bundle. The images
  build with the Go version the project says it uses.

* Accessibility: the current page is announced and not only coloured, focus moves
  into the page after a routed navigation, decorative icons are hidden from
  assistive technology rather than announced as unlabelled graphics, the language
  switcher closes on a keypress, and a gate holds the palette against new raw
  colours.

## 1.0.4 (2026-08-21)

### Dependencies

* **The badge table published the flattering half of the dependency question.** The `Deps`
  row counted direct dependencies only: Go 3, Vue 3, C# 6. Those are the ones the maintainer
  chose and can drop. Nothing anywhere said what they resolve to, which is the number a
  supply-chain question is actually about, and for the frontend it is not close: 3 declared
  packages pull in 95 more. The table now carries a second `Transitive` row per language and a
  project-wide total, and `docs/badges.json` gains `transitiveDeps` per language plus a
  top-level `totalDeps`. The direct figure stays where it was, because it is the one a
  maintainer is answerable for.

  Each transitive figure comes from what the toolchain resolves rather than from a manifest:
  `go list -deps ./...` for Go, `pnpm-lock.yaml` for the frontend, and
  `dotnet list package --include-transitive` for the SDKs. `optionalDependencies` are excluded
  from the frontend count, because they are the per-platform binaries and including them would
  publish 159 on one machine and 95 on another.

* **`docs/deps.md` listed three modules as "pulled by" dependencies that do not pull them.**
  The transitive table came from go.mod's indirect block filtered through a hand-written list
  of module prefixes to skip. The list had to be edited by hand whenever a test dependency
  moved, and nothing failed when it was not, so `cespare/xxhash`, `go-logr/logr` and
  `go-logr/stdr` -- reached only through testcontainers and OpenTelemetry -- were published as
  part of what the release carries. The skip list is gone. Membership of `go list -deps ./...`
  now decides, which is the same question asked once instead of maintained twice, and the
  generator refuses to write anything if a linked module has no row.

### Tests

* **The badge parity gate could not fail for the thing it existed to catch.**
  `TestBadgeTableCarriesEveryShippedLanguage` compared README.md against `docs/badges.json`.
  One `scripts/readme-gen.sh` run writes both, so their agreement was a property of the
  generator and not evidence about the tree: a regeneration that never happened left a pair
  that still matched. The 1.0.3 badges published 48651 Go lines across 195 files for a tree
  holding 48062 across 192, and the gate was green for the whole release.

  `TestBadgeFiguresMatchTheRepository` recounts, from the checkout, every figure a checkout
  can be counted for: the three line counts, the Go file and test-file counts, and the three
  direct dependency counts. The Go dependency recount reaches its answer from import
  statements rather than from the module graph the generator uses, so the two computations
  share no code. Test counts, coverage and the transitive figures are deliberately left out:
  they need a run or a resolver, and a second unverified implementation for the first one to
  agree with is the defect being removed, not a fix for it.

### Tooling

* **`--at-tag` reported "passed 0, failed 0" and exited 0.** The mode was added earlier in this
  release to run the history-reading gates the way a release sees them, and the concurrency
  change landed after it: `gate()` queues now and `collect()` waits and scores, and the
  `--at-tag` block called the first without the second. So the mode whose entire purpose is
  catching a gate that has never run in the situation it guards spent its first release
  reporting success for two suites that had not run. `collect` is called, and a run that scores
  zero gates now fails rather than passing vacuously. Verified by removing `collect` again and
  watching it refuse, and by reinstating the `UPGRADING.md` defect and watching the spec suite
  fail at the tag.

* **The two lists of allowed commit types had drifted apart again, in the place a comment
  warned they would.** `commitlint.config.js` checks every commit on a branch;
  `.github/workflows/commitlint.yml` hands its own copy of the same list to the PR-title
  action. The comment above the workflow's copy already records what happened the first time --
  `security` was added to one and not the other, so a `security:` title passed the commit check
  and failed the title check -- and then `compliance` was added to the config and not to the
  workflow, and the same contradiction came back in the same two files. The workflow's list
  gains `compliance`, and `TestCommitTypeListsAgree` now reads both and fails in either
  direction, because a comment asking the next person to remember is not a gate.

* **A rejected PR title could not be fixed by fixing it.** The Commit Lint workflow triggered
  on `opened`, `synchronize` and `reopened` only, so editing a title left the failed run
  standing against a title that no longer existed and the only way to re-run the check was to
  push a commit. This release PR hit it within a minute of opening. `edited` is in the trigger
  list now.

* **`scripts/local-ci.sh` ran nineteen independent tools one after another.** Every gate is a
  separate binary reading the same read-only tree; none of them writes anything the next one
  reads. They now run concurrently, `nproc - 2` at a time, with each gate's output buffered and
  replayed in declaration order so a parallel run reads exactly like a serial one. The `--fast`
  batch is 21 seconds of wall clock against 113 seconds of gate time. Each gate reports its own
  duration and the summary prints both figures, so the claim is checkable rather than asserted,
  and `LOCAL_CI_LANES=1` restores the serial behaviour for when a gate is suspected of being
  order-dependent.

* **The coverage run applied `-p 1` to all 44 packages to protect five of them.** Five packages
  start a container per test -- `internal/cache`, `internal/repository/postgres`, and the attack,
  integration and compliance suites -- and they contend for ports if run together. The other 39
  were serialized by association, for years. `cov_run` now splits the run by what each package
  imports rather than by a hand-kept list: the container-bound five keep `-p 1`, the rest get
  `-p $(nproc)`, and the two profiles are merged under a single mode header copied from whichever
  half produced one rather than hardcoded, so a later `-covermode=atomic` cannot leave the merged
  profile claiming `set`. `-coverpkg` is identical across both halves, so attribution cannot
  differ between them.

* **The badge generator counted files that are not this module's, and the gate that
  checks it agreed.** `scripts/readme-gen.sh` pruned `vendor/` and nothing else, so
  `find . -name '*.go'` walked `tmp/` -- two scratch `main.go` files left by a 1.0.0 audit and
  a hardening experiment -- and `node_modules/`, where the `flatted` npm package ships a Go
  implementation of itself. The README published 195 non-test files and 48651 lines for a
  module that has 192 and 48062. `TestBadgeFiguresMatchTheRepository` could not catch it
  because it recounted the tree the same way the generator did, so both were wrong together
  and consistent with each other. Both now prune the same four directories, and the badge row
  is regenerated from what the module actually contains.

* **A rate-limited creator lookup was published as a fact about the dependency.** The
  maintainers table in `docs/deps.md` makes one `api.github.com` call per owner. That API
  allows 60 an hour unauthenticated and answers `403` past it; `curl -f` reported that the
  same way it reports a missing account, and the row was written as
  `| tinylib | — | msgp | — | — | — |` for a three-repo organization that has been on GitHub
  since 2015. Nothing failed, because a row of em-dashes is well-formed. The reader had no
  way to tell "the generator could not reach GitHub" from "nobody maintains this", and the
  second reading is the alarming one.

  The generator now reads the status code instead of only the exit code. `404` still writes
  the unknown row, because there the account really is absent. `403` and `429` stop the run
  and name `GITHUB_TOKEN` as the fix. Transient failures -- a timeout, a `5xx`, a dropped
  connection -- are retried three times before they are believed, so a single flaky call does
  not block a commit. `TestDepsMaintainerTableHasNoUnreachedRows` is the offline half: it
  fails if a placeholder reaches the tree by any route, against an `absentFromGitHub` set that
  is empty and costs a written reason to add to. A second gate ties the "N maintainers behind"
  headline to the number of rows beneath it.

* **The coverage floor was 98 statements behind, and the note asking for the raise had
  become furniture.** `BASELINE_TOTAL_STATEMENTS` in `scripts/cov-gaps.py` still read
  12853, the figure measured on the 1.0.0 tree, while the canonical run reports 12951.
  Nothing was broken by that: the floor still caught a package falling out of `-coverpkg`
  as a smaller denominator rather than as a higher percentage, just 98 statements looser
  than it should have been. What was missing is the working. The constant's whole
  convention is that the figure arrives itemized, and a bare number in the one file whose
  rule is "no bare numbers" is how 270 statements once entered the floor unaccounted for.

  The 98 are now itemized package by package above the constant. Both trees were
  instrumented over the same package set with `go test -run '^$'
  -coverpkg=./internal/...,./cmd/...`, which counts statements without running a test, so
  the diff is code and not a wider measurement; the 1.0.0 side reproduces 12853 exactly.
  Thirty statements are `internal/jwt`'s `NumericDate` range refusal and
  `refuseAmbiguousClaimNames`, twenty-four the `REDIS_TLS` surface in `internal/config`,
  twenty the audit-retention purge record, thirteen the outbound punycode refusal, and the
  remaining eleven the OAuth `auth_time` propagation, the Redis TLS dialer and the cache
  TLS option, less the one statement `internal/email` deleted when the autolink walk
  stopped searching a lowercased copy of the document.

  Eight of those nine packages are 1.0.3 security fixes with a release note each. The ninth
  is `REDIS_TLS`, 30 of the 98, which shipped in 1.0.3 described in `docs/config.md`,
  `charts/vault/values.yaml` and the compliance register, and mentioned in no release note.

* **`raise BASELINE_TOTAL_STATEMENTS to N` is now a per-package delta.** That note fired
  identically on every run from the moment the tree grew until somebody acted on it, and a
  line that never changes is a line a reader learns to skip. It now names which packages
  moved and by how much, ordered and formatted like the tables in the comment it is asking
  someone to extend, so the accounting is half-written before the file is opened; the
  column a machine cannot fill in, what moved them, is still owed. Firing only past some
  threshold was the alternative, and it would have hidden exactly the drift this file has
  twice recorded as an unaccounted number.

  `BASELINE_PACKAGE_STATEMENTS` carries each package's share of the floor, and
  `BASELINE_PACKAGES`, the shape guard that catches a package dropped from the run while
  enough statements remain elsewhere to clear the count, is derived from it rather than
  written out a second time. `TestCoverageBaselineAccountsForEveryStatement` fails when the
  shares and the total disagree, when a package is named twice, or when the shape guard
  stops reading the same list. It reads the source and not a profile, so a mistyped share
  fails in the same test run as the edit instead of after a 20-minute canonical run.

  One of those disagreements was already in the file: the previous entry's headline read
  12856, and 12783 + 64 + 6 is 12853, which is what the constant carried and what a
  `cov_run` reproduces. The figure was right and the sentence introducing it was not.
  Corrected, and now unrepeatable.

* **`scripts/register-reanchor.py` converts a line number into an anchor, and stopped
  reporting nonsense on its second run.** Write `path:line` if that is what you have and
  `--apply` turns it into an anchor for the statement that was on it.

  Its prose half -- the sentences in `notes` and in the risk bodies, which still carry
  `path:line` because an anchor mid-sentence reads as a quotation of the code -- compared
  the ref's text at the number *currently* in the register. Once a citation had been
  re-anchored, that number addressed a different line at the ref, and the tool proposed
  moving a correct citation onto whatever text used to live there. A prose field is now
  remapped only when it is byte-identical to the same field at the ref: an edited field may
  already carry the author's own fix, and guessing on top of that is what produced the drift
  in the first place.

### Documentation

* **`docs/UPGRADING.md` still described the hop from v0.9.9.** It was written for 1.0.0 and
  never touched again, so an operator on 1.0.3 opened it and read that their upgrade applies 27
  migrations. It applies none. The gate that checks it -- `TestUpgradingDocMigrationCountsMatchTheTree` --
  did not catch that for three releases because it compares against the most recent release tag
  reachable from HEAD, and 1.0.0, 1.0.1 and 1.0.2 were all merged without one: v0.9.9 was
  genuinely the last tag until v1.0.3 existed. The document now leads with the 1.0.3 to 1.0.4
  hop, which changes no schema, no secret keys and no behaviour, and keeps the 0.9.x section
  below it for anyone still making that jump, reworded so it describes 1.0.0 in the past tense
  rather than claiming to be the current release.

* **The README told you how to build Vault42 and never how to install it.** Three releases
  have published signed images, a signed Helm chart on `oci://ghcr.io/42-v/charts` and two SDKs
  on nuget.org, and the front page's first runnable command was `git clone` followed by
  `go build`. A reader who wanted to try the thing had to read `release.yml` to find out that
  the artifacts existed. There is now an `Install` section above the feature list with the four
  ways to consume a release -- chart, three images, two SDKs -- and one paragraph saying plainly
  that a default `helm install` renders but does not come up, because the Deployment mounts
  eight keys out of a Secret the operator supplies and expects a PostgreSQL they already run.

  Both new claim shapes are gated. `imageRefs` in `tests/spec/published_tags_test.go` only
  matched `ghcr.io/42-v/vault42:`, so the admin-gateway and bridge tags in the new block would
  have been published unchecked; it matches all three images now and the reference floor goes
  from 3 to 6. `TestPublishedNonImageArtifactsNameThisVersion` is new and holds the chart pull
  and the two `dotnet add package` lines to the VERSION file, which matters more than it does
  for an image: a stale tag still resolves because `:latest` exists, while
  `helm pull --version 1.0.3` against a 1.0.4 tree is either the wrong software or a 404.
  `scripts/version-bump.sh` gains rules for all three so they propagate rather than needing a
  gate to catch them.

* **README.md claimed 80 endpoints for a document that lists 105.** Eight gates read the
  README -- badges, published version strings, script invocations, cited test names -- and none
  of them read the documentation table, so the one-line summary of `docs/api.md` kept the split
  it had when the admin gateway carried 18 routes. It now carries 43. The line is corrected to
  105 total, and `TestRouteInventoryHeadlineMatchesTheTable` was extended to read the README's
  claim alongside the one in `docs/api.md`, so the summary can no longer drift from the page it
  summarizes.

* **The API reference understated the failure surface of 17 endpoints, and now a gate
  holds it.** A fresh verification pass over `docs/api.md` found 49 error rows that the
  handlers can answer with and the document did not list. Every omission ran the same
  way -- the page described a narrower, tidier set of failures than the code has -- so a
  client that handled every documented code still met undocumented ones in production.

  The largest groups: the OAuth callback omitted all six codes it can answer beyond the
  documented ten, including the four `403`s that stop federated login becoming a way
  round an operator's ban, and `429 session_limit_reached`. The four 2FA verify
  endpoints each omitted the shared refusal set they inherit from the MFA completion
  path -- `401 challenge_consumed`, `403 account_banned`, `403 account_disabled`,
  `403 account_locked`, `429 too_many_sessions` -- which are the codes that mean the
  second factor was correct and the platform refused the session anyway. Backup-code
  verify omitted the `409` a raced code returns; WebAuthn verify/finish omitted
  `500 webauthn_error`; `POST /auth/refresh` omitted all three account-state `403`s;
  password reset confirm omitted `400 password_breached` and the two `500`s that mean
  the password was already changed and the reset link is spent. The two `/user/social`
  endpoints had no error table at all.

  `tests/spec/api_error_code_parity_test.go` now asserts that every literal
  `WriteError` in a route-annotated handler has a row in that route's table, resolving
  the shared MFA helper into its four callers. A companion test fails if a handler's
  route comment stops naming a documented endpoint, and a third fails if the inlined
  helper list stops resolving -- without it, renaming the helper would drop six rows
  per endpoint from the gate's view while leaving it green.

* **`POST /auth/2fa/webauthn/verify/begin` and `/finish` carry no rate limiter, and the
  page said every 2FA verify was fail-closed.** They are not limited at all, so a cache
  outage changes nothing for them; the claim read as a stronger guarantee than the mux
  keeps. The asymmetry is deliberate -- an assertion is a signature over a server-chosen
  challenge and has no guessing budget to cap -- and is now stated rather than papered
  over. `spec.md` section 8.1 was already correct and omits the pair.

* **Sharing the confirmation rate-limit bucket was described as being
  confirmation-gated.** Only three of the six routes on that bucket require a recent
  `POST /auth/confirm`. `DELETE /user/social/{id}` requires neither that nor a password
  in the body: a valid access token is enough to unlink a federated identity.

* **The blob label cap was given as 255 bytes; it is 255 characters and it truncates.**
  Counted in runes, so 255 CJK characters are accepted at roughly 765 bytes on the wire,
  and an over-length label is silently cut rather than refused -- a client that does not
  read `label` back from the response is not told. Wrong in both units and outcome.

* **The reset token is spent before the new password is validated.** `password_breached`
  and `password_recently_used` reject after the link is already consumed, so it cannot
  be retried with a better password. Documented, because a client that offers a retry
  sends the user into `invalid_or_expired_token`.

* **Nine source citations pointed at unrelated code.** `passwordMinLengthFloor`,
  `SetMaxSessionLifetime`, `VAULT_MAX_SESSION_LIFETIME`, the refresh-rotation
  `MarkUsed`/`Create` ordering, the `acr`/`amr`/`auth_time` write sites,
  `VAULT_STRICT_SESSION_LIMIT`, `VAULT_MINT_AUDIENCE`'s start-up refusal and
  `IPIntelWeight` had all drifted by between 28 and 175 lines as code was inserted
  above them. Each was re-anchored to the line that carries the behaviour.

### Compliance

* **The register's code evidence is an anchor, not a line number.** All 460 `path:line`
  citations in `docs/compliance-register.json` now name what they point at --
  `internal/handler/oauth.go#data, err := h.cache.GetAndDelete(...)` -- in the grammar
  `.github/workflows` evidence has used since 1.0.3, extended to the other 98 cited paths
  and to an `in:<declaration>:<substring>` form that scopes a repeated statement to the Go
  declaration holding it.

  A line number is invalidated by any edit above it. Three citations broke that way in one
  working session: V9.1.2 drifted onto a bare `}`, V10.3.4 and API1:2023 onto a `)` and a
  comment, V5.1.1 onto a blank line after `docs/api.md` was edited. Each was re-derived by
  hand, and the shape no gate could catch is the one that lands on a real line belonging to
  something else -- which is what the same code movement does to the old citations for
  V10.4.10: it repoints them at a struct field and an unrelated function, resolvable and
  wrong.

  Two rules make it a control rather than a convention, both copied from the workflow gate.
  An anchor matching more than one line is an error, because an anchor that identifies four
  lines identifies none of them. An anchor matching nothing names the requirement, the file
  and the anchor, because the statement it named is gone and a person has to decide what
  that means for the row. `path:line` is rejected outright: a gate that tolerates the old
  form for a while is a migration that never finishes.

  What the cited line must *be* is unchanged. The relevance gate resolves the anchor and
  then applies the same checks it always did, so an anchor onto a closing brace fails
  exactly as a drifted number did.

* **Twenty-two citations that could not be anchored were re-derived.** An anchor needs the
  cited line to identify itself, and twenty-two did not: five were a bare `//`, two a lone
  `return`, and the rest a `{{- end }}`, a `spec:`, a `-- ====` divider and a curl example
  repeated 35 times in `docs/api.md`. Each is the same defect as a blank line arriving a
  few lines earlier, and none of the existing gates could see it. Each was replaced with
  the line the row's own notes name as the mechanism: V2.4.1 now cites the `loginRL`
  construction rather than a `KeyStore` branch 55 lines above it, V6.8.1 cites
  `UNIQUE(provider, provider_user_id)` in migration 001 rather than a role-vocabulary
  comment in a package that has no provider concept, and PSS-host-namespaces cites
  `hostNetwork: false` rather than a CPU request.

  A citation to line 1 of a file is now the bare path. Line 1 is `package x`, an H1 or an
  `apiVersion`, and the register already has a form for "this whole file".

  Three entries left `evidenceRelevanceExemptions` as a result and were deleted, which is
  the only direction that list moves.

## 1.0.3 (2026-08-20)

Three claims the project was making without having checked them, and a toolchain that
had drifted far enough that nobody could tell which of six upgrades was the hard one.

### Security

* **The outbound allowlist checked one host and the connection went to another.**
  `outbound.hostOf` compared `strings.ToLower(u.Hostname())`. `net/http` opens the connection
  to what `canonicalAddr` produces, which runs the same string through UTS-46/IDNA. Those are
  not the same map, and one rune made the difference exploitable against a plain-ASCII issuer:
  `U+0130`, the Turkish dotted capital İ, lowercases to an ordinary ASCII `i`. A discovery
  document advertising

  ```text
  https://login.microsoftonlİne.com/common/discovery/v2.0/keys
  ```

  read here as `login.microsoftonline.com`, passed the issuer-domain check, and was dialled as
  `login.xn--microsoftonline-fqi.com` -- a `.com` anybody can register.

  The reachable fields are the whole CR-17 boundary: `jwks_uri` hands an attacker the keys
  every `id_token` signature is verified against, and `token_endpoint` posts the client secret
  to a stranger. Any issuer whose registrable domain contains the letter `i` was reachable, and
  a rune sweep confirms `U+0130` is the only rune landing in the ASCII tail, so that is the
  exhaustive list rather than one example. Two lesser variants share the cause: `U+1E9E`
  reaches the wire as `ss`, and `ToLower` collapses every invalid UTF-8 byte to `U+FFFD`, so
  two different hosts compare equal.

  A non-ASCII host is refused outright. A discovery document is machine-generated and every
  issuer serving an internationalized name spells it in punycode, so nothing legitimate loses.

* **A not-yet-valid token verified.** `NumericDate.UnmarshalJSON` converted the parsed
  `float64` straight to `int64`, which is implementation-defined in Go when the value does not
  fit; on amd64 it yields `MinInt64`, which `time.Unix` wraps to an instant the validator was
  happy to call past. An `nbf` of `1e99` therefore verified. Reachable without a token this
  service minted: a DPoP proof is self-signed by a key the sender invents, and it is parsed
  with claim validation on. The same conversion sat in `claims.go`, which is the hazard
  `internal/oauth2` had to cap for `auth_time` earlier in this release -- one defect at three
  call sites, now bounded at all three.

* **A second spelling of a claim overrode the real one.** `encoding/json` matches a struct tag
  case-insensitively and takes the last match, so `{"exp":0,"eXP":<future>}` unmarshalled with
  the future expiry and the real `exp` discarded: an expired token verified. The same move
  shifts `iss` and `aud`, the two claims validated against configured values, so an audience
  check could pass on a claim the payload never carried under that name -- demonstrated as
  `aud:["vault42-api"]` read back by the caller as `[""]`. A payload naming one claim twice
  under names differing only by case is refused.

* **The email template guard accepted three exfiltration beacons and could be made to
  panic.** `CR-30` records that the guard is written for this codebase rather than taken
  from a library, and its residual risk read: *"a gap in it is a gap nobody else is
  fuzzing."* 1.0.3 acted on that sentence. The first fuzz target ever pointed at the guard
  found three accepted beacons and an unrecovered panic, the first of them within a second.

  All four were one mistake, in the step deciding where a link starts. It searched a
  lowercased copy of the rendered document and then sliced the *original* at the offsets it
  found, and `strings.ToLower` is neither length-preserving nor class-preserving. Invalid
  UTF-8 grows by two bytes per byte and some valid runes grow too, so the examined window
  slid off the run it was meant to read -- and far enough along, off the end of the string:
  22 leading `U+023A` ahead of a beacon panicked the validator outright, in code that runs
  on admin write and again on every load of a stored override. Folding also moves bytes
  between classes: `U+0130` folds to ASCII `i`, so a byte that is not a host byte in the
  document is one in the copy, and the word-boundary test read the wrong answer.

  Separately, the lookahead after a protocol-relative `//` was taken from the *masked*
  document, where a secret is a placeholder rather than a host byte. So
  `//{{.Token}}@evil.test/` was accepted and `//x{{.Token}}@evil.test/` refused: one literal
  byte was the entire difference. `//{{.Token}}.evil.test/` was accepted too, and that one
  leaks on DNS resolution alone.

  The search now runs on the document's own bytes, folding one prefix at a time, and a
  masked secret counts as a host byte. Reaching any of this needs a `super_admin` writing an
  email template, which is the population that could rewrite the mail wholesale anyway --
  the point is not an escalation but that the control did not do what the register said it
  did.

  `FuzzGuardTemplate` stays, asserting an invariant rather than a verdict: if the guard
  accepts, then in both branding states no value a mail client resolves as a URL and no
  auto-linkifiable text run carries a live secret to a host the operator did not choose. Its
  oracle re-renders with its own unmasked secrets and finds URL sites with its own
  tokeniser, so it inherits no miss from the code it is judging, and it exempts only a URL
  whose authority is the configured host -- which makes it a lower bound on the guard, and a
  failure therefore always a leak rather than a policy difference.

  The same mistake was looked for everywhere else it could live. Of the 37 `strings.ToLower`
  calls in `internal/` and `cmd/`, every other one feeds a containment, prefix or equality
  test; none takes an index from the folded copy and slices the original. The class is
  confined to the site fixed here.

* **A federated access token asserted an authentication nobody performed.** The OAuth
  callback issued its token pair with `NewAuthContext(time.Now(), ...)`, so `auth_time` on
  a federated token dated the login to the moment the callback ran. An identity provider
  answering out of an established single-sign-on session returns without prompting anybody,
  so a relying party enforcing `max_age` was told a fresh authentication had happened when
  the user had only followed a redirect. `auth_time` appeared nowhere in `internal/oauth2`:
  the ID token verifier read `iss`, `aud`, `exp`, `nonce`, `sub` and the profile claims.

  The verifier reads the claim now and the callback passes it on, falling back to the
  callback instant -- the one moment this server can vouch for -- only when the issuer
  asserted none. Absence is not an error, because OIDC Core makes the claim optional unless
  the request sent `max_age`. A ceiling rejects an out-of-range value, since converting a
  `float64` that does not fit an `int64` is implementation-defined in Go and would otherwise
  let the issuer choose which instant gets recorded.

  This was inconsistent with two decisions the same code already made deliberately:
  `internal/service/token.go` emits nothing rather than claim the Unix epoch, and this same
  callback emits no `amr` because RFC 8176 registers none for an assertion from another
  issuer.

* **The audit retention purge deleted audit rows and recorded it nowhere.** A completed
  sweep left one process-log line, and a direct call to `audit.cleanup_old_entries()` left
  nothing at all, so a trail that stops abruptly read the same whether the sweeper ran on
  the configured horizon, ran on some other horizon, or somebody purged by hand.
  `docs/security.md` AR-12 accepts that `vault_app` can purge past the retention horizon;
  the purge being invisible in the log it purges is what made that worse than it needed to
  be.

  A sweep that deleted anything, or that failed partway, now writes an `admin_action` entry
  naming the cutoff it actually applied, the row count, the configured horizon and the
  replica that won the election. The cutoff is computed once for the whole sweep rather than
  per batch, because a record naming a horizon no `DELETE` ever used is the kind of
  attestation an auditor is right to reject. Only the elected replica writes, so one purge
  is not recorded four times. An empty sweep writes nothing, which is also what stops the
  log converging on records of purging its own records.

  It does not close AR-12: whoever can purge can purge that row a horizon later, and the SQL
  function still leaves no trace when called directly. AR-12 says both.

### Compliance

* **The OpenSSF Best Practices criteria are answered, so only the signup is left.**
  CR-35 recorded the absence of a bestpractices.dev badge as an accepted risk and left
  it there, which quietly treated an unregistered project as an unassessable one. The
  67 passing-level criteria are now answered in `docs/openssf-best-practices.md`, each
  with a citation into the tree that a reader can open, so the registration is a form
  to fill in rather than an assessment to perform. `version_tags` is answered as
  qualified rather than met, because the tag that would satisfy it does not exist yet.

  Two answers were wrong in the first draft and were caught before the commit, which is
  the reason the criteria are worth answering rather than asserting: `-race` does not
  run over the coverage suite (it runs in the unit, attack and end-to-end CI jobs), and
  forward secrecy comes from requiring TLS 1.3 rather than from a cipher preference
  list. Both were plausible, and both would have been published as evidence.

* **`Branch-Protection` publishes its score and both reasons for it.** The register said
  "Met" and stopped. It is met, and it scored 3 of 10, and the gap is not an omission
  anybody can close: two of the warnings are `does not require approvers` and
  `codeowners review is not required`, and GitHub does not offer the Approve control on
  your own pull request. 1.0.1 set the approval requirement, and the next pull request
  could not be merged except by an admin bypass that skips the thirteen status checks
  along with the review. Raising the score means turning the CI gate into something
  waived on every merge. The row now says the score, says why it is capped, and says
  which single knob (`enforce_admins`) is a live maintainer decision rather than a
  structural limit.

* **SLSA v1.1 Build Track assessed as the eleventh standard.** The release has done
  keyless cosign signing, build provenance attestation and syft SBOMs since 1.0.0
  without ever stating what level that adds up to. Eight rows: Build L2 in full, and
  the one L3 clause that does not hold is recorded as **CR-38** rather than rounded up.
  `actions/attest-build-provenance` takes the subject digest as an input from the job,
  so a compromised build step could request an attestation over a digest it did not
  produce; the signing key is genuinely out of reach, but "every field generated in a
  trusted control plane" is not true of the subject.

  `tests/compliance/slsa_build_track_test.go` gates the five clauses that are this
  project's to keep rather than GitHub's: every published artifact class carries an
  attestation, the signing is keyless against the workflow identity, all 33 jobs run on
  GitHub-hosted labels, no `setup-go` step reintroduces a shared module cache, and the
  release stays tag-driven. It deliberately does not test GitHub's runner isolation,
  because a test that pretends to check somebody else's guarantee is worse than no test.

  Register totals: 431 requirements across 11 standards, 369 Met, 15 Accepted Risk,
  47 Not Applicable.

* **SSDF was assessed at 17 of its 42 tasks, and the register did not say so.** NIST
  SP 800-218 v1.1 defines 42 tasks across 19 practices. Seventeen were classified while
  `meta.claim` asserted that every requirement in scope carried a status. A denominator
  nobody states is a denominator nobody checks, which is the failure this register exists
  to stop making about other people's software.

  All 42 are classified now. The task list was parsed from NIST's own SSDF 1.1 table
  rather than recalled, which is also how the register learned that `PW.3` and `PW.4.3`
  are absent because v1.1 removed them. SSDF 1.2 exists as an initial public draft whose
  comment period closed in January 2026; v1.1 remains the final publication and the
  standards entry now says which one is being assessed against and why.

  Of the 25 new rows, 20 are Met, 1 Not Applicable, 4 Accepted Risk. Three of the four
  are one fact stated twice: SSDF's `PO.2` and `PW.2` tasks assume an organization with
  roles to train, a reviewer to assess proficiency and an authority above the developer
  to escalate to. Marking them Not Applicable was considered and rejected -- the register's
  N/A vocabulary covers a role vault42 does not occupy or a capability the code lacks, and
  neither describes a practice that simply is not performed. **CR-39** records that.
  **CR-40** records the development endpoint: the build and test environments are hosted
  and ephemeral and can be asserted here, but the machine the code is written on is
  personal, outside the repository, and unverifiable by a reader holding a clone of it.

  Register: 456 requirements across 11 standards, 389 Met, 19 Accepted Risk, 48 Not
  Applicable.

* **A retired risk owed nothing.** An open risk in the register owes a rationale, a
  compensating control, a residual-risk statement, a revisit condition and a named
  accepting party, with a test enforcing all five. Once closed it moved to
  `retired_risks`, where the rule was: write a paragraph. That is backwards. An open risk
  is watched because it is open; a closed one is the entry nobody re-reads, so a
  regression in the code that closed it is silent while the register goes on saying
  "Closed" and citing a line that has since moved.

  Every retired risk now names the test that keeps it closed, checked against the tree.
  Seven of the twelve already did out of habit; the other five named source positions.
  The tests existed in all five cases, so this was writing down what was already true.

* **Branch protection was tightened rather than described.** `main` now enforces its rules
  against administrators too, requires a valid signature on every commit, and requires the
  new `golangci-lint (required)` check, taking the required set from thirteen to fourteen.
  The linter had never been requirable: the job is conditional on a Go change and branch
  protection reads a skipped job as green, which is why 1.0.3 adds the always-run wrapper in
  front of it.

  Signing was already happening on both ends -- the branch verifies commit by commit and
  every merge to `main` is a GitHub-signed squash -- so requiring it cost nothing and closed
  one of CR-40's own revisit conditions. It did not close the risk, which is the part worth
  recording: a signature proves which key authored a commit and proves nothing about the
  machine that key sat on. Neither setting raises the Scorecard `Branch-Protection` score,
  whose two remaining warnings are the single-maintainer problem; both were set because they
  are right, not because they scored.

* **The supported frontend topology is written down.** `docs/deployment-guide.md` gains a
  section on where the single-page app is served from: separate hostnames, which is the
  production shape and needs two settings that are both off by default and both required,
  versus `VAULT_SERVE_FRONTEND=true`, which puts the app and the API on one origin and
  leaves the same-origin policy separating nothing. It says what the single-origin shape is
  relying on when somebody uses it anyway, which is a `script-src 'self'` CSP with no
  `unsafe-inline`.

  CR-29 stays accepted rather than closing on the strength of that. Its cost line used to
  read "nothing to build, just document it", and no amount of documentation makes the
  requirement true: the topology is the operator's to choose, and a register that marked
  this Met would be describing a default rather than a guarantee.

* **Seven of the fourteen accepted risks carried claims that were false.** Five parallel
  analyses read each risk against the code it rests on. Every error was in the direction
  that makes the project look better than it is, which is the direction a self-assessment
  drifts when nothing checks it.

  CR-28 stated that no `Sec-Fetch-*` header is read anywhere in the tree;
  `cmd/bridge/proxy.go` reads all three, and `docs/COMPLIANCE.md` had already recorded that
  correction without it reaching the register. The same entry's residual risk *overstated*
  the exposure in the other direction: the emailed link is the SPA route, so a plain
  prefetcher receives `index.html` and changes nothing, and only a scanner that executes
  JavaScript completes the verification.

  CR-20 claimed backup codes are issued at enrollment. They are not: they come from an
  explicit request behind a recent-password confirmation, email OTP is deliberately switched
  off for an account that has a strong factor, and no admin route resets a user's MFA. A
  user who loses every factor without having generated codes has no recovery path at all,
  which is a materially different residual from the one recorded.

  CR-24 argued that a keyed hash chain would be theatre because the key shares a process
  with the adversary. That is false for the topology the chart ships, where Postgres runs as
  its own pod under a different credential. The conclusion survives for a narrower reason
  (an *unkeyed* chain is recomputable by the adversary it targets, and ASVS V16.4.3 is a
  transport requirement no chain touches) and the entry now says that instead.

  CR-30 *prescribed a change that regresses*: replacing the email template guard with
  bluemonday was measured to re-admit a beacon the guard rejects, break four shipped
  templates, and reach a called vulnerability in a transitive dependency. CR-34 credited a
  NetworkPolicy protecting a Redis the chart does not deploy by default. CR-29 cited four
  line numbers, none current. CR-40 said "eighteen required checks"; there are thirteen.

* **`V7.6.1` named a test that did not test it.** The row cited a gate asserting the OAuth
  `state` parameter is HMAC-signed and session-bound, which is a cross-site-request-forgery
  check that would pass whether or not any of the row's argument held. It now names a
  coupling gate that fails if either half of the requirement moves without the register
  moving with it.

### Changed

* **BREAKING, `Vault42.Blazor`: the browser client was written against a protocol
  vault42 does not speak.** `VaultBlazorOptions.AuthorizePath` defaulted to
  `/auth/authorize` and `TokenPath` to `/auth/token`. Neither route is registered:
  `internal/server/server.go` mounts `/auth/oauth2/authorize` and
  `/auth/oauth2/exchange`. Every sign-in through this package answered `404`, and had
  the paths been right it would still have failed, because the package sent an
  OAuth2-shaped request to an endpoint that is not an OAuth2 endpoint.

  What changed, and why each is not a rename of the same thing:

  * `TokenPath` is now `ExchangePath` (`/auth/oauth2/exchange`). The body is exactly
    `{"code":"..."}`. The handler decodes with `DisallowUnknownFields`, so the previous
    `grant_type`/`client_id`/`code_verifier` body was a `400` at any path. The option was
    renamed rather than repointed on purpose: a caller who set it explicitly now gets a
    compile error instead of a silent change of protocol.
  * `LoginAsync` sends `?provider=`, the only parameter `Authorize` reads, and no longer
    sends `response_type`, `client_id`, `redirect_uri`, `code_challenge`, `state` or
    `scope`. A new `Provider` option carries it.
  * `HandleCallbackAsync` reads the code from the URL **fragment**, where `oauth.go` puts
    it, not the query string, and handles the `#error=verification_required` the callback
    can also return.
  * New `RefreshPath` (`/auth/refresh`). `RefreshAsync` posts no body: the handler reads
    the `__Host-refresh_token` cookie and nothing else.
  * Client-side PKCE and the state nonce are gone, along with `Internal/Pkce.cs` and the
    PKCE slots on `TokenStore`. The server mints its own verifier and its own HMAC-signed
    state bound to a `__Host-oauth_state` cookie, and the callback carries neither back,
    so the browser-side copies had no counterparty. They were theatre, and deleting them
    is the honest form of that. `Pkce.cs` was already unreferenced by any shipping path;
    its tests were the only thing keeping it at 100%.

  Four option properties cannot be made to work and now say so in their XML docs rather
  than reading as configuration: `RedirectUri` is never sent (the server redirects to its
  own origin plus `/oauth/callback`), `ClientId` is unused by the browser flow, `Scopes`
  is not negotiable, and `InMemoryOnly`/`SessionStorage` can never receive a refresh token
  from this server.

  `VaultBlazorOptionsTests.EndpointPaths_AreRoutesTheVaultServerRegisters` parses every
  `mux.Handle`/`HandleFunc` pattern out of `internal/server/server.go` and asserts each SDK
  default is a registered method and path, refusing to pass on fewer than 20 parsed routes.
  Nothing checked this before, which is how a package shipped to nuget.org against
  endpoints that never existed.

* **`Vault42.AspNetCore`: a JWKS fetch failure answered 500 instead of 401, and turned the
  rate limiter off.** `ResolveKeyAsync` let `HttpRequestException`, `JsonException`,
  `FormatException` and `TaskCanceledException` escape, so an unreachable or slow JWKS
  endpoint surfaced as a server error rather than a refusal. `_lastRefresh` was stamped
  only on success, so every failing request re-fetched: an issuer that was down took the
  refresh limiter with it and the resource server hammered it. The stamp moved into a
  `finally`, a refresh yielding zero usable keys now keeps the previous key set instead of
  evicting the cache, and a genuine caller cancellation still propagates.

* **`Vault42.AspNetCore`: fingerprint validation failed on dual-stack listeners.** A
  request arriving as `::ffff:203.0.113.7` was fingerprinted from that spelling, while Go's
  `(*net.TCPAddr).String()` yields `203.0.113.7`, so the two never matched and every
  fingerprint-bound token was refused on a dual-stack socket. `Validate` now unmaps first.

* **Frontend toolchain: five of the six pending majors.** vite 6 to 8, vue-router 4 to
  5, TypeScript 5 to 6.0.3, `@vitejs/plugin-vue` 5 to 6, `vite-plugin-dts` 4 to 5,
  `vue-tsc` 2 to 3, plus the patch line. Verified per step rather than in one jump.

  The root now pins TypeScript explicitly. It did not, so `typescript-eslint` had pulled
  a `typescript@7` into the lockfile that nothing declared and nothing type-checked
  against.

  `tailwindcss` 3 to 4 is the one still outstanding, and it is the only item in the set
  that changes shipped CSS rather than build tooling: it moves configuration into a CSS
  `@theme` block and drops postcss and autoprefixer. It wants somebody looking at the
  rendered application, not a green suite.

  `docs/TODO.md` is not tracked, so this entry is where that reasoning lives.

* **TypeScript 7 is not deferred, it is blocked.** 7.0.2 is the native port, and its
  package exports no longer include the JavaScript compiler API: there is no
  `typescript/lib/tsc`, and `.` resolves to a file carrying the version string. vue-tsc
  3 loads that path in order to patch it and exits before checking anything;
  typescript-eslint 8 reads `ModuleKind` off the main entry and throws `Cannot read
  properties of undefined (reading 'Cjs')`. Two tools, one cause, neither of them
  something this repository can configure around. Both have to be rewritten against the
  new `./unstable/*` API first.

* **Three CI gates had stopped gating anything.** `scripts/release-check.sh` allowed 112
  golangci-lint findings over a tree that has none: a ratchet set while a 109-finding backlog
  came down, never lowered when it reached zero. The comment above it still said
  golangci-lint had never run in CI, three releases after the job that runs it was added. The
  CI-side baseline it fed had been empty since 1.0.0, and its own file said to delete it once
  it was -- forty lines of Python comparing a measured zero against a hand-maintained zero.
  Both are gone; the whole-tree run is now a plain `golangci-lint run ./...` and the release
  allowance is zero.

  gosec's test-file findings were held by per-rule counts, and for this rule set that is the
  wrong shape: `G101` is "hardcoded credentials" with an allowance of 76, so swapping one
  fixture DSN for a real leaked credential leaves the count at 76 and the gate green. That
  was demonstrated rather than argued -- the old comparison passes such a report and the new
  one fails it, naming the line. `scripts/gosec-baseline.py` freezes the rule, the file and
  the text of the flagged line, with a count per line so a second finding on a listed line is
  still new. Keyed on the source text rather than the line number, the way
  `.coverage-exclusions.json` already is. Every rule in the set owes a stated reason, checked
  rather than left in a comment.

* **Scorecard's last unpinned dependency was already pinned.** The corepack install in the
  frontend stage fetched a tarball by URL and verified it against a committed SHA-256 before
  anything ran it, and still scored as an unpinned `npmCommand`, because the check reads the
  command rather than the verification around it. The tarball is unpacked with `tar` now
  instead of handed to `npm install -g`, which removes the finding and also removes npm's
  resolution, tree write and lifecycle scripts from a package whose bytes were already
  verified. Confirmed by building the stage: corepack 0.35.0 and pnpm 10.18.0 both resolve
  inside the image and the SPA builds.

### Fixed

* **The published image and the published archive did not hold the same binary.**
  `.goreleaser.yaml` compiles the release archives with `-trimpath` and
  `-buildvcs=false`. The three Dockerfiles that `release.yml` actually builds and pushes
  set neither, so the image binary recorded every package's absolute build directory and
  the archive binary did not, for the same program at the same tag. Confirmed rather than
  assumed: the same source built both ways puts 8 build-path strings in the untrimmed
  binary and 0 in the trimmed one.

  Nothing caught it because nothing compared them. Both were individually plausible, both
  were hadolint-clean, and the flags live in two files in two syntaxes.

* **`CONTRIBUTING.md` described a CI pipeline three jobs behind.** 1.0.1 added the .NET
  coverage gate, its required watcher and the non-Go linter job, and the document was not
  touched. So it said "All fifteen jobs" over a workflow with eighteen, told a contributor
  the .NET packages were "not built on a pull request", and listed four linter
  configurations as "invoked by nothing" -- on the release where both had just stopped
  being true. Every one of those errors points the same way: toward a contributor
  skipping a check that runs.

* **The register claimed a required status check that was never required.** CR-36 listed
  golangci-lint among the thirteen checks standing in for a human reviewer on a
  single-maintainer project. The branch requires thirteen and golangci-lint is not among
  them, because it cannot be as written: the job is conditional on a Go change, and branch
  protection reads a skipped job as a passing one. The wrapper pattern that solves this
  was already in the repository twice, for the Go and .NET coverage gates; it was learned
  twice and missed the third time. The wrapper now exists, and requiring it is left as the
  branch-protection setting it is, with CR-36 recording the difference rather than the fix
  pre-empting the decision.

* **Workflow citations stop being line numbers.** Three edits to `ci.yml` in one session
  shifted every citation below them. One landed on a blank line and the existing gate caught
  it; the others landed on real lines of YAML belonging to unrelated steps -- a `go mod
  verify` citation inside a JSON decode handler -- and passed, because a gate that rejects
  blank lines and closing braces cannot see the shape where the line is fine and simply is
  not the one anybody meant. All 47 are anchors now (`#job:<id>`, `#^<prefix>`,
  `#in:<job>:<substring>`, `#<substring>`), an anchor matching more than one line is an
  error rather than a first match, and adding a job at the top of the file changes nothing.

* **Prose citations were gated in four fields out of a dozen.** The register cites code in a
  list and also mid-sentence, and only the four accepted-risk bodies were checked. Not
  checked: `notes` on all 456 rows, `revisit_when`, and the retired-risk paragraphs. 117
  citations were living there unchecked and four had gone stale, including one claiming the
  server does its half of ASVS V14.3.1 while pointing at a blank line where the logout cookie
  clear used to be.

* **`docs/COMPLIANCE.md` still called `PO.3.2` an accepted risk under CR-32**, which was
  retired when dependabot landed. **The register's own version header read 1.0.0**, three
  releases on, because nothing propagated it and nothing checked it: the register is full
  of gates pointed at the rest of the repository and had none pointed at its own header.
  `scripts/version-bump.sh` owns it now.

* **A dialog's focus trap was joined to its dialog by an unchecked string.** Three views
  took a `dialogRef` from `useModalFocus`, never mentioned it again, and bound it in the
  template by writing the variable's name into a `ref="dialogRef"` attribute. Nothing
  checked that the name matched, in either direction, and nothing tested the binding:
  the composable's own suite drives a render-function harness that passes the ref object
  directly, and each view's Escape test passes whether or not the element was ever
  bound, because closing on Escape does not need the element. A typo would have left
  every dialog opening with focus still on the button behind the overlay, which is the
  exact bug the trap was written to fix, and every test would have stayed green.

  The view now owns the element ref and passes it in. `useTemplateRef` resolves the name
  against the template, so a misspelling is a compile error listing the refs that do
  exist, and the element type is inferred from the tag; both behaviours switch off if
  the type argument is supplied, which is why these call sites do not supply it. A new
  test opens the real dialog in a mounted view and asserts focus landed inside it,
  confirmed by deleting the binding and watching it fail.

  `:ref="dialogRef"` looks like the obvious fix and is not one: a template unwraps a
  setup ref on access, so the binding receives the element or `null` and never the ref.

  Found by vue-tsc 3, which reports the unread variable that vue-tsc 2 did not.

### Tooling

* **cosign is pinned, and the signing chain moved to v3.** `sigstore/cosign-installer`
  was pinned by commit digest with no `cosign-release` input, so the release job
  installed whatever cosign was current that morning -- v3.0.6. cosign v3 removed
  `--output-certificate` and `--output-signature` and defaults
  `--new-bundle-format` to true, so `.goreleaser.yaml`'s signing step died with
  `create bundle file: open : no such file or directory` **after** the images,
  the Helm chart and the NuGet packages had gone out.

  The fix is to pin, not to retreat to the previous major. All three installer
  steps now pin v3.1.3, `.goreleaser.yaml` signs the checksum file into a
  Sigstore bundle, and `SECURITY.md` tells consumers to verify one:

  ```bash
  cosign verify-blob "vault42_${VERSION}_SHA256SUMS" \
    --bundle "vault42_${VERSION}_SHA256SUMS.bundle" \
    --certificate-identity-regexp "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER"
  ```

  **This changes the published artifacts.** Releases through 0.9.9 shipped a
  detached `.sig` and a separate `.pem`; 1.0.3 ships one `.bundle` carrying the
  signature, the certificate chain and the Rekor inclusion proof together. A
  verifier now needs one file instead of two and cannot be handed a signature
  whose certificate went missing. The verification snippet in the release notes
  moved with it.

  `TestScorecard_ToolInstallingActionsPinTheirTool` now fails a workflow that
  runs a tool-installing action without pinning the tool. Pinning the action by
  SHA and letting it fetch the latest release are two different supply-chain
  surfaces, and this repository had closed only one of them.

* **Three more build tools were floating, and are now pinned.** The gate above
  was widened from "the version input is present" to "the version input is a
  version", and it found them immediately: `goreleaser-action` carried
  `version: '~> v2'` in both workflows, and `sbom-action/download-syft` named no
  version at all. A range satisfies the first rule and still installs whatever
  matched it that morning. goreleaser is pinned to v2.17.1 -- the version the
  signing change was validated against locally, with a stub signer that recorded
  its arguments -- and syft to v1.51.0. An SBOM is a claim about what is in an
  artifact, and the tool making that claim belongs in the file like any other
  build input.

* **The lint job no longer depends on a schema fetch.** The golangci-lint action
  validates `.golangci.yml` against a JSONSchema it downloads from
  `golangci-lint.run` at job start. That host was unreachable from the runners
  twice in a row, and each time the job failed without analysing a line of Go.
  `verify: false` turns it off; `golangci-lint run` rejects an unknown key on its
  own, so a malformed config still fails, from the linter rather than from a
  schema nobody vendored.

### Tests

A sweep of all 5,180 Go test functions for tests that cannot fail, pin the
opposite of their name, or duplicate each other. 227 functions became tables,
the tree lost about 400 lines net, and the tests below were each passing against
an implementation they were written to reject.

* **A compliance test satisfied entirely by one error string.**
  `TestASVS_V1_3_4_SVGAndActiveContentAreRejectedInEmailTemplates` grepped
  `internal/email/templates.go` for `svg`, `script`, `iframe`, `object`, `embed`,
  `form`, `base`, `javascript:` and `data:`. Every one of those is present in a
  single line: the error message that lists them. Replacing the guard's pattern
  with a regex matching nothing left that sentence intact and the test green. It
  now submits ten hostile templates and a hostile subject to
  `email.ValidateTemplateContent`, with a clean template as the positive control.

* **A logout test that hashed a string fifty times.**
  `TestASVS_V3_3_1_LogoutInvalidatesRefreshToken` asserted that SHA-256 is a
  function. It now drives the real service: login, refresh as a positive control,
  `Logout`, and the refresh afterwards must answer `ErrTokenInvalid`.

* **A header test asserting the wrong direction.**
  `TestASVS_V3_5_3_RejectDangerousHeaders` checked that vault42's own signer does
  not emit `jku`, `x5u`, `x5c` or `jwk`. No caller can influence that, and it
  stays true however permissive the verifier becomes. It now forges validly
  signed inbound tokens carrying each header and requires the verifier to refuse
  and name it. `tests/compliance/audit_ietf_test.go` had documented this exact
  defect and the test was never replaced.

* **Refusal-only suites with no accepting case.** `TestNIST_MFA_TOTPRejectionOfInvalidCodes`
  and the three JWT registered-claim tests asserted only that bad input was
  refused, so a verifier that refused everything passed all four. Each now
  carries the accepted case as its first row. The same hole was in
  `tests/attack/jwt_auth_header_test.go`, whose eight refusals are now one table
  with a `well formed -> 200` row.

* **A brute-force test sampling hex.** `TestTOTPBruteForce` drew its hundred
  "random codes" from `SHA256Hex(...)[:6]`, so roughly ninety-four of them
  contained a letter and could never be a TOTP code under any implementation.
  It now samples real six-digit codes excluded from the accept window and
  requires zero acceptances.

* **A skip that fired exactly when the assertion would have failed.**
  `TestTOTPWrongCode` skipped when a randomly chosen wrong code turned out to be
  right, and compared only against the current period while the validator accepts
  a skew of one, so two of every three genuine collisions would have failed
  spuriously. Candidates are now filtered against all three in-window codes and
  the skip is gone. `internal/middleware`'s `TestAuth_ClaimsAvailableInContext`
  had three `t.Skip("claims nil")` guards with the same shape: if the middleware
  put nothing on the context, one subtest went red and three went green.

* **A CORS test blind to the hole in its own name.**
  `TestCSRF_CORSRejectsWildcardWithCredentials` only checked that a refused
  origin was not echoed back, so a middleware answering `*` with
  `Allow-Credentials: true` passed all seven rows.

* **Two identity tests that stopped at 200.** The name-truncation cases asserted
  the ciphertext was non-nil. A `truncate()` returning the empty string, or one
  cutting on bytes rather than runes, passed every one. They now read the profile
  back through a second service over the same key material and assert the stored
  rune count; the CJK row is what makes the byte-versus-rune cut observable.

* **A table whose result column was read into the blank identifier.**
  `TestMigrationNameEdges_Table` compared nothing, so every case passed.
  `TestAuditFilter_Table` did the same across four cases against a struct with no
  methods, and is deleted rather than repaired.

Two mechanical scanners are added for the classes above:
`scripts/test-smells.py` reports tests that may not test what they claim, and
`scripts/prod-scan.py` reports the production defect classes this tree has
already shipped, each rule carrying the history that earns it a place. Both
print candidates rather than findings, and both say so: about a third of what
they report is a false positive, and the measured precision per category is
recorded in the script.

## 1.0.2 (2026-08-20)

Two things 1.0.1 got wrong, and the badge table it should have shipped with.

### Security

* **The corepack install was a version, not a pin.** 1.0.1 fixed a broken frontend
  build stage -- `node:26-alpine` stopped bundling corepack, so `corepack enable` was
  "not found" and the image never built -- by adding
  `npm install -g corepack@0.35.0`. Scorecard raised `Pinned-Dependencies` against
  that line within the hour, correctly: naming a version and then trusting whatever
  the registry serves for it is the exact thing 1.0.1 had just finished removing from
  the lint job, reintroduced two commits later in the release path. The tarball is now
  fetched by URL and verified against a committed SHA-256 before `npm install` sees it,
  so a substituted artifact fails `sha256sum -c` rather than executing in a release
  build. The digest was taken from a download whose SHA-512 matched the integrity npm
  publishes for 0.35.0.

  corepack is still worth installing, and this is why: it reads `packageManager` from
  package.json, which pins pnpm by version **and** by SHA-512, so the package manager
  that builds the release image is itself hash-verified.

### Fixed

* **`.dockerignore` sent every developer's `web/.env` into the image.** A pattern with
  no leading `**` is anchored at the context root, so `.env` and `.env.*` excluded
  `/.env` and nothing else. What kept a development API origin out of a published
  bundle was the forbid-dev-origins Rollup plugin failing the build -- a guard doing a
  job the build context should never have handed it. CI could not have found this: on a
  fresh checkout the file does not exist, so the release image was correct for the
  reason that nobody had a working tree.

### Changed

* **The badge table reports each language separately.** It had three columns and one
  set of aggregate numbers, so "Coverage" meant Go and the C# SDKs appeared nowhere at
  all. The table is now four columns -- Go, Vue, C#, and the figures that belong to the
  project rather than to a language -- and each language carries its own test count and
  its own coverage percentage. Go 5049 tests at 100.00% of reachable, Vue 1249 at
  99.76%, C# 247 at 100.00%.

  That the C# column exists is the point. Through 1.0.0 those packages had 46 tests, no
  pull request had ever built them, and nothing in the README would have told you: their
  tests were not in the total and their coverage was not measured. A number that is not
  displayed is a number nobody checks.

  `docs/badges.json` gains a `languages` block carrying the same six figures, and
  `tests/spec` gains a gate requiring the two to agree, so a hand-edit to either is a
  failing build. The generator refuses to publish a Vue or C# figure it did not measure,
  the way it already refused for Go -- an absent measurement is reported as absent, never
  as a zero.

## 1.0.1 (2026-08-20)

**1.0.1 is the first 1.x release anyone can install.** 1.0.0 was merged and never
tagged, and the release workflow is tag-driven, so no image, chart, archive or NuGet
package was ever published under that number. The section below it records what landed
in that merge; this section records what happened next.

What happened next was eighteen dependabot pull requests, one Dependabot advisory and
six OpenSSF Scorecard findings arriving against a tree nobody could install.

### Security

* **`HasScope` returned false for every scope the Vault has ever issued.** The .NET
  authentication handler read the `roles` and `scopes` arrays out of
  `JwtSecurityToken.Claims`, and that collection flattens a JSON array into one claim
  per element: a token carrying `"scopes":["read","write"]` yields two claims valued
  `read` and `write`, never the array text. Deserialising the first of them as
  `string[]` throws on every real token, and the throw was swallowed by a `catch`
  commented "non-array scopes claim, skip". So `ClaimsPrincipal.GetScopes()` returned
  empty and `HasScope(...)` returned false for every application that has ever used
  `Vault42.AspNetCore` for scope-based authorization. It failed closed, which is the
  only reason this is a defect and not an incident. Roles appeared to work, and that is
  why it survived: they arrive mapped to `ClaimTypes.Role` by
  `JwtSecurityTokenHandler`'s default inbound claim map rather than by any code in this
  package -- so `MapRolesToClaims = false` was also a no-op, and an application that
  clears that map, which is the usual way to stop the library renaming claims, lost
  roles entirely. Both arrays are now read from the payload, where an array is still an
  array.
* **`GHSA-hfg8-hc9c-6c3h`** in `github.com/moby/go-archive` is closed by 0.3.3. The
  package is reached only through testcontainers from `_test.go` files, so no shipped
  artifact ever contained it. `govulncheck` is clean at symbol level on both modules;
  the one module-level finding that remains, `GO-2026-5932`, marks
  `golang.org/x/crypto/openpgp` unmaintained with no patched version and is accepted as
  CR-37, with a test asserting nothing in either module imports it.
* **`main` is protected.** It was not, through 1.0.0. Merging now requires a pull request,
  thirteen passing status checks including the Go and .NET coverage gates, branches up to
  date before merge, linear history and resolved conversations, with force-push and deletion
  blocked. No approving review is required, and that is deliberate: GitHub does not let you
  approve your own pull request, so on a single-maintainer project a required approval is one
  nobody can give. It was set that way first, and the very next pull request could only be
  merged by an admin bypass -- which skips the thirteen status checks as well as the review.
  A rule meant to add a reviewer was in practice removing the CI gate. The checks are the part
  that works, so the checks are what is required; the missing reviewer is recorded as CR-36
  instead of being papered over. `enforce_admins` stays off so a hotfix remains possible.
* **The lint job's dependencies resolve through a hash.** `pip install 'ruff==0.16.3'`
  and `npm install markdownlint-cli2@0.23.2` both named an exact version and then trusted
  whatever bytes the registry served for it, which is a version pin and not a
  supply-chain pin: a republished artifact under the same version, or an account takeover
  on any of ruff, yamllint or markdownlint-cli2, executed on every pull request. pip now
  installs under `--require-hashes` from a `pip-compile`-generated file carrying a digest
  for every resolved artifact including the transitive ones, and markdownlint-cli2 is a
  root devDependency that `pnpm-lock.yaml` pins by integrity. These were Scorecard's only
  two Pinned-Dependencies findings.

### Tests

* **The published .NET SDKs are tested on pull requests, and covered.** Until now they
  were built by exactly one thing: the release workflow, after the tag had been pushed.
  No pull request ever compiled them, which is how two dependabot bumps to the test SDK
  and the xunit runner merged green in this release without either project being touched.
  Coverage of the shipped source was **53.08%**; `VaultAuthService`, the entire OAuth2
  client, was at **0%**, with none of its four fail-closed branches -- provider error,
  missing code, state mismatch, missing verifier -- asserted by anything.
  **46 tests to 247, and 53.08% to 100.00% of shipped lines**, gated by
  `scripts/dotnet-coverage.sh` with a floor of 100.00 and no exclusions file: when a line
  cannot be reached, delete it, which is where `VaultErrorResponse` and an unreachable arm
  of the array-claim reader went. Writing those tests is what found the scopes defect
  above.

### Compliance

* **OpenSSF Scorecard joins the register**, and it is the one standard here vault42 does
  not grade itself against: the checks are scored from outside by a weekly run and
  published where a reader can contradict a row by opening a URL. Twenty checks, fifteen
  Met, four Accepted Risk, one Not Applicable. The composite score is deliberately not
  quoted -- two of the twenty measure a project's contributor base rather than its
  software, and a single-maintainer project scores zero on both whatever the code looks
  like. They are recorded as accepted risks under CR-36 rather than argued away.
* **Twenty-eight evidence citations pointed at a closing brace.** The register's gate
  rejected a citation that had drifted onto a blank line; twenty-eight had drifted one
  line less far and sat on the punctuation that ends a declaration, which resolves, is
  not blank, and tells a reader nothing. Several had drifted far enough to be wrong: ASVS
  V1.3.11 described `sanitize.Email` and cited the URL-path sanitiser, V2.3.4 described
  the concurrent-session lock and cited an email-OTP cache write, and the two NIST
  password rows named constants 97 lines from the lines they pointed at. All twenty-eight
  are re-anchored, the gate now rejects the brace case too, and thirteen rows that now say
  what they cite leave the two frozen exemption lists.

### Tooling

* **`scripts/version-bump.sh` propagates two locations it did not know about.** It calls
  itself the only thing that knows where every copy of `VERSION` lives, and two published
  image tags in prose -- the cosign verification example in `README.md` and the Helm
  command in `docs/deployment-guide.md` -- were not in its table. `tests/spec` caught them
  still reading 1.0.0 after this release's bump, which is one release later than a
  propagation script should ever find out. Both are rules now, and
  `scripts/dotnet-coverage.sh` joins the script table in the README.

### Dependencies

Every open dependabot pull request, applied as one change so `go mod tidy` settles the
graph once rather than eighteen times. testcontainers-go 0.42.0 to 0.44.0, `x/crypto`
0.53.0 to 0.55.0, moby/go-archive 0.2.0 to 0.3.3, chromedp 0.14.2 to 0.16.0 in
`tests/browser`; the action set including checkout, upload-artifact, setup-dotnet,
setup-helm, login-action, cosign-installer, goreleaser-action, action-gh-release,
pnpm/action-setup, hadolint and sbom-action, all still pinned by commit SHA; the golang
and distroless base digests, node 22-alpine to 26-alpine; and the .NET analyzer set,
the IdentityModel packages, Test.Sdk and xunit.runner.visualstudio.

## 1.0.0 -- merged 2026-08-18, never released

The tag was never pushed, so nothing was published under this version. Its contents ship
as part of 1.0.1 and the notes are kept intact below, because the work is what 1.0.1 is
built on and rewriting it as though it had always been 1.0.1 would lose the reason the
exclusion set exists.

The version number is the coverage figure, so 1.0.0 could only ever mean a fully covered
tree. It turned out not to be honestly reachable, and saying why is most of what this
release is about.

Of the 48 statements uncovered at 0.9.9, six were reachable by tests nobody had written and
seven needed a production seam whose only consumer would have been a test. Six were not
defensive at all but dead, and are deleted: the `Nil` branch in the redis exec path, the
`crypto/rand.Read` error checks in `crypto/argon2.go` and `crypto/recovery.go`, which cannot
fail on the Go 1.26 toolchain because it terminates the process instead, and the duplicate
template compile in `email/preview.go`. The rest are defensive branches that cannot execute
given inputs the surrounding code has already validated, and each is recorded in a reviewed
exclusion set with the source line frozen and a justification a reviewer can check. The
hardening work in this release added statements of its own, so that set stands at 51 entries
rather than the 39 it started from. So the claim is **100.00% of reachable statements**,
CI-gated on `covered + excluded == total`, with the entry count held as a ratchet in
`scripts/cov-gaps.py` that a 52nd entry fails on its own.

1.0.0 is also the semver commitment, which made this the last cheap moment to fix the API
shape. Everything under Public API below is breaking-after-1.0.0 and free before it.

### Security

* **A discovery document could name any host on the internet.** The four endpoints an OIDC
  issuer's document supplies -- `authorization_endpoint`, `token_endpoint`,
  `userinfo_endpoint` and `jwks_uri` -- are the only outbound destinations vault42 takes from
  data rather than from configuration or a compiled-in literal, and the only check on them was
  the scheme. A provider that was compromised, or self-hosted behind a proxy answering
  wrongly, could name the host vault42 posts its client secret to, or the host whose keys every
  `id_token` signature is checked against. `internal/outbound` now holds them to the issuer's
  own domain, a loopback destination, or a host named in `VAULT_OUTBOUND_ALLOWED_HOSTS`, and
  judges the addresses those hosts resolve to at dial time, connecting to the address it
  judged rather than re-resolving the name. Link-local is refused outright: `169.254.0.0/16`
  is where cloud instance metadata answers and no identity provider is there. The rule needs
  no configuration and has no off switch. **Upgrade note:** a deployment whose OIDC issuer is
  inside its own network -- a Keycloak or Authentik pod on a cluster address -- needs
  `VAULT_OUTBOUND_ALLOW_PRIVATE=true`, which defaults on only in the `dev` profile. Without it
  the first discovery fetch is refused, the refusal names the address and the variable, and
  social login through that provider stops. Nothing else changes; the process still starts.
* **Stored objects came back without a `Content-Disposition`.** Both blob download paths set
  `Content-Type: application/octet-stream` and stopped, so a browser navigated straight at a
  blob URL decided for itself whether to render the bytes. `nosniff` stops a browser guessing
  a type that contradicts the declared one; it does not stop it rendering the one that was
  declared. Both paths now send `attachment` with a server-chosen filename, reduced from the
  blob's own reference to `[A-Za-z0-9._-]` and capped -- the download paths never run the
  upload path's name validation, so the header cannot borrow that guarantee.
* **DPoP now sender-constrains access tokens.** `POST /auth/login`, `POST /auth/refresh` and
  the 2FA challenge path stamp `cnf.jkt` when a valid DPoP proof is presented, and the
  middleware enforces that binding under the `DPoP` authorization scheme. Refresh tokens
  remain unbound and there is no `DPoP-Nonce`. `POST /client/token` and
  `GET /auth/oauth2/callback/{provider}` are not DPoP issuance paths, so machine tokens
  (`kms:unwrap`, `mint:token`) and federated-login tokens stay ordinary bearer tokens. The
  flag still defaults to off.
* **The admin gateway pins client identities and checks a CRL.** `ADMIN_GW_CLIENT_CN_ALLOWLIST`
  matches the leaf CN and DNS/email/URI SANs exactly. `ADMIN_GW_CLIENT_CRL_FILE` is re-read
  on every handshake; an unreadable path is fatal at boot. An empty allowlist still accepts
  any certificate the client CA has signed and logs a warning (AR-9).
* **No maximum session lifetime existed.** Refresh rotation issued a fresh full TTL every
  time and `auth.refresh_tokens` had no family-creation column, so a client that kept
  refreshing held a session forever. Migration 013 adds `family_created_at`, backfilled per
  family from its oldest token; the origin is read back inside the `INSERT` rather than
  accepted from the caller, so a rotation cannot move it. `VAULT_MAX_SESSION_LIFETIME`
  (default 720h) bounds total family age independently of activity, and the reissued expiry
  is clamped to the deadline so the last rotation before it cannot walk out with a full
  window.
* **No inactivity timeout existed either.** The absolute bound above ends a session that is
  in constant use; nothing ended one that had stopped being used, so a stolen refresh cookie
  stayed rotatable for the whole 7-day TTL. `VAULT_INACTIVITY_TIMEOUT` (default 1h, the
  NIST SP 800-63B-4 §2.2.3 AAL2 figure) terminates a family that has gone that long without
  rotating, revoking it and forcing a full login rather than a step-up. **It needs no new
  column and no migration**: a family only advances by rotating, and the row a client
  presents is always its family's newest generation, so its `created_at` already is the
  instant the session last did something — the same value `GET /user/sessions` publishes as
  `last_used_at`. Nothing is stamped per request. Issuance also clamps the refresh expiry to
  the window, so the cookie max-age tells the truth and a timed-out family stops holding a
  slot in `VAULT_MAX_SESSIONS_PER_USER`. **Upgrade impact:** any session idle longer than the
  window, including "remember me", is logged out once. See `docs/UPGRADING.md`.
* **`GET /admin/clients/{id}` returned the argon2id client secret hash.** It serialized
  `*model.Client` directly. Tests already proved the session-token and password hashes did
  not leak; nobody had written the equivalent for clients. All 22 serialized model structs now
  carry JSON tags, with credential material and the device fingerprint hash marked `json:"-"`
  so accidental serialization cannot put them on the wire at all.
* **The import-claim login path was an unauthenticated oracle.** A `202
  import_claim_required` disclosed both that an address was registered and that it was an
  unclaimed import, fired an email to the victim on demand, and, because each send
  invalidated the previous claim token, let an attacker block a legitimate user's claim link
  indefinitely. It now burns the same dummy Argon2id verification and returns the same
  `401 invalid_credentials` as a wrong password, with the shared bookkeeping extracted so the
  two paths cannot drift into distinguishable side effects.
* **The login lockout was an account-existence oracle.** The per-user lockout counter only
  advances for an address that exists, so a locked account answered `403 account_locked` while
  an unknown one answered `401`, and rotating the probe IP slipped past the per-IP limit. Both
  lock branches now burn the same dummy Argon2 and return `401 invalid_credentials`, and
  advance the per-IP failure counter like every other failure path, so neither the immediate
  response nor the IP-lockout progression distinguishes a locked account from an unregistered
  one. The lockout still holds and the audit row keeps the true reason.
* **The banned and disabled login checks were the last two of the same oracle.** Both ran
  before the password was verified, so a real banned or disabled address answered `403` while
  an unknown one answered `401`. They now run only after a successful `VerifyPassword`: a wrong
  password or an unknown address stays masked as `401`, and only a caller who proves the
  password learns the account is banned or disabled. With the locked and import-claim paths
  this closes all four outcomes of ASVS V6.3.8 (accepted risk CR-19 in the compliance
  register), now Met above the assessed L2 baseline.
* **The OAuth callback leaked which addresses were registered.** A provider that cannot prove
  the caller owns the address (Facebook publishes no per-address verification signal; an OIDC
  issuer can answer `email_verified:false`) let an attacker assert a victim's address. A
  registered one returned `409 email_already_registered`; an unknown one created an account,
  mailed the victim a verification link, and returned a success redirect -- an enumeration
  oracle, a mailbox-squat and an unsolicited-send primitive at once. A first-time sign-in from
  a provider that cannot prove ownership now returns one neutral `#error=verification_required`
  redirect before any lookup, identical either way, creating nothing and mailing nothing.
  Takeover was already blocked by the both-sides-verified link rule; verified providers and
  already-linked identities are unaffected.
* the concurrent-session cap now applies to OAuth logins, which wrote a refresh-token family
  without it. Client credentials remain exempt because that path discards its refresh token
  and creates no family, which is a structural exemption rather than a gap.
* the RSA private key rotated out of the token service is now zeroed, and the decrypted
  signing-key PEM in the keystore is wiped on both the success and the parse-failure paths.
  Signing also holds the read lock for the whole of `SignToken`, so acquiring the write lock
  drains in-flight signers first. That is ordering hygiene rather than what makes the wipe
  sound: the wipe clears exported fields signing does not read, which is also why a retired
  key stays usable afterwards.
* **Refresh reuse detection did not burn the family.** Two requests presenting one stolen
  refresh token both passed every check on the row they read. The loser called
  `RevokeFamily`, which updates the rows a family has at that instant, and the winner then
  inserted a successor no revocation had touched. The loser got `replay_detected`, the
  winner kept a rotating session for the rest of the absolute session lifetime, and the
  audit log said the family had died. The fix locks rather than reads: the rotation insert
  is conditional on the family carrying no revoked row and takes `FOR UPDATE`, and
  `RevokeFamily` pre-locks in a statement of its own. A re-read does not work, because a
  snapshot read and a snapshot `UPDATE` can be mutually invisible, and the tests show it:
  dropping only the `FOR UPDATE` leaves the end-to-end race test green.
* **`vault_app` could publish its own verification key into JWKS.** `Refresh` loaded every
  row's public key but decrypted the private half only for the active one, so an `INSERT`
  with a garbage `private_key`, `status='retired'` and a null `expires_at` put an attacker's
  key in `/.well-known/jwks.json` within one refresh interval: a signing oracle for any
  subject, without the master key or any vault42 private key. Two variants had to be closed
  separately. Requiring the private half to decrypt is not enough, because `UPDATE` can swap
  `public_key` on a genuine row, so the published key is now compared against the public half
  of what decrypted. Making revocation irreversible is not enough either, because a revoked
  row's `kid` can be renamed to free the identifier, so migration 017 freezes revoked rows
  entirely, `DELETE` included.
* **Seeded users could never log in.** `cmd/vault` called `seed.Run` without the pepper while
  the CLI and the admin gateway passed it, so the server stored `Argon2id(password)` and
  login checked `Argon2id(HMAC(pepper, password))`. The pepper is mandatory in production and
  `docs/config.md` recommends exactly the sealed-deployment configuration that triggers it,
  so this was a certainty rather than an edge case. The pepper is a positional parameter now,
  so omitting it cannot compile.
* **An account lock did not stop a social login.** The OAuth callback checked deleted, banned
  and disabled and never read `locked_until`, under a comment claiming parity with password
  login. The documented response to a takeover closed every route except the one an attacker
  with a linked identity already had. The same callback's unique-violation path also linked an
  identity with no verified-email check, and `internal/oauth2/facebook.go` derived that flag
  from `info.Email != ""`, so for Facebook "verified" meant "non-empty".
* **The unverified-email login path was a password oracle.** The error was identical; the side
  effects were not. A wrong guess advanced the lockout counter to a 403 while the correct
  password answered 401 forever, so six attempts confirmed a real password.
* **`keystore.Stop` zeroed the master key every other service was still using.** One slice was
  shared with the identity, blob and TOTP paths, so a request draining through shutdown
  encrypted against 32 zero bytes and wrote a permanently undecryptable row.
* **The geo fence trusted whoever it was fencing.** The country header was read straight off
  the request while every other caller-supplied signal is trusted-proxy gated, and omitting
  the header skipped the check entirely.
* **Lockout stopped holding during a cache outage.** The durable `failed_login_count` fallback
  existed but was reached only when the cache was nil, never when a read errored.
* **The audit log could lose a batch silently, and the loss was unobservable.** `Flush` emptied
  the buffer under the lock and inserted outside it, so a transient database error destroyed
  the entries it held with the error discarded. A batch the database refuses outright is now
  requeued at the front of the buffer; a partially accepted batch has its refused rows
  quarantined and dropped, because requeueing them would wedge the pipeline on one unwritable
  row forever. Two counters reach `/metrics`: meeting a full buffer is a tuning problem, while
  a batch the database rejected means entries already reported as written are gone. Summed
  they could not distinguish the two, which is why they are separate series.
* **Four audit-worthy events had no emission site.** MFA enrollment, removal, verification and
  session revocation were never recorded, so an attacker who enrolled their own factor and
  revoked the owner's sessions left no trace. Three constants cover them: removal is filed
  under the enrollment event with `action=removed`, because the vocabulary in `internal/audit`
  has no removal constant and inventing one per authenticator type would not have helped a
  reader of the log.
* **The audit retention guard validated a different value than it applied.**
  `audit.cleanup_old_entries` is the only path that can delete an audit row, since the
  append-only trigger blocks every other one and this function disables it for one `DELETE`.
  It compared the caller's `INTERVAL` against a one-day minimum and then subtracted that
  interval from `NOW()` to build the predicate. Comparison canonicalizes a month to 30 days;
  subtraction uses the real calendar month. `INTERVAL '1 mon -29 days'` compares as one day
  and passes, and in February subtracts to a cutoff in the future, so the `DELETE` takes the
  whole table while the guard reports the horizon was respected. Neither Go caller can reach
  it, since both build a seconds-only interval from a `time.Duration`; the exposure is a
  compromised `vault_app`, which holds `EXECUTE`. Migration 018 computes the cutoff once,
  guards that variable, and deletes on it.
* **A blocked role escalation left no trace.** Both escalation guards recorded the attempt by
  inserting into `audit.audit_log` inside a `BEGIN`/`EXCEPTION` block and then raising. The
  row never survived: the `RAISE` aborts the statement that fired the trigger and rolls the
  insert back with it. The swallowed exception is what made it last, since the write was
  already being discarded on purpose and nothing distinguished never writing a row from
  writing one that was rolled back. Migration 019 emits `RAISE WARNING`, which is a log
  message rather than a row and survives the abort.
* **`POST /admin/users/{id}/lock` panicked.** `refreshTokenRepo` was built, used elsewhere, and
  `nil` passed to `adminapi.NewHandler`. The lock committed, the nil dereference became a 500,
  and the operator saw "lock failed" on an account that was locked, with sessions still alive
  and no audit row written.
* **`vault kms wrap` sealed nothing and reported success.** No length check ran between reading
  the input and sealing it, so an empty or truncated input produced a well-formed envelope and
  exit 0. This is a deploy-pipeline tool, so a failed earlier step yielded a valid looking
  artifact that unwrapped to zero bytes, surfacing much later as an empty secret in a running
  service. The guard rejects the input without trimming the payload, because a key legitimately
  carries a trailing newline and trimming would seal it a byte short. It sits in
  `kms.Service.Wrap` rather than only in the CLI, since `Service.Wrap` is exported and any
  caller reaches it; the CLI adds a stricter check of its own that also refuses input which is
  whitespace alone. `POST /kms/unwrap` still opens a zero-byte envelope on purpose:
  unwrap has to stay the exact inverse of every wrap that ever ran, and refusing one returns
  `unwrap_failed`, byte-identical to a tampered artifact, so the operator chases corruption
  instead. `vault kms wrap` also refuses a `--kid` outside `^[A-Za-z0-9][A-Za-z0-9._@-]*$`,
  because a kid carrying a space or a control byte produces an artifact that only opens under
  a string nobody can read back off a terminal.
* **`POST /mint` issued tokens for a `ttl_seconds` the contract refuses.** The seconds were
  multiplied into a `time.Duration` with no bound. `time.Second` is `2^9 * 1953125` and the
  odd factor is invertible modulo a power of two, so the nanosecond product repeats with
  period `2^55` in the seconds operand and every in-range lifetime has absurd preimages.
  `ttl_seconds=36028797018964568` wrapped to exactly 600s and was answered with 200 and a
  real signed token instead of `400 invalid_ttl`. The lifetime was never longer than the
  ceiling, since `exp` derives from the same wrapped value the ceiling check tests, so this
  is a contract violation rather than a privilege one. The seconds are bounded before the
  multiply now.
* **An OAuth signup with an unverified provider email created an account that could never
  become verified.** No mail was sent on that path, there is no resend route, and
  `GET /auth/verify-email` consumes a token rather than issuing one. `users.VerifyEmail` has
  exactly one caller, so there was no second path to the flag. The account was not
  unreachable, because a repeat login through the same provider still works, but the address
  was burned: password login is gated on the flag and any second provider is refused with
  409. The callback refuses the signup outright now, before any lookup or create, and answers
  the neutral `#error=verification_required` redirect: an address a provider will not vouch
  for should not become an account at all, rather than become one that needs rescuing. An
  account created from a vouched provider is verified on creation and needs no mail. The
  three exits that produce no mail are audited on the password signup path, which is the
  remaining caller.
* **Two secrets were passed through argv.** The chart ran redis with
  `--requirepass $(REDIS_PASSWORD)` and cloudflared with `--token $(TUNNEL_TOKEN)`, both
  sourced from Secrets. The kubelet substitutes `$(VAR)` before exec, so both cleartext
  values sat in `/proc/<pid>/cmdline` for the life of the pod, readable by anything in that
  PID namespace, by a debug container attached later, and by anything collecting a process
  listing off the node. Redis reads its password from a 0600 file in a memory-backed volume
  now, mounted with an `items` list for that one key so the container is not also handed the
  master key, HMAC secret and pepper. cloudflared reads its token from the environment.
* **The default chart install could not start.** The shipped values set `profile: production`
  with `tls.enabled: false` and `forceSecureCookies: false`, while the refresh cookie is
  `__Host-refresh_token`, which a browser discards without `Secure`. `Config.Validate`
  already refused that pair, so the default install was a CrashLoopBackOff with the reason
  one line deep in the pod logs rather than a silently dropped cookie. Secure cookies are the
  default now, and the chart refuses to render the combination outside dev.
* **Attacker-chosen values reached logs unescaped.** `SafeLogValue` replaced only NUL, tab, CR
  and LF, so ESC, the C1 range, VT, FF, BS, BEL, DEL and the Unicode line separators passed
  through. `net/url` accepts a percent-encoded ESC in the request line, and the resulting path is
  written by the access logger on every request, so an operator tailing logs during a scan had
  the sequence executed rather than displayed: `\x1b[2J\x1b[1;1H` clears the screen and homes
  the cursor, letting records already printed be overpainted with forged ones. Around twenty call
  sites carried a `#nosec` annotation resting on that guarantee. The bridge logged a decoy hit's
  raw path under an annotation claiming the path came from a known set, when decoy matching is by
  prefix and everything after it is attacker-chosen.
* **Every unrouted scan probe was logged as `GET /`.** The SPA fallback rewrote `r.URL.Path` in
  place before passing the request on, and both the access logger and the honeypot logger read
  that field after the handler returns. The honeypot profile serves the SPA specifically to look
  like a real app, which made the profile that exists to collect probe paths the one that
  destroyed them. Rewritten on a copy of the request.
* **`RedirectPath` was weaker than its own client-side mirror.** It accepted control characters
  and dot segments, which the WHATWG URL parser strips or collapses before resolving, so
  `/\n//evil.com` resolves protocol-relative and off-origin. Not an open redirect, because the
  client-side validator rejects them, but the server-side check was the weaker of the two.
* **`Email` accepted the full RFC 5322 mailbox grammar while the caller stored the whole
  string.** Registering as `admin <attacker@evil.com>` put a display name in the address column
  and split the uniqueness check, since `admin <a@b.com>` and `a@b.com` compared as different
  rows.
* **Every security boolean silently meant `false` on an unrecognized spelling, and two parsers
  disagreed about which spellings existed.** `envBool` accepted `true|1|yes`; the profile
  defaults used `strconv.ParseBool`. So `VAULT_MFA_REQUIRED=True` produced a password-only
  deployment that advertised `mfa_required:false`, `VAULT_DPOP_ENABLED=True` never mounted the
  DPoP middleware, `VAULT_HIBP_CHECK=True` accepted breached passwords, and `VAULT_AUTO_MIGRATE=no`
  ran migrations against a database the operator had refused. One parser now serves all three
  helpers and an unrecognized value refuses to start. `VAULT_PROFILE` was a free string where an
  unknown value became production silently, so `VAULT_PROFILE=Honeypot` gave a deception
  deployment whose trap accounts notified nobody. A geo blocklist with no `GEO_IP_HEADER` refused
  nobody and an allowlist denied everybody, with nothing checking either. `VAULT_PASSWORD_MIN_LENGTH`
  had no floor, so `0` accepted an empty password in production. Malformed entries in the proxy
  and IP lists were dropped with only a log line.
* **`recover -h` printed the production database password.** The `--dsn` flag defaulted to
  `os.Getenv("DATABASE_URL")`, and `flag.PrintDefaults` appends any non-empty string default to
  the usage text, so asking the offline recovery tool for help disclosed the credential to the
  terminal and to shell scrollback. The tool also had no output option, so the only way to keep a
  recovered record was a shell redirect at the operator's umask, writing every erased user's email
  and display name world-readable; `--out` now opens it `0600` with `O_EXCL`. Reaching `--limit`
  was silent, so a truncated compliance dataset looked complete, and calling the recovery-retention
  sweeper's `Start` twice panicked the process from a deferred close in a background goroutine.
* **A DPoP proof could be replayed after its replay entry expired.** The spent-jti entry lived
  `DPoPMaxAge + 30s` while the proof stayed acceptable across `iat ± DPoPMaxAge`, so a proof
  minted with a future `iat` outlived the memory of itself by about four minutes and the
  `dpop_proof_reused` rejection never fired. The entry now covers the whole acceptance window.
* **A social login could create a second verified account for a taken mailbox.** The OAuth
  callback looked the provider's email up without folding case, while the repository matches
  exactly. An IdP asserting a verified `Victim@Example.com` missed the existing
  `victim@example.com`, so the linking gate was skipped rather than failed, and a new account was
  created with `email_verified` true for a mailbox the attacker does not own. The address was also
  never validated, so a CRLF-bearing value was written to the row. Both closed by normalizing once
  before any lookup. An empty provider subject was likewise usable as an identity join key, where
  `UNIQUE(provider, provider_user_id)` made the first claimant permanent.
* **OIDC discovery accepted plaintext endpoints, including `jwks_uri`.** A self-hosted issuer
  behind a proxy with the wrong `X-Forwarded-Proto` advertises `http://` endpoints, and vault42
  fetched the signing keys over cleartext, which lets an on-path attacker substitute the JWKS and
  forge an `id_token` for any subject. Provider profile responses were also read unbounded, unlike
  every token exchange in the same package.
* **`vault_app` could grant itself the capability scopes it is fenced off from.** It holds
  `INSERT` on `auth.clients` and `scopes` is a plain `TEXT[]`, so one insert produced a working
  client credential carrying `mint:token` and `kms:unwrap`: the ability to assert any subject to
  every relying party and to open every KMS envelope, which is the entire trust model of those
  two routes. `VAULT_MINT_SCOPES` does not reach it, because that allow-list governs what a
  minted token may carry, not what a client row may hold. Migration 023 refuses any insert or
  update naming a privileged scope unless the writer holds `vault_admin`. There is deliberately
  no first-boot carve-out: `auth.clients` has no equivalent of the guarantee that
  `auth.admin_users` stops being empty, so "empty means first boot" would leave the escalation
  permanently open on any deployment that seeds no clients, and `vault_app` can read the table
  to know when that window is open.
* **`vault_app` could flip privileged account state.** Migration 024 revokes `UPDATE` on
  `banned`, `ban_reason` and `disabled` outright, since no application path writes them, and
  narrows the two that are written to their legitimate direction: `email_verified` may only go
  false to true, `import_pending` only true to false. `locked_until` was left open in 024 on the
  grounds that the CLI wrote it; `vault lock-user` and `vault unlock-user` are retired stubs
  now (see Public API), the web server's failed-login lockout is cache-backed and writes only
  `failed_login_count`, and the sole runtime writer is the admin gateway under `vault_admin`.
  Migration 029 revokes `UPDATE (locked_until)` from `vault_app`, which otherwise left the
  web-facing role able to clear a lock the admin plane had imposed for containment, with no
  audit trail of the clearing. Stated plainly rather than glossed: `vault_app` keeps
  `UPDATE (password_hash)` and always will, so takeover through a compromised application role
  is not closed and cannot be. What 024 removes is what password control does not reach, namely
  lifting a ban and mass account disablement.
* **A logout could leave a rotating session alive.** `RevokeAllForUser`, `RevokeByDeviceID`
  and `RevokeAll` were single `UPDATE`s, so a rotation in flight inserted its successor after the
  revocation had already chosen its rows, so a logout concurrent with a rotation could leave a
  live token behind. The fix is a deterministic lock order,
  ascending primary key, applied per row rather than per family, because the rotation path holds
  several rows of one family and waits for the next. The order also binds statements that never
  say `FOR UPDATE`, since `DELETE` locks each row as its scan reaches it, which is how the first
  attempt deadlocked against the expiry reaper. The two widest paths take a table lock instead.
  `DeleteAllForUser` does so because `vault_admin` holds `DELETE` but deliberately not `UPDATE`,
  and `SELECT ... FOR UPDATE` requires it; `RevokeAll` does so because locking every row
  individually before updating the whole table buys nothing over locking the table once.
* **A refresh in flight survived the erasure it raced.** The rotation insert refuses a family
  that carries a revoked row, and erasure is the one revocation that removes the rows instead of
  marking them: a family `DeleteAllForUser` has emptied carries nothing, so the guard was
  satisfied by an empty set and the successor landed anyway. The table lock erasure takes did not
  help, because it only orders the two and the insert runs second. The surviving row is a
  fingerprint hash, a device reference and a user id belonging to an account the cascade reported
  it had cleared, and it is neither used nor revoked, so `DeleteExpired` never collects it
  either. The erasure stayed one row short for good (Art. 17). `Create` now also asks whether the
  account survives. The cascade tombstones the user row before it touches this table, so the
  check closes the whole window rather than the width of one statement. A ban, a lock or a
  disable is deliberately not part of it: those leave the rows in place, so the family stays
  revocable and the next refresh ends it.
* **A stolen security key plus a password was enough.** `webauthn.Config` was built without
  `AuthenticatorSelection`, so `UserVerification` was the zero value and the user-verification
  check compared it against `VerificationRequired`, which is false on every assertion. A
  credential enrolled with a PIN could be asserted with CTAP2 `uv=false` and a single touch,
  and vault42 issued tokens. The sign-count path then wrote the UV-less flags over the stored
  ones, clearing the record that the credential had ever been enrolled with verification.
  Refused now, before any counter or flag write, and only for credentials actually recorded as
  user-verified, so PIN-less keys are unaffected.
* **Clone-detection containment could silently not happen.** A WebAuthn signature-counter
  regression is the strongest compromise signal this service has, and the response to it,
  revoking every active refresh-token family, discarded its error. The assertion was still
  refused, so the request was fail-closed, but on a transient database error every
  pre-detection session stayed alive and the trail was identical to the case where containment
  worked. The revoke stays non-blocking and now reaches the log, and the attempt is recorded as
  a `token_revoke` audit row whether it succeeded or failed. That event type is in the critical
  set, so the row is written synchronously rather than through a buffer a burst can drop, which
  is exactly the condition this signal shows up under.
* **The WebAuthn ceremony deadline was not enforced by the server.** `Timeouts.*.Enforce`
  defaulted to false, so the library stamped no expiry on the session and its own expiry check
  never ran; the challenge was retired only by its cache entry's TTL. Both now derive from one
  constant, so the enforced deadline cannot drift from the cache lifetime.
* **`sign_count` could not hold the whole `uint32` range.** The column was `INTEGER`, which
  stops at half the WebAuthn counter's maximum. Since the counter write is fail-closed and the
  stored value never advances on failure, an authenticator past 2^31 would stop working
  permanently rather than transiently. Widened to `BIGINT`; the Go side already holds the range
  on both shipped architectures.
* **A credential id could be registered twice.** WebAuthn level 2 requires refusing a
  credential id already registered, and the column had no unique constraint. Attestation is
  `none`, so the id comes from the authenticator, and `verify/begin` hands out the victim's
  ids in `allowCredentials`. Nothing authenticates by credential id alone today, so this was a
  trap rather than a bypass; it springs when a passkey login path resolves a credential with
  no user in hand. The handler refuses duplicates and migration 021 adds the index, since the
  handler check reads then writes.
* **A typo in `CACHE_BACKEND` silently became a per-process cache.** Any unrecognized value
  fell through to in-memory with no error, and the production guard only fires on the exact
  string `redis`, so `CACHE_BACKEND=Redis` skipped it while `/readyz` reported healthy. At
  four replicas the lockout threshold becomes 20 rather than 5, one captured TOTP code is
  redeemable on each pod inside its window, and one 2FA challenge token mints four session
  families. An unrecognized backend is an error now.
* **The DPoP replay key was the one cache key an attacker sized.** The jti from a self-signed
  proof was concatenated raw, and on the Postgres backend a key past the btree index limit
  errors the replay check rather than answering it, which the middleware logs and allows for a
  token that is not DPoP-bound. Hashed now, so the key is a fixed width.
* **A seed file naming an admin role that does not exist now fails validation.** The seed
  validator carried its own hand-written list of role names, a third source of truth alongside
  `rbac.ValidRoles` and `auth.admin_roles`, and it accepted `admin`, for which rbac defines no
  tier. It failed closed downstream at the foreign key, so the effect was an opaque insert
  error at boot instead of a validation message naming the role and the valid tiers. It now
  validates through `rbac.IsValidRole`. Relatedly, the seeder no longer derives an admin's
  privilege rank from a role's index in the exported `rbac.ValidRoles` slice: an importer
  sorting that slice in place would have inverted the ranking migration 016 enforces, at
  runtime and with the source unchanged, so the rank is now read from a private map gated
  against the ranks migration 001 seeds.
* **`ES256` verified against a key on any curve.** `VerifyES256` derived the expected raw
  signature length from whatever curve the presented key carried and never compared that curve
  against the one `alg` names, though RFC 7518 assigns exactly P-256 to `ES256`. A proof
  labeled `ES256` carrying a P-384 JWK, signed over SHA-256 and emitting 96 bytes of raw
  `r||s`, verified end to end through `ValidateDPoPProof`. That matters now that issuance binds
  `cnf.jkt`: the RFC 7638 thumbprint covers `crv`, so vault42 would have confirmed proofs no
  conforming relying party accepts, and bound tokens to them. The test that appeared to cover this
  labeled its proof `ES384`, which the algorithm allowlist rejects before any key is read, so
  it passed with the curve check deleted.
* **One signature had unlimited spellings.** `encoding/base64` skips `\r` and `\n` anywhere
  and, without `.Strict()`, ignores the unused low bits of the final character. A 256-byte
  RS256 signature is 342 base64 characters holding 2052 bits, so 4 bits are unreachable: 15
  alternate final characters verify, plus unlimited newline splices in the signature segment,
  which the signing string does not cover. Nothing keys on the token string today, but the
  compact serialization is what the DPoP `ath` binding hashes.
* **An `exp` of zero read as "no expiry".** `MapClaims` returned nil for a numeric zero, and a
  nil `exp` means none was claimed, so the most expired timestamp a token can carry validated
  as never expiring while `RegisteredClaims` parsing the same payload called it expired.
* **Retired signing keys accumulated forever.** `keystore.CleanupExpired` had no production
  caller, and no role held `DELETE` on `auth.signing_keys`, so it could not have reaped
  anything if something had called it. Migration 020 grants `vault_app` that `DELETE` and
  narrows it with a `BEFORE DELETE` trigger, since PostgreSQL has no row scope for a
  privilege and the bare grant would also cover the active key and every retired key still
  verifying live tokens. The trigger says nothing about a revoked row on purpose: same-event
  triggers fire in name order and `signing_keys_reap_scope` sorts ahead of
  `signing_keys_revocation_terminal`, so excluding revoked rows is what leaves migration 017
  the only guard that answers for a revoked key. The reap and the published set are disjoint
  by construction, because `Refresh` loads `expires_at IS NULL OR expires_at > NOW()` and the
  reap deletes `expires_at IS NOT NULL AND expires_at < NOW()` off the same transaction
  clock. `cmd/vault` now warns at startup when `VAULT_KEY_RETENTION_PERIOD` is shorter than
  the access-token TTL, a pre-existing way to strand live tokens that reaping removes the
  recourse for.
* **The honeypot bridge aimed its own decoy at the operator.** `/admin` was a decoy prefix and
  matching is by prefix, while vault42 serves its admin SPA and roughly thirty documented API
  routes under `/admin/`. An operator opening the console through a bridge was flagged for the
  full flag TTL and then served fabricated key, user, session and audit data. Bridge webhook
  dispatch also moved off the request path, since it blocked the very request that had just
  been flagged and let a scanner measure its own detection, and then behind a bounded worker
  pool, since a goroutine per event let one cheap request open one connection to the operator's
  alerting endpoint.
* **The password-reset request was an inverted enumeration oracle.** `POST /auth/password/reset`
  burned a dummy Argon2id verification only when the address mapped to no user, while the found
  path generated a token with no Argon2id at all, so a known address answered in about a
  millisecond and an unknown one in about fifty: the reverse of the constant-time intent the
  comment claimed, since a reset request verifies no password. Every request now spends the same
  dominant work before the lookup, one Argon2id verification and one token generation, so the
  response timing no longer depends on whether the account exists. A deleted, banned or disabled
  account no longer has a reset token stored or mailed either, where before the row's existence
  alone was enough, and the 200 stays indistinguishable in every case. A locked-out account is
  still eligible, since resetting the password is a legitimate way out of a failed-login lockout.
* **A second factor could mint a session for a subject that no longer resolved.**
  `CompleteMFALogin` read the user with the error discarded and gated account state behind a nil
  check, so a transient `GetByID` fault, or a subject deleted inside the challenge window, fell
  through to a default-role session that hid the account's banned or disabled state. It fails
  closed now on either a read error or a nil user, the way `Refresh` already does, so no token
  issues for a subject that cannot be resolved to a live account. Separately, the password-login
  `Deleted` branch masked a soft delete as `invalid_credentials` but skipped the dummy Argon2id
  the `user==nil` and import-pending paths burn, so a soft-deleted address answered about fifty
  milliseconds faster and was enumerable; it burns the same dummy hash now, so the masked error
  is masked in timing too.
* **DPoP now binds the token to the key.** `VAULT_DPOP_ENABLED` mounted middleware that
  checked a proof's structure, method, URI, `iat` freshness and single-use `jti`, and then
  compared the proof's thumbprint against a `cnf.jkt` claim no issuance path ever set. The
  comparison never ran, so a well-formed proof for any key passed, and a request carrying no
  proof passed as well. Issuance writes the proven thumbprint into `cnf.jkt` on the access
  token and the 2FA challenge token, and a token carrying one is refused unless the request
  presents a proof over the matching key under the `DPoP` authorization scheme rather than
  `Bearer`. The middleware sits inside the auth middleware on every authenticated route, not
  only on the token endpoints, because one route that treats a bound token as an ordinary
  bearer token is where a stolen token gets replayed instead. Two limits remain and are
  stated rather than carried as a risk: refresh tokens are not sender-bound, and there is no
  `DPoP-Nonce`, so freshness rests on the proof's own `iat` and the replay cache.
* **The admin gateway's mTLS gate answered only one question.** `RequireAndVerifyClientCert`
  established that a certificate chained to the configured CA and nothing looked at the peer
  afterwards, so every certificate that CA had ever issued reached `POST /admin/login` and,
  from there, the effectively global per-IP limiter of AR-8: a decommissioned operator's
  certificate, a service certificate, one minted for a different component.
  `ADMIN_GW_CLIENT_CN_ALLOWLIST` pins the accepted identities by exact match against the CN
  and the DNS, email and URI SANs, and `ADMIN_GW_CLIENT_CRL_FILE` checks revocation on every
  handshake against a list whose signature is verified against the gateway's own CA first.
  Both fail closed once set. Neither is mandatory, because refusing to start without them
  would break every deployment on upgrade; an unset allowlist logs a warning naming exactly
  what it costs.
* **Whole client addresses reached the process log.** `httputil.ObfuscatedIP` existed and the
  compliance suite asserted under ASVS V16.4.1 that a source address is pseudonymised before
  it is logged, but the assertion checked the helper rather than the call sites. Thirteen
  lines across the middleware, the admin gateway and the bridge wrote the address in full.
  Every one masks to a network now, IPv4 to /24 and IPv6 to /64. `cmd/bridge` is stdlib-only
  and carries its own copy of the helper for the same reason it carries its own log
  sanitiser.
* **The Prometheus collector shared the API mux**, so every counter in the process was one
  route away from the public listener. It binds its own listener now, `VAULT_METRICS_ADDR`,
  defaulting to `127.0.0.1:9090`. A metrics bind failure stays non-fatal, and that ran
  backwards while the metrics listener started first: pointing `VAULT_METRICS_ADDR` at the
  API port meant the collector won the race and the API's own bind failed fatally, so for the
  width of the crash loop the port the Ingress routes to answered an unauthenticated read of
  every counter. The API listener binds first, and a contended metrics port is refused by
  name.
* **Nothing rotated the signing key.** `VAULT_KEY_REFRESH_INTERVAL` is how often a pod
  re-reads the store and `VAULT_KEY_RETENTION_PERIOD` is how long a retired key lingers;
  neither rotates anything, so a default install signed every token it ever issued under one
  private key. `VAULT_KEY_ROTATION_INTERVAL` (default 720h) rotates on the stored key's own
  age rather than on process uptime, serialised across replicas by a session advisory lock so
  a rolling restart does not rotate once per pod. A non-positive value disables the scheduler
  and says so at startup. Separately, migrations 026, 027 and 035 make retire, revoke and
  reactivate terminal: a retired key could previously be walked back to active, a retired row
  could carry no expiry so the reaper never collected it, and a rotated-out key could be
  revived by re-importing its material.
* **First-boot credentials were written to the process log and passed through argv.** The
  first-boot `super_admin` password, the admin CLI token and each seeded client secret are
  minted exactly once with no second chance to show them, and all three went to stdout or
  stderr on a long-running process, which is a log shipper's input and a process listing.
  They go to a configured sink opened `O_APPEND` with the symlink and permission checks made
  explicitly rather than assumed, the CLI authenticates from `ADMIN_TOKEN_FILE`, and the
  scripts stop echoing live tokens into captured output.
* **Outbound SMTP would send unencrypted.** A server that did not offer STARTTLS got the mail
  anyway, putting verification and reset links on the wire in cleartext. STARTTLS is required
  with a TLS 1.2 floor unless `VAULT_SMTP_ALLOW_PLAINTEXT` says otherwise, which is itself
  refused outside the dev profile and loopback. `DB_SSLMODE=disable` had the same shape and
  the same fix: outside dev it refuses to start, because it moved the database credential and
  every row in cleartext without comment.
* **`POST /client/token` authenticated from the query string.** `client_id` and
  `client_secret` in the request URI is what RFC 6749 §2.3.1 forbids, because a URI reaches
  access logs, proxies and referrers. Credentials are read from the POST body only, and a
  bearer rejection now carries the RFC 6750 §3 `WWW-Authenticate` challenge it owed a
  conforming client.
* **The first-admin bootstrap reopened whenever `auth.admin_users` was empty**, so deleting
  every admin re-armed it. It fires once per deployment.
* **Lockout counted per account only**, so an attacker spreading guesses across accounts from
  one source never met it. It is keyed on the source as well, with a delay that grows with
  the failure count. And enrolling or removing a second factor left every existing session
  alive, so an attacker who added their own factor kept the sessions the change was meant to
  invalidate; an MFA change revokes the subject's refresh-token families.
* **A `/mint` request refused for a missing scope left no audit row.** The scope middleware
  rejected it before the handler, and the handler owned the audit call, so the probes that
  never reached it were exactly the ones nobody could see. The scope gate records every
  refusal it makes, on a context of its own so a caller who hangs up cannot cancel their own
  record.
* **`POST /admin/sessions/revoke-all` did not revoke user tokens**, though four documents said
  it did. It does. Revoking admin sessions deliberately has no route: that is a different
  blast radius and wants its own permission at `super_admin` tier.
* **The two planes could disagree about `HMAC_SECRET`.** Both derive the erasure tombstone
  from it independently, so a deployment whose planes hold different values produces
  tombstones the other plane cannot recognise. The admin gateway verifies agreement at
  startup and refuses to serve otherwise.
* **A login from a country the account had never used produced no signal to its owner.**
  `auth.login_countries` records the set of countries seen, a first-seen country sends a
  notice, and anonymising infrastructure raises the rate-limit scrutiny weight for the
  credential-guessing buckets. The country is resolved from an embedded table with no
  outbound request, and the table stores a two-letter code and a first-seen timestamp with
  deliberately no IP column. Migration 030 erases it with the account.
* **Erasure missed two classes of data.** `auth.login_countries` was not reached, and neither
  was any `auth.users` column added after the tombstone function was written, because the
  function names its columns rather than scrubbing the row. The `ON DELETE CASCADE` on those
  tables never fires either, since erasure tombstones the user row instead of deleting it, so
  every removal is an explicit step. Migrations 025, 030 and 031 close the set, the tombstone
  address can no longer be re-registered, and a test now requires every subject-linked table
  to declare an erasure story.
* **Nothing bounded the consumable resources.** No `statement_timeout` or `lock_timeout` on
  the pool, no `ReadHeaderTimeout` on the server, an unbounded in-memory cache, argon2 callers
  queueing five seconds behind a full semaphore, a goroutine per deferred email and per
  deferred audit write, and an audit purge that deleted the whole horizon in one statement.
  Each is bounded, deferred work runs on a pool that shutdown drains, and both the argon2
  queue depth and the fail-open HIBP count reach `/metrics` so the shed is observable before
  logins start being refused.
* **Limiter counters shared one key space**, so traffic to one endpoint consumed another's
  budget; the fallback map was unbounded; the social-login callback had no budget of its own;
  and the client-secret guessing surface failed open on a cache outage. Each limiter now
  namespaces its own keys, and the auth-sensitive ones fail closed.
* **The served Content-Security-Policy declared no `object-src` or `base-uri`** and was weaker
  than the policy the nginx image shipped, whose `connect-src` carried a wildcard. Both
  policies spell out `object-src`, `base-uri` and `form-action` rather than leaving them to
  `default-src`, which does not cover `base-uri` at all.
* **A `crit` header was ignored** on JWTs, on DPoP proofs and on verified `id_token`s, which
  RFC 7515 §4.1.11 requires a verifier to reject when it does not understand the extension,
  and a DPoP proof carrying private key material in its `jwk` header was accepted.
* **The bridge trusted headers a client could author**, resolved the client address from the
  wrong hop, let a `Connection` header strip the headers it relied on, and served a trap whose
  responses told a scanner it was a trap.
* **The chart shipped workloads the restricted Pod Security Standard rejects.** Every workload
  renders under it now, with probes, a disruption budget and a network policy on by default;
  seed credentials moved out of a ConfigMap into a Secret; the honeypot no longer mounts the
  production Secret; the admin gateway is off the host network; cloudflared declines its
  service account token; and mailpit and the nginx base are pinned by digest.

### Public API

* **Minted tokens carry a `minted_by` claim** naming the client that requested the assertion.
  `POST /mint` signs a subject vault42 never authenticated, and a relying party could tell
  *that* a token was minted, from `token_type: "mint"` and a distinct audience, but not by
  whom: the attribution existed only in a `token_minted` audit row that lives in vault42's
  database and no relying party can read. The claim is deliberately not named `client_id`,
  because the service document store treats that claim's presence as proof of an
  authenticated service caller and uses it as the ownership axis, so a minted token carrying
  it would be admitted as the minting client. `docs/security.md` AR-16 records the residual:
  nothing binds a client to the subjects it may assert, so `mint:token` means the holder may
  impersonate any subject the estate honors, and the four conditions under which that is
  reachable are written out there.
* **DPoP is no longer advertised in the discovery document.** It claimed RS256 and ES256
  support unconditionally, which was false in the OFF position and would still have been
  imprecise in the ON one. The key is removed rather than gated, because absent-then-added is
  compatible where advertised-then-retracted is breaking. The `DPoP` authorization scheme is
  rejected unless the flag is set, instead of silently degrading to Bearer. Binding itself
  landed after this entry was written; see **DPoP now binds the token to the key** under
  Security.
* **The OIDC provider claim is retracted.** The discovery document advertised an
  authorization endpoint, a `token_endpoint` pointing at a JSON email/password handler that
  ignores `grant_type`, and a `registration_endpoint` pointing at end-user signup. It now
  publishes only what is true: `issuer`, `jwks_uri`, and the access-token signing algorithm.
* `GET /admin/audit` emitted Go field names (`ID`, `FingerprintHash`, `RiskScore`) into an
  otherwise snake_case API, leaked a cross-account correlatable fingerprint hash, and echoed
  an internal repository filter struct. It now returns a snake_case projection without the
  fingerprint. As a side effect the admin SPA's audit table, which has been reading
  snake_case keys against a PascalCase API, renders again.
* list envelopes unified on `total`; `available_methods` and `mfa_methods` standardised on
  `mfa_*` with the old key kept as a documented alias; nil slices serialize as `[]`;
  timestamps use one encoding; `avatar_url` is readable on `GET /user/profile`;
  `GET /admin/metrics` returns 501 rather than a 200-OK stub documented as real.
* **Five `vault` CLI commands moved off the application role.** `lock-user`, `unlock-user`,
  `revoke-client` and `rotate-client-secret` are now retired stubs: each prints a pointer to the
  admin gateway and issues no database write. They ran under `vault_app`, whose grants this
  release narrows (migrations 023, 024 and 029), so the equivalent operations now go through the
  authenticated admin gateway instead. `cleanup-audit` is the fifth, and it has no admin-plane
  equivalent by design: audit retention is set with `VAULT_AUDIT_RETENTION_DAYS` and swept at
  startup and every six hours, and no admin tier holds an audit-delete permission. A script
  invoking any of the five must be repointed or dropped.
* **`GET /user/sessions` is keyed on the refresh-token family, not the device.** A family
  carrying no device was invisible in the list and therefore unrevocable, and two families
  sharing one fingerprint collapsed into a single row an owner could not tell apart, which is
  the opposite of what a session list is for. `SessionInfo.ID` is the family id and
  `DELETE /user/sessions/{id}` addresses it, establishing ownership from the caller's own
  active families rather than from the path value. The device id moved to `device_id`, and
  `created_at` and `expires_at` were added. A device id is still accepted for one release.
* **Access tokens carry `acr`, `amr` and `auth_time`.** A relying party could not tell a
  password-only login from one that completed a second factor, because the token said nothing
  about how the subject authenticated. The assurance level is derived from the authenticator's
  own user-verification result rather than from the fact that a method was configured, and
  `acr` is rendered as `urn:vault42:aal:N`, deliberately not one of the idmanagement.gov URLs,
  which belong to a federal assurance program vault42 has not been assessed under.

### Features

* **`POST /mint`** signs a token for a subject the calling service authenticated elsewhere,
  so a service owning its own user identifiers can obtain a vault42-signed token without
  proxying an end-user credential. Off by default and not mounted unless configured. A
  minted token is structurally rejected by vault42 itself: its `token_type` is outside the
  accepted set and its audience must differ from the issuer, which the config refuses to
  start without. Without that second control a mint credential would be account takeover for
  every vault42 user rather than a delegation mechanism.
* **A service-scoped JSON document store** lets a registered service hold arbitrary JSON
  against a subject, private to the writing service by default and optionally readable by
  all services. Encrypted with AES-GCM, bounded at 64 KiB per document, 32 documents and
  1 MiB per subject, and validated by a token walk for depth and duplicate keys before any
  unmarshal. Off by default. Erasure reaches these documents across every owning service,
  and the data export returns them decrypted, including private ones: a service's privacy
  from other services is not privacy from the data subject.
* **The frontend was not usable without a mouse or a working colour eye.** The palette did
  not meet WCAG AA for text or controls, the three modals trapped no focus and restored none
  on close, authentication failures were rendered without being announced to a screen reader,
  and the document never declared its active locale despite shipping 38 of them.

### Compliance

The report was the liability. 242 requirements were claimed Met, enumerated nowhere, behind
a "94.2% weighted coverage" figure with no published weighting model. Five of the fifteen
Partial findings were factually wrong, and four were filed under IDs whose actual
requirement text is about something else.

* `docs/compliance-register.json` enumerates every requirement with its verbatim text, its
  `file:line` evidence and the name of the test that proves it. Statuses are Met, Accepted
  Risk or N/A, with nothing unclassified and no percentages. CI fails if a Met row names a
  test that does not exist.
* re-baselined onto OWASP ASVS 5.0.0, NIST SP 800-63B-4 and OWASP Top 10:2025. The NIST
  citations were the urgent ones: the document used the withdrawn title while the tests cited
  Rev 3 section numbers against a Rev 4 URL.
* NIST 800-53 Rev 5 and the Top 10 had no test carrying any control ID between them, so 67
  of the claimed 242 rested on nothing executable. They now have suites.
* three standards were added, each only where the code already satisfies it and a test can
  prove every row: the OWASP API Security Top 10 (2023), NIST SP 800-218 SSDF 1.1, and the
  Kubernetes Pod Security Standards restricted profile, which is the workload-scoped standard
  a Helm chart can honestly be held to. The register carries 404 requirements across nine
  standards.
* **`docs/security.md` and `docs/PRIVACY.md` each claimed a control that does not exist.**
  AR-5 described a service with no admin UI, no role-management API and no RBAC consumers,
  written before roughly 30 RBAC-gated endpoints shipped. PRIVACY §7.1 asserted breach
  detection via elevated risk scores; every `risk_score` reference is a write or a read-back
  for display, with no threshold and no alert anywhere. Both rewritten to describe what the
  code does.

### Documentation

* **`docs/UPGRADING.md` is new, and an upgrade should be read out of it rather than
  reconstructed.** Nothing in the tree said what `helm rollback` does and does not restore.
  It restores the chart; it cannot restore the schema, so the previous binary runs against a
  database up to 23 migrations ahead of it, and at least one of those breaks it outright
  (029 revokes `UPDATE (locked_until)` from `vault_app`, which is the role 0.9.9's
  `lock-user` runs as). The document says which shapes of migration are reversible and which
  only look it, states plainly that the schema's rollback path is the backup rather than a
  script this repo can ship, and carries the orphan-delete recovery for a `helm upgrade` that
  fails on an immutable field. Every procedure in it was executed against a live k3s cluster.
* `docs/spec.md` claimed authority "as of 2026-03-02" while three commits had edited its body
  since, making it a partially-updated hybrid rather than cleanly stale. It is rewritten
  around the real route surface, which the sentinel-delimited inventory now enumerates in
  full at 103 rows, with a normative section 0 stating the stability
  contract: the semver major is the API version, root paths are v1 permanently, and the
  asymmetry that clients must ignore unknown response fields while the server rejects unknown
  request fields is written down, because it means clients cannot feature-probe.
* a route-drift test parses the real registrations with `go/ast` and fails when a route
  exists in source but not in the docs, or the reverse. It caught the five routes this
  release added while they were still undocumented.
* 20 environment variables were missing from `docs/config.md`, three of which disable a
  fail-closed guarantee. They now have a prominent section of their own.
* godoc on every exported identifier in the security-critical packages, with the invariant
  documented at the code that enforces it. Three doc comments actively described behaviour
  the code does not have, including one claiming unconditional OIDC nonce validation that is
  skipped on an empty nonce.
* `docs/localhost-profile.md` is not published. It documents a specific workstation.

### Release engineering

* **releases are tag-driven.** `release.yml` fired only on a head commit starting with a bare
  version while commitlint rejected exactly that title, so a PR that passed CI produced a
  commit that never triggered a release. That silently swallowed 0.8.6, which has no tag, no
  release, and a NuGet gap between 0.8.0 and 0.9.0.
* **the Helm chart never installed.** `appVersion` was pinned at `0.1.0`, a tag that has
  never existed, and `image.tag` defaults to it, so every default `helm install` has been an
  ImagePullBackOff since 0.4.2. The bridge image the chart references is now actually
  published.
* `.golangci.yml` and `eslint.config.mjs` were invoked nowhere; both now run, blocking on new
  findings and reporting the backlog. There was no Go coverage gate at all.
* release artifacts, checksums and an SBOM are attached to the release, and `SECURITY.md`
  documents how to verify the cosign signatures that were already being produced.
* **a cosign signature says who published an artifact and nothing about what produced it.**
  Every image, the chart and the release archives now carry a SLSA provenance attestation
  assembled and signed by GitHub's attestation service under the release workflow's OIDC
  identity and recorded in Rekor, pushed beside the artifact in the registry so verification
  does not depend on the GitHub API staying reachable. The archives additionally ship their
  bundle as a release asset, so `gh attestation verify --bundle` works offline. Each archive
  carries SBOMs in both SPDX and CycloneDX form, and each SPDX document is attested to the
  archive it describes rather than to whichever one a glob matched first. BuildKit's own
  predicate still rides along on the images; it is unsigned and in no transparency log, and
  the release body says so rather than letting a reader take it for the same thing.
* the release binaries are reproducible, gosec scans the test files under a ratchet rather
  than skipping them, Trivy scans configuration and secrets as well as dependencies, the
  checkout token no longer persists in `.git/config`, and each release job holds only the
  token scopes it uses.
* `packages/dotnet` had 82% of its XML documentation written and shipped none of it: three
  separate switches suppressed it.
* **the Go toolchain moved to 1.26.6**, clearing seven standard-library advisories in one bump:
  GO-2026-6218 (`net/url`), 6091 (`html/template`), 6090 (`crypto/tls`), 6089 and 5026
  (`net/http`), 6088 (`encoding/xml`) and 5972 (`encoding/asn1`). `go.mod` pins
  `toolchain go1.26.6`; the three Dockerfiles, the browser-test module and the README badge move
  with it, so the tree that ships and the version it advertises no longer disagree.

## 0.9.9-B (2026-08-09)

The nightly security scan went red on 2026-08-08 against a tree that had not changed since
0.9.9 shipped: CVE-2026-67213 was published against `nanoid`, which reaches this repository
only as a transitive dependency of `postcss`. The vulnerable function is never called —
`postcss` imports `nanoid/non-secure` and uses the plain generator for source-map input ids,
not `customAlphabet` — but the Trivy source scan gates on the lockfile rather than on
reachability, and `exit-code: 1` makes it a hard gate rather than a report.

Fixing that took one line of `pnpm.overrides`, so the release became the compliance pass the
red nightly kept pointing at: nothing was watching the dependency floors between scans, and
pulling that thread found that Access Control had no compliance coverage at all. Coverage is
unchanged at 99.42% — see the note under Tests for why it could not move — which is why this
is a second cut of 0.9.9 and not a new rung.

### Security

* raise `nanoid` to 3.3.18 through a `pnpm.overrides` floor, clearing CVE-2026-67213 (HIGH,
  an unbounded loop in `customAlphabet`). The floor is bounded to `<4` deliberately: nanoid 5
  and 6 are ESM-only and expose no CommonJS entry point, while `postcss@8.5.25` reaches its
  generator through `require('nanoid/non-secure')` and asks for the `^3.3.16` line. An
  unbounded `>=3.3.17` would have resolved to 6.0.1 and broken the frontend build.

### Compliance

ASVS coverage goes from 70 checks to 76, opening two chapters the suite had never touched.

* **V4 (Access Control) was entirely absent.** `internal/rbac` and `internal/middleware` both
  sat at 100% statement coverage the whole time, which is exactly why the gap survived: line
  coverage records that a permission table was read, not that it grants the right things.
  Five checks now assert the properties instead of the lines. `viewer` may hold only `list`
  and `read` verbs, so a state-changing permission added to the read-only role fails the
  build rather than the next review. Roles must strictly widen from viewer through operator
  to super_admin. An unrecognized role — empty, `root`, `SUPER_ADMIN`, or one with stray
  whitespace — is granted nothing. `RequireScope`, which gates the KMS unwrap oracle, matches
  scopes exactly: neither `kms` nor `kms:unwrap:readonly` opens `kms:unwrap`.
* **Admin routes are now checked against the permissions they are wired to.** Every mutating
  route in the admin gateway must be gated by a permission `viewer` does not hold. This is
  the failure the RBAC tests structurally cannot see: the permission table stays perfectly
  correct while an endpoint enforces the wrong entry, and `POST /admin/keys/rotate` wired to
  `keys:list` reads as a normal line of router code. The check parses `router.go` with
  `go/ast` rather than matching text, and validates each constant against the real permission
  vocabulary so a rename fails loudly instead of silently resolving to nothing.
* **V14.2 (Dependency)** — `TestASVS_V14_2_1_PnpmOverrideFloors` reads every `>=` floor
  declared in `pnpm.overrides` and asserts each version resolved in `pnpm-lock.yaml` is at or
  above it. Parent-scoped overrides (`eslint>ajv`) are excluded, because they exist precisely
  to hold one consumer below the root floor. Until now a lockfile regenerated without the
  overrides stayed invisible until the next 3 AM scan; the floors are enforced on every CI run.

### Tests

* statement coverage is unchanged at 99.42% and could not have moved: `internal/rbac` and
  `internal/middleware` were already fully covered before these tests were written. Of the 48
  statements still uncovered across `internal/`, effectively all are defensive branches that
  cannot be reached with validated inputs — `aes.NewCipher` failing after a 32-byte key check,
  `hkdf.Key` failing in `kms.Wrap`/`kms.Unwrap` at a fixed output length — or need fault
  injection and a Redis container the coverage suite does not run. They were left alone rather
  than reached for by restructuring production code around the metric.

## 0.9.9 (2026-07-31)

Coverage **96.67% → 99.42%** (8178 of 8226 statements), which is where the version
comes from. 99.69 is not reachable here and was not reachable at any point during the
release: one statement is 0.0122 points at this count, so the total steps 99.68 → 99.70 and
skips it. The frontend moved further than the backend: `@vault42/vue` went from 25.43% to
100% of statements, functions and lines, and the SPA from 24.38% to 99.52%.

The release started as "the nightly security scan has been red for nine days" and became a
security review, because taking the frontend from a quarter covered to fully covered kept
finding real defects in the code the new tests were covering. Thirty-seven findings were
raised across the review; four survived three-lens adversarial verification, and a
completeness pass over the surfaces no reviewer had opened found eight more. Everything
below was verified against the source before it was fixed, and several plausible findings
were discarded on the way: the SMTP transport was reported as falling back to cleartext,
which is simply wrong, because `net/smtp.SendMail` negotiates STARTTLS and returns the
error rather than continuing.

### Security

* **Every synced passkey was permanently unusable after registration.** Nothing persisted
  the WebAuthn credential flags: `model.WebAuthnCredential` had no field, the table had no
  column, and `modelCredsToWebAuthn` rebuilt every credential with `BackupEligible=false`
  on every login. go-webauthn compares that stored flag against the assertion and rejects a
  mismatch unconditionally, so a credential registered from iCloud Keychain, Google Password
  Manager, Windows Hello or 1Password (all of which set BE=1) enrolled successfully, flipped
  `RequiresMFA` to true, and then failed every single verification. A user whose only second
  factor was a synced passkey, holding no backup codes, could not get back into their
  account at all: `emailOTPAllowed` deliberately refuses email OTP once a strong factor is
  enrolled, and deleting the credential needs an access token they cannot obtain. The suites
  never saw it because they only ever construct BE=0 credentials. Flags are now stored,
  rehydrated and re-stored on each assertion, and a credential enrolled before this release
  adopts its flags from the first assertion that verifies rather than being bricked.
  Adoption is not a downgrade: the signature is checked against the stored public key before
  anything is written, so only the credential holder can influence the adopted value, and
  they can already authenticate.
* **The SDK kept a bearer token armed through an incomplete authentication.**
  `VaultClient.login` stores any `access_token` it is handed and `useAuth.login` took the
  `requires_2fa` early return without clearing it, so a server answering the password step
  with both fields left a usable token on every subsequent request while the UI correctly
  showed the user as signed out. `complete2FAVerification` had the mirror of the same bug:
  it guarded the token assignment but cleared the second-factor gate unconditionally, so a
  200 with no token dismissed the 2FA screen with nobody signed in and left the challenge
  token standing as the bearer.
* **The append-only audit log could be erased by the application role.**
  `audit.cleanup_old_entries` is `SECURITY DEFINER` and owned by the role that runs the
  migrations, nothing revoked `EXECUTE` from `PUBLIC`, and it trusted its argument, so
  `SELECT audit.cleanup_old_entries(interval '0 seconds')` deleted the entire log. `vault_app`
  is refused a direct `DELETE` on that table precisely to make it append-only, and then
  reached the same result through the function. `EXECUTE` is now revoked from `PUBLIC` and
  granted only to the role that runs the sweeper, the function refuses a horizon under one
  day, and it has an explicit `search_path`, which it lacked (CVE-2018-1058).
* **Four admin-gateway surfaces were dead in production for want of a grant, and one of
  them half-erased accounts.** Every table added after migration 001 has to be granted to
  `vault_admin` explicitly. `auth.app_roles` never was, so all three `/admin/roles` endpoints
  returned 500. `POST /admin/users/import` had no `INSERT` on `auth.users`.
  `DELETE /admin/config/{key}` had no `DELETE`, under a comment reserving it for the admin
  gateway. Worst, the erasure cascade behind `DELETE /admin/users/{id}` was granted `DELETE`
  on five tables but `SELECT` on none of them, and PostgreSQL requires both for
  `DELETE ... WHERE user_id = $1`, so erasure tombstoned the account and then failed
  partway through with 42501, leaving a half-erased user. The integration suite cannot see
  any of this: `stripRoleGrants()` removes every `GRANT` and `REVOKE` before the migrations
  are applied, so the privilege model is never exercised. The new grants are column-level
  where they can be, so the admin role still cannot read the encrypted TOTP secrets,
  WebAuthn public keys, backup-code hashes or password history it is allowed to delete.
* **A revoked signing key came back to life on the next restart.** The keystore's import
  upsert had no `WHERE`, so re-importing a PEM whose kid already existed set
  `status='active'` and cleared `retired_at` regardless of what the row said. The kid is
  derived from the modulus, so a re-import always collides, and the chart keeps
  `SIGNING_KEY_FILE` mounted after a migration to database-backed rotation, which makes the
  dangerous precondition the default state rather than an exotic one. Revoking the only
  active key also never reached the token service, because the change callback was gated on
  the new key being non-nil, so it kept minting with a kid the verification path had already
  dropped. Revocation is now terminal and propagates, and token issuance fails closed
  instead of signing with a revoked key.
* **The honeypot inherited the production database.** A Kubernetes `podSelector` is a subset
  match, and the base NetworkPolicy selected on name and instance only. The honeypot and
  bridge pods carry those same two labels, so the policy selected them too and the
  production PostgreSQL ingress accepted them. The entire point of the separate
  `honeypot-postgres` was void: code execution in the deliberately attackable pod reached
  the real database. The main deployment now carries an explicit component label and every
  policy names it.
* **`X-Forwarded-For` was used without being parsed.** In the embedded profile `ClientIP`
  returned the whole comma-joined header value as if it were an address, so it became the
  rate-limit bucket key, the fingerprint component and the audit `ip` column, and varying
  the spoofed prefix per request minted unlimited buckets. The second code path was wrong in
  the same way: it returned an entry that did not parse, and an existing test asserted that
  behaviour. Both paths now split, trim, validate with `net.ParseIP`, and fall back to
  `RemoteAddr`.
* **White-label tenant selection was unauthenticated.** `X-Vault-App` and `?app=` were read
  from any caller, and the slug was checked for shape but never for membership, so an
  outside caller could make a genuine password-reset or verification email arrive wearing
  another tenant's name, logo and colours. The header is now honoured only when the request
  arrived through a trusted proxy, and the query-parameter fallback is removed: a proxy
  forwards the client's query string verbatim, so it can never be an operator-controlled
  channel.

### Privacy

* **Plaintext blob names were written to the audit log.** `docs/PRIVACY.md` states as a
  guarantee that the reference name of a named blob never reaches the database and that only
  its HMAC is stored, and the service honours it. All three named-blob handlers then put the
  raw name into audit metadata, where `scrubMetadata` did not drop it, so it landed in the
  same database the encryption exists to protect, keyed to the user, and outlived the
  erasure of the account it belonged to. The handlers now log the blob ID, `name` is on the
  scrub list as a backstop, and the charset `docs/spec.md` already claimed is now enforced.
* **The recovery escrow kept erased users' addresses forever, and no document mentioned it.**
  Every erasure with a recovery key configured appends the subject's real email, creation
  date, roles and display name, encrypted to an offline operator key. The table had no expiry
  column, append-only triggers block `UPDATE` and `DELETE`, and both application roles have
  those revoked, so there was no supported way to ever remove a row. It appeared in none of
  the four logical stores `docs/PRIVACY.md` enumerates, had no entry in the Art. 30
  inventory, and no retention horizon while every other store had one. It is now documented
  in all four places and bounded by `VAULT_RECOVERY_RETENTION_DAYS`, disabled by default in
  the same way the audit sweeper is, because deleting data has to be an operator's choice.
* **The Art. 15 export truncated in silence.** It caps audit events and said nothing about
  it, so a long-lived account received a partial export presented as complete. The cap
  stays; the response now carries the total and a truncation marker, and `docs/PRIVACY.md`
  describes what actually happens.

### Fixed

* **The nightly security scan, red every night since 2026-07-22.** `golang.org/x/text` 0.38.0
  carries CVE-2026-56852, and although it is an indirect dependency govulncheck reports it as
  reachable through `pgx.Connect`, so it failed the source scan, both image scans and the
  vulnerability check. postcss 8.5.15 carries GHSA-r28c-9q8g-f849; the pnpm override was
  pinned at `>=8.5.10`, which resolved happily to the vulnerable version, so raising the
  direct dependency alone would not have held.
* **The pre-commit gate could not see a test run that never finished.** `cov_run`
  deliberately swallows `go test`'s exit code and `cov_check_failures` exists to gate on it,
  and the gate called the first and never the second. Its only failure signal was a grep for
  `--- FAIL`, and a run killed by the 30-minute timeout or the OOM killer emits
  `FAIL pkg 1800s` with no such line, so the verdict read OK and the badge,
  `docs/badges.json` and `docs/test-coverage.md` were regenerated from a truncated profile.
  A suite that never completed was published as a coverage regression.
* **A data race in the new entropy tests.** They drove failures by assigning to
  `crypto/rand.Reader` and restoring it in `t.Cleanup`, which raced the goroutine
  `Register` spawns to finish its verification email. CI runs `./internal/...` with `-race`.
  The global is now written once before any test starts and the source behind it is swapped
  atomically.
* **The login page never offered registration.** `showRegisterLink` was declared as a
  type-only boolean prop, so Vue cast the absent prop to `false` and the guard never passed.
* **Unmapped server errors were rendered to the user verbatim.** Both auth forms fell
  through to displaying the raw code, so an overloaded server showed the literal string
  `server_busy`. Every code the handlers emit now has copy in all 38 locales and the
  fallback is generic, since a server-controlled string in the DOM is also an injection
  surface. The register form also carried a message confirming that an address was already
  registered, which the handler deliberately never sends; it is gone rather than left
  waiting for a proxy to surface it.

### Tests

The suite grew from 2968 to 3115. Go gained 42 files and about 7,400 lines, and the
frontend went from 182 tests to 1,160.

The redirect validator was rebuilt as a fail-closed allowlist and is pinned by a table of
hostile inputs. It rejects dot segments rather than normalising them, because vue-router
resolves `/..//evil.com` verbatim while `new URL()` collapses it to `//evil.com`, and a
validator whose idea of the final path disagrees with the router's is one that can be talked
around.

Covering the WebAuthn handler needed a software FIDO2 authenticator, so the test file now
contains one: a P-256 key, a CTAP2-shaped COSE encoder and real ES256 signatures over
`authData || SHA-256(clientDataJSON)`. It produces exactly what a browser posts, so
go-webauthn's real verifier runs against it, and no dependency was added.

Coverage thresholds are declared in both frontend packages and CI now runs `test:coverage`
rather than `test`, which exits 0 regardless. The frontend half of the suite was previously
gated only on whichever tests happened to exist.

Forty-eight statements remain uncovered and are documented as unreachable rather than
chased: guarded-then-rechecked errors that cannot fire (`Encrypt` validates the key length
before handing it to `aes.NewCipher`, so the cipher and GCM branches below are dead by
construction), `json.Marshal` of structs with no unmarshalable field, `flate` writes to a
`bytes.Buffer`, and mid-stream `rows.Err()` paths that need a real connection to drop
between `Query` and `Next`. An honest figure was preferred to a manufactured one.

### Breaking

* SDK client-side validation failures and malformed response bodies now reject with
  `VaultAPIError` rather than a bare `Error`, `SyntaxError` or `TypeError`. Messages are
  unchanged and `VaultAPIError` is still an `Error`, so matching on message or on
  `instanceof Error` is unaffected; matching on `instanceof SyntaxError` is not.
* The binary blob methods now auto-refresh on 401 like every other endpoint, so an expired
  token costs a round trip instead of failing, and they can emit `session_expired`.
* `?app=` no longer selects a white-label tenant, and `X-Vault-App` is honoured only from a
  peer in `TRUSTED_PROXIES`. With `TRUSTED_PROXIES` unset, all auth email uses the global
  branding.
* Revoking a signing key is terminal. A restart with a revoked `SIGNING_KEY_FILE` now fails
  loudly instead of silently reactivating the key. Rotate before revoking.

## 0.9.6 (2026-07-16)

Coverage **94.67% → 96.67%** (7812 of 8081 statements), which is where the version comes
from. Same story as last release, one rung up: 96.69 is not reachable at this statement
count -- one statement is 0.0124 points, so the total steps 96.68 → 96.70 and skips it.
96.67 is the nearest reachable figure on the scheme, and it lands exactly.

### Compliance

The suite gained its first privacy standard. `docs/COMPLIANCE.md` has claimed 93% GDPR
coverage since 0.8.x and `docs/PRIVACY.md` promises it clause by clause, yet
`tests/compliance/` contained zero GDPR tests -- the marquee posture of the whole project
was the one thing the compliance suite never asserted.

* **GDPR Art. 17, proven with row counts.** `gdpr_erasure_test.go` assembles the real
  `ErasureService` against a real Postgres (all migrations, grants stripped), seeds a user
  into every user-linked store, erases, and counts rows: zero everywhere except the two
  stores that are *supposed* to survive -- the tombstoned account row (referential
  integrity) and the audit trail (Art. 17(3)(b)/(e)). A mock records that a method was
  called; only a row count proves the data is gone. Idempotency, tombstone-first ordering,
  purge-not-mark on backup codes, and the recovery escrow are pinned in the same suite.
* **GDPR Art. 7 consent provenance.** `gdpr_consent_test.go` turns the consent invariants
  from CLAUDE.md prose into clause-numbered regressions: `import` and `legacy` are not
  consent (Recital 32; *Planet49*), `MarketingAllowed` fails closed on absent profiles and
  repo errors, an unchanged round-trip cannot launder imported provenance into
  `source=profile`, and unsubscribe is one call with no confirmation step (Art. 7(3)).
* **Art. 5(1)(e) retention + 5(1)(c) minimization.** `gdpr_retention_test.go` pins the
  disabled-by-default sweeper (deleting security logs must be an operator choice) and the
  audit-metadata scrubbing of password/secret/token keys.
* **RFC 9700 (OAuth 2.0 Security BCP).** `rfc9700_oauth_bcp_test.go` closes the other
  claim gap: COMPLIANCE.md counts 50 met OAuth-family requirements, and the compliance
  suite held exactly one Google-only PKCE test. Now clause-numbered: S256 on every
  provider, HMAC state integrity, OIDC nonce binding, tokens out of URLs by reflection,
  DPoP htm/htu/ath rejection, refresh rotation replay.

### Fixed

* **Email templates could silently not exist.** The path-traversal guard in
  `NewTemplateRenderer` used `continue` on trip, skipping the whole loop iteration instead
  of just the override read. With `VAULT_EMAIL_TEMPLATES_DIR=.` the renderer registered
  zero templates and returned success: every verification, password-reset, OTP and lockout
  email rendered as a bare "Notification" stub with no token URL, and nothing anywhere
  reported a problem. Fail-closed restructure: a tripped guard now skips only the override
  file; the embedded default always registers. A test plants a hijack template in the
  working directory and asserts it is ignored while the default renders.
* **.NET handler accepted tokens with no `token_type` at all** (audit CS-4). The check was
  `is not null && != "Bearer"` -- a claim that was simply absent passed. The Go issuer
  always emits `token_type=Bearer`, so the handler now requires it, with regression tests
  in both directions.
* **A-7: the anti-enumeration dummy hash now rotates hourly.** One salt per process
  lifetime meant a deterministic Argon2id memory-access pattern. The naive fix (reassign
  the exported var from a timer) would race three packages that read it unsynchronized;
  instead the exported sentinel never changes and `VerifyPassword` substitutes a rotating
  hash held in an `atomic.Value`. Regeneration failure keeps the previous valid hash, so
  the constant-time burn never degrades.
* **OAuth state width** in the Blazor client raised from 16 to 32 bytes to match the PKCE
  verifier (CS-12). CS-14 resolved as no-change: `/auth/logout` is an authed route that
  revokes by `claims.Subject`, so the Authorization header is required by design.

### Testing

The 0.9.4 theme continues -- the failures that matter are the silent ones -- with a twist:
this round also hunted the tests themselves for silent failure.

* **Migrations that fail at COMMIT.** A deferred-constraint migration passes every
  `tx.Exec` and dies inside `tx.Commit`; a plpgsql view masquerading as the tracking table
  fails mid-iteration after a clean `Query`. Both error paths now assert rollback with row
  counts, alongside the canceled-context, malformed-tracking-table, NULL-version,
  unreadable-file and duplicate-version branches. `internal/migrate` sits at its 39/40
  reachable ceiling.
* **Redis pool handshake failures.** AUTH/SELECT/health-check write and read errors on
  dead connections, pinned with `net.Pipe` so they are deterministic instead of racing a
  kernel buffer. One of these branches was the suite's known coverage flake; it no longer
  is.
* **Signing keys that stop signing.** Keystore decrypt/parse failures after a healthy
  startup, CAS races on identity upserts, scan errors across thirteen list loops, CLI
  entropy failures, HIBP body-read failures, WebAuthn finish paths, KMS wrap with an
  empty kid -- every one asserts the exact wrapped error, not just "an error".
* **Tests that could not fail, fixed.** A pre-existing MFA status test accepted both 200
  and 500; a goroutine tail ran past test end and made its coverage timing-dependent; a
  compliance subtest depended on a sibling having run first. All three are now
  deterministic -- a test that passes either way is a coverage number wearing a trench
  coat.

### Docs

`docs/security.md` gains AR-11 (the unmaintained `openpgp` package inside `x/crypto`:
module-level advisory, never imported, unfixable by upgrade, guarded by the
three-direct-deps rule). COMPLIANCE.md cross-references the new suites; TODO items A-7,
CS-4, CS-12 and CS-14 are closed.

## 0.9.4 (2026-07-14)

Coverage **92.42% → 94.67%** (7641 of 8071 statements), which is where the version comes
from. Nothing was deleted to reach it: every point is a test that did not exist.

94.69% is not reachable at this statement count — one statement is 0.0124 points, so the
total steps 94.68 → 94.70 and skips it. 94.67 is the nearest reachable figure on the scheme.

### Testing

The theme is unchanged from 0.9.2 and it is the only theme worth having here: **the
failures that matter are the silent ones.** Almost every branch below returns a zero value
that is indistinguishable from a legitimate answer, so nothing anywhere reports a problem —
the feature simply stops working, and the first person to find out is the attacker.

* **A decompression bomb.** Blobs are deflate-compressed *before* they are encrypted, so
  the database — and the upload limit, and the per-user quota — only ever see the compressed
  size. The test builds the real thing: **11,222 bytes stored, expanding to 11,534,336**, a
  thousandfold amplification that every upstream check waves through. It also asserts the
  download *fails* rather than returning a truncated 10 MB prefix, which is what a
  `LimitReader` hands back if nobody checks whether it hit the limit.
* **Refresh-token replay.** `MarkUsed` is the atomic compare-and-set that decides whether a
  refresh token has already been spent — that single bool is the entire replay defence. On a
  database failure it must not return `(true, nil)`.
* **HTTP response splitting.** A blob label is user-supplied and is echoed into a response
  header on download. A label carrying CR or LF ends the header and begins another one: the
  attacker writes their own headers into a response the victim's browser trusts.
* **An open redirect in the OAuth authorize flow.** The authorize URL comes from the
  provider and is reflected straight back to the browser. `javascript:`, `data:` and
  off-site URLs are all refused — now with a test that says so.
* **HIBP k-anonymity.** Only the first five characters of the password's SHA-1 may leave the
  process. The test fails if the hash suffix or the plaintext is ever sent upstream;
  without it, every registration could quietly be handing a crackable credential to a third
  party. The documented fail-open on an HIBP outage is pinned too.
* **The Argon2 overload guard.** Each hash costs ~46 MB, which is what makes Argon2id a good
  password hash and also a denial-of-service primitive aimed at yourself. The semaphore is
  what turns "the process is OOM-killed" into "the server answers 503", and its rejection
  path had no test — a `("", nil)` from `HashPassword` would have stored an empty password
  hash.
* **The 2FA challenge device binding.** A challenge token is bound to the device that
  triggered it. Without the check, an attacker who lifts the challenge out of a victim's
  browser mid-flow finishes the second factor from their own machine and walks away with a
  full session, having never touched the victim's authenticator.
* **Backup-code brute force.** A backup code is 16 hex characters. A per-IP limit costs an
  attacker rotating addresses nothing, so the shared per-account lockout is the only thing
  protecting them. A locked account is now refused *before the codes are even fetched*, and
  a wrong guess consumes nothing — otherwise an attacker could burn a victim's codes simply
  by guessing at them.
* **The admin lockout counter fallback.** If the counter write fails, the handler falls back
  to the count it already holds in memory. That fallback is what stops an attacker buying
  unlimited guesses at the break-glass admin by knocking the counter over.
* **`EnsureFirstAdmin` on a failed count.** It decides at boot whether to mint a bootstrap
  admin. A swallowed error reads as "zero admins exist" — so a database blip would create a
  fresh privileged account, and print its password to the logs, on a vault that already has
  admins.
* **Key rotation and revocation, against a real Postgres.** The success paths are
  unreachable from a unit test with a dead keystore, so they had never run. The test asserts
  the key *actually moves* — a new kid comes back, the revoked one stops being active —
  rather than that the endpoint answered 200. A rotate that reports success while the old
  key keeps signing is the exact failure this surface exists to prevent.
* **The erasure endpoint exists only when a recovery *store* is wired.** The gate is
  `d.Recovery`, the repository — not `VAULT_RECOVERY_PUBLIC_KEY_FILE`, and `cmd/vault`
  always wires the repository, so on a real deployment the endpoint is always mounted.
  Without a recovery key the escrow is simply skipped and erasure proceeds unrecoverably;
  the fail-closed behaviour is inside the service, which refuses to erase if a *configured*
  escrow cannot be written. What the test asserts is the wiring, and that is what it now
  says.
* **The consent compare-and-set returns 409.** The CAS added in 0.9.0 stops a profile update
  silently reverting an unsubscribe — but its *HTTP mapping* was never tested. A 200 there
  is the same defect the CAS exists to prevent, moved one layer up.
* **Redis, both ways it dies**; **Postgres repositories against a dead pool** (a silent
  `IncrementFailedLogin` means the lockout counter never advances — brute force with no
  ceiling and no error in the logs); **the Art. 15 export never returns a partial**; and the
  erasure cascade fails closed at every one of its nine stores.

Not covered, deliberately: the rate-limiter eviction loop. Reaching it needs a production
refactor that would move the statement count, and destabilising the number to chase nine
statements is a bad trade.

## 0.9.2 (2026-07-14)

Coverage lands at **92.42%** (from 90.12%), which is where the version number comes
from. 0.9.1 was never cut: the work below started as a coverage bump and turned up a
defect that made the coverage number itself untrustworthy, and the honest total after
fixing it was past the range 0.9.1 could occupy.

### Fixed

* **The suite's own coverage total was nondeterministic.** Two tests in `internal/audit`
  raced, and the total moved by a statement between identical runs — so the number CI
  published could disagree with the number in `docs/badges.json` and the README, with
  nothing to indicate which was right. That is the same class of defect as 0.9.0's false
  90.42% claim, one layer down: a measurement that cannot be reproduced is not a
  measurement.

  The root cause was `Retention.Stop()`. It closed `stopCh` and returned immediately —
  it only ever *asked* the sweep loop to finish. `TestRetention_StopsOnContextCancel`
  then cancelled the context *and* called `Stop`, leaving the loop's `select` with two
  ready cases; Go chooses among ready cases at random, so which `return` the profile
  recorded was a coin flip. Both retention tests also returned without waiting for the
  loop to exit at all, so the goroutine could miss its scheduling window entirely.

* **`Retention.Stop()` could return while a sweep was still running.** The same bug, seen
  as a shutdown defect rather than a test one. Its only caller is
  `defer auditRetention.Stop()` in `cmd/vault/main.go`, which returns straight into the
  deferred close of the database pool — so `Stop` could return with the sweeper still
  inside its `DELETE`, and the pool would be torn out from under it. The test asserting
  this ("otherwise the sweeper outlives shutdown and keeps issuing deletes against a
  closing pool") asserted nothing at all: it called `Stop` and returned.

  `Stop` now blocks until the loop has exited, is idempotent, and is safe on a sweeper
  that was never started; `Done()` makes the exit observable. This is the pattern
  `keystore.Stop()` already used (`stopOnce` + `wg.Wait()`), which is why keystore's
  shutdown was never flaky and retention's was.

* **Erasure filed a fabricated email address in its own audit record.** On a retry of an
  interrupted erasure the user row already holds the tombstone, so `maskEmail(user.Email)`
  masked `deleted-<id>@deleted.invalid` and recorded *that* as the erased address — a
  value that never belonged to anyone, in the one record an investigator would trust. The
  retry path now records `retry: true` and states that the address was captured by the
  original attempt.

### Testing

Coverage raised to **92.42%** (7459 of 8071 statements). The theme is that the codebase's
fail-closed guarantees were asserted in comments and prose but not in tests — most of
what follows covers an error branch whose failure mode is *silence*.

* **The erasure cascade, step by step.** It spans nine stores with no transaction to roll
  back with, so every step must surface its own failure. Each of the seven steps is now
  failed in turn, asserting the error surfaces, names the step, and stops the cascade. A
  swallowed error here means `DeleteAccount` returns nil, the audit log records an
  erasure, and the data is still in the database — while `docs/PRIVACY.md` §5.3 says
  otherwise, and under Art. 17 that is a statement a regulator relies on.
* **The keystore against a dead database.** A `Rotate` that reported success without
  writing would leave an operator believing a compromised signing key had been retired; a
  `Revoke` doing the same leaves a stolen key signing valid tokens; an `EnsureKey` that
  swallowed its error at boot brings the process up "healthy" with no active signing key.
  Same for the admin endpoints that drive them.
* **Redis, both ways it dies.** The dial-failure and the command-failure paths are
  separate branches, and only the second one is taken when Redis dies underneath a live
  pooled connection (a restart, a failover, an idle proxy timeout). The zero values here
  are all indistinguishable from success: `Set` returning nil means an OTP looks stored
  and then vanishes; `SetNX` returning `(true, nil)` means the single-use guarantee
  behind OTP redemption silently disappears and a code becomes replayable; `Incr`
  returning `(0, nil)` means every request looks like the first in its window and the
  rate limiter stops limiting.
* **The user, blob and audit repositories against a dead database.** `IncrementFailedLogin`
  quietly doing nothing means the lockout counter never advances — brute force with no
  ceiling and no error in the logs. `SoftDeleteScrub` doing nothing means an account
  reported as erased with its real email still in the table.
* **HIBP k-anonymity is now asserted, not assumed.** Only the first five characters of the
  password's SHA-1 may leave the process. The test fails if the hash suffix or the
  plaintext is ever sent upstream — without it, every registration could be handing a
  crackable credential to a third party and nothing would say so. The documented
  fail-open on an HIBP outage is pinned too, as is the requirement that a *disabled*
  check does not still leak prefixes.
* **Refresh rejects accounts that changed since login.** Banned was covered; **disabled**
  and **the user row is gone** were not — the two an operator actually reaches for, since
  disabling is the routine response to a compromised user and a vanished row is what
  erasure leaves behind. Both must revoke the entire token family, or a sibling refresh
  token mints a fresh pair a second later.

## 0.9.0 (2026-07-14)

### Fixed in second review

A second, independent review of the fixes below found six more — including two that
predate this release and were never caught because the test suite cannot see them:

* **Account erasure had never worked in a real deployment.** `SoftDeleteScrub` writes
  `auth.users.email`, and `vault_app` was never granted `UPDATE` on that column;
  Postgres rejects the entire statement if a single target column is denied, so every
  erasure request failed with `42501`. The admin gateway was worse — `vault_admin` held
  `SELECT` and nothing else on the user tables, so admin-initiated erasure could not
  touch a single row. Migration `009_erasure_grants.sql` grants exactly what the cascade
  needs and nothing more.
* **The suite could not have caught it.** `tests/integration` connects as the container
  owner (a superuser) *and* `stripRoleGrants()` deletes every `GRANT`/`REVOKE` before
  applying the migrations — the privilege model is removed from the fixture. Added
  `TestErasureUnderVaultAppRole`, which re-applies the grants verbatim and connects as
  the **real `vault_app` role**. It fails without migration 009 and passes with it.
* **Three more services were holding the zeroed master key.** The fix below copied the
  key for the identity service but missed `keystore.New`, `NewAuthHandler` and
  `NewHandler` in the gateway, and `keystore.New` + `NewAuthService` in `cmd/vault`. The
  keystore encrypts the **JWT signing keys** at rest — under an all-zero key a database
  dump yields forgeable tokens — and the auth service HMACs email-OTP codes. Both
  binaries now take the copies at the top of `main`, before any consumer.
* **`PUT /user/identity` swallowed a failed consent read** (`err == nil && existing != nil`),
  so a transient DB error re-opened both bugs it was meant to close: an omitted field
  blanked a stored withdrawal, and an echoed imported flag was stamped affirmative. It
  now fails the request instead of guessing.
* **`PUT` still raced unsubscribe.** It read the prior consent and then wrote blind, so a
  withdrawal committed in between was silently reverted. The read, the reconciliation and
  the write now happen inside one compare-and-set (`IdentityService.PutProfile`).
* The compare-and-set had no honest test — every mock returned "won the race"
  unconditionally, so inverting the CAS semantics passed the suite. Added a mock that
  actually loses races.

### Fixed in first review

Ten defects found by an adversarial review of this release's own changes, before merge:

* **The admin gateway encrypted imported consent with an all-zero key.** `NewIdentityService`
  retains the slice it is given, and `config.ZeroBytes(cfg.MasterKey)` wipes that backing
  array in place a few lines later. 32 zero bytes is still a valid AES-256 key, so `Encrypt`
  succeeded and wrote ciphertext no one could ever read. `cmd/vault` copies the key first;
  the gateway now does too.
* **Backup codes were not actually erased.** `BackupCodeRepo.DeleteAllForUser` is the
  *regeneration* path — it runs `UPDATE ... SET used=true`, leaving the hash and the user ID
  in the table. Erasure called it and reported success. Added `PurgeAllForUser`, and the
  integration test now asserts a **row count**, not that a mock method was called.
* **Consent could be laundered by a profile save.** `GET` returns the bare `marketing_emails`
  bool with no provenance, so any client that round-trips the form re-submits an imported
  (pre-ticked, never affirmed) `true` — which was then stamped `source=profile`, i.e.
  affirmative consent. A re-submitted value that has not changed is no longer treated as an
  act of consent, and the response now exposes the provenance so a client can tell the
  difference.
* **A profile save could destroy a withdrawal.** `PUT` is a full replace, so a client that
  omitted `marketing_emails` blanked the stored `ConsentRecord` — including a recorded
  unsubscribe — with no audit entry. Omitted now means "unchanged".
* **Erasure could leave a live account with no second factor.** The cascade spans nine stores
  with no transaction; the user row was scrubbed *last*, so a failure part-way left an account
  that still authenticated but whose TOTP secret, WebAuthn credentials and backup codes were
  already gone — the user locked out, and nothing erased. The account is now tombstoned
  first, and the cascade is idempotent so an interrupted erasure is finished by re-running it.
* Unsubscribe was a lock-free read-modify-write over a single encrypted blob: a concurrent
  profile write could drop the withdrawal, and the no-profile branch could replace a real
  profile with an empty one. It now uses a compare-and-set with retry.
* The audit retention sweeper ran on **every CLI subcommand** (it starts with an immediate
  sweep, and was started before the CLI dispatch), and in **every replica** with no
  coordination — each sweep takes an `ACCESS EXCLUSIVE` lock on the audit table and briefly
  disables the append-only trigger. It now starts only for the server, and serialises across
  replicas on a Postgres advisory lock.
* Import silently discarded every marketing flag when the identity service was not wired,
  while still reporting `consent_failed: 0`. It now counts and reports per row.
* The consent audit entry was written *before* the profile write, so a failed write still
  left a trail claiming consent had changed.

### Privacy / GDPR

* **Account erasure retained the MFA authenticators.** `DeleteAccount` cascaded the
  identity profile, blobs, devices, social links, password history and refresh tokens,
  but never removed the encrypted TOTP secret, the WebAuthn credentials or the
  backup-code hashes. The schema carries `ON DELETE CASCADE` on all three, so it looked
  correct — the cascade never fired, because erasure scrubs the user row with an `UPDATE`
  rather than deleting it. `docs/PRIVACY.md` §5.3 stated these were removed, so the
  published policy was wrong about what erasure did. They are now deleted explicitly, and
  refresh tokens are hard-deleted rather than revoked (a revoked row keeps its fingerprint
  hash and device reference). Regression test added — the omission had been untested.
* **Marketing consent is now a record, not a bare flag.** `marketing_emails` is stored with
  `granted` / `at` / `source` / `origin`, because Art. 7(1) requires the controller to
  *demonstrate* consent, which a boolean cannot. Only `registration` and `profile` sources
  are affirmative; `import` and `legacy` preserve the value but do not authorise sending —
  a migrated default-true flag, or a pre-ticked checkbox, is not consent (Recital 32;
  *Planet49*, C-673/17). `IdentityService.MarketingAllowed` is the sole send gate and fails
  closed. `POST /admin/users/import` now accepts `marketing_emails` so a migrating system's
  preferences survive the cutover with honest provenance.
* **`POST /user/marketing/unsubscribe`** — withdrawal in one call, no body, no confirmation
  step (Art. 7(3): withdrawal must be as easy as granting). Emits `consent_withdrawn`.
* **Audit retention is enforced** (`VAULT_AUDIT_RETENTION_DAYS`). Audit rows hold personal
  data and were the one store with no expiry: a manual `cleanup-audit` existed but nothing
  ran it. A sweeper now purges at startup and every 6h. Disabled by default — silently
  deleting security logs is not a safe default, so the horizon is an explicit operator
  choice.
* **`GET /user/social` + `DELETE /user/social/{id}`** — list and unlink federated identities.
  The provider's encrypted OAuth tokens previously could not be removed without erasing the
  entire account; `SocialAccountRepo.Delete` had been dead code with no route.
* `docs/COMPLIANCE.md` GDPR section re-audited against the code: **60% → 93%**, no open
  high-severity findings. The old figure both understated shipped work and asserted erasure
  guarantees the code did not implement.

### Security

* **Go toolchain bumped to 1.26.5**, clearing the three red nightly jobs. Both
  findings are stdlib-only and fixed in 1.26.5:
  * `GO-2026-5856` — Encrypted Client Hello privacy leak in `crypto/tls`,
    reachable from the OIDC user-info client, the Redis pool dialer and the
    server's TLS handshake (govulncheck symbol trace).
  * `CVE-2026-39822` (HIGH) — `os.Root` symlink-following in `os`, flagged by
    Trivy against the `stdlib` component compiled into the `vault` and
    `admin-gateway` images.
* Builder image pinned to `golang:1.26.5-alpine` by digest across `Dockerfile`,
  `Dockerfile.bridge` and `Dockerfile.admin-gateway`.

### Testing

* **Coverage raised to 90.12% across the full suite** (from 86.69%). The 0.9.0 release notes
  and its commit subject said 90.42%: that was the number before the two rounds of review
  fixes, and the prose was not updated when the fixes moved it. `docs/badges.json`, the
  README badge and `docs/test-coverage.md` all carried the correct 90.12%. Corrected here
  rather than left to rot — a document that asserts something the artifacts contradict is
  the exact defect class this release exists to fix.
  Added real behavioural tests for previously-uncovered surfaces:
  * The GDPR work above, tested where it actually matters: the erasure cascade asserts the
    TOTP secret, WebAuthn credentials and backup codes are gone (against a real Postgres,
    since the bug was that the schema *looked* like it handled this); a failure in any of
    those deletes must abort the erasure rather than report a success that did not happen.
  * Consent provenance: an imported or legacy flag must never read as affirmative consent,
    a withdrawal must survive the encrypt/decrypt round-trip, and `MarketingAllowed` fails
    closed on a missing profile, a missing record, and a repository error.
  * The audit retention sweeper (disabled-by-default is inert, the cutoff is `now - horizon`,
    `Start` sweeps immediately rather than waiting hours for the first tick).
  * The offline recovery tool's reject paths (`cmd/recover` reads operator-supplied escrow
    files, so a truncated blob, a corrupt length prefix, a tampered AES payload and a
    non-RSA key must all fail cleanly).
  * The white-label email send path: `service.EmailOverrideStore` (branding +
    template lookups that degrade to the global template on error) and the
    `middleware.AppContext` tenant-slug resolver (`X-Vault-App` header, `?app=`
    fallback, invalid-slug rejection).
  * The account-erasure and session-management repository methods
    (`DeleteAllForUser`/`DeleteAllForPseudonym`, `SoftDeleteScrub`,
    `SetLastLogin`, `RevokeByDeviceID`, `RevokeAll`, `CountActiveFamilies`,
    blob ref-hash lookup/delete) plus the append-only `account_recovery` escrow
    repo and its no-UPDATE/no-DELETE trigger.
  * Admin/audit CLI commands (`seed`, `cleanup-audit`, `export-audit`) and their
    validation branches, `AdminConfig.List`, `AppRole.ListNames`,
    `Audit.Cleanup`, `AdminSession.RevokeAll`, the NIST AAL classifier
    (`AALForMethods`), and the offline recovery-tool RSA PEM loaders (PKCS#1
    fallback and error paths).

## 0.8.6 (2026-07-10)

### Features

* **KMS unwrap oracle** (`POST /kms/unwrap`). A vault42-held KEK envelope-unwrap
  oracle: a caller presents a wrapped-key envelope and vault42 returns the
  unwrapped key while holding the KEK itself and never releasing it. Backs the
  life42 data-root re-root.
  * `internal/kms`: per-kid KEKs derived from a KMS root secret
    (`KMS_ROOT_KEY_FILE`) via HKDF-SHA256 with a versioned, domain-separated
    info label, cryptographically separate from the master key. Wrap/Unwrap use
    the existing AES-256-GCM AEAD with the kid bound as AAD.
  * Oracle-resistant: every unwrap failure (malformed, tampered, wrong-KEK,
    empty kid, bad base64) collapses to a single opaque 400 `unwrap_failed` with
    a byte-identical body. Key material is never logged; KEKs and root are wiped.
  * Gated by an authenticated client-credential token carrying the `kms:unwrap`
    scope (`middleware.RequireScope`), per-IP rate limited with fail-closed
    behaviour on a cache outage, synchronous audit that never drops under load,
    and DPoP anti-replay when `VAULT_DPOP_ENABLED`. Mounted only when
    `KMS_ROOT_KEY_FILE` is configured.
  * `vault kms wrap` CLI produces envelopes the oracle accepts.

* **White-label auth emails.** Per-app branding and template overrides so each
  application served by vault42 sends auth emails (verification, password reset,
  email-OTP, account-locked) that look native to it.
  * `auth.email_branding` (migration 008): per-app display name, logo, accent
    colour, and From line. Setting just this re-skins every existing template
    for that app, with no template authoring required.
  * `auth.email_templates` (migration 008): per-app, per-type full HTML override
    for apps that need a completely custom body, reusing the existing template
    safety validation.
  * The tenant is selected by the `X-Vault-App` request header (or `?app=`),
    resolved into context by new middleware; a gateway/BFF in front of vault42
    sets it per tenant. An absent or unknown app falls back to the global
    branding (unchanged behaviour).
  * Per-app From line: the display name always applies; a per-app From *address*
    is honoured only when its domain is on `VAULT_EMAIL_FROM_ALLOWED_DOMAINS`.
  * Admin API: CRUD for branding + templates under `/admin/email-branding` and
    `/admin/email-templates` (RBAC `email:read`/`email:write`/`email:delete`),
    plus `POST /admin/email-templates/preview` to render without sending.
  * New config: `VAULT_EMAIL_FROM_NAME`, `VAULT_EMAIL_FROM_ALLOWED_DOMAINS`,
    `VAULT_MAX_EMAIL_TEMPLATE_SIZE`.

### Security

* **Fixed a data race on signing-key material.** `KeyStore.Refresh` reads the
  master key outside the mutex while `Stop` zeroed it under the lock; a refresh
  racing shutdown could read half-zeroed key bytes and fail to decrypt. `Stop`
  now joins the refresh loop (`sync.WaitGroup`) before wiping, and is idempotent
  (`sync.Once`) so the shutdown paths that call it twice no longer panic.
* **Log-injection hardening (CWE-117).** Untrusted values interpolated into log
  lines (operator secret-file paths, OAuth provider names, WebAuthn subjects and
  credential IDs) are now quoted so a crafted value cannot forge log records.
* Security scans are clean: `gosec` and `staticcheck` report zero findings
  across the module. Test helpers under `tests/e2e/multireplica` were renamed to
  `_test.go` so they are no longer scanned as production code.

### Testing

* Coverage is now measured across the **full suite** (unit + attack + fuzz +
  integration + compliance) as one canonical number, replacing the previous
  split between a unit-only floor and a separate `coverage-full.sh`. The shared
  plumbing lives in `scripts/lib/coverage-env.sh`, so `docs/test-coverage.md`,
  `docs/badges.json`, and the README badge can no longer disagree. The coverage
  gate now also fails on a build error (a non-compiling package silently read as
  0%), not just on a failing test.
* New tests for the KMS oracle, the DB-backed keystore lifecycle
  (rotate/revoke/refresh/cleanup, wrong-master-key fail-closed, multi-pod
  refresh), the white-label email admin handlers, and the admin-user,
  admin-session, and email branding/template repositories.

## 0.8.0 (2026-06-20)

### Features

* **the legacy platform profile/user parity**: the encrypted identity blob gained `username`,
  `state`, `marketing_emails` and a namespaced opaque `dynamic` JSON area (forum/
  garage/etc.), with validation; `auth.users` gained account-state flags
  (`disabled`, `banned`, `ban_reason`, `last_login_at`, `deleted`) via migration 004.
  Login now rejects banned/disabled/deleted accounts and stamps `last_login_at`.
* **Custom roles catalog** (`auth.app_roles`, migration 005): admin-managed role
  catalog with `GET/POST/DELETE /admin/roles` (super_admin), reserved-role
  protection, and catalog-aware role validation at JWT issuance.
* **Account import + magic-link forced reset** (migration 006): `POST
  /admin/users/import` batch-creates passwordless `import_pending` accounts; their
  first login (any password) is intercepted, a one-time magic reset link is
  emailed, and completing it sets a new Argon2 password — legacy the legacy platform SHA-256
  hashes are never imported.
* **Generic OIDC / OAuth authority**: a configurable OpenID Connect provider
  (Okta, Auth0, Keycloak, Entra, …) via `VAULT_OIDC_PROVIDERS` — OIDC discovery,
  PKCE+nonce authorize, code exchange, JWKS-verified ID tokens (rejecting
  `alg=none`/HMAC/embedded-key headers/sub-2048-bit keys), and a callback that
  prefers the nonce-bound verified ID token.

### Security

* Fix nightly govulncheck: bump Go toolchain to 1.26.4 (+ `golang:1.26.4-alpine`
  builder) clearing stdlib CVEs GO-2026-5039 (net/textproto) and GO-2026-5037
  (crypto/x509); update all Go + frontend dependencies.
* Audit (workflow-driven, 2 HIGH + 7 MEDIUM + 7 LOW, adversarially verified): fix
  **H1** MFA email-OTP factor downgrade, **H2** missing per-account MFA lockout,
  **M1** challenge-token device-fingerprint binding, **M2** unrate-limited OAuth
  authorize, **M4/M5/M6** fail-closed production config validation, **M7** embedded-
  trust profile gate, **L1** opt-in strict session limit, **L2** RSA modulus upper
  bound, **L3** required origin, **L4** fail-closed auth rate limiters, **L5** opt-in
  secret-file consumption, **L6** structured admin audit target, **L7** lock-duration
  clamp, and **M3** OAuth-state browser binding (4-part signed state + a
  `__Host-` CSRF cookie compared at the callback, defeating login-CSRF/session
  fixation).
* gosec G710 open-redirect guard on the OAuth authorize redirect.
* Adversarial review of the new 0.8.0 code closed further fail-open gaps: OAuth
  callback now fails closed when the MFA-status check errors (was silently issuing
  full tokens); token refresh re-checks account state and revokes the family for
  banned/disabled/deleted users (a ban no longer leaves a refreshable session);
  rate limiting defaults on and is required in non-dev profiles; the pepper must
  be ≥32 bytes; and a failed import-claim now fails closed rather than leaving the
  account stuck `import_pending`.
* A second review pass (feature-interaction lens) closed two account-state
  bypasses on the **OAuth callback**: a banned/disabled/deleted account with a
  linked social login could obtain tokens via OAuth (the gate existed on password
  login + refresh but not OAuth), and an `import_pending` account was not handled.
  The callback now enforces the same account-state gate and claims an imported
  account via the OAuth-verified email.

### Tests

* Multi-replica end-to-end suite (`tests/e2e/multireplica`): two in-process
  replicas over shared Postgres + Redis assert cross-replica JWKS, refresh-replay,
  shared lockout, MFA A→B, rate-limit, session-count, key rotation, and one-time
  tokens across dev + production profiles; plus an in-memory-cache-not-shared check.
* 16-agent coverage campaign + per-feature TDD raised statement coverage toward the
  89% target (see docs/test-coverage.md).

## 0.7.0 (2026-05-18)

### Bug Fixes

* bump the Go builder image to golang:1.26-alpine (Go 1.26.3), clearing 5 HIGH stdlib CVEs flagged nightly by the Trivy image scan (CVE-2026-33811, CVE-2026-33814, CVE-2026-39820, CVE-2026-39836, CVE-2026-42499)

### Tests

* add admin and user handler coverage tests; statement coverage 69.42% -> 70.69%

## 0.6.9 (2026-05-14)

### Security

* bump the Go toolchain to 1.26.3, clearing the stdlib CVEs reported by govulncheck

### Build

* add `scripts/release-check.sh` — a local pre-release gate that mirrors the nightly security workflow
* drop the custom `codeql.yml` workflow, which conflicted with the repository's default-setup CodeQL

### Tests

* raise statement coverage to 69.42%

## 0.6.7 (2026-05-14)

### Security

* SHA-pin all first-party GitHub Actions and add a CODEOWNERS file
* mask IP addresses in logs and resolve CodeQL findings (config secret logging, IP CRLF injection)

### Build

* bump fast-uri 3.1.0 -> 3.1.2
* pin pnpm to 10.18.0 (the lockfile is incompatible with pnpm 11's `--frozen-lockfile` check)

### Tests

* raise statement coverage to 67.69%

### Chore

* rebrand remaining stale `vault` references to `vault42`

## 0.4.2 (2026-04-30)

* Initial public release of Vault42 — JWT authentication server in Go, with an integrated Vue frontend, admin gateway, and honeypot mode.
