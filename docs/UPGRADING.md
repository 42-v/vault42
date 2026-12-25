# Upgrading Vault42

What an upgrade changes outside the pod spec, and what happens when you need to go back.

Every procedure here was executed against a live k3s cluster (`v1.36.2+k3s1`) with Helm
3.16.3 and a real PostgreSQL 16, not rendered and reasoned about. Where something was not
executed, it says so.

---

## Before any upgrade

1. **Back up PostgreSQL.** Migrations are forward-only and there are no down migrations. The
   backup is the rollback plan; see [Rollback](#rollback-what-is-and-is-not-reversible).
2. **Verify the images.** `cosign verify`, per
   [SECURITY.md](../SECURITY.md#verifying-releases). An unverified image is not an upgrade.
3. **Check the Secret has every key the new chart mounts.** `helm get notes` lists them, and
   the list is generated from the chart rather than written by hand. Two of them stop the
   pod if missing: without `pepper` the production profile refuses to start
   (`VAULT_PEPPER_FILE required (>=32 bytes)`), and without `signing-key` the vault exits with
   `SIGNING_KEY_FILE is set and cannot be read`. Up to 1.1.3 it booted instead, each replica
   on its own ephemeral key, so tokens minted by one were rejected by the others.
4. **Re-apply anything set outside Helm.** `helm upgrade` regenerates the whole pod spec, so
   `kubectl set env` values are discarded. See
   [deployment-guide.md](deployment-guide.md#upgrades).

---

## 1.4.0 to 1.4.1

**Chart.** Nothing to do. `spec.selector` is unchanged.

**Secret.** No new keys.

**Schema.** v1.4.0 shipped 54 migrations; this release ships 54, so an upgrade applies 0.

**Behaviour.** No route or configuration key changes. The fixes are in the web app, the admin
pages and `@vault42/vue`. An application built on `@vault42/vue` sees two differences: a sign-in
started while a token refresh is on its way waits for that refresh, and a sign-in call answered
with 401 is not sent a second time after a refresh.

---

## 1.3.0 to 1.4.0

Read the first four items before the upgrade: a script, a .NET app, a seed file or the signing
key file may need a change.

1. **JSON bodies must be labeled (breaking for some clients).** Every route that reads a JSON
   body (the user plane's, the two WebAuthn finish routes, and `POST /admin/auth/login`)
   answers `415 unsupported_media_type` unless the request carries
   `Content-Type: application/json` (parameters such as `; charset=utf-8` are fine). A body
   with no Content-Type used to be read. `curl -d '{...}'` without
   `-H 'Content-Type: application/json'` sends a form type and is refused. The SPA,
   `@vault42/vue`, Vault42.Blazor and the admin dashboard already send the header.
   `POST /client/token` stays a form post, and blob and service-document uploads are unchanged.
2. **Vault42.Blazor sends the token to fewer hosts (breaking for some apps).** The handler
   attaches it only to the Authority's origin and to those in `ApiOrigins`. List every other API
   the app calls through it. The Authority must be https, except on a loopback host. The new
   package also needs a server on 1.4.0: it refuses a callback without the `state` an older
   server never returns. Upgrade the server first. `@vault42/vue` has the same requirement for
   social sign-in, and its `useOAuth().authorize()` now returns a promise.
3. **Remove revoked admins from `VAULT_SEED_FILE` first.** From this release on a revoked seeded
   admin stays revoked, but one revoked before the upgrade has no marker yet and comes back once.
4. **`SIGNING_KEY_FILE` must hold the PEM block and nothing else.** Text around the block (the
   `Bag Attributes` lines `openssl pkcs12` writes, a certificate in the same file) used to be
   skipped. Now vault42 exits at startup with `signing key has bytes outside its single PEM
   block`. `openssl pkey -in old.pem -out new.pem` writes a clean file; the key and its kid stay
   the same. Whitespace around the block is fine.
5. **Signup verification links minted by 1.3.0 stop verifying.** A link now
   carries an HMAC-SHA-256 of the account's stored password hash, keyed with
   `HMAC_SECRET_FILE`, instead of an unkeyed SHA-256 of it. A 1.3.0 link answers
   `400 invalid_or_expired_token` and changes nothing (it fails closed). Links
   live at most 24 hours; a user holding one registers the address again, which
   mails a new link. Rotating `HMAC_SECRET_FILE` has the same effect on
   outstanding links, as it already had through the cache seal.
6. **The startup line `Configuration loaded:` changed shape.** Secrets read
   `set` or `<not set>` instead of `<redacted>`, and a new `password_min_length=`
   field reports the minimum against its profile floor (`15 (the floor)`,
   `above 15`), not as the number configured. A log alert matching the old text
   needs updating.
7. **A never-verified password signup yields to a verified provider.** The owner's first
   federated sign-in with that address takes the pending row over (password removed, address
   verified) and signs in, where it used to get `409 email_already_registered`.
8. **Codes and links in flight.** An e-mail login code mailed before the upgrade, and a pending
   provider-link confirmation, read as absent afterwards. Ask for a new one.
9. **The admin API refuses three things it accepted.** `POST /admin/admins` answers
   `400 invalid_username` for a name outside letters, digits and `._@-` (existing admins keep
   theirs). Rotating the secret of a revoked client answers `409 client_not_active`. A user import
   record naming a role that is not in the catalog is not imported and reports `unknown_role`;
   create the role first.

**Schema.** v1.3.0 shipped 51 migrations and 1.4.0 ships 54, so an upgrade applies 3: 053
to 055.

053 (V42C-12) revokes `EXECUTE` from `PUBLIC` on 026's two `SECURITY DEFINER` trigger functions,
`auth.record_signing_key_tombstone()` and `auth.deny_tombstoned_signing_kid_insert()`. Neither
app role can call them or attach them to a table of its own any more, which is how a role holder
could write a signing-key tombstone for any kid. The triggers on `auth.signing_keys` fire as
before, so rotation, import and the reaper are unchanged. No row changes. A tombstone written
that way before the upgrade looks like any other; the migration role can delete one.

054 (V42C-6) lets only the admin plane write the `seed_admin_created:` rows of
`auth.admin_config`, under the trigger 050 added. 055 adds `revocations:read` to the capability
scopes and two partial indexes on `auth.users` for the revocation feed. Building them blocks
writes to that table for about a second per million accounts. If one of your own applications
already uses a scope named `revocations:read`, rename it: `POST /mint` now refuses it.

---

## 1.2.0 to 1.3.0

This release carries the 1.1.3 security review's fixes onto 1.2.0. An upgrade from 1.1.3 reads
the section after this one first.

**Chart.** `trustedProxies` must be set when `profile` is `production`: list the address or
CIDR of the ingress, tunnel or load balancer in front of vault42, or set it to `none` when
clients reach the pod directly. `helm template` fails with a one-line message otherwise.
`spec.selector` is unchanged.

**Secret.** No new keys. The bridge can read a Redis password from
`BRIDGE_REDIS_PASSWORD_FILE`.

**Bridge.** `BRIDGE_TRUSTED_PROXIES` (chart: `bridge.trustedProxies`) is read with the vault's
parser and width rule, in every profile: an entry wider than an IPv4 /8 or an IPv6 /32
(`0.0.0.0/0`, `::/0`, `::ffff:0.0.0.0/96`) or with a leading zero (`0.0.0.0/00`,
`10.0.0.0/08`) stops the bridge at startup, and `helm template` fails on it. A bare address
(`10.0.0.1`) is now accepted as a /32 (it used to be refused). Empty is unchanged and still
right when clients connect to the bridge directly: no forwarding header is read.

**Configuration.** The production profile refuses to start, CLI subcommands included, when
`TRUSTED_PROXIES` is unset (`TRUSTED_PROXIES=none` is the explicit opt-out). `TRUSTED_PROXIES`,
`IP_ALLOWLIST` and `IP_BLOCKLIST` entries are parsed with one strict parser: a prefix length
or IPv4 octet with a leading zero (`10.0.0.0/08`) is refused at startup, and an IPv4-mapped
range is read as the IPv4 range it maps. A generic OIDC provider named `google`, `github` or
`facebook` in `VAULT_OIDC_PROVIDERS` (or the chart's `oidcProviders`) is refused at startup: it
used to replace the built-in provider and inherit its first-party treatment. Rename it, and its
`VAULT_OIDC_<NAME>_*` keys and the IdP's redirect URI with it. The admin gateway
writes only `/admin/config` keys matching `ADMIN_GW_CONFIG_KEY_ALLOWLIST` (default `ops.*`), and
requires the `clientAuth` extended key usage on client certificates: reissue them with
`scripts/generate-admin-certs.sh`, or set `ADMIN_GW_ALLOW_CLIENT_CERT_WITHOUT_EKU=true` for
leaves that carry no EKU at all.

**Schema.** v1.2.0 shipped 45 migrations and 1.3.0 ships 51, so an upgrade applies 6: 047
to 052 below. A deployment still on 1.1.3 has 43 and applies 8, with 045 and 046 from 1.2.0
(next section) first. Apply them before the new binaries start: both planes read
`sessions_valid_after` and `auth.global_session_epoch` on every user lookup.

047 adds two triggers and changes no row. On `auth.clients` it refuses an `id` that is a
user's id and an admin-tier role name from any writer, and a role outside `service` /
`frontend` from `vault_app`. On `auth.users` it refuses an `id` that is a client's id, and an
INSERT by `vault_app` carrying roles other than `user`. It prints a `WARNING` for every
existing client that shares an id with a user or holds a role outside the list: read the
migration log, and revoke any client it reports as sharing a user's id.

048 adds `auth.users.sessions_valid_after` (nullable, no default: a catalog-only change, no
rewrite), a trigger that replaces any value written to it with the server clock, and
`UPDATE (sessions_valid_after)` for `vault_app` and `vault_admin`. Apply it before the new
binaries start: both read the column on every user lookup. Existing rows read NULL, so the
upgrade signs nobody out.

049 creates `auth.mfa_lockouts`, the durable count of consecutive failed second-factor
attempts. It adds a table and grants and touches no existing row.

050 adds a trigger on `auth.admin_config`: outside the admin plane, `hmac_secret_fingerprint`
may be claimed once and never rewritten, and `first_admin_bootstrapped_at` may not be written
at all. `admin_token_hash` and other keys are unchanged. It touches no row.

051 creates `auth.global_session_epoch`, one row whose `valid_after` is the instant before
which no token issued to anyone is honoured, with the same server-clock trigger as 048 and
`SELECT, UPDATE (valid_after)` for `vault_app` and `vault_admin`. `POST
/admin/sessions/revoke-all` and `vault revoke-all-sessions` write that row instead of every
row of `auth.users`, so the control is one statement at any number of accounts and takes no
lock a login waits on. The row is created with `valid_after` NULL, so the upgrade signs
nobody out. Both halves are always attempted: if the row cannot be written (051 not yet
applied, a missing grant), every refresh token is still revoked, so every session ends
within one access-token lifetime. The admin route now answers `500 revoke_all_incomplete`
with `access_tokens_ended` and `refresh_tokens_ended` when either half failed, and both
fields on success; the CLI names the half that failed.

052 (M-14) replaces 046's seven-argument `auth.erase_user_identity()` with the same signature
and grants (`CREATE OR REPLACE`; `EXECUTE` stays with `vault_app` and `vault_admin`). It now
refuses an erasure that carries no escrow record while `auth.erasure_policy.escrow_required` is
TRUE, which is the default, and records each escrow row it writes against the account it erased
in a new `auth.erasure_escrow_claims` table. It also adds `auth.account_recovery.inserted_at`,
stamped by a trigger. An already-tombstoned account is still left alone. **Deployments without
`VAULT_RECOVERY_PUBLIC_KEY_FILE`** write no escrow, so every erasure is refused until the
operator, as the migration role, runs `UPDATE auth.erasure_policy SET escrow_required = FALSE;`
(neither app role can). The 1.2.0 binary passes the same arguments, so it runs unchanged on the
052 schema, under the same refusal. Rows written before 052 have no claim and read as
`unverified` in `cmd/recover`.

`cmd/recover` (M-15) reads two more tables: run it as a role with SELECT on
`auth.erasure_escrow_claims` and `auth.users` (the migration role has both). Every output line
gains `attribution` (`verified` / `unverified`) and, when unverified, `attribution_note`. A
`bound` record is no longer a verified one: only `attribution: verified` is. Records written
before 052 are all `unverified`; check them by hand. `--require-verified` drops unverified
records. A consumer that decodes the output strictly must accept the two new fields.

`cmd/recover` (L-43): a row whose `deleted_at` is `infinity`, `-infinity` or outside years
1 to 9999 is now skipped and counted (exit 3) instead of ending the run with exit 1 and no
output. When a run does fail fatally after writing records with `--out FILE`, those records
are kept in `FILE.partial` (never overwritten) instead of being deleted; `FILE` itself is
still removed.

**Cache binding (M-24).** Values under `reset:`, `verify:` and `confirm:` are now sealed with an
HMAC under the server HMAC secret over key and value, and an entry without a valid seal reads
as absent. Write access to Redis no longer resets a password, verifies an address or opens a
step-up window. During a rolling upgrade, entries written by the previous version are not
sealed and are refused: a password-reset link (1 hour), a verification link (24 hours) or a
step-up confirmation (5 minutes) issued by an old pod must be requested again. Nothing else in
the cache changes.

**Cache at startup (M-22).** In the production profile a vault pod that cannot reach Redis when it
starts no longer falls back to a per-process memory cache. Until Redis is reached (retried every
5 seconds) `/readyz` answers 503 `not_ready` with `cache=unavailable` and the fail-closed limiters
(login, register, password reset and confirm, TOTP, step-up, client token, account delete, KMS
unwrap) answer 503. A rollout whose Redis is not up therefore waits instead of serving with
per-pod limits. Other profiles are unchanged.

**Generic OIDC providers (L-30).** A code exchange that returns no `id_token` is now refused
(`502 provider_error`) instead of being read through userinfo, which skipped the nonce check.
An `id_token` must carry `iat`, not more than 2 minutes ahead of the vault's clock; when its
`aud` lists several audiences it must carry `azp` equal to the vault's client id, and an `azp`
naming another client is refused. An IdP that omits the `id_token` or `iat` stops working: OIDC
Core requires both. Google, GitHub and Facebook are unchanged.

**Chart: the vault pod no longer holds the migration password (L-44).** The serving container's
`secrets` volume now projects only the keys it reads (`items:` with `optional: true`) instead
of the whole Secret, so `db-mig-password` and, with the admin gateway on, the vault_admin
password are no longer files in the internet-facing pod. With `autoMigrate: true` (the default)
migrations run in a new `migrate` init container that mounts `db-mig-password` alone and runs
the binary with `VAULT_MIGRATE_ONLY=true` (apply migrations, exit 0, skip the serving
configuration checks); the serving container gets `VAULT_AUTO_MIGRATE=false` and no
`DB_MIG_PASSWORD_FILE`. Visible differences: pods show an `Init:0/1` phase while migrations
run, and the startup probe no longer has to cover the migration. A key you added to the Secret
and read through a custom env entry pointing into `/run/secrets` is no longer mounted; add it to
a `secrets.keys` value the chart knows, or mount it yourself. The admin gateway likewise
projects only `master-key`, `hmac-secret`, its admin DB password key and `db-mig-password`.
The binary, outside the chart, drops its copy of the migration password once migrations are done.
The dev profile now honours an explicit `VAULT_AUTO_MIGRATE=false` (unset still means on).

**Chart: example trusted proxies narrowed (M-23).** `values-dev.yaml`, `values-local.yaml` and
`values-bridge.yaml` (both `trustedProxies` and `bridge.trustedProxies`) trusted `10.0.0.0/8`
(bridge also `172.16.0.0/12,192.168.0.0/16`), so any pod could forge `X-Forwarded-For`. They
now ship `10.42.0.0/16` (the k3s default pod CIDR) as an example to narrow further. If your
cluster's pod CIDR is not 10.42.0.0/16 and you install with one of these files unchanged, the
vault stops reading the proxy's forwarded address (every client shares the proxy's bucket):
set `trustedProxies` to your proxy's address.

**`scripts/generate-secrets.sh` (L-72).** Runs under `umask 077` and makes its output
directory mode 0700, including a directory that already existed. A workflow that relied on
other users reading that directory has to copy the files out instead.

**Token issuance.** Four differences an integrator can see. The first one breaks a relying party
that accepts service tokens.

1. **Client-credentials tokens are `token_type: client`, not `Bearer`.** A token from
   `POST /client/token` is now refused by every `/user/*` and `/auth/*` route, and
   `/kms/unwrap`, `/mint` and `/service/documents/*` accept that type only. Nothing changes
   for a client calling those three. A **relying party** that accepted client tokens, which
   `Vault42.AspNetCore` up to 1.0.1 did without being asked, stops accepting them: upgrade the
   package and add `VaultTokenTypes.Client` to `AcceptedTokenTypes` where a service is meant to
   call you, or make the equivalent change in your own validator
   ([relying-parties.md](relying-parties.md)). During a rolling upgrade a client token issued
   by an old pod is refused by a new one and the reverse, with `401 invalid_token_type`, until
   the client fetches a new token; a client that re-requests on 401 does not notice.
2. **A token with no `token_type` claim is refused.** vault42 has stamped the claim on every
   token since before 1.0, so this affects only tokens minted by hand in tests.
3. **`client_id` in the `POST /auth/login` body is honoured only with that client's
   credentials.** Without them the login still succeeds and the token carries no `client_id`.
4. **Client roles are a fixed list**, `service` and `frontend`. `POST /admin/clients` answers
   `400 invalid_role` for anything else, and a `VAULT_SEED_FILE` or `vault add-client` naming
   another role is refused. A seed file whose `users[]` entry lists roles beyond `user` now
   fails at startup (migration 047, above); assign roles through `POST /admin/users/import` or
   `PUT /admin/users/{id}/roles`. Federated sign-in now issues the roles the account holds
   where it used to issue `["user"]`.

**Revocation.** Four differences a client or operator can see:

* **Signed out means signed out.** Logout, sign-out-everywhere, a password change or reset,
  and the admin lock, ban, forced reset and revoke-all now end the access tokens already
  issued, not only the refresh tokens. A client holding one gets `401` on its next request
  (within 10 seconds for an admin-plane action on a read route or an ordinary write route; at
  once on the step-up, factor-enrolment, password-change and second-factor routes, which read
  the row) and its refresh fails, so it
  returns to the login screen at once rather than up to 15 minutes later. After `POST
  /user/password` the session that changed the password must log in again immediately; it
  always had to at its next refresh.
* **`DELETE /user/account` requires step-up.** Call `POST /auth/confirm` first, as for the
  other destructive routes; without it the answer is `403 requires_confirmation`. The password
  in the body is still required, and wrong ones count against the `/auth/confirm` lockout.
* **A revoked client stops at once.** `/mint` and `/kms/unwrap` refuse its outstanding token
  immediately, `/service/documents` within 10 seconds. Previously all three honoured it for
  the rest of its 15 minutes.
* **Client-credentials tokens are refused on user routes** (`401`). They were admitted as a
  user that did not exist and saw empty collections. The token-type rule above refuses them
  first; the account check refuses any subject that is not a user as well.

Every authenticated user request now costs one cache GET, and one `auth.users` read per
account per 10 seconds. With `CACHE_BACKEND=memory` and more than one replica, a logout is
seen at once by the replica that handled it and within 10 seconds by the others. The stamp is
PostgreSQL's clock and covers the whole second of the event, so logout, sign-out-everywhere
and a password change or reset now take up to a second longer to answer: they wait for that
second to end so the next login is not issued an already-revoked token. Keep replica clocks
within a second of PostgreSQL's, as token expiry already requires; a replica running behind
it issues tokens that stay refused for the length of the skew after a revocation, and a
replica running ahead of it can issue, just before a revocation lands, a token whose `iat`
falls in the stamped second and is still accepted.

**Second factor and registration.** Seven differences a client or integrator can see.
During a rolling upgrade a login code mailed by an old pod is looked up under a different
key by a new pod: it is refused and counted as a second-factor failure. Ask the user to
request a new code.

* **A login completed with the emailed code is `urn:vault42:aal:1`, and its `amr` no longer
  carries `mfa`.** It was `aal:2` with `["pwd","otp","mfa"]`. The code goes to the mailbox the
  reset link goes to, so it is not an independent second factor. A relying party that
  requires `aal:2` will refuse users who have not enrolled TOTP or a passkey.
* **The emailed code is bound to the challenge that requested it.** A code mailed for one
  login attempt no longer completes another. A client that calls `/auth/login` twice must
  use the newest challenge with the newest code, or call
  `POST /auth/2fa/email-otp/resend` on the challenge it holds.
* **Second-factor verification can answer `second_factor_locked`.** `429` with
  `Retry-After` after 10, 20, 30 and 40 consecutive failed TOTP, backup-code or emailed-code
  attempts (15 minutes, 1 hour, 4 hours, 24 hours), and `403` at 50, which no wait lifts.
  The account holder's way out is a password reset from their mailbox, at most twice
  between successful second factors; after that, `POST /admin/users/{id}/unlock`. Passkey
  sign-in is not affected by the lock.
* **With `VAULT_MFA_REQUIRED=false`, the first login to an account answers with a
  challenge and mails a code**, as it does for every login when the setting is on. Later
  logins are single-step as before. Deployments without a mail provider are unchanged.
* **Registering an address whose earlier registration was never verified replaces it** and
  mails a new link; the earlier link stops working. It used to be dropped silently.
* **`POST /auth/2fa/totp/verify` with a challenge token answers `404 totp_not_setup` for a
  secret that was never confirmed**, and an unconfirmed setup expires after 15 minutes.
* **`POST /auth/password/reset/confirm` refuses the current password:** a new password equal
  to the current one is `400 password_recently_used`. Its own rate limit stays 1.2.0's 10 per
  hour per address.

One admin route is new: `POST /admin/users/{id}/reset-mfa` (`users:unenroll`, `super_admin`).

**Federation and admin plane.**

* **Signing in with a provider whose identity is not yet linked to an existing account no
  longer links or signs in.** The owner is mailed a single-use confirmation link that works
  only in the browser that started the sign-in. The SPA receives
  `#error=link_confirmation_required` whatever the account's state (locked, banned and
  disabled accounts used to get `403 account_*` here). New accounts are unchanged.
* **A completed password reset removes every provider link** from the account.
* **An admin lock no longer ends live admin sessions,** and `POST /admin/admins/{id}/unlock`
  clears it.
* **A request carrying a forwarding header that vault42 does not read** is counted in
  `vault_unread_forwarding_headers_total`; a steady rate means a proxy is in front of a
  deployment configured with `TRUSTED_PROXIES=none`.

---

## 1.1.3 to 1.2.0

**Chart.** `spec.selector` is unchanged. An ingress in bridge mode now routes to the bridge,
where it used to skip it, and only the bridge's pods reach the vault's port 8080. `DB_HOST` and
`REDIS_ADDR` are derived from the release when the chart deploys Postgres or Redis, so
`helm install <anything> -f values-embedded.yaml` works under any release name. The gateway
gains `VAULT_RECOVERY_PUBLIC_KEY_FILE`, `VAULT_MAX_EMAIL_TEMPLATE_SIZE` and, with
`keyRotation.enabled`, `VAULT_KEY_ROTATION_DB`; the honeypot gets egress to its webhook. With `metrics.enabled` and
`metrics.prometheusRule.enabled`, the PrometheusRule gains one critical alert,
`VaultRefreshFamilyRevokeFailed` (see below).

**Secret.** No new keys. The gateway reads the recovery public key the vault already mounts.

**Schema.** v1.1.3 shipped 43 migrations; 1.2.0 ships 45, so the upgrade to it applies 2.
045 adds one nullable column, `auth.refresh_tokens.family_auth_time TIMESTAMPTZ`: the instant
the user authenticated to open a refresh-token family, written only when that differs from
the family's birth, which is a federated login dated by the identity provider's `auth_time`.
NULL means the family's origin is its authentication instant, which is every password,
passkey and MFA login and every family opened before the upgrade, so there is no backfill and
existing sessions rotate exactly as they did. No grant changes: 001's table-level `INSERT`
and `SELECT` cover the column, and 038's `UPDATE (used, revoked)` keeps it unwritable after
the insert. A 1.1.3 binary rolled back onto the 045 schema names no such column and runs
unchanged; federated families opened by 1.2.0 then rotate with the callback instant as
`auth_time` again, as they did in 1.1.3.

046 replaces `auth.erase_user_identity(UUID, TEXT)` with a seven-argument form that also
writes the escrow record and the `account_erased` audit row, in the same transaction as the
tombstone, and drops the two-argument form. `EXECUTE` stays with `vault_app` and
`vault_admin` and nobody else. It is `DROP FUNCTION` plus `CREATE FUNCTION`: no table is
rewritten or locked beyond the catalog. An erasure is now one audit row written at the
tombstone, not one written after the cascade, so a cascade that fails midway leaves the
row plus the re-run's `retry` row. A 1.1.3 binary rolled back onto the 046 schema calls the
two-argument form, which no longer exists, so account erasure fails closed with an error
on both planes until it is rolled forward; nothing else is affected. Anything outside the
repository that calls the function directly has to move to the new signature.

**Behaviour.** What an operator, a client or an integrator can see:

* **A password change can answer 503 under load.** `POST /user/password` and
  `POST /auth/password/reset/confirm` compare the new password against the last five with
  Argon2id. A comparison refused for capacity used to read as "no match", so a recently used
  password passed whenever a slot freed up before the hash; it now answers 503 `server_busy`,
  the same as the hash itself does. Retry after a back-off. A password history that cannot be
  read is refused with 500 `internal_error` rather than read as empty.
* **A reset link survives a refused password.** `POST /auth/password/reset/confirm` spends
  the link only once the new password has been accepted and hashed. After a `400`
  (`password_too_short`, `password_breached`, `password_recently_used`) or the `503`, the same
  link can be posted again with another password; a client that sent the user back to request
  a new mail no longer has to. Two confirms racing on one link still write one password.
* **The reset routes count in separate rate-limit buckets.** `POST /auth/password/reset` and
  `POST /auth/password/reset/confirm` count in `pwreset` (3 per hour per address) and
  `pwresetconfirm` (10 per hour), where they used to share one bucket of 3. Link requests can no longer
  spend the confirm that finishes the reset. Both still fail closed without the cache.
* **`POST /auth/confirm` refuses when its lockout counter cannot be read.** A cache error other
  than a missing key answers 500 `internal_error` instead of skipping the lockout.
* **Tokens with unreadable time claims are refused.** A JWT whose `exp`, `nbf` or `iat` is
  present but is not a number in the NumericDate range is malformed, and so is one naming a
  member twice under names Go's JSON decoder folds together (`iss` and `iſs`, at any depth,
  including `cnf.jkt`). Tokens vault42 mints carry neither. The difference shows on an OIDC
  provider whose ID token does: its login now fails instead of passing with that bound
  unchecked.
* **Federated logins keep the provider's `auth_time`, capped at the callback.** A refreshed
  token from an OAuth/OIDC login states the instant the provider asserted, not the callback
  instant, so a relying party enforcing `max_age` sees the real age of the login after a
  refresh too. An asserted instant later than the callback is replaced by the callback
  instant, on the login token and on the family.
* **A new metric and alert.** `vault_refresh_family_revoke_failures_total` counts refresh-token
  families a refused rotation (replay, fingerprint anomaly, account state, session lifetime or
  inactivity) set out to revoke and the store did not. The request is still refused; each one
  is a family that stayed live, and the service log names it (`not revoked after`). The chart's
  `VaultRefreshFamilyRevokeFailed` fires on any increase over 15 minutes. Revoke the named
  families once the token store is healthy.
* **`SIGNING_KEY_FILE` set and unreadable now stops the process.** It used to boot on an
  ephemeral key, so each pod signed with its own and tokens failed at random. The exception is a
  file `VAULT_SECRET_FILE_CONSUME` removed on an earlier boot.
* **`VAULT_SECRET_FILE_CONSUME` waits for validation.** Files read during startup are wiped once
  the configuration has been accepted, so a refused config no longer destroys the key material.
* **The gateway's key routes follow `VAULT_KEY_ROTATION_DB`.** The chart sets it. Outside the chart
  set it on the gateway as well, or `/admin/keys` answers `503`. In file mode they always should
  have: they were acting on a key nothing signed with.
* **Admin mutations answer `404` for an id that matches nothing,** where they answered `200` and
  audited a success. `POST /admin/clients` now requires `role`, as seeding always has.
* **`PUT` and `DELETE` on three internal `admin_config` keys answer `403 reserved_key`.**
* **An admin lockout no longer ends live sessions.** It stops new logins. Revoke a session to end it.
* **Seeded addresses are folded.** A row seeded with capitals could never log in, so nothing that
  worked changes, but seeding the same address again now creates the folded account beside the
  old unusable row. Remove the old row if you have one.
* **Rate limits and the per-source lockout count an IPv6 `/64` as one source.** IPv4 keys are
  unchanged, so IPv4 counters survive the deploy; IPv6 counters start over once.
* **One account is mailed at most one reset link per 5 minutes,** and `POST
  /auth/password/reset/confirm` has its own limit of 10 per hour.
* **Vue SDK types changed to match the wire.** `RegisterResult` is `{ status, message }`, and code
  reading `user_id` or `email` from it was reading `undefined`. `UserProfile.updated_at` is gone for
  the same reason. `OAuthProvider` now accepts any string, since OIDC providers are named by the
  operator. `available_methods` and `count` are marked deprecated in favour of `mfa_methods` and
  `total`; the server still sends both.
* **The OAuth callback fragment gained `mfa_methods`.** A client of your own that reads the fragment
  should use it; without it, it has no way to tell which factor to ask for.
* **`GET /user/data-export` gained `login_countries` and `identity.marketing_consent`.** Additive.
* **A stored email template whose subject carries `{{.Code}}`, `{{.Token}}` or `{{.URL}}` is refused
  at load,** logged as `refused at load`, and that mail goes out with the embedded default until the
  override is fixed. So is a body that prints or compares the whole data, such as `{{printf "%v" .}}`.
  `PUT /admin/email-templates/{app}/{name}` answers the same refusal for new ones.
* **`vault rotate-jwks` exits 0 when it worked.** A script that treated its exit 1 as normal should
  stop doing so.
* **A provider's discovery document can no longer point at loopback,** unless the issuer is on
  loopback too or the host is in `VAULT_OUTBOUND_ALLOWED_HOSTS`.
* **The login page hides providers the server does not offer.** A deployment that relied on the
  buttons being there has none to lose: they led to `400 unknown_provider`.

**Frontend image.** The base digest is unchanged, but the image now upgrades the base's Alpine
packages when it is built, which takes in the fixes for ten HIGH findings the pinned base still
carries (busybox, OpenSSL, musl and zlib; see `CHANGELOG.md`). Rebuild the image to pick them up;
re-pulling one you built from an earlier tree does not. The nginx build, the configuration and the
chart values do not change. Two builds on different days can differ in Alpine package revisions,
because each takes whatever Alpine has fixed by then.

---

## 1.1.2 to 1.1.3

**Chart.** Nothing to do. `spec.selector` is unchanged.

**Secret.** No new keys.

**Schema.** 1.1.3 added no migrations to the 43 that v1.1.2 carried.

**Behaviour.** No route, configuration key or response changes. Built with Go 1.27.3, whose
crypto/x509 refuses any chain through one of a list of known compromised intermediate
certificates. Every certificate verification the binaries make goes through it, including
outbound TLS (SMTP, SendGrid, OIDC providers, the HIBP range API, honeypot webhooks), the
admin gateway's mTLS client certificates, and WebAuthn attestation. A peer whose chain runs
through one of those intermediates, which no correctly operated one should, now fails the
handshake or the ceremony instead of passing it.

**Frontend image.** The nginx-unprivileged `alpine-slim` base moves to a fresh digest. No
configuration changes; re-pull the image.

---

## 1.1.1 to 1.1.2

**Chart.** Nothing to do. `spec.selector` is unchanged. The vault Deployment now honors
`image.digest`, which it used to ignore; if you set one, that digest is what gets pulled.

**Secret.** No new keys.

**Schema.** 1.1.2 added no migrations to the 43 that v1.1.1 carried.

**Behaviour.** No route or configuration key changes. Built with Go 1.27.2. Three differences
a client or integrator can see:

* **JSON request bodies must not be labelled as a form.** A body sent as `text/plain`,
  `application/x-www-form-urlencoded` or `multipart/form-data`, or with an unparseable
  `Content-Type`, is answered with the route's malformed-body error (usually 400
  `invalid_request`), as is any data after the JSON value. A body with no `Content-Type` is
  still accepted. The first-party SDKs and the SPA already send `application/json`; a
  hand-written client that labels JSON as `text/plain` to avoid a CORS preflight has to stop.
* **Honeypot webhook alerts carry less.** JSON body values other than `email` / `username`, and
  header values outside a short non-credential allowlist, arrive as `[REDACTED]`. A receiver
  that parsed a password or token out of an alert gets the placeholder. See
  [PRIVACY.md](PRIVACY.md).
* **`Vault42.AspNetCore` refuses DPoP-bound tokens presented as Bearer.** A token carrying a
  `cnf` claim now fails authentication there (401), because the handler verifies no proofs.
  Send unbound tokens to resource servers that use it.

During a cache outage, `POST /auth/confirm` and `POST /user/password` now answer 503
`rate_limiter_unavailable` rather than counting attempts per pod.

**Frontend image.** The base moves to nginx-unprivileged `1.31.7-alpine-slim`, which drops the
dynamic modules (image-filter, xslt, geoip, njs) the shipped config never loaded. A custom main
`nginx.conf` that `load_module`s one of them will not start on this image; the default needs
nothing.

---

## 1.1.0 to 1.1.1

**Chart.** Nothing to do. `spec.selector` is unchanged.

**Secret.** No new keys.

**Schema.** 1.1.1 added no migrations to the 43 that v1.1.0 carried.

**Behaviour.** No route, configuration key or response changes. The binaries and images are
built with Go 1.27.1 rather than 1.26.6, and the three direct Go dependencies move: pgx 5.11.0,
go-webauthn 0.18.2 and x/crypto 0.57.0. One consequence of the WebAuthn library is visible to an
operator: a deployment whose `VAULT_ORIGIN` host is an IP address now logs `WebAuthn init failed
(endpoints disabled)` at startup, because 0.18 rejects an IP as a relying-party ID. Browsers
already refused one, so no passkey that worked before stops working. Ceremonies in flight during
the rollout are unaffected: 0.18 changed how a session's extensions encode, and Vault42 requests
none, so a session written by a 1.1.0 pod decodes on a 1.1.1 one.

**Frontend image.** The base image moves to the nginx-unprivileged 1.31.6 digest on Alpine
3.24.2, which carries the fixes for CVE-2026-93990 (libexpat) and CVE-2026-103111 (pcre2). No
configuration changes; re-pull the image.

---

## 1.0.4 to 1.1.0

**Chart.** Nothing to do. `spec.selector` is unchanged, as it has been in every released
chart.

**Secret.** No new keys. The Deployment mounts the same eight it did in 1.0.4 -- but the
bridge, if you run it, now mounts one key rather than all of them. Nothing to change on the
Secret itself; the Deployment projects only `BRIDGE_ADMIN_TOKEN_FILE`.

**Schema.** 1.1.0 added four migrations to the 39 that v1.0.4 carried, 43 in all. 041
revokes `DELETE` on `auth.users` from `vault_app`; 001 granted it and nothing has ever called
it, so no request path changes. 042 changes `auth.admin_users.created_by` from `NO ACTION` to
`ON DELETE SET NULL`; until it runs, `POST /admin/admins/{id}/revoke` answers 500 for any
admin who has created another admin, and that account and its live sessions stay -- revoke is
the only containment lever the admin plane has. 043 grants `UPDATE (banned, ban_reason)` on
`auth.users` to `vault_admin`: 004 created both columns and 024 revoked them from `vault_app`,
leaving `ban_reason` with no writer at all, so this is what lets the two new ban routes write,
and until it runs they answer 500 in any deployment running as the real role. 044 grants
`UPDATE (roles)` on the same table to the same role, for the same reason:
`PUT /admin/users/{id}/roles` cannot write without it, because PostgreSQL checks the column
privilege against every target an UPDATE names and 015 revoked the six columns 009 had lent
that role. None of the four moves data or adds a column, and nothing existing depends on
them. Take the backup anyway: the point of step 1 is that you have one when something else
goes wrong.

**Behaviour.** Three new routes: `POST /admin/users/{id}/ban` and
`POST /admin/users/{id}/unban`, which is what migration 043 grants the privilege for, and
`PUT /admin/users/{id}/roles`, which is what 044 grants it for. All three are additive, so a
deployment that never calls them is unaffected. There is also one fix with no new surface:
`POST /admin/admins/{id}/revoke` now succeeds against an admin who has created other admins,
and those accounts survive with their `created_by` cleared -- the account that authorized them
is recorded in the revoke's audit row instead. The ban state itself is not new -- login has
answered `403 account_banned` since 004 and the frontend has rendered it in every locale it
ships -- so an account already banned by an import behaves exactly as it did; what changes is
that an operator can now set and lift the state, and read it back on
`GET /admin/users/{id}`, which now carries `banned` and `ban_reason`. Banning revokes the
account's live sessions; unbanning deliberately does not.

**What an erased account can no longer do.** An access token minted just before
`DELETE /user/account` used to keep verifying for the rest of its TTL and could write personal
data back onto the tombstoned row. Every write route under `/user/` and `/auth/2fa/` now
checks the account is live. A deployment sees this only as `401` on a token whose subject has
been erased, which is what it should always have been.

**Frontend image.** The base image moves to the digest carrying `libcrypto3-3.5.8-r0`,
`libexpat-2.8.4-r0` and `libuuid-2.42.3-r1`. No configuration changes; re-pull the image.

---

## 1.0.3 to 1.0.4

**Chart.** Nothing to do. `spec.selector` is unchanged, as it has been in every released
chart.

**Secret.** No new keys. The Deployment mounts the same eight it did in 1.0.3.

**Schema.** 1.0.4 carried the same 39 migrations 1.0.3 did. There was no schema change and
nothing to migrate. (Deliberately not in the machine-read shape the 1.1.0 section above uses:
that gate reads exactly one such sentence, the one describing the current release, so a
historical section repeating the shape is how an old number drifts unnoticed.) Take the backup
anyway: the point of step 1 is that you have one when something else goes wrong.

**Behaviour.** None. 1.0.4 is documentation, three generator fixes and the gates that hold
them; no request path, token, database or configuration behaviour differs from 1.0.3. The one
thing an operator may notice is that `docs/deps.md` and the README badge figures report
numbers that differ slightly from 1.0.3's, because those were being counted wrongly -- see the
1.0.4 entry in [CHANGELOG.md](../CHANGELOG.md).

---

## 0.9.x to 1.0.0

**Chart.** Nothing to do. The Deployment's `spec.selector` is unchanged from every released
chart, deliberately — see [`helm upgrade` fails with `field is
immutable`](#helm-upgrade-fails-with-field-is-immutable) for why that matters and what to do
if a future release ever does change it.

**Secret.** 0.9.9's Deployment already mounted the same eight keys, so an installation that
was actually running needs no new key. An installation built from 0.9.9's `NOTES.txt`, which
listed five of them, was already broken before the upgrade.

**Schema.** v0.9.9 shipped 12 migrations and 1.0.0 shipped 39, so this upgrade applies 27 in
one go (033 is deliberately absent -- the runner sorts filenames and skips what is applied, so
gaps are harmless). Take the backup first.

Still current if you are coming from 0.9.x: 1.0.1 through 1.0.4 added no migrations, so the
count is the same 39 whichever of them you land on. 1.1.0 was the first release since 1.0.0
to add any: 041 took the count to 40, and 1.1.0 ended at 43 (see [1.0.4 to 1.1.0](#104-to-110)).

**Every idle session is logged out once.** This release adds an inactivity timeout,
`VAULT_INACTIVITY_TIMEOUT`, defaulting to `1h` — the figure NIST SP 800-63B-4 §2.2.3 gives
for AAL2. A refresh-token family that has gone longer than that without being rotated is
terminated on its next refresh, and the user logs in again. Sessions in active use are
unaffected: a client rotates about once per `VAULT_ACCESS_TOKEN_TTL`, which is 15 minutes by
default. What is affected is anything left overnight, including a "remember me" session, so
expect a burst of logins after the upgrade and one support question about it. Set a longer
duration, or `0` to disable the bound, if that is not what you want. There is no schema
change and nothing to migrate; the bound is measured from a column
`auth.refresh_tokens.created_at` has always carried.

**Migrating with more than one replica is now safe.** `migrate.Run` takes a session-level
advisory lock (key 4245) around the whole run, so the chart's default `replicaCount: 3` with
`autoMigrate: true` no longer means two of three pods die on `create schema_migrations:
duplicate key` or on whichever migration two of them reach together. The losers wait, then
find the schema already at their own version. The migration itself is still one transaction
per file.

---

## Rollback: what is and is not reversible

### `helm rollback` restores the chart, not the schema

Executed: after a failed upgrade, `helm rollback v42 -n <ns>` returns `Rollback was a
success!` and the release goes back to `deployed` at the previous chart. That is the whole
of what it does. The database stays where the migrations left it, so the previous binary
runs against a schema up to 23 migrations ahead of it.

### There are no down migrations, and this release does not add any

Not an oversight, and not something to fix by writing 23 `*_down.sql` files. Most of what
these migrations do cannot be undone into a *correct* state, only into the state the defect
was in:

| Shape | Migrations | Reversible? |
|---|---|---|
| Trigger and function definitions | 015-020, 023-026, 030-032, 034-036 | Mechanically yes — apply the previous definition. But each one is a fix, so "reverting" re-opens the hole it closed. |
| Privilege `REVOKE`s | 015, 018, 020, 024, 026, 029-032, 034, 036 | Mechanically yes, by `GRANT`ing back. Same objection, and see below for the one that bites in the other direction. |
| Added columns and defaults | 013 (`family_created_at`) | Dropping the column loses the backfilled family origins, so re-applying 013 later gives every existing session a fresh maximum lifetime. |
| Widened column types | 022 (`sign_count` INT → BIGINT) | Only if every stored value still fits in the narrower type. Nothing checks that for you. |
| `CHECK` constraints | 027, 035 | Yes, `DROP CONSTRAINT`. Both are added `NOT VALID`, so neither scanned on the way in. |
| Unique indexes over de-duplicated data | 021 (`credential_id`) | The index drops; the de-duplication that had to happen before it would apply does not come back. |

So the honest position is: **the rollback path for the schema is the backup you took in step
1**, not a script this repo can ship.

### The concrete break, if you roll the binary back anyway

Migration 029 does `REVOKE UPDATE (locked_until) ON auth.users FROM vault_app`. That is
correct for 1.0.0, where the only writer of that column is the admin gateway running as
`vault_admin`. 0.9.9's `internal/repository/postgres/user.go` runs
`UPDATE auth.users SET locked_until = $2 WHERE id = $1` as `vault_app`.

A 0.9.9 binary on a 1.0.0 schema therefore has a broken `lock-user` and `unlock-user`: the
`UPDATE` is denied. The privilege itself is gated by
`tests/integration/postgres_account_state_flags_test.go`, which asserts `vault_app` cannot
write `locked_until` and that `vault_admin` can.

### What to do instead of rolling back

* **Roll the image back, keep the schema, and accept the gap.** Workable for most of the 23,
  and the one known break above is an operator command, not a request path. Verify anything
  you depend on before you rely on this.
* **Restore the pre-upgrade backup.** The only route that puts the schema back. It costs
  every write since the backup, so it is a decision about data loss, not about versions.
* **Fix forward.** Usually the cheapest: the failure that made you want to roll back is
  nearly always in the binary or the config, and both roll independently of the schema.

---

## `helm upgrade` fails with `field is immutable`

```text
Error: UPGRADE FAILED: cannot patch "v42-vault-auth" with kind Deployment:
Deployment.apps "v42-vault-auth" is invalid: spec.selector: Invalid value:
{...}: field is immutable
```

A Deployment's `spec.selector` cannot be patched. 1.0.0 does not change it, so a supported
upgrade does not produce this — but a chart you have edited, or a future release that
narrows it, will, and the release is left `failed` with the objects Helm had already patched
(the Service and the ConfigMap) at the new version and the Deployment at the old one.

Two ways out, both executed on a live cluster against exactly this failure:

**Roll back**, if you want the release consistent again and will deal with the chart change
later:

```bash
helm rollback <release> -n <namespace>
```

**Or orphan-delete the Deployment and re-run the upgrade**, which keeps the pods serving
throughout:

```bash
# 1. Delete the Deployment object only. --cascade=orphan leaves the ReplicaSet
#    and every pod running, so traffic is uninterrupted.
kubectl delete deployment <release>-vault-auth -n <namespace> --cascade=orphan

# 2. Re-run the same upgrade. It now creates the Deployment rather than patching it.
helm upgrade <release> <chart> -n <namespace>
```

Observed on the rerun: `STATUS: deployed`, the new selector live, all three pods still
Running, and the orphaned ReplicaSet re-adopted by the new Deployment and scaled down by the
normal rolling update. Check `kubectl get rs -n <namespace>` afterwards and confirm nothing
is left owner-less.

Do this deliberately and not as a habit. Between the delete and the upgrade there is no
controller replacing pods that die.

---

## Retrieving a first-boot credential

Covered by `helm get notes`, and worth repeating for one reason: do not read it with
`kubectl debug ... -- cat`. An ephemeral container's command writes to that container's
stdout, which is a container log, so that form puts the credential into `kubectl logs` and
from there into whatever scrapes the cluster. Start the debug container idle and read the
file over `kubectl exec`, whose stream is not logged. If you have already used a form that
printed it, the credential is disclosed: rotate it, and note that deleting the pod does not
delete the log record.
