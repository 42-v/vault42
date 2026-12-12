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

**Schema.** v1.1.3 shipped 43 migrations; this release ships 45, so an upgrade applies 2.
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
