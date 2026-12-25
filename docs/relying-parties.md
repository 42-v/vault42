# Integrating a relying party

What a service consuming vault42 tokens has to decide, and what vault42 has decided for it.

This document exists because the first real integration surfaced four questions that are not
bugs and not features. Each is a place where what vault42 does and what a relying party
expects differ for a reason, and where the answer is a decision somebody has to write down
rather than a gap somebody has to close. They are written here so the second integrator
finds them before the cutover rather than during it.

The examples name BeOn3, because it is the integration these were worked out against. Nothing
here is specific to it.

## What a vault42 token asserts

A vault42 access token says: this subject authenticated, at this time, to this strength, and
holds these roles and scopes. It is signed RS256, carries `kid`, and is verifiable against
`/.well-known/jwks.json` with no call back to vault42.

It does not say the subject still exists, is still enabled, or still holds those roles. It
says they did when it was issued, and it expires in fifteen minutes. Every decision below
follows from that sentence.

## Which token you are holding

vault42 signs four kinds of token with one key, and three of them carry the same issuer and
the same audience. A validator that checks the signature, `iss`, `aud` and `exp` and stops
there cannot tell them apart. The `token_type` claim is what does, and checking it is not
optional.

| `token_type` | Issued by | `aud` | `sub` is | Accept it? |
|---|---|---|---|---|
| `Bearer` | login, refresh, second-factor completion, federated sign-in | `VAULT_ORIGIN` | a user id | Yes. This is the access token. |
| `client` | `POST /client/token` | `VAULT_ORIGIN` | a client id, equal to `client_id` | Only if services call you directly, and never as a user (section 2). |
| `mint` | `POST /mint` | `VAULT_MINT_AUDIENCE` | whatever the minting client asserted | Only if you consume minted tokens (section 1). |
| `2fa_challenge` | `POST /auth/login`, between the password and the second factor | `VAULT_ORIGIN` | a user id | **Never.** |
| absent, or anything else | nothing in vault42 | | | **Never.** |

The `2fa_challenge` row is the one that turns into a vulnerability. That token is handed to
anyone who presents a correct password for an account with a second factor, before the
second factor is checked. It is correctly signed, unexpired, in vault42's own audience, and
its `sub` is the real user id. A relying party that accepts it has reduced every account to
its password.

Write the check as an allow-list. Name the types you accept and refuse the rest, including a
token with no `token_type`; do not write "reject `2fa_challenge`" and let everything else
through. In full, for a relying party that accepts user sessions only:

```python
import jwt  # PyJWT

VAULT_ORIGIN = "https://vault.example.com"
jwks = jwt.PyJWKClient(VAULT_ORIGIN + "/.well-known/jwks.json")

def verify(token: str) -> dict:
    claims = jwt.decode(
        token,
        jwks.get_signing_key_from_jwt(token).key,
        algorithms=["RS256"],            # never read the algorithm from the token
        issuer=VAULT_ORIGIN,
        audience=VAULT_ORIGIN,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
    # A 2fa_challenge token passes everything above. This line is what refuses it,
    # along with client and minted tokens and anything with no token_type at all.
    if claims.get("token_type") != "Bearer":
        raise PermissionError("not an access token")
    # A token carrying cnf is DPoP-bound (RFC 9449). Refuse it unless you verify
    # the proof; accepting it as a bearer token discards the binding.
    if "cnf" in claims:
        raise PermissionError("sender-constrained token presented as bearer")
    return claims
```

`Vault42.AspNetCore` does all of this. It accepts `Bearer` only by default, refuses
`2fa_challenge` whatever it is configured with, and refuses a token carrying `cnf`.

**Changed after 1.1.3.** Client-credentials tokens used to carry `token_type: Bearer` and were
indistinguishable from user sessions by that claim. They are `client` now. A relying party
that accepted them, knowingly or not, stops accepting them when vault42 is upgraded, until it
opts in as section 2 describes.

## 1. Two audiences, one validator

**The situation.** A `/mint` token carries `VAULT_MINT_AUDIENCE`, which the server refuses to
start unless it differs from `VAULT_ORIGIN`. A `/client/token` token carries vault42's own
audience. A relying party that pins a single `ValidAudience` can validate one or the other,
never both.

**The decision: vault42 keeps them separate, and the relying party validates a set.**

The separation is a control, not an accident. A minted token is an assertion vault42 signed on
somebody else's word about a subject it has never heard of. If it carried vault42's own
audience it would authenticate *against vault42*, and the holder of the mint scope would have
turned "assert a subject downstream" into "act as that subject here". The two-audience rule
and the `token_type: mint` claim are two independent controls saying the same thing, and
collapsing the audiences would remove one of them.

**What the relying party does.** Accept two (audience, type) pairs, not a set of audiences
and separately a set of types. A token is acceptable when it is `token_type: Bearer` with
`aud` = `VAULT_ORIGIN`, or `token_type: mint` with `aud` = `VAULT_MINT_AUDIENCE`. The other two
combinations are never issued and must not be accepted. An earlier version of this section
said only "validate a set of audiences", which was half of the rule: the vault42 audience
also carries the `2fa_challenge` token (see "Which token you are holding").

With the shipped .NET verifier that is one option, and it enforces the pairing:

```csharp
builder.Services.AddAuthentication(VaultDefaults.AuthenticationScheme)
    .AddVault(options =>
    {
        options.Authority = "https://vault.example.com";
        options.MintAudience = "https://api.example.com";   // VAULT_MINT_AUDIENCE
    });
```

`MintAudience` is unset by default, and a minted token is then refused. Releases of
`Vault42.AspNetCore` up to 1.0.1 could not accept a minted token under any configuration
(a single `ValidAudience`, and `token_type` required to be `Bearer`); if you worked around
that with a hand-rolled `TokenValidationParameters.ValidAudiences`, re-check it against the
table above, because that workaround is the configuration that accepts a challenge token.

With a generic library, validate the audience as a set and then apply the pairing yourself:

```python
ACCEPTED = {("Bearer", VAULT_ORIGIN), ("mint", MINT_AUDIENCE)}

claims = jwt.decode(token, key, algorithms=["RS256"], issuer=VAULT_ORIGIN,
                    audience=[VAULT_ORIGIN, MINT_AUDIENCE],
                    options={"require": ["exp", "iat", "iss", "aud", "sub"]})
if not any((claims.get("token_type"), aud) in ACCEPTED for aud in claims["aud"]):
    raise PermissionError("token type and audience do not match an accepted pair")
```

Afterwards, treat the two differently. A `Bearer` token is a user vault42 authenticated. A
`mint` token is a subject one of your own services asserted; `minted_by` names the client
that did (`User.IsMinted()` and `User.GetMintedBy()` in .NET).

Configure it once in whatever wraps your JWT validation -- if eleven services each hand-roll
their own `AddJwtAuthentication`, that is eleven edits, which is an argument for the shared
wrapper.

## 2. Service-to-service identity

**The situation.** `/mint` deliberately omits `client_id`, so a minted token cannot be mistaken
for an authenticated service caller. `/client/token` carries `client_id` but exactly one role,
from the client row. A platform whose internal calls authenticate as, say, `[Admin,
InternalService]` can express that with neither.

A `/client/token` token is `token_type: client`. Its `sub` is the client id, not a user id,
and no vault42 user route accepts it. A relying party that wants to accept one has to say
so, and has to keep it away from every code path that reads `sub` as a user: in .NET, add
`VaultTokenTypes.Client` to `options.AcceptedTokenTypes` and branch on
`User.IsClientCredentials()`; elsewhere, add `("client", VAULT_ORIGIN)` to the accepted
pairs and do the same.

**The decision: internal service-to-service auth stays with the platform.**

vault42 is the authority on *who a user is*. It is not the authority on whether your
notifications service may call your payments service. Routing that through vault42 buys
central configuration and costs a runtime dependency on vault42 for every internal call, on a
path that has no user in it and no user-facing failure mode. A shared secret or mTLS between
two of your own services is a smaller mechanism than a signing oracle, and smaller is the
right answer for a trust relationship you fully control at both ends.

If you want it centralised anyway, the honest shape is a `/client/token` that carries a role
*set* rather than a single role. That is a small change to `internal/handler/client.go` and
the client row, and it does not weaken anything: those tokens already carry `client_id` and
already sit in vault42's own audience. Ask for it, do not work around it by minting an
admin-ish subject.

## 3. Revocation is bounded, not immediate

**The situation.** vault42 access tokens are stateless: nothing is stored, nothing is
consulted by your service per request. vault42 itself refuses a token its account may no longer
use, but a relying party that checks the signature and `exp` cannot know about a logout or a
ban. A platform that stores every issued access token and re-checks it per call has immediate
revocation; a relying party of vault42 does not.

**The decision: vault42 stays stateless, and revocation is bounded by the access-token
lifetime.**

Per-request introspection would put a database round-trip in front of every authenticated
request in every consuming service. That is the exact cost self-contained tokens exist to
avoid, and it converts vault42 from a service on the login path into a service on *every*
path -- with the availability requirements that implies. The trade is deliberate and it is the
same one every JWT deployment makes.

So the guarantee is: **a ban, a lock or a logout stops renewal immediately and stops access
within the access-token TTL.** With the default fifteen minutes, the worst case is fifteen
minutes of a token that should not work. Say that number out loud in your own threat model
rather than assuming zero.

If your model cannot tolerate that window, lower `VAULT_ACCESS_TOKEN_TTL`, which is free and
linear, or poll the revocation feed. Adding per-call introspection is the option that is not on
this list.

**The revocation feed** (from 1.4.0, off by default). With `VAULT_REVOCATION_FEED=true`,
`GET /revocations` lists the accounts whose tokens were ended within the last token lifetime,
each with the instant before which its tokens no longer count. Poll it in the background, once
every ten to thirty seconds, and compare `iat` in memory: the window becomes the poll interval and
no request waits for vault42. Register a service client with the scope `revocations:read` and
nothing else. Continuing the verifier above:

```python
import time, requests

class Revocations:
    def __init__(self, token):          # token() returns a POST /client/token access token
        self.token, self.before, self.all_before, self.read_at = token, {}, 0, 0.0

    def poll(self):                     # from a background thread
        before, all_before, after = {}, 0, None
        while True:
            page = requests.get(VAULT_ORIGIN + "/revocations", timeout=5,
                                params={"after": after} if after else {},
                                headers={"Authorization": "Bearer " + self.token()})
            page.raise_for_status()     # keep the last list on an error
            body = page.json()
            before.update((r["sub"], r["before"]) for r in body["revoked"])
            all_before = max(all_before, body.get("all_before", 0))
            after = body.get("next")
            if not after:
                break
        self.before, self.all_before, self.read_at = before, all_before, time.monotonic()

    def check(self, claims):            # after verify(), for token_type Bearer
        if claims["iat"] < max(self.all_before, self.before.get(claims["sub"], 0)):
            raise PermissionError("token revoked")
```

Decide what happens when the feed cannot be read. Keeping the last list falls back to the
fifteen-minute bound above; refusing every token once `read_at` is too old makes your service
depend on vault42 being up. The list says who signed out or was banned recently, so treat it as
personal data: keep it in memory and do not log it.

## 4. Minted tokens are short and are not refreshed

**The situation.** `/mint` refuses a TTL above fifteen minutes -- the ceiling is enforced in
the constructor, not left to configuration -- and returns no refresh token. A platform issuing
sixty-minute tokens of its own cannot simply mint one.

**The decision: the ceiling stays, and the caller re-mints.**

A minted token cannot be revoked, because vault42 keeps no record of it beyond the audit
event. Its lifetime is therefore the *only* bound on a leaked one, which makes the ceiling the
security control rather than a configuration default. Raising it to sixty minutes would
quadruple the exposure of every leaked assertion to buy a scheduling convenience.

**What the relying party does.** Mint on demand from its backend-for-frontend and re-mint
before expiry. The rate limit is 60 requests per minute per client, fail-closed, so the
arithmetic is: one mint per user per fifteen minutes supports roughly 900 concurrent users per
client before the limit is the constraint, and a service minting per-request rather than
per-session will hit it far sooner. That is the intended pressure -- minting is an assertion,
not a session.

## Two things vault42 will not assert

**Verified email.** A minted token may carry an `email` claim when the operator has enabled
it, and that claim is the *caller's* assertion about a subject vault42 has never looked up. It
is not proof of address ownership and no login, refresh or client-credentials token carries it
at all. A relying party keying records on it is keying on what it told vault42.

**Anything about tenancy.** `X-Vault-App` is a routing and branding header. There is no data
isolation, no per-app user namespace and no per-app signing key behind it. Two platforms
sharing one vault42 share one user namespace and one JWKS. This is stated at greater length in
[spec.md](spec.md) section 0.8, and it is the decision most likely to be misread from the
outside.

## Before you cut over

- Decide your revocation window and write it down (section 3).
- Move JWT validation into one shared place, if it is not already, and make it check
  `token_type` against an allow-list ("Which token you are holding"). If you consume minted
  tokens, accept them as an (audience, type) pair (section 1).
- Keep internal service auth where it is (section 2).
- Size your mint rate against sessions, not requests (section 4).
- Read [api.md](api.md) on `POST /mint` for the claim table, and
  [security.md](security.md) AR-16, which states plainly that vault42 has no client-to-subject
  policy: any holder of the mint scope can name any subject.
