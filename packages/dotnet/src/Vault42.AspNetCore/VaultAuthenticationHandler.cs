using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Vault42.AspNetCore;

/// <summary>
/// ASP.NET Core authentication handler that validates Vault RS256 JWTs.
/// </summary>
public class VaultAuthenticationHandler : AuthenticationHandler<VaultAuthenticationOptions>
{
    private readonly VaultJwksManager _jwks;

    // Dangerous JWT headers that must be rejected to prevent key injection attacks
    private static readonly string[] DangerousHeaders = ["jku", "x5u", "x5c", "jwk"];

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultAuthenticationHandler"/> class.
    /// </summary>
    /// <param name="options">Monitor supplying the options for the resolved authentication scheme.</param>
    /// <param name="logger">Factory for the handler's logger. Validation failures are logged here at debug level.</param>
    /// <param name="encoder">URL encoder used by the base handler.</param>
    /// <param name="jwks">
    /// The singleton JWKS manager that resolves signing keys.
    /// <see cref="VaultJwksManager.InitializeAsync"/> must have run before the first request, or
    /// every token is rejected for an unknown key.
    /// </param>
    /// <remarks>
    /// Constructed by the ASP.NET Core authentication middleware, not by application code. Register
    /// the handler with <see cref="VaultAuthenticationExtensions.AddVault(AuthenticationBuilder, Action{VaultAuthenticationOptions})"/>.
    /// </remarks>
    public VaultAuthenticationHandler(
        IOptionsMonitor<VaultAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        VaultJwksManager jwks)
        : base(options, logger, encoder)
    {
        _jwks = jwks;
    }

    /// <summary>
    /// Validates the request's <c>Authorization: Bearer</c> token and builds the authenticated principal.
    /// </summary>
    /// <returns>
    /// <see cref="AuthenticateResult.NoResult"/> when the request carries no Bearer token, so other
    /// schemes still get a turn; <see cref="AuthenticateResult.Fail(string)"/> when a token is
    /// present but does not validate; otherwise a success result whose principal carries the mapped
    /// role and scope claims.
    /// </returns>
    /// <remarks>
    /// <para>The token must clear every one of these, in order: it is within
    /// <see cref="VaultAuthenticationOptions.MaxTokenSize"/>; it is syntactically a JWT; it carries
    /// none of the <c>jku</c>, <c>x5u</c>, <c>x5c</c> or <c>jwk</c> headers, each of which would let
    /// a caller nominate its own verification key; it names a <c>kid</c> the JWKS manager knows; it
    /// verifies under RS256 alone against that key, with issuer, audience and lifetime checked and
    /// 30 seconds of clock skew allowed; and its <c>token_type</c> claim is one this application
    /// accepts. By default that is exactly <c>Bearer</c>, which is what excludes the
    /// <c>2fa_challenge</c> token issued between the password step and the second factor, a
    /// client-credentials token (<c>client</c>) and a minted assertion (<c>mint</c>). See
    /// <see cref="VaultAuthenticationOptions.AcceptedTokenTypes"/> and
    /// <see cref="VaultAuthenticationOptions.MintAudience"/> for the two opt-ins.</para>
    /// <para>Failure messages are deliberately uninformative. A validation failure surfaces as
    /// <c>invalid_token</c> whether the cause was expiry, a bad signature or the wrong issuer, and
    /// the specific reason is logged at debug rather than returned, so the response cannot be used
    /// to probe why a token was refused.</para>
    /// </remarks>
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // Extract Bearer token
        var authorization = Request.Headers.Authorization.ToString();
        if (string.IsNullOrEmpty(authorization) || !authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return AuthenticateResult.NoResult();

        var token = authorization["Bearer ".Length..].Trim();
        if (string.IsNullOrEmpty(token))
            return AuthenticateResult.NoResult();

        // Enforce max token size
        if (token.Length > Options.MaxTokenSize)
            return AuthenticateResult.Fail("Token exceeds maximum size");

        // Pre-parse to inspect headers before full validation
        var handler = new JwtSecurityTokenHandler { MaximumTokenSizeInBytes = Options.MaxTokenSize };
        if (!handler.CanReadToken(token))
            return AuthenticateResult.Fail("Invalid token format");

        JwtSecurityToken jwt;
        try
        {
            jwt = handler.ReadJwtToken(token);
        }
        catch
        {
            return AuthenticateResult.Fail("Invalid token format");
        }

        // Reject dangerous headers
        foreach (var h in DangerousHeaders)
        {
            if (jwt.Header.ContainsKey(h))
                return AuthenticateResult.Fail($"Rejected header: {h}");
        }

        // Validate kid presence
        if (string.IsNullOrEmpty(jwt.Header.Kid))
            return AuthenticateResult.Fail("Missing kid header");

        // Resolve signing key
        var signingKey = await _jwks.ResolveKeyAsync(jwt.Header.Kid, Context.RequestAborted);
        if (signingKey is null)
            return AuthenticateResult.Fail("Unknown signing key");

        // Full validation
        var validationParams = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = Options.EffectiveIssuer,
            ValidateAudience = true,
            ValidAudiences = AcceptedAudiences(),
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = signingKey,
            ValidAlgorithms = ["RS256"],
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "sub",
            RoleClaimType = ClaimTypes.Role,
        };

        ClaimsPrincipal principal;
        try
        {
            principal = handler.ValidateToken(token, validationParams, out _);
        }
        catch (SecurityTokenException ex)
        {
            // CS-3: Don't leak validator-specific reasons to the client. Log details server-side,
            // respond with a generic "invalid_token" so attackers can't distinguish "expired"
            // from "bad signature" from "wrong issuer".
            Logger.LogDebug(ex, "JWT validation failed");
            return AuthenticateResult.Fail("invalid_token");
        }

        // CS-4: every Vault-issued token carries token_type, and it is the only thing that
        // separates an access token from a 2FA challenge, a client-credentials token and a
        // minted assertion, so a missing claim is rejected the same as an unaccepted one.
        if (!TokenTypeIsAccepted(principal.FindFirst(VaultClaimTypes.TokenType)?.Value, jwt.Audiences))
            return AuthenticateResult.Fail("Invalid token type");

        // A token carrying cnf is sender-constrained (DPoP, RFC 9449): the server mints one
        // whenever the request that obtained it carried a proof. This handler does not verify
        // proofs, so accepting such a token as a plain bearer would let anyone who stole it
        // replay it here without the key, which is the one thing the binding exists to stop.
        // The Vault server refuses the same token under the Bearer scheme for the same reason.
        if (jwt.Payload.ContainsKey(VaultClaimTypes.Confirmation))
            return AuthenticateResult.Fail("Sender-constrained token presented as Bearer");

        // Fingerprint validation (optional)
        if (Options.ValidateFingerprint)
        {
            var fpClaim = principal.FindFirst(VaultClaimTypes.Fingerprint);
            if (fpClaim is not null && !string.IsNullOrEmpty(fpClaim.Value))
            {
                if (!VaultFingerprintValidator.Validate(Context, fpClaim.Value, Options.TlsFingerprintHeader))
                    return AuthenticateResult.Fail("Fingerprint mismatch");
            }
        }

        // Build enriched claims identity
        var identity = MapClaims(principal, jwt);
        var ticket = new AuthenticationTicket(
            new ClaimsPrincipal(identity),
            Scheme.Name);

        return AuthenticateResult.Success(ticket);
    }

    /// <summary>
    /// The audiences signature validation admits: the Vault's own, and the mint audience when one
    /// is configured. Which of the two a given token must carry is decided by its type in
    /// <see cref="TokenTypeIsAccepted"/>.
    /// </summary>
    private string[] AcceptedAudiences() =>
        string.IsNullOrEmpty(Options.MintAudience)
            ? [Options.EffectiveAudience]
            : [Options.EffectiveAudience, Options.MintAudience];

    /// <summary>
    /// Decides whether a validated token is of a kind this application accepts, and carries the
    /// audience that kind is issued for.
    /// </summary>
    /// <remarks>
    /// Type and audience are checked together because each kind has exactly one audience. A
    /// minted token is issued for the mint audience and nothing else is; checking the two
    /// separately would admit a token of one kind carrying the audience of the other, which the
    /// server never issues and nothing here should accept.
    /// </remarks>
    private bool TokenTypeIsAccepted(string? tokenType, IEnumerable<string> audiences)
    {
        if (string.IsNullOrEmpty(tokenType) || tokenType == VaultTokenTypes.Challenge)
            return false;

        if (tokenType == VaultTokenTypes.Mint)
        {
            return !string.IsNullOrEmpty(Options.MintAudience)
                && audiences.Contains(Options.MintAudience, StringComparer.Ordinal);
        }

        return Options.AcceptedTokenTypes.Contains(tokenType)
            && audiences.Contains(Options.EffectiveAudience, StringComparer.Ordinal);
    }

    /// <summary>
    /// Override the default 401 challenge with a browser-aware redirect.
    /// Interactive (Accept: text/html) clients get a 302 to <see cref="VaultAuthenticationOptions.LoginPath"/>
    /// so Blazor Server auth flows can render their own login UI. API clients
    /// still get a clean 401 + WWW-Authenticate header.
    /// </summary>
    /// <param name="properties">Challenge properties supplied by the authorization middleware. Not consulted.</param>
    /// <returns>A completed task; the response is written synchronously.</returns>
    /// <remarks>
    /// The redirect is suppressed for <see cref="VaultAuthenticationOptions.LoginPath"/> itself and
    /// for the <c>/_blazor</c>, <c>/_framework</c>, <c>/_content</c> and <c>/healthz</c> prefixes,
    /// so an unauthenticated login page cannot redirect to itself. Prefix matching is boundary-aware:
    /// <c>/login</c> exempts <c>/login</c> and <c>/login/reset</c> but not <c>/login-other-route</c>.
    /// </remarks>
    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var accept = Request.Headers.Accept.ToString();
        var isHtml = accept.Contains("text/html", StringComparison.OrdinalIgnoreCase);

        // Framework-internal and auth-exempt paths never get redirected — we
        // don't want to loop the login page back to itself. Use boundary-aware
        // prefix match (CS-2) so /login does NOT match /login-other-route.
        var path = Request.Path.Value ?? "/";
        var isExempt = PathHasPrefix(path, Options.LoginPath)
                    || PathHasPrefix(path, "/_blazor")
                    || PathHasPrefix(path, "/_framework")
                    || PathHasPrefix(path, "/_content")
                    || PathHasPrefix(path, "/healthz");

        if (isHtml && !isExempt)
        {
            var returnUrl = Request.Path + Request.QueryString;
            var loginUrl = $"{Options.LoginPath}?returnUrl={Uri.EscapeDataString(returnUrl)}";
            Response.Redirect(loginUrl);
            return Task.CompletedTask;
        }

        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.WWWAuthenticate = $"Bearer realm=\"{Options.EffectiveIssuer}\"";
        return Task.CompletedTask;
    }

    /// <summary>
    /// Boundary-aware case-insensitive prefix match. Returns true only when
    /// <paramref name="path"/> equals <paramref name="prefix"/> exactly or is
    /// followed by '/' or '?'. Prevents prefix-aliasing (e.g. /login matching /login-evil).
    /// </summary>
    private static bool PathHasPrefix(string path, string prefix)
    {
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return false;
        if (path.Length == prefix.Length)
            return true;
        var next = path[prefix.Length];
        return next == '/' || next == '?';
    }

    private ClaimsIdentity MapClaims(ClaimsPrincipal validated, JwtSecurityToken jwt)
    {
        var source = validated.Identity as ClaimsIdentity;
        IEnumerable<Claim> inherited = source?.Claims ?? [];

        // JwtSecurityTokenHandler's default inbound map already rewrites a
        // "roles" claim to ClaimTypes.Role, so turning MapRolesToClaims off has
        // to remove what the map added. Without this the option reads as
        // "roles are not mapped" and maps them anyway.
        if (!Options.MapRolesToClaims)
            inherited = inherited.Where(c => c.Type != ClaimTypes.Role);

        // The same inbound map rewrites "sub" to ClaimTypes.NameIdentifier before any of this
        // runs, so an identity that declares "sub" as its name claim type finds no claim of that
        // type and User.Identity.Name is null -- which is what it was for every application on the
        // default configuration. An application that clears the map, the usual way to keep the
        // issuer's claim names, leaves "sub" in place instead. Name the type the validated
        // principal actually carries rather than the one the token spelled, so Name is the subject
        // either way.
        var nameClaimType = validated.FindFirst(ClaimTypes.NameIdentifier) is not null
            ? ClaimTypes.NameIdentifier
            : "sub";

        var identity = new ClaimsIdentity(
            inherited,
            Scheme.Name,
            nameClaimType,
            ClaimTypes.Role);

        // Map roles array to individual Role claims
        if (Options.MapRolesToClaims)
        {
            foreach (var role in StringArrayClaim(jwt, VaultClaimTypes.Roles))
            {
                if (!identity.HasClaim(ClaimTypes.Role, role))
                    identity.AddClaim(new Claim(ClaimTypes.Role, role));
            }
        }

        // Map scopes array to individual scope claims
        if (Options.MapScopesToClaims)
        {
            foreach (var scope in StringArrayClaim(jwt, VaultClaimTypes.Scopes))
                identity.AddClaim(new Claim("scope", scope));
        }

        return identity;
    }

    /// <summary>
    /// Reads a JSON array-of-strings claim from the payload.
    /// </summary>
    /// <remarks>
    /// The payload rather than <see cref="JwtSecurityToken.Claims"/>, because that collection
    /// flattens a JSON array into one <see cref="Claim"/> per element: a token carrying
    /// <c>"scopes":["read","write"]</c> yields two claims valued "read" and "write", never the
    /// array text. Deserialising the first of those as <c>string[]</c> throws on every real token,
    /// which is how scope mapping came to be silently inert -- the exception was swallowed as
    /// "non-array claim, skip" and <c>HasScope</c> answered false for every scope the Vault had
    /// granted. The payload keeps the value as a <see cref="JsonElement"/>, so the array is still
    /// an array here and a scalar is still distinguishable from one.
    /// </remarks>
    private static List<string> StringArrayClaim(JwtSecurityToken jwt, string name)
    {
        if (!jwt.Payload.TryGetValue(name, out var raw))
            return [];

        // ReadJwtToken deserialises the payload with System.Text.Json, so an
        // array arrives as a JsonElement and a scalar as a string. Anything that
        // is not an array of strings is skipped rather than coerced: a token
        // saying scopes is the number 3 grants nothing.
        if (raw is not JsonElement element || element.ValueKind != JsonValueKind.Array)
            return [];

        var values = new List<string>(element.GetArrayLength());
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { } value)
                values.Add(value);
        }

        return values;
    }
}
