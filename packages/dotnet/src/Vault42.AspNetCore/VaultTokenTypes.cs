namespace Vault42.AspNetCore;

/// <summary>
/// The values the Vault server signs into the <c>token_type</c> claim.
/// </summary>
/// <remarks>
/// Every token the server issues shares one issuer and one signing key, and all but the minted
/// token share one audience, so this claim is the only thing that tells them apart. A verifier
/// names the kinds it accepts and refuses the rest, including a token with no claim at all.
/// </remarks>
public static class VaultTokenTypes
{
    /// <summary>An end-user access token. <c>sub</c> is a user id.</summary>
    public const string Bearer = "Bearer";

    /// <summary>
    /// A client-credentials token from <c>POST /client/token</c>. <c>sub</c> and <c>client_id</c>
    /// are both the client id; no user is behind it.
    /// </summary>
    /// <remarks>
    /// Not accepted unless added to <see cref="VaultAuthenticationOptions.AcceptedTokenTypes"/>.
    /// Server releases up to 1.1.3 issued these as <c>Bearer</c>.
    /// </remarks>
    public const string Client = "client";

    /// <summary>
    /// A subject assertion from <c>POST /mint</c>, signed on a service client's word about a
    /// subject the Vault never authenticated. Carries the mint audience, never the Vault's own.
    /// </summary>
    /// <remarks>
    /// Accepted only when <see cref="VaultAuthenticationOptions.MintAudience"/> is set.
    /// </remarks>
    public const string Mint = "mint";

    /// <summary>
    /// The token issued after a correct password and before the second factor. It proves one
    /// factor of two and is never an access token.
    /// </summary>
    /// <remarks>
    /// <see cref="VaultAuthenticationHandler"/> refuses it unconditionally, whatever
    /// <see cref="VaultAuthenticationOptions.AcceptedTokenTypes"/> holds.
    /// </remarks>
    public const string Challenge = "2fa_challenge";
}
