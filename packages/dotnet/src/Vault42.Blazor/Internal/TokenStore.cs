using Microsoft.JSInterop;

namespace Vault42.Blazor.Internal;

/// <summary>
/// Stores authentication state. Access token is always held in process memory only.
/// Refresh-token storage is governed by <see cref="VaultBlazorOptions.RefreshStorage"/>:
///
/// <list type="bullet">
/// <item><see cref="RefreshTokenStorage.HttpOnlyCookieOnly"/> (default): refresh token
/// is never read from or written to JS storage by this class -- the Vault server
/// emits it as <c>HttpOnly + Secure + SameSite=Strict</c> and the browser
/// auto-attaches it on subsequent requests.</item>
/// <item><see cref="RefreshTokenStorage.InMemoryOnly"/>: refresh token kept in a
/// private field, lost on full reload.</item>
/// <item><see cref="RefreshTokenStorage.SessionStorage"/>: legacy mode --
/// <c>window.sessionStorage</c>, XSS-readable.</item>
/// </list>
///
/// The login flow's own state and PKCE verifier (V42C-16) are kept in
/// <c>window.sessionStorage</c> between <see cref="VaultAuthService.LoginAsync"/> and the
/// callback, because the browser leaves the app in between and process memory does not survive
/// the round trip. They are single-use: <see cref="TakeLoginFlowAsync"/> removes both whatever
/// it finds.
/// </summary>
internal class TokenStore
{
    private readonly IJSRuntime _js;
    private readonly RefreshTokenStorage _refreshMode;

    private string? _accessToken;
    private DateTimeOffset _accessTokenExpiry = DateTimeOffset.MinValue;
    private string? _refreshTokenInMemory;

    private const string KeyRefreshToken = "vault_rt";
    private const string KeyFlowState = "vault_oauth_state";
    private const string KeyFlowVerifier = "vault_oauth_verifier";

    internal TokenStore(IJSRuntime js, RefreshTokenStorage refreshMode = RefreshTokenStorage.HttpOnlyCookieOnly)
    {
        _js = js;
        _refreshMode = refreshMode;
    }

    internal RefreshTokenStorage RefreshMode => _refreshMode;

    internal string? AccessToken => _accessToken;

    internal bool IsAccessTokenValid => _accessToken is not null && DateTimeOffset.UtcNow < _accessTokenExpiry;

    internal DateTimeOffset AccessTokenExpiry => _accessTokenExpiry;

    internal void SetAccessToken(string token, int expiresInSeconds)
    {
        _accessToken = token;
        _accessTokenExpiry = DateTimeOffset.UtcNow.AddSeconds(expiresInSeconds);
    }

    internal void ClearAccessToken()
    {
        _accessToken = null;
        _accessTokenExpiry = DateTimeOffset.MinValue;
    }

    internal async Task SetRefreshTokenAsync(string token)
    {
        switch (_refreshMode)
        {
            case RefreshTokenStorage.HttpOnlyCookieOnly:
                // Cookie-bearing response from the server already sets the refresh
                // token; the SDK has no JS-side persistence to do.
                return;
            case RefreshTokenStorage.InMemoryOnly:
                _refreshTokenInMemory = token;
                return;
            case RefreshTokenStorage.SessionStorage:
                await SetSessionStorageAsync(KeyRefreshToken, token);
                return;
        }
    }

    internal async Task<string?> GetRefreshTokenAsync()
    {
        return _refreshMode switch
        {
            RefreshTokenStorage.HttpOnlyCookieOnly => null, // cookie path; can't read HttpOnly
            RefreshTokenStorage.InMemoryOnly => _refreshTokenInMemory,
            RefreshTokenStorage.SessionStorage => await GetSessionStorageAsync(KeyRefreshToken),
            _ => null,
        };
    }

    internal async Task ClearRefreshTokenAsync()
    {
        switch (_refreshMode)
        {
            case RefreshTokenStorage.HttpOnlyCookieOnly:
                // Server-side logout endpoint clears the cookie via Set-Cookie; nothing to do here.
                return;
            case RefreshTokenStorage.InMemoryOnly:
                _refreshTokenInMemory = null;
                return;
            case RefreshTokenStorage.SessionStorage:
                await RemoveSessionStorageAsync(KeyRefreshToken);
                return;
        }
    }

    internal async Task ClearAllAsync()
    {
        ClearAccessToken();
        await ClearRefreshTokenAsync();
    }

    /// <summary>Keeps the state and PKCE verifier of the login flow being started.</summary>
    internal async Task SetLoginFlowAsync(string state, string verifier)
    {
        await SetSessionStorageAsync(KeyFlowState, state);
        await SetSessionStorageAsync(KeyFlowVerifier, verifier);
    }

    /// <summary>
    /// Returns the kept state and verifier and removes both, so a callback can be checked against
    /// them once and never again, whatever its outcome. The removal is in a <c>finally</c>: a read
    /// that throws still clears both, and the exception reaches the caller.
    /// </summary>
    internal async Task<(string? State, string? Verifier)> TakeLoginFlowAsync()
    {
        try
        {
            var state = await GetSessionStorageAsync(KeyFlowState);
            var verifier = await GetSessionStorageAsync(KeyFlowVerifier);
            return (state, verifier);
        }
        finally
        {
            await RemoveSessionStorageAsync(KeyFlowState);
            await RemoveSessionStorageAsync(KeyFlowVerifier);
        }
    }

    private async Task SetSessionStorageAsync(string key, string value)
    {
        await _js.InvokeVoidAsync("sessionStorage.setItem", key, value);
    }

    private async Task<string?> GetSessionStorageAsync(string key)
    {
        return await _js.InvokeAsync<string?>("sessionStorage.getItem", key);
    }

    private async Task RemoveSessionStorageAsync(string key)
    {
        await _js.InvokeVoidAsync("sessionStorage.removeItem", key);
    }
}
