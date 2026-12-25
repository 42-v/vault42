using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.JSInterop;
using Vault42.Blazor.Internal;

namespace Vault42.Blazor;

/// <summary>
/// Core authentication service for Vault Blazor apps.
/// Drives the Vault server's social-login flow: redirect to the server's authorize route, then
/// exchange the one-time code it hands back for an access token.
/// </summary>
/// <remarks>
/// The Vault server runs the OAuth2 authorization-code + PKCE dance with the upstream identity
/// provider itself, under its own registration. The app's side is a second, shorter leg: the app
/// sends the user to <see cref="VaultBlazorOptions.AuthorizePath"/> with a provider name, the
/// server bounces through the IdP, and the callback lands back on the app with a one-time code in
/// the URI fragment, which is exchanged for an access token at
/// <see cref="VaultBlazorOptions.ExchangePath"/>. That leg is bound to the app with its own state
/// and its own PKCE pair (V42C-16): see <see cref="LoginAsync"/>.
/// </remarks>
public sealed class VaultAuthService : IAsyncDisposable
{
    private readonly VaultBlazorOptions _options;
    private readonly HttpClient _httpClient;
    private readonly NavigationManager _navigation;
    private readonly TokenStore _store;
    private readonly VaultAuthenticationStateProvider _authState;

    // Refresh is called from two places that do not know about each other: the
    // timer ScheduleRefresh arms, and the retry path of any request that gets a
    // 401. Both firing at once sends the same refresh cookie twice, and the
    // server is right to read that as replay -- RFC 9700 4.14, implemented here
    // without a grace window -- so it revokes the whole family and the
    // operator's token-theft alarm fires on a legitimate user.
    //
    // Serializing is the whole fix: the cookie rotates on each use, so the
    // caller that waits then refreshes with the rotated value and succeeds.
    // What the server refuses is two uses of the same value.
    private readonly SemaphoreSlim _refreshGate = new SemaphoreSlim(1, 1);
    private Task<bool>? _inFlightRefresh;
    private Timer? _refreshTimer;

    internal VaultAuthService(
        VaultBlazorOptions options,
        HttpClient httpClient,
        NavigationManager navigation,
        TokenStore store,
        VaultAuthenticationStateProvider authState)
    {
        _options = options;
        _httpClient = httpClient;
        _navigation = navigation;
        _store = store;
        _authState = authState;
    }

    /// <summary>
    /// Gets the current access token, or null if not authenticated.
    /// </summary>
    public string? AccessToken => _store.AccessToken;

    /// <summary>
    /// Whether the access token may be attached to a request for <paramref name="requestUri"/>
    /// (see <see cref="VaultBlazorOptions.ApiOrigins"/>).
    /// </summary>
    internal bool MaySendTokenTo(Uri? requestUri) => _options.MaySendTokenTo(requestUri);

    /// <summary>
    /// Gets a value indicating whether whether the user has a valid (non-expired) access token.
    /// </summary>
    public bool IsAuthenticated => _store.IsAccessTokenValid;

    /// <summary>
    /// Initiate login by redirecting to the Vault authorization endpoint for
    /// <see cref="VaultBlazorOptions.Provider"/>.
    /// </summary>
    /// <returns>
    /// A task that completes once the flow's state and verifier are kept and the browser has been
    /// sent away. It does not represent a completed login: the browser leaves the app, and the
    /// flow resumes in <see cref="HandleCallbackAsync"/> on the redirect back.
    /// </returns>
    /// <remarks>
    /// <para>Before navigating, 32 random bytes become the flow's state and another 32 its PKCE
    /// verifier; both are kept in <c>sessionStorage</c>, which survives the round trip through the
    /// IdP. The authorize request carries the state as <c>app_state</c> and the verifier's S256 as
    /// <c>code_challenge</c>. The server signs both into its own state, echoes the state in the
    /// callback fragment, and holds the exchange to the challenge.</para>
    /// <para><see cref="HandleCallbackAsync"/> then refuses a callback whose state is not the one
    /// kept here, so a code planted in a victim's browser by a link the victim did not start -- a
    /// login CSRF -- is never exchanged, and a code read from the fragment by anyone else is
    /// worthless without the verifier. The server's own state cookie still binds the upstream
    /// leg.</para>
    /// </remarks>
    public async Task LoginAsync()
    {
        var state = RandomBase64Url();
        var verifier = RandomBase64Url();
        await _store.SetLoginFlowAsync(state, verifier);

        var authorizeUrl = $"{_options.EffectiveAuthority}{_options.AuthorizePath}" +
            $"?provider={Uri.EscapeDataString(_options.Provider)}" +
            $"&app_state={state}" +
            $"&code_challenge={S256(verifier)}" +
            "&code_challenge_method=S256";

        _navigation.NavigateTo(authorizeUrl, forceLoad: true);
    }

    private static string RandomBase64Url() => Base64Url(RandomNumberGenerator.GetBytes(32));

    private static string S256(string verifier) => Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// Handle the callback after Vault redirects back with a one-time exchange code.
    /// </summary>
    /// <param name="callbackUri">
    /// The full redirect URI the browser landed on, including its fragment. Pass
    /// <c>NavigationManager.Uri</c> unmodified.
    /// </param>
    /// <returns>True if authentication succeeded, false on error.</returns>
    /// <remarks>
    /// <para>The code arrives in the URI <em>fragment</em>, not the query string, because a
    /// fragment is never sent to a server: it stays out of access logs, out of the Referer header
    /// and out of any proxy in between. Reading the query instead would find nothing.</para>
    /// <para>The fragment's <c>state</c> must be the one <see cref="LoginAsync"/> kept for this
    /// tab, and the kept state and verifier are removed whatever the outcome; the exchange sends
    /// the verifier, which the server checks against the challenge the flow was started
    /// with.</para>
    /// <para>Every failure path returns false rather than throwing, including a provider-reported
    /// error and a missing code. Callers must treat false as "not signed in" and must not infer a
    /// reason from it. A false here does not always mean the callback was hostile: the exchange
    /// code is stored under a key that includes the request fingerprint, so a client whose address,
    /// User-Agent or Accept-Language changed between the callback and the exchange is refused
    /// exactly like a forged code.</para>
    /// </remarks>
    public async Task<bool> HandleCallbackAsync(string callbackUri)
    {
        // Taken, and so cleared, before anything else: a callback is checked against the flow
        // once, whatever it turns out to be. A storage read that throws has still cleared it, and
        // is a refusal like any other failure here.
        string? expectedState, verifier;
        try
        {
            (expectedState, verifier) = await _store.TakeLoginFlowAsync();
        }
        catch (JSException)
        {
            return false;
        }

        var uri = new Uri(callbackUri);
        var fragment = System.Web.HttpUtility.ParseQueryString(uri.Fragment.TrimStart('#'));

        if (!StateMatches(fragment["state"], expectedState) || string.IsNullOrEmpty(verifier))
            return false;

        if (!string.IsNullOrEmpty(fragment["error"]))
            return false;

        var code = fragment["code"];
        if (string.IsNullOrEmpty(code))
            return false;

        var exchangeUrl = $"{_options.EffectiveAuthority}{_options.ExchangePath}";
        var response = await _httpClient.PostAsJsonAsync(
            exchangeUrl, new ExchangeRequest { Code = code, CodeVerifier = verifier });
        if (!response.IsSuccessStatusCode)
            return false;

        var tokenResponse = await ReadTokenResponseAsync(response);
        if (tokenResponse is null || string.IsNullOrEmpty(tokenResponse.AccessToken))
            return false;

        await ApplyTokenResponseAsync(tokenResponse);
        return true;
    }

    /// <summary>
    /// Whether the callback's state is the one this app kept for the flow, compared in constant
    /// time. No kept state (no flow started in this tab, or one already used) never matches.
    /// </summary>
    private static bool StateMatches(string? received, string? expected)
    {
        if (string.IsNullOrEmpty(received) || string.IsNullOrEmpty(expected))
            return false;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(received), Encoding.ASCII.GetBytes(expected));
    }

    /// <summary>
    /// Refresh the access token.
    /// </summary>
    /// <returns>True if refresh succeeded.</returns>
    /// <remarks>
    /// The request carries no body. <c>POST /auth/refresh</c> reads the refresh token only from the
    /// <c>__Host-refresh_token</c> cookie the browser attaches, so under
    /// <see cref="RefreshTokenStorage.HttpOnlyCookieOnly"/> the SDK holds nothing and must still
    /// issue the request. Under the other two modes it can see it holds nothing and skips the round
    /// trip -- but note that against a Vault server those modes are never given a token to hold,
    /// because the refresh token is only ever a cookie.
    /// </remarks>
    public async Task<bool> RefreshAsync()
    {
        // Join an in-flight refresh rather than starting a second one. The
        // awaiters all get the same answer, which is what they wanted: whether
        // there is a usable session now.
        await _refreshGate.WaitAsync().ConfigureAwait(false);
        Task<bool> inFlight;
        try
        {
            _inFlightRefresh ??= RefreshOnceAsync();
            inFlight = _inFlightRefresh;
        }
        finally
        {
            _refreshGate.Release();
        }

        try
        {
            return await inFlight.ConfigureAwait(false);
        }
        finally
        {
            await _refreshGate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (ReferenceEquals(_inFlightRefresh, inFlight))
                    _inFlightRefresh = null;
            }
            finally
            {
                _refreshGate.Release();
            }
        }
    }

    private async Task<bool> RefreshOnceAsync()
    {
        var refreshToken = await _store.GetRefreshTokenAsync();

        // CS-10/CS-11: under HttpOnlyCookieOnly, the SDK has no in-memory refresh
        // token (the server holds it in the cookie). Still issue the request -- the
        // browser will attach the cookie. For other modes, missing refresh = no-op.
        if (string.IsNullOrEmpty(refreshToken)
            && _store.RefreshMode != RefreshTokenStorage.HttpOnlyCookieOnly)
        {
            return false;
        }

        var refreshUrl = $"{_options.EffectiveAuthority}{_options.RefreshPath}";
        try
        {
            var response = await _httpClient.PostAsync(refreshUrl, content: null);
            if (!response.IsSuccessStatusCode)
            {
                await _store.ClearAllAsync();
                _authState.NotifyStateChanged();
                return false;
            }

            var tokenResponse = await ReadTokenResponseAsync(response);
            if (tokenResponse is null || string.IsNullOrEmpty(tokenResponse.AccessToken))
            {
                await _store.ClearAllAsync();
                _authState.NotifyStateChanged();
                return false;
            }

            await ApplyTokenResponseAsync(tokenResponse);
            return true;
        }
        catch
        {
            // Deliberately does NOT clear. The network being down is not a
            // logout: the access token in hand is valid until it expires, and
            // signing the user out on a blip would be worse than the blip.
            // Refresh_TransportFailure_ReturnsFalseWithoutClearing pins that.
            //
            // What it must not do is give up. ScheduleRefresh only ever ran
            // from the success path, so a single thrown refresh left a one-shot
            // timer that never re-armed: automatic refresh was off for the rest
            // of the session, silently, while the UI still showed a session.
            // Re-arm and try again -- but only for an app that asked for
            // automatic refresh at all. The success path has always been gated
            // on AutoRefresh; this one was not, so opting out stopped meaning
            // anything the moment a refresh threw: every failed retry re-entered
            // this catch and re-armed, and an app that had switched the feature
            // off was making a request roughly every thirty seconds.
            if (_options.AutoRefresh)
                ScheduleRetryAfterFailure();
            return false;
        }
    }

    /// <summary>
    /// Try to restore a session from a stored refresh token (call on app startup).
    /// Under <see cref="RefreshTokenStorage.HttpOnlyCookieOnly"/>, this always
    /// attempts a refresh -- the SDK can't introspect the cookie, so we ask the
    /// server. Under other modes, we skip the round-trip when no token is held.
    /// </summary>
    /// <returns>True if a session was restored.</returns>
    public async Task<bool> TryRestoreSessionAsync()
    {
        if (_store.RefreshMode != RefreshTokenStorage.HttpOnlyCookieOnly)
        {
            var refreshToken = await _store.GetRefreshTokenAsync();
            if (string.IsNullOrEmpty(refreshToken))
                return false;
        }

        return await RefreshAsync();
    }

    /// <summary>
    /// Log out -- clears all tokens and optionally calls the Vault logout endpoint.
    /// </summary>
    /// <returns>A task that completes once local state is cleared and navigation away has been requested.</returns>
    /// <remarks>
    /// Local tokens are cleared and the refresh timer stopped before the server is told anything,
    /// so a server that is unreachable still leaves the app signed out. The server call is
    /// best-effort and its failure is swallowed, which means the session may survive server-side
    /// even though this returned successfully.
    /// <para>The access token lives in memory, so after a reload or an expiry there is nothing to
    /// authenticate that call with. A refresh is attempted first, because skipping the call would
    /// leave the refresh token live on the server while the app shows the user as signed out.</para>
    /// </remarks>
    public async Task LogoutAsync()
    {
        if (!_store.IsAccessTokenValid)
        {
            await RefreshAsync();
        }

        var accessToken = _store.AccessToken;
        await _store.ClearAllAsync();
        _authState.NotifyStateChanged();
        StopRefreshTimer();

        // Best-effort server logout
        if (!string.IsNullOrEmpty(accessToken))
        {
            try
            {
                var logoutUrl = $"{_options.EffectiveAuthority}{_options.LogoutPath}";
                var request = new HttpRequestMessage(HttpMethod.Post, logoutUrl);
                request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
                await _httpClient.SendAsync(request);
            }
            catch
            { /* best-effort */
            }
        }

        _navigation.NavigateTo(_options.PostLogoutRedirectUri, forceLoad: true);
    }

    /// <summary>
    /// Reads the token payload, treating a body that is not the JSON object this SDK expects as a
    /// failed call rather than an exception.
    /// </summary>
    /// <remarks>
    /// A Vault server started with <c>VAULT_SERVE_FRONTEND</c> serves the SPA from a catch-all, so
    /// a POST to a path it does not route is answered 200 with <c>index.html</c>. The status check
    /// passes and the JSON reader throws, which is how the 1.0.2 endpoint defaults produced a login
    /// that failed with no diagnostic at all: the exception escaped the callback uncaught and was
    /// swallowed whole by the refresh path's catch. Returning null keeps a misrouted response on
    /// the same footing as a refusal.
    /// </remarks>
    private static async Task<TokenResponse?> ReadTokenResponseAsync(HttpResponseMessage response)
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<TokenResponse>();
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
        catch (InvalidOperationException)
        {
            // What ReadFromJsonAsync raises, ahead of the parser and so not as a JsonException,
            // when Content-Type names a charset no encoding is registered for. Without this arm a
            // single mislabelled response is an exception thrown past the callback component
            // rather than a refused login.
            return null;
        }
    }

    private async Task ApplyTokenResponseAsync(TokenResponse response)
    {
        _store.SetAccessToken(response.AccessToken, response.ExpiresIn);

        if (!string.IsNullOrEmpty(response.RefreshToken))
            await _store.SetRefreshTokenAsync(response.RefreshToken);

        _authState.NotifyStateChanged();

        if (_options.AutoRefresh)
            ScheduleRefresh(response.ExpiresIn);
    }

    private void ScheduleRefresh(int expiresInSeconds)
    {
        StopRefreshTimer();
        var refreshInMs = Math.Max(1000, (expiresInSeconds - _options.RefreshBeforeExpirySecs) * 1000);
        _refreshTimer = new Timer(
            async _ =>
        {
            await RefreshAsync();
        }, null, refreshInMs, Timeout.Infinite);
    }

    /// <summary>
    /// Re-arms the refresh timer after a failed attempt, so a transient network
    /// failure costs one retry interval rather than the rest of the session.
    /// </summary>
    /// <remarks>
    /// A flat thirty seconds, whatever the configured lead time: ScheduleRefresh
    /// arms at <c>expiresIn - lead</c>, so passing <c>lead + 30</c> always
    /// resolves to 30s. It is not bounded by the lead time and does not
    /// guarantee the retry lands while the access token is still valid -- for a
    /// lead of thirty seconds or less it will not. What it does guarantee is
    /// that a server that is down is retried on a fixed interval rather than in
    /// a busy loop.
    /// </remarks>
    private void ScheduleRetryAfterFailure()
        => ScheduleRefresh(_options.RefreshBeforeExpirySecs + RetryAfterFailureSecs);

    /// <summary>
    /// How long to wait before retrying a refresh that failed.
    /// </summary>
    /// <remarks>
    /// Expressed as an offset above the configured lead time because
    /// <see cref="ScheduleRefresh"/> schedules at <c>expiresIn - lead</c>, so passing
    /// <c>lead + n</c> arms the timer n seconds out and reuses the one timer path
    /// rather than growing a second one beside it.
    ///
    /// Thirty seconds rather than the one-second floor: the failure this retries
    /// is a transport error, the access token in hand is still valid, and a
    /// client that retries every second against a server that is down is a
    /// worse citizen than one that waits.
    /// </remarks>
    private const int RetryAfterFailureSecs = 30;

    private void StopRefreshTimer()
    {
        _refreshTimer?.Dispose();
        _refreshTimer = null;
    }

    /// <summary>
    /// Stops the background refresh timer.
    /// </summary>
    /// <returns>A completed task once the timer is stopped.</returns>
    /// <remarks>
    /// This does not sign the user out. Tokens persisted in browser storage survive disposal, so a
    /// later <see cref="TryRestoreSessionAsync"/> can pick the session back up. Call
    /// <see cref="LogoutAsync"/> when the intent is to end the session. The service is registered
    /// as a singleton by <c>AddVaultAuth</c>, so in a normal app the container owns this call.
    /// </remarks>
    public ValueTask DisposeAsync()
    {
        StopRefreshTimer();
        return ValueTask.CompletedTask;
    }
}
