import { useVaultClient } from '../plugin'
import { VaultAPIError, type VaultClient } from '../client'
import { beginOAuthFlow, takeOAuthFlow } from '../oauthFlow'
import type { LoginResult, OAuthProvider } from '../types'

// The verifier of the flow parseCallback accepted, for exchangeCode to spend. Per
// client, so it holds whether or not both are called from the same component.
const acceptedVerifier = new WeakMap<VaultClient, string>()

/**
 * OAuth composable for social login flows.
 *
 * Each flow is bound to the tab that starts it. `authorize` keeps a random state and a
 * PKCE verifier in `sessionStorage` and sends the state and the verifier's S256
 * challenge; `parseCallback` refuses a code or a challenge that does not carry that
 * state, and `exchangeCode` sends the verifier. The server runs its own state and PKCE
 * against the provider. This needs a Vault42 server on 1.4.0 or later: an older one
 * never returns the state, so every callback is refused.
 *
 * This composable holds no reactive state at all. It returns three plain
 * functions, so there is nothing to watch and nothing to clean up; the session
 * refs that a completed OAuth login should update live on {@link useAuth}.
 *
 * Calls `GET /auth/oauth2/authorize` (by navigation) and
 * `POST /auth/oauth2/exchange`.
 *
 * @returns
 * - `authorize(provider)`: async; sends the browser to the provider. This is a full
 *   page navigation, so it does not return in any meaningful sense and no code
 *   after it runs; persist anything you need across the round trip first.
 * - `parseCallback(hash)`: checks and parses the URL fragment the callback lands on.
 *   It works once per flow: the stored state is spent whatever the outcome.
 * - `exchangeCode(code)`: trades the one-time code for tokens.
 *
 * A callback can come back requiring a second factor. When `parseCallback`
 * yields `requires_2fa` with a `challenge_token`, there is no session yet and
 * the flow must continue through {@link useAuth}'s `verify2FA*` functions.
 */
export function useOAuth() {
  const client = useVaultClient()

  /**
   * Redirect the browser to the OAuth provider's authorization page.
   *
   * @param provider - The social provider to authenticate against.
   * @throws when the browser refuses `sessionStorage` or has no `crypto.subtle`
   * (it needs a secure context). Nothing has been sent then.
   */
  async function authorize(provider: OAuthProvider): Promise<void> {
    window.location.href = client.getOAuthAuthorizeURL(provider, await beginOAuthFlow())
  }

  /**
   * Parse the URL fragment returned by the OAuth callback redirect.
   * Returns the parsed fields or null if the fragment is empty.
   *
   * The result travels in the fragment rather than the query string so it is
   * never sent to a server or written to server logs. Clear it from the address
   * bar once consumed.
   *
   * @param hash - The raw fragment including its leading `#`, i.e.
   * `window.location.hash`.
   * @returns The recognised fields, or null when the fragment is empty or
   * carries none of them. `error` is set when the provider or the server
   * rejected the flow, and is `invalid_state`, alone, when the fragment offers a
   * code or a challenge that this tab did not ask for; `requires_2fa` with `challenge_token` means the login is
   * half-complete and needs a second factor, and `mfa_methods` then names what can
   * complete it. It is absent when the server could not read the user's factors, and
   * nothing can complete the challenge in that case.
   */
  function parseCallback(hash: string): {
    code?: string
    requires_2fa?: boolean
    challenge_token?: string
    mfa_methods?: string[]
    error?: string
  } | null {
    if (!hash || hash.length < 2) return null
    const params = new URLSearchParams(hash.substring(1))
    const result: Record<string, string | boolean | string[]> = {}
    if (params.has('code')) result.code = params.get('code')!
    if (params.has('requires_2fa')) result.requires_2fa = params.get('requires_2fa') === 'true'
    if (params.has('challenge_token')) result.challenge_token = params.get('challenge_token')!
    if (params.has('mfa_methods')) result.mfa_methods = params.get('mfa_methods')!.split(',').filter(Boolean)
    if (params.has('error')) result.error = params.get('error')!
    // An error grants nothing, and the link confirmation page sends one with no state.
    if ('code' in result || 'challenge_token' in result || 'requires_2fa' in result) {
      const flow = takeOAuthFlow()
      acceptedVerifier.delete(client)
      if (!flow || params.get('state') !== flow.state) return { error: 'invalid_state' }
      acceptedVerifier.set(client, flow.verifier)
    }
    return Object.keys(result).length > 0 ? result : null
  }

  /**
   * Exchange a one-time OAuth code for access tokens.
   *
   * On success the returned access token is armed on the shared client, so
   * subsequent requests are authenticated. It does **not** update
   * {@link useAuth}'s session refs, so the app still renders as signed out
   * until `useAuth().init()` or a `refresh()` runs.
   *
   * @param code - The single-use code from `parseCallback`.
   * @returns The {@link LoginResult}. A result with `requires_2fa` set carries
   * no usable access token and the second factor is still outstanding.
   * @throws VaultAPIError if the code is expired, already redeemed or invalid, and
   * `invalid_state` with status 0 when no accepted callback preceded the call.
   */
  async function exchangeCode(code: string): Promise<LoginResult> {
    const verifier = acceptedVerifier.get(client)
    acceptedVerifier.delete(client)
    if (!verifier) throw new VaultAPIError('invalid_state', 0)
    const result = await client.exchangeOAuthCode(code, verifier)
    if (result.access_token) {
      client.accessToken = result.access_token
    }
    return result
  }

  return {
    authorize,
    parseCallback,
    exchangeCode,
  }
}
