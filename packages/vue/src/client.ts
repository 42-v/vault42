import type {
  VaultClientOptions,
  VaultError,
  RegisterResult,
  LoginResult,
  RefreshResult,
  UserProfile,
  Session,
  Device,
  TOTPSetupResult,
  JWKS,
  OIDCConfig,
  WebAuthnCreationOptions,
  WebAuthnAssertionOptions,
  WebAuthnCredential,
  ConfirmResult,
  OAuthProvider,
  MFAStatus,
  IdentityData,
  BlobUploadResult,
  BlobListResult,
  Capabilities,
  ProfileUpdate,
  SocialAccount,
  DataExport,
} from './types'
import { createDPoPSigner, isSenderConstrained } from './dpop'

/**
 * The error every failed client call rejects with.
 *
 * Branch on {@link VaultAPIError.code}, never on the message, which is not part
 * of the contract.
 */
class VaultAPIError extends Error implements VaultError {
  /**
   * Machine-readable failure code, taken from the server's `error` field. Falls
   * back to `unknown_error` when the body is absent or not JSON. Errors raised
   * before the request leaves use their own codes, such as
   * `invalid_resource_id`, `invalid_blob_label` and `invalid_request_url`.
   */
  code: string

  /**
   * HTTP status, or `0` for an error raised locally before any request was
   * made. A `0` therefore means the call never reached the network.
   */
  status: number

  /**
   * @param code - Machine-readable failure code.
   * @param status - HTTP status, or `0` when raised before the request was sent.
   * @param message - Human-readable detail. Defaults to `code`. For diagnostics
   * only; do not render it to users, since server-supplied text is not UI copy.
   */
  constructor(code: string, status: number, message?: string) {
    super(message || code)
    this.code = code
    this.status = status
    this.name = 'VaultAPIError'
  }
}

/** Status used for errors raised before a request reaches the network. */
const NO_HTTP_STATUS = 0

/** Printable ASCII only: fetch rejects header values outside latin-1 and any CR/LF. */
const PRINTABLE_ASCII = /^[\x20-\x7E]*$/

/** Character code of "/", used to trim a base URL without a backtracking regex. */
const SLASH = 0x2f

/**
 * 401s that are the server's verdict on a password or code in the request, and say
 * nothing about the bearer. A refresh cannot help, a replay would count the attempt twice
 * against the lockout, and the token that came with it is fine.
 */
const VERDICTS_ON_A_SECRET = new Set([
  'invalid_password',
  'password_required',
  'invalid_current_password',
  'invalid_code',
  'invalid_backup_code',
  'webauthn_verification_failed',
  'user_verification_required',
  'cloned_authenticator_detected',
])

/**
 * Transport for the Vault HTTP API: one method per endpoint, plus the access
 * token and the automatic refresh that every call goes through.
 *
 * This is a plain, non-reactive object. Assigning {@link VaultClient.accessToken}
 * changes what the next request sends but re-renders nothing; the reactive
 * session state lives in the composables. Application code normally reaches the
 * client through `useVaultClient()` rather than constructing one.
 *
 * Every request carries `credentials: 'include'`, because the refresh token is
 * an HttpOnly cookie the browser holds and this code cannot read.
 *
 * A 401 on an authenticated request triggers one refresh and one replay of the
 * original request, unless it is a verdict on a password or code the request carried,
 * which is rethrown with the session left alone. Concurrent calls share a single in-flight refresh rather
 * than each starting their own. Either way the token is dropped, so a dead
 * session cannot spin -- but the two failures do not reject alike, and a caller
 * following "Branch on code" above needs both:
 *
 * - the REFRESH fails: rejects with `session_expired`.
 * - the refresh succeeds and the REPLAY is refused: rethrows the server's own
 *   error unchanged, so the code is whatever it put in the `error` field
 *   (`token_expired` in the case the tests pin).
 */
export class VaultClient {
  private baseURL: string
  private options: VaultClientOptions
  private _accessToken: string | null = null
  private _refreshing: Promise<RefreshResult> | null = null
  private _refreshingFor = 0
  private _cookieTurn: Promise<unknown> = Promise.resolve()
  private _credentialEpoch = 0
  private dpop: ReturnType<typeof createDPoPSigner> | null

  /**
   * @param baseURL - Origin of the Vault server. Trailing slashes are stripped.
   * @param options - Optional per-request hook, and whether to send DPoP proofs.
   */
  constructor(baseURL: string, options?: VaultClientOptions) {
    // Trailing slashes are stripped by scanning rather than with /\/+$/, which
    // is unanchored at the start and therefore retries from every position: on
    // a base URL of many slashes that backtracking is quadratic. This is linear
    // and the input is caller-supplied, so it should not be a regex at all.
    let end = baseURL.length
    while (end > 0 && baseURL.charCodeAt(end - 1) === SLASH) end--
    this.baseURL = baseURL.slice(0, end)
    this.options = options || {}
    this.dpop = this.options.dpop ? createDPoPSigner() : null
  }

  /**
   * The bearer sent on every request, or null when anonymous.
   *
   * Held in memory only, so it does not survive a page reload; call
   * {@link VaultClient.refresh} on startup to restore a session from the
   * refresh cookie. Assigning null makes subsequent requests anonymous but does
   * not end the server-side session, which is what {@link VaultClient.logout}
   * is for.
   */
  get accessToken(): string | null {
    return this._accessToken
  }

  set accessToken(token: string | null) {
    this._credentialEpoch++
    this._accessToken = token
  }

  /**
   * Counts the times a credential was put in place or taken away by anything other than
   * a refresh: a sign-in, a sign-out, a second-factor challenge. Whoever acts on an answer
   * that took a while compares it with the value from before the call. If it moved, the
   * answer is about a session that is no longer the current one.
   */
  get credentialEpoch(): number {
    return this._credentialEpoch
  }

  // ---- Auth ----

  async register(email: string, password: string, displayName?: string): Promise<RegisterResult> {
    return this.request<RegisterResult>('POST', '/auth/register', {
      email,
      password,
      display_name: displayName,
    })
  }

  async login(email: string, password: string, rememberMe?: boolean): Promise<LoginResult> {
    const result = await this.startSession('/auth/login', {
      email,
      password,
      remember_me: rememberMe,
    })
    if (!result || typeof result !== 'object') {
      throw new VaultAPIError('invalid_response', 200, 'Login response carried no body')
    }
    if (result.access_token) {
      this.accessToken = result.access_token
    }
    return result
  }

  /**
   * Sends a request whose answer sets the refresh cookie of a new session. Never replayed
   * after a 401: that is the verdict on the password or code it carried, and the refresh
   * before a replay would wait for the turn this request holds.
   */
  private startSession(path: string, body: object): Promise<LoginResult> {
    return this.inCookieTurn(() => this.request<LoginResult>('POST', path, body, false))
  }

  /**
   * Runs the calls that change the refresh cookie one after another. The browser keeps the
   * cookie of whichever answer arrives last, and a refused refresh removes it, so a refresh
   * overlapping a sign-in could leave the new session without its cookie.
   */
  private inCookieTurn<T>(call: () => Promise<T>): Promise<T> {
    const turn = this._cookieTurn.then(call)
    this._cookieTurn = turn.catch(() => { /* reported to whoever made the call */ })
    return turn
  }

  /**
   * Trades the refresh cookie for a new access token and arms it. If the credential was
   * replaced or dropped while the server was answering, the result is not adopted and the
   * call rejects with `superseded`.
   */
  async refresh(): Promise<RefreshResult> {
    const epoch = this._credentialEpoch
    // Deduplicate concurrent refresh calls. One started for an earlier credential is not
    // this caller's answer.
    if (this._refreshing && this._refreshingFor === epoch) return this._refreshing

    // ...and deduplicate them across tabs, which is the half that matters.
    //
    // _refreshing is per instance and createVaultPlugin builds one instance per
    // page, so two open tabs hold two independent guards and refresh at the
    // same moment with the same refresh cookie. The server is right to treat
    // that as replay -- RFC 9700 4.14, and vault42 implements it without a
    // grace window -- so the whole family is revoked and the operator's
    // token-theft alarm fires. On a legitimate user with two tabs open.
    //
    // It is not a race that needs bad luck either: the OAuth callback sets the
    // cookie and the app then calls init() -> refresh(), so a social login with
    // one other tab already open hits it every time.
    //
    // Serializing is enough on its own. The refresh cookie is shared by the
    // browser and rotates on each use, so a tab that waits its turn then
    // refreshes with the rotated value and succeeds -- what the server refuses
    // is two uses of the SAME value, not two refreshes.
    //
    // navigator.locks is origin-scoped and released automatically if the tab
    // holding it dies, which is the property a hand-rolled localStorage mutex
    // never gets right. Where it is missing -- older browsers, SSR, a test
    // environment -- the per-instance guard above is what there was before, so
    // the fallback is the previous behaviour rather than a broken one.
    // Structurally typed rather than via the DOM LockManager type, so this
    // compiles whatever lib the consuming project targets.
    type RefreshLocks = { request: <T>(name: string, fn: () => Promise<T>) => Promise<T> }
    const locks = (globalThis as { navigator?: { locks?: RefreshLocks } }).navigator?.locks
    const start = () => locks && typeof locks.request === 'function'
      ? locks.request(VaultClient.refreshLockName, () => this.refreshOnce(epoch))
      : this.refreshOnce(epoch)

    const current = this.inCookieTurn(start).finally(() => {
      if (this._refreshing === current) this._refreshing = null
    })
    this._refreshing = current
    this._refreshingFor = epoch
    return current
  }

  /** The origin-scoped lock name serializing refresh across tabs. */
  private static readonly refreshLockName = 'vault42-refresh'

  /**
   * refreshOnce is one refresh round-trip with no deduplication of its own.
   * Both arms of refresh() call it; only the wrapper differs.
   */
  private async refreshOnce(epoch: number): Promise<RefreshResult> {
    this.assertCurrent(epoch)
    return this.request<RefreshResult>('POST', '/auth/refresh', undefined, false)
      .then((result) => {
        this.assertCurrent(epoch)
        // A 200 without a usable token is not a successful refresh. Assigning it
        // would put undefined behind a `string | null` getter and break every
        // downstream `=== null` check, so fail closed instead.
        if (!result || typeof result.access_token !== 'string' || result.access_token === '') {
          this._accessToken = null
          throw new VaultAPIError('invalid_refresh_response', 200, 'Refresh response carried no access token')
        }
        this._accessToken = result.access_token
        return result
      })
  }

  private assertCurrent(epoch: number): void {
    if (this._credentialEpoch !== epoch) {
      throw new VaultAPIError('superseded', NO_HTTP_STATUS, 'The session changed during the refresh')
    }
  }

  async logout(): Promise<void> {
    // De-authenticate locally whatever the server answered: the caller is told
    // the session is over, so the bearer must not survive in memory.
    try {
      await this.request<void>('POST', '/auth/logout')
    } finally {
      this.accessToken = null
    }
  }

  async verifyEmail(token: string): Promise<void> {
    await this.request<void>('GET', `/auth/verify-email?token=${encodeURIComponent(token)}`)
  }

  // ---- Profile ----

  async getProfile(): Promise<UserProfile> {
    return this.request<UserProfile>('GET', '/user/profile')
  }

  // ---- Sessions ----

  async getSessions(): Promise<Session[]> {
    const result = await this.request<{ sessions: Session[] }>('GET', '/user/sessions')
    return result.sessions || []
  }

  async revokeSession(id: string): Promise<void> {
    await this.request<void>('DELETE', `/user/sessions/${this.safePath(id)}`)
  }

  async revokeAllSessions(): Promise<void> {
    await this.request<void>('DELETE', '/user/sessions')
  }

  // ---- Devices ----

  async getDevices(): Promise<Device[]> {
    const result = await this.request<{ devices: Device[] }>('GET', '/user/devices')
    return result.devices || []
  }

  async renameDevice(id: string, friendlyName: string): Promise<void> {
    await this.request<void>('PATCH', `/user/devices/${this.safePath(id)}`, { friendly_name: friendlyName })
  }

  async removeDevice(id: string): Promise<void> {
    await this.request<void>('DELETE', `/user/devices/${this.safePath(id)}`)
  }

  // ---- Password ----

  async changePassword(current: string, newPassword: string): Promise<void> {
    await this.request<void>('POST', '/user/password', {
      current_password: current,
      new_password: newPassword,
    })
  }

  async requestPasswordReset(email: string): Promise<void> {
    await this.request<void>('POST', '/auth/password/reset', { email })
  }

  async confirmPasswordReset(token: string, password: string): Promise<void> {
    await this.request<void>('POST', '/auth/password/reset/confirm', { token, password })
  }

  // ---- 2FA ----

  async setupTOTP(): Promise<TOTPSetupResult> {
    return this.request<TOTPSetupResult>('POST', '/auth/2fa/totp/setup')
  }

  async verifyTOTP(code: string): Promise<LoginResult> {
    return this.startSession('/auth/2fa/totp/verify', { code })
  }

  async generateBackupCodes(): Promise<string[]> {
    const result = await this.request<{ codes: string[] }>('POST', '/auth/2fa/backup-codes')
    return result.codes
  }

  async verifyBackupCode(code: string): Promise<LoginResult> {
    return this.startSession('/auth/2fa/backup-code/verify', { code })
  }

  async verifyEmailOTP(code: string): Promise<LoginResult> {
    return this.startSession('/auth/2fa/email-otp/verify', { code })
  }

  async resendEmailOTP(): Promise<{ status: string }> {
    return this.request<{ status: string }>('POST', '/auth/2fa/email-otp/resend', undefined, false)
  }

  // ---- Account ----

  /** Changes only the fields it is given, and answers with the whole updated profile. */
  async updateProfile(changes: ProfileUpdate): Promise<UserProfile> {
    return this.request<UserProfile>('PUT', '/user/profile', changes)
  }

  /** Everything held about the signed-in user, for them to keep or take elsewhere. */
  async exportData(): Promise<DataExport> {
    return this.request<DataExport>('GET', '/user/data-export')
  }

  async listSocialAccounts(): Promise<SocialAccount[]> {
    const result = await this.request<{ accounts: SocialAccount[] }>('GET', '/user/social')
    return result?.accounts ?? []
  }

  /**
   * The server keeps no last-credential guard here. Unlinking the only way an account
   * can sign in leaves it unreachable, so warn before calling this.
   */
  async unlinkSocialAccount(id: string): Promise<void> {
    await this.request<void>('DELETE', `/user/social/${this.safePath(id)}`)
  }

  /** Erases the account. Permanent, and the session it ran on ends with it. */
  async deleteAccount(password: string): Promise<void> {
    await this.request<void>('DELETE', '/user/account', { password })
  }

  // ---- Confirm (re-auth) ----

  async confirmPassword(password: string): Promise<ConfirmResult> {
    return this.request<ConfirmResult>('POST', '/auth/confirm', { password })
  }

  // ---- MFA Status ----

  async getMFAStatus(): Promise<MFAStatus> {
    return this.request<MFAStatus>('GET', '/auth/2fa/status')
  }

  // ---- TOTP disable ----

  async disableTOTP(): Promise<void> {
    await this.request<void>('DELETE', '/auth/2fa/totp')
  }

  // ---- WebAuthn ----

  async webauthnRegisterBegin(): Promise<WebAuthnCreationOptions> {
    return this.request<WebAuthnCreationOptions>('POST', '/auth/2fa/webauthn/register/begin')
  }

  async webauthnRegisterFinish(body: object): Promise<void> {
    await this.request<void>('POST', '/auth/2fa/webauthn/register/finish', body)
  }

  async webauthnVerifyBegin(): Promise<WebAuthnAssertionOptions> {
    return this.request<WebAuthnAssertionOptions>('POST', '/auth/2fa/webauthn/verify/begin', undefined, false)
  }

  async webauthnVerifyFinish(body: object): Promise<LoginResult> {
    return this.startSession('/auth/2fa/webauthn/verify/finish', body)
  }

  async webauthnListCredentials(): Promise<WebAuthnCredential[]> {
    const result = await this.request<{ credentials: WebAuthnCredential[] }>('GET', '/auth/2fa/webauthn/credentials')
    return result.credentials || []
  }

  async webauthnDeleteCredential(id: string): Promise<void> {
    await this.request<void>('DELETE', `/auth/2fa/webauthn/credentials/${this.safePath(id)}`)
  }

  // ---- OAuth ----

  /**
   * The URL that starts a social sign-in. `binding` ties the flow to the tab that
   * starts it; {@link useOAuth} supplies it. The method is always S256.
   */
  getOAuthAuthorizeURL(provider: OAuthProvider, binding?: { app_state: string; code_challenge: string }): string {
    const url = `${this.baseURL}/auth/oauth2/authorize?provider=${encodeURIComponent(provider)}`
    if (!binding) return url
    return `${url}&app_state=${encodeURIComponent(binding.app_state)}` +
      `&code_challenge=${encodeURIComponent(binding.code_challenge)}&code_challenge_method=S256`
  }

  /** Trades a one-time code for tokens. Send the verifier exactly when the flow had a challenge. */
  async exchangeOAuthCode(code: string, codeVerifier?: string): Promise<LoginResult> {
    const body = codeVerifier ? { code, code_verifier: codeVerifier } : { code }
    return this.startSession('/auth/oauth2/exchange', body)
  }

  // ---- Identity ----

  async getIdentity(): Promise<IdentityData> {
    return this.request<IdentityData>('GET', '/user/identity')
  }

  async putIdentity(data: Partial<IdentityData>): Promise<{ status: string }> {
    return this.request<{ status: string }>('PUT', '/user/identity', data)
  }

  async deleteIdentity(): Promise<{ status: string }> {
    return this.request<{ status: string }>('DELETE', '/user/identity')
  }

  // ---- Blobs ----

  async listBlobs(): Promise<BlobListResult> {
    return this.request<BlobListResult>('GET', '/user/blobs')
  }

  /**
   * Uploads binary data. `label` travels in the X-Blob-Label header, so it is
   * limited to printable ASCII (0x20-0x7E) and 255 characters. A label with a
   * newline, a control character or any non-ASCII character is rejected here
   * with a VaultAPIError; callers holding such names must transliterate or
   * encode them before upload.
   */
  async uploadBlob(data: Blob | ArrayBuffer | Uint8Array, label?: string): Promise<BlobUploadResult> {
    const headers: Record<string, string> = {}
    if (label) {
      headers['X-Blob-Label'] = this.safeLabel(label)
    }
    const response = await this.binaryRequest('POST', '/user/blobs', headers, this.toBlob(data))
    return this.parseBody<BlobUploadResult>(response)
  }

  async downloadBlob(id: string): Promise<{ data: ArrayBuffer; label?: string; checksum?: string }> {
    const response = await this.binaryRequest('GET', `/user/blobs/${this.safePath(id)}`)
    return this.readBinary(response)
  }

  async deleteBlob(id: string): Promise<{ status: string }> {
    return this.request<{ status: string }>('DELETE', `/user/blobs/${this.safePath(id)}`)
  }

  async uploadNamedBlob(name: string, data: Blob | ArrayBuffer | Uint8Array): Promise<BlobUploadResult> {
    const path = `/user/blobs/named/${this.safePath(name)}`
    const response = await this.binaryRequest('PUT', path, {}, this.toBlob(data))
    return this.parseBody<BlobUploadResult>(response)
  }

  async downloadNamedBlob(name: string): Promise<{ data: ArrayBuffer; label?: string; checksum?: string }> {
    const response = await this.binaryRequest('GET', `/user/blobs/named/${this.safePath(name)}`)
    return this.readBinary(response)
  }

  async deleteNamedBlob(name: string): Promise<{ status: string }> {
    return this.request<{ status: string }>('DELETE', `/user/blobs/named/${this.safePath(name)}`)
  }

  // ---- Capabilities ----

  async getCapabilities(): Promise<Capabilities> {
    return this.request<Capabilities>('GET', '/auth/capabilities', undefined, false)
  }

  // ---- Well-known ----

  async getJWKS(): Promise<JWKS> {
    return this.request<JWKS>('GET', '/.well-known/jwks.json')
  }

  async getOIDCConfig(): Promise<OIDCConfig> {
    return this.request<OIDCConfig>('GET', '/.well-known/openid-configuration')
  }

  // ---- Internal ----

  private safePath(id: string): string {
    if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
      throw new VaultAPIError('invalid_resource_id', NO_HTTP_STATUS, 'Invalid resource ID')
    }
    return id
  }

  private safeLabel(label: string): string {
    if (label.length > 255) {
      throw new VaultAPIError('invalid_blob_label', NO_HTTP_STATUS, 'Blob label too long')
    }
    if (!PRINTABLE_ASCII.test(label)) {
      throw new VaultAPIError(
        'invalid_blob_label',
        NO_HTTP_STATUS,
        'Blob label must contain only printable ASCII characters',
      )
    }
    return label
  }

  private toBlob(data: Blob | ArrayBuffer | Uint8Array): Blob {
    if (data instanceof Blob) return data
    return new Blob([data instanceof ArrayBuffer ? data : new Uint8Array(data)])
  }

  private resolve(path: string): string {
    if (path.startsWith('http://') || path.startsWith('https://')) {
      const pathOrigin = new URL(path).origin
      const baseOrigin = new URL(this.baseURL).origin
      if (pathOrigin !== baseOrigin) {
        throw new VaultAPIError(
          'invalid_request_url',
          NO_HTTP_STATUS,
          'Request URL origin does not match base URL origin',
        )
      }
      return path
    }
    return `${this.baseURL}${path}`
  }

  /**
   * Single network path for every request, JSON or binary: onRequest hook,
   * auto-refresh on 401, and error mapping to VaultAPIError. Returns the raw
   * Response so the caller can read it as JSON or as bytes.
   *
   * `makeInit` is re-invoked per attempt so the retry carries the refreshed
   * bearer, and a proof of its own, rather than the ones the server just rejected.
   */
  private async dispatch(url: string, makeInit: () => Promise<RequestInit>, retry: boolean): Promise<Response> {
    let init = await makeInit()
    if (this.options.onRequest) {
      init = this.options.onRequest(init)
    }

    const response = await fetch(url, init)

    // Auto-refresh on 401 (only for authenticated endpoints, not login/register)
    if (response.status === 401 && retry && this._accessToken && !(await this.judgesASecret(response))) {
      const epoch = this._credentialEpoch
      try {
        await this.refresh()
      } catch {
        if (this._credentialEpoch === epoch) this._accessToken = null
        throw new VaultAPIError('session_expired', 401)
      }
      try {
        return await this.dispatch(url, makeInit, false)
      } catch (err) {
        // The refresh succeeded and the server still rejected the bearer, so
        // the token is dead: drop it instead of retrying with it forever.
        if (err instanceof VaultAPIError && err.status === 401 && this._credentialEpoch === epoch) {
          this._accessToken = null
        }
        throw err
      }
    }

    if (!response.ok) {
      throw await this.toError(response)
    }

    return response
  }

  /** Reads a copy, because {@link VaultClient.toError} still needs the body. */
  private async judgesASecret(response: Response): Promise<boolean> {
    try {
      const body = await response.clone().json()
      return VERDICTS_ON_A_SECRET.has(body?.error)
    } catch {
      return false
    }
  }

  private async toError(response: Response): Promise<VaultAPIError> {
    let code = 'unknown_error'
    try {
      const body = await response.json()
      if (body && typeof body === 'object') {
        code = body.error || body.code || code
      }
    } catch {
      // response body not JSON
    }
    return new VaultAPIError(code, response.status)
  }

  /** Reads a success body as JSON. An empty body (204, or 200 with no content) resolves undefined. */
  private async parseBody<T>(response: Response): Promise<T> {
    let text: string
    try {
      text = await response.text()
    } catch {
      throw new VaultAPIError('invalid_response', response.status, 'Response body could not be read')
    }
    if (!text) return undefined as T
    try {
      return JSON.parse(text) as T
    } catch {
      throw new VaultAPIError('invalid_response', response.status, 'Response body is not valid JSON')
    }
  }

  private async readBinary(response: Response): Promise<{ data: ArrayBuffer; label?: string; checksum?: string }> {
    let data: ArrayBuffer
    try {
      data = await response.arrayBuffer()
    } catch {
      throw new VaultAPIError('invalid_response', response.status, 'Response body could not be read')
    }
    return {
      data,
      label: response.headers.get('X-Blob-Label') || undefined,
      checksum: response.headers.get('X-Blob-Checksum') || undefined,
    }
  }

  /**
   * The credential headers for one attempt. With DPoP on, every request carries a proof:
   * it is what binds a token at login and what the server demands on a bound refresh.
   * Without the key to make one the request does not go out at all, because whoever
   * switched DPoP on did not ask for tokens to travel unprotected when it fails.
   */
  private async credentialHeaders(method: string, url: string): Promise<Record<string, string>> {
    const token = this._accessToken
    const headers: Record<string, string> = {}
    if (token) {
      headers.Authorization = `${this.dpop && isSenderConstrained(token) ? 'DPoP' : 'Bearer'} ${token}`
    }
    if (this.dpop) {
      try {
        headers.DPoP = await this.dpop.proof(method, url, token)
      } catch {
        throw new VaultAPIError('dpop_unavailable', NO_HTTP_STATUS, 'Could not sign a DPoP proof')
      }
    }
    return headers
  }

  private async binaryRequest(
    method: string,
    path: string,
    extraHeaders: Record<string, string> = {},
    body?: Blob,
  ): Promise<Response> {
    const url = `${this.baseURL}${path}`
    return this.dispatch(url, async () => ({
      method,
      credentials: 'include',
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        ...(await this.credentialHeaders(method, url)),
        ...extraHeaders,
      },
      ...(body ? { body } : {}),
    }), true)
  }

  private async request<T>(method: string, path: string, body?: unknown, retry = true): Promise<T> {
    const url = this.resolve(path)
    const serialized = body ? JSON.stringify(body) : undefined

    const response = await this.dispatch(url, async () => ({
      method,
      credentials: 'include',
      headers: {
        'Accept': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        ...(await this.credentialHeaders(method, url)),
      },
      ...(serialized !== undefined ? { body: serialized } : {}),
    }), retry)

    return this.parseBody<T>(response)
  }
}

export { VaultAPIError }
