import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { useOAuth } from '../composables/useOAuth'
import { createVaultPlugin, useVaultClient } from '../plugin'
import type { VaultClient } from '../client'
import type { OAuthProvider } from '../types'

const mockFetch = vi.fn()
vi.stubGlobal('fetch', mockFetch)

const BASE = 'https://vault42.example.com'

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function errorResponse(error: string, status: number) {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function mountComposable() {
  let composable!: ReturnType<typeof useOAuth>
  let client!: VaultClient

  const TestComponent = defineComponent({
    setup() {
      composable = useOAuth()
      client = useVaultClient()
      return () => h('div')
    },
  })

  const plugin = createVaultPlugin({ baseURL: BASE })
  const wrapper = mount(TestComponent, {
    global: { plugins: [plugin] },
  })

  return { wrapper, composable, client }
}

/** Replace window.location with a plain object so href assignment is observable. */
let realLocation: Location
function stubLocation(): { href: string } {
  const fake = { href: '' }
  Object.defineProperty(window, 'location', { value: fake, writable: true, configurable: true })
  return fake
}

/** Leaves this tab as authorize() would, without the navigation. */
function startedFlow(state = 'st-1', verifier = 'v'.repeat(43)) {
  sessionStorage.setItem('vault42.oauth.state', state)
  sessionStorage.setItem('vault42.oauth.verifier', verifier)
  return { state, verifier }
}

/** A composable whose callback has been accepted, so exchangeCode has a verifier. */
function mountAccepted() {
  const mounted = mountComposable()
  const flow = startedFlow()
  mounted.composable.parseCallback(`#code=c&state=${flow.state}`)
  return { ...mounted, ...flow }
}

async function s256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
}

describe('useOAuth', () => {
  beforeEach(() => {
    mockFetch.mockReset()
    sessionStorage.clear()
    realLocation = window.location
  })

  afterEach(() => {
    Object.defineProperty(window, 'location', { value: realLocation, writable: true, configurable: true })
    vi.restoreAllMocks()
  })

  describe('authorize', () => {
    it('binds the flow to this tab with a state and an S256 challenge', async () => {
      const location = stubLocation()
      const { composable } = mountComposable()

      await composable.authorize('github')

      const url = new URL(location.href)
      expect(url.origin + url.pathname).toBe(`${BASE}/auth/oauth2/authorize`)
      expect([...url.searchParams.keys()]).toEqual(['provider', 'app_state', 'code_challenge', 'code_challenge_method'])
      expect(url.searchParams.get('provider')).toBe('github')
      expect(url.searchParams.get('code_challenge_method')).toBe('S256')
      expect(url.searchParams.get('app_state')).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(url.searchParams.get('app_state')).toBe(sessionStorage.getItem('vault42.oauth.state'))

      // The verifier stays in the tab; only its digest is in the URL.
      const verifier = sessionStorage.getItem('vault42.oauth.verifier')!
      expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(location.href).not.toContain(verifier)
      expect(url.searchParams.get('code_challenge')).toBe(await s256(verifier))
    })

    it('uses a fresh state and verifier for every flow', async () => {
      const location = stubLocation()
      const { composable } = mountComposable()

      await composable.authorize('github')
      const first = [location.href, sessionStorage.getItem('vault42.oauth.verifier')]
      await composable.authorize('github')

      expect(location.href).not.toBe(first[0])
      expect(sessionStorage.getItem('vault42.oauth.verifier')).not.toBe(first[1])
    })

    it('rejects without navigating when the tab cannot keep the flow', async () => {
      const location = stubLocation()
      const { composable } = mountComposable()
      vi.stubGlobal('sessionStorage', { setItem: () => { throw new Error('denied') } })

      try {
        await expect(composable.authorize('github')).rejects.toThrow('denied')
      } finally {
        vi.unstubAllGlobals()
        vi.stubGlobal('fetch', mockFetch)
      }
      expect(location.href).toBe('')
    })

    it('hands the flow to the browser rather than fetching the authorize endpoint', async () => {
      // The authorize step must be a top-level navigation: an XHR/fetch would
      // never carry the user to the provider and would strip the redirect.
      const location = stubLocation()
      const { composable } = mountComposable()

      await composable.authorize('facebook')

      expect(location.href).toContain(`${BASE}/auth/oauth2/authorize?provider=facebook&`)
      expect(mockFetch).not.toHaveBeenCalled()
    })

    it('keeps a provider name inside the provider parameter', async () => {
      // OIDC providers are named by the operator, so this is no longer only three
      // known values, and a name must not be able to add parameters to the request.
      const location = stubLocation()
      const { composable } = mountComposable()

      await composable.authorize('github&redirect_uri=https://evil.example' as OAuthProvider)

      const params = new URL(location.href).searchParams
      expect(params.get('provider')).toBe('github&redirect_uri=https://evil.example')
      expect(params.has('redirect_uri')).toBe(false)
    })
  })

  describe('parseCallback', () => {
    it('returns null for an empty fragment', () => {
      const { composable } = mountComposable()
      expect(composable.parseCallback('')).toBeNull()
    })

    it('returns null for a bare hash', () => {
      const { composable } = mountComposable()
      expect(composable.parseCallback('#')).toBeNull()
    })

    it('returns null for an ordinary SPA route fragment', () => {
      const { composable } = mountComposable()
      expect(composable.parseCallback('#/dashboard/settings')).toBeNull()
    })

    it('lists the factors that can complete a federated challenge', () => {
      const { composable } = mountComposable()
      startedFlow()
      const parsed = composable.parseCallback('#state=st-1&requires_2fa=true&challenge_token=t&mfa_methods=totp,backup_code')
      expect(parsed?.mfa_methods).toEqual(['totp', 'backup_code'])
    })

    it('names no factor when the server named none', () => {
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&requires_2fa=true&challenge_token=t')?.mfa_methods).toBeUndefined()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&requires_2fa=true&mfa_methods=')?.mfa_methods).toEqual([])
    })

    it('parses the success fragment into a code', () => {
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&code=9f8e7d6c')).toEqual({ code: '9f8e7d6c' })
    })

    it('parses the 2FA continuation fragment', () => {
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&requires_2fa=true&challenge_token=ch-1')).toEqual({
        requires_2fa: true,
        challenge_token: 'ch-1',
      })
    })

    it('parses a provider denial fragment without a code', () => {
      const { composable } = mountComposable()
      const result = composable.parseCallback('#error=access_denied')

      expect(result).toEqual({ error: 'access_denied' })
      expect(result!.code).toBeUndefined()
    })

    it('returns only the four known fields, dropping attacker-supplied extras', () => {
      const { composable } = mountComposable()
      startedFlow()
      const result = composable.parseCallback(
        '#state=st-1&code=good&access_token=injected&refresh_token=injected&admin=true&scope=all',
      )

      expect(Object.keys(result!)).toEqual(['code'])
      expect(result).toEqual({ code: 'good' })
    })

    it('takes the first value when a key is duplicated', () => {
      // Fragment parameter pollution: an attacker appending a second code must
      // not be able to override the one the server minted.
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&code=server-minted&code=attacker')).toEqual({
        code: 'server-minted',
      })
    })

    it('percent-decodes values', () => {
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&challenge_token=a%2Bb%2Fc%3D')).toEqual({
        challenge_token: 'a+b/c=',
      })
    })

    it('treats requires_2fa as true only for the exact string "true"', () => {
      // DEFECT (reported): any other truthy encoding degrades to false, so a
      // fragment carrying a challenge_token but requires_2fa=1 is reported as a
      // completed sign-in with no code — the caller falls through to
      // exchangeCode(undefined) rather than into the 2FA step.
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&requires_2fa=1&challenge_token=ch-1')).toEqual({
        requires_2fa: false,
        challenge_token: 'ch-1',
      })
    })

    it('returns both code and error when the fragment carries the two together', () => {
      // DEFECT (reported): the parse does not fail closed on a contradictory
      // fragment. A caller that checks `code` first signs in on a fragment that
      // also says the provider denied the request.
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#state=st-1&error=access_denied&code=attacker-supplied')).toEqual({
        error: 'access_denied',
        code: 'attacker-supplied',
      })
    })

    it('discards the first character, so a fragment without the leading hash is lost', () => {
      // DEFECT (reported): the function unconditionally does hash.substring(1).
      // Passing location.hash.slice(1) — a very natural call site — silently eats
      // the leading "c" of "code" and the callback is read as "no result".
      const { composable } = mountComposable()
      expect(composable.parseCallback('code=9f8e7d6c')).toBeNull()
    })
  })

  describe('a callback this tab did not ask for', () => {
    // V42C-16, login CSRF: the attacker completes a sign-in as themselves and
    // plants the resulting fragment in the victim's tab.
    it.each([
      ['a code with another state', '#code=planted&state=attacker'],
      ['a code with no state', '#code=planted'],
      ['a challenge with another state', '#requires_2fa=true&challenge_token=planted&state=attacker'],
      ['a challenge token alone', '#challenge_token=planted'],
    ])('refuses %s and spends the flow', async (_name, hash) => {
      const { composable } = mountComposable()
      const { state } = startedFlow()

      expect(composable.parseCallback(hash)).toEqual({ error: 'invalid_state' })
      expect(sessionStorage.length).toBe(0)
      expect(composable.parseCallback(`#code=c&state=${state}`)).toEqual({ error: 'invalid_state' })
      await expect(composable.exchangeCode('planted')).rejects.toMatchObject({ code: 'invalid_state', status: 0 })
      expect(mockFetch).not.toHaveBeenCalled()
    })

    it('refuses a code when no flow was started, whatever state it names', () => {
      const { composable } = mountComposable()
      expect(composable.parseCallback('#code=planted&state=null')).toEqual({ error: 'invalid_state' })
      expect(composable.parseCallback('#code=planted&state=')).toEqual({ error: 'invalid_state' })
    })

    it('reports an error that carries no state, and leaves the flow alone', () => {
      // The link confirmation page redirects with an error outside any flow.
      const { composable } = mountComposable()
      startedFlow()
      expect(composable.parseCallback('#error=link_expired')).toEqual({ error: 'link_expired' })
      expect(sessionStorage.getItem('vault42.oauth.state')).toBe('st-1')
    })
  })

  describe('exchangeCode', () => {
    it('posts the one-time code and stores the returned access token', async () => {
      mockFetch.mockResolvedValueOnce(
        jsonResponse({ access_token: 'oauth-tok', token_type: 'Bearer', expires_in: 900 }),
      )
      const { composable, client, verifier } = mountAccepted()

      const result = await composable.exchangeCode('one-time-code')

      expect(result.access_token).toBe('oauth-tok')
      expect(client.accessToken).toBe('oauth-tok')
      expect(mockFetch).toHaveBeenCalledOnce()
      const [url, init] = mockFetch.mock.calls[0]
      expect(url).toBe(`${BASE}/auth/oauth2/exchange`)
      expect(init.method).toBe('POST')
      expect(init.credentials).toBe('include')
      expect(init.headers['X-Requested-With']).toBe('XMLHttpRequest')
      expect(JSON.parse(init.body)).toEqual({ code: 'one-time-code', code_verifier: verifier })
    })

    it('throws and leaves no token behind when the code is rejected', async () => {
      mockFetch.mockResolvedValueOnce(errorResponse('invalid_or_expired_code', 400))
      const { composable, client } = mountAccepted()

      await expect(composable.exchangeCode('spent-code')).rejects.toMatchObject({
        code: 'invalid_or_expired_code',
        status: 400,
      })
      expect(client.accessToken).toBeNull()
    })

    it('throws with the status intact when the error body is not JSON', async () => {
      mockFetch.mockResolvedValueOnce(new Response('<html>502 Bad Gateway</html>', { status: 502 }))
      const { composable, client } = mountAccepted()

      await expect(composable.exchangeCode('code')).rejects.toMatchObject({
        code: 'unknown_error',
        status: 502,
      })
      expect(client.accessToken).toBeNull()
    })

    it('propagates a network failure without storing a token', async () => {
      mockFetch.mockRejectedValueOnce(new TypeError('Failed to fetch'))
      const { composable, client } = mountAccepted()

      await expect(composable.exchangeCode('code')).rejects.toThrow('Failed to fetch')
      expect(client.accessToken).toBeNull()
    })

    it('propagates an abort without storing a token', async () => {
      mockFetch.mockRejectedValueOnce(new DOMException('The operation was aborted.', 'AbortError'))
      const { composable, client } = mountAccepted()

      await expect(composable.exchangeCode('code')).rejects.toMatchObject({ name: 'AbortError' })
      expect(client.accessToken).toBeNull()
    })

    it('rejects a 200 whose body is not JSON', async () => {
      mockFetch.mockResolvedValueOnce(new Response('not json at all', { status: 200 }))
      const { composable, client } = mountAccepted()

      await expect(composable.exchangeCode('code')).rejects.toMatchObject({
        code: 'invalid_response',
        status: 200,
      })
      expect(client.accessToken).toBeNull()
    })

    it('keeps the previous token when the response carries no access_token', async () => {
      // DEFECT (reported): a response without access_token (2FA continuation, or a
      // hostile empty object) leaves whatever token was already in memory in place
      // instead of clearing it. The caller sees a resolved exchange and a client
      // that is still authenticated as the old principal.
      mockFetch.mockResolvedValueOnce(jsonResponse({ requires_2fa: true, challenge_token: 'ch-1' }))
      const { composable, client } = mountAccepted()
      client.accessToken = 'previous-session-token'

      const result = await composable.exchangeCode('code')

      expect(result.access_token).toBeUndefined()
      expect(client.accessToken).toBe('previous-session-token')
    })

    it('never sends the single-use code twice', async () => {
      mockFetch.mockResolvedValueOnce(errorResponse('unauthorized', 401))
      const { composable, client } = mountAccepted()
      client.accessToken = 'stale-token'

      await expect(composable.exchangeCode('single-use-code')).rejects.toMatchObject({ status: 401 })
      expect(mockFetch).toHaveBeenCalledOnce()

      // And the verifier went with it.
      await expect(composable.exchangeCode('single-use-code')).rejects.toMatchObject({ code: 'invalid_state' })
      expect(mockFetch).toHaveBeenCalledOnce()
    })
  })
})
