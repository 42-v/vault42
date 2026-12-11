import { describe, it, expect, vi, beforeEach } from 'vitest'
import { VaultClient } from '../client'
import { base64urlToBuffer, bufferToBase64url } from '../base64url'

const mockFetch = vi.fn()
vi.stubGlobal('fetch', mockFetch)

const BASE = 'https://vault.test'

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function jwt(payload: object) {
  const part = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  return `${part({ alg: 'RS256' })}.${part(payload)}.c2ln`
}

const UNBOUND = jwt({ sub: 'u1' })
const BOUND = jwt({ sub: 'u1', cnf: { jkt: 'thumb' } })

function sent(index = 0): { path: string; headers: Headers } {
  const [url, init] = mockFetch.mock.calls[index]
  return { path: new URL(String(url)).pathname, headers: new Headers((init as RequestInit).headers) }
}

function proofPayload(headers: Headers): { jti: string; htm: string; htu: string; ath?: string } {
  const proof = headers.get('DPoP')
  expect(proof, 'no DPoP header').toBeTruthy()
  return JSON.parse(new TextDecoder().decode(base64urlToBuffer(proof!.split('.')[1])))
}

async function ath(token: string) {
  return bufferToBase64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)))
}

describe('VaultClient with DPoP', () => {
  beforeEach(() => mockFetch.mockReset())

  describe('switched off', () => {
    it('sends no proof, and a bearer token as it always did', async () => {
      mockFetch.mockResolvedValue(json({}))
      const client = new VaultClient(BASE)
      client.accessToken = BOUND

      await client.getProfile()

      expect(sent().headers.has('DPoP')).toBe(false)
      expect(sent().headers.get('Authorization')).toBe(`Bearer ${BOUND}`)
    })
  })

  describe('switched on', () => {
    const client = () => new VaultClient(BASE, { dpop: true })

    // Where the binding is established: the server writes this key into the token.
    it('proves the key on a login, with no token to hash', async () => {
      mockFetch.mockResolvedValue(json({ access_token: BOUND }))

      await client().login('a@example.com', 'password')

      const payload = proofPayload(sent().headers)
      expect(payload.htm).toBe('POST')
      expect(payload.htu).toBe(`${BASE}/auth/login`)
      expect(payload).not.toHaveProperty('ath')
      expect(sent().headers.has('Authorization')).toBe(false)
    })

    it('proves the key on a refresh, or the server refuses a bound family', async () => {
      mockFetch.mockResolvedValue(json({ access_token: BOUND }))

      await client().refresh()

      expect(proofPayload(sent().headers).htu).toBe(`${BASE}/auth/refresh`)
    })

    // RFC 9449 7.1: the server answers dpop_scheme_required to a bound token under Bearer.
    it('presents a bound token under the DPoP scheme with ath', async () => {
      mockFetch.mockResolvedValue(json({}))
      const c = client()
      c.accessToken = BOUND

      await c.getProfile()

      expect(sent().headers.get('Authorization')).toBe(`DPoP ${BOUND}`)
      expect(proofPayload(sent().headers).ath).toBe(await ath(BOUND))
    })

    // A social sign-in mints one of these. It is held to no key, but the server still
    // checks ath whenever a token is present.
    it('presents an unbound token as a bearer token, with ath', async () => {
      mockFetch.mockResolvedValue(json({}))
      const c = client()
      c.accessToken = UNBOUND

      await c.getProfile()

      expect(sent().headers.get('Authorization')).toBe(`Bearer ${UNBOUND}`)
      expect(proofPayload(sent().headers).ath).toBe(await ath(UNBOUND))
    })

    it('uses a fresh proof over the new token when a request is replayed', async () => {
      const renewed = jwt({ sub: 'u1', cnf: { jkt: 'thumb' }, n: 2 })
      mockFetch
        .mockResolvedValueOnce(json({ error: 'token_expired' }, 401))
        .mockResolvedValueOnce(json({ access_token: renewed }))
        .mockResolvedValueOnce(json({}))
      const c = client()
      c.accessToken = BOUND

      await c.getProfile()

      const first = sent(0)
      const replay = sent(2)
      expect(replay.path).toBe('/user/profile')
      expect(replay.headers.get('Authorization')).toBe(`DPoP ${renewed}`)
      expect(proofPayload(replay.headers).ath).toBe(await ath(renewed))
      expect(proofPayload(replay.headers).jti).not.toBe(proofPayload(first.headers).jti)
    })

    it('covers the binary routes too', async () => {
      mockFetch.mockResolvedValue(new Response(new ArrayBuffer(1), { status: 200 }))
      const c = client()
      c.accessToken = BOUND

      await c.downloadBlob('b1')

      expect(sent().headers.get('Authorization')).toBe(`DPoP ${BOUND}`)
      const payload = proofPayload(sent().headers)
      expect(payload.htm).toBe('GET')
      expect(payload.htu).toBe(`${BASE}/user/blobs/b1`)
    })

    it('still offers the hook the final request', async () => {
      mockFetch.mockResolvedValue(json({}))
      const seen: RequestInit[] = []
      const c = new VaultClient(BASE, { dpop: true, onRequest: (init) => { seen.push(init); return init } })

      await c.getProfile()

      expect(new Headers(seen[0].headers).has('DPoP')).toBe(true)
    })

    it('sends nothing rather than a request without its proof', async () => {
      vi.stubGlobal('crypto', {})
      try {
        await expect(client().getProfile()).rejects.toMatchObject({ code: 'dpop_unavailable', status: 0 })
        expect(mockFetch).not.toHaveBeenCalled()
      } finally {
        vi.unstubAllGlobals()
        vi.stubGlobal('fetch', mockFetch)
      }
    })
  })
})
