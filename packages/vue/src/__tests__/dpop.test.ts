import { describe, it, expect, vi, afterEach } from 'vitest'
import { createDPoPSigner, isSenderConstrained, type DPoPKeyStore } from '../dpop'
import { base64urlToBuffer, bufferToBase64url } from '../base64url'

type Decoded = {
  header: { typ: string; alg: string; jwk: Record<string, string> } & Record<string, unknown>
  payload: { jti: string; htm: string; htu: string; iat: number; ath?: string }
  signature: ArrayBuffer
  signed: BufferSource
}

function decode(proof: string): Decoded {
  const [h, p, s] = proof.split('.')
  const text = (part: string) => new TextDecoder().decode(base64urlToBuffer(part))
  return {
    header: JSON.parse(text(h)),
    payload: JSON.parse(text(p)),
    signature: base64urlToBuffer(s),
    signed: new TextEncoder().encode(`${h}.${p}`),
  }
}

async function sha256b64url(value: string): Promise<string> {
  return bufferToBase64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
}

/** A store that keeps the first pair it is offered, as the IndexedDB one does. */
function memoryStore(): DPoPKeyStore & { offered: number } {
  let held: CryptoKeyPair | null = null
  return {
    offered: 0,
    async getOrStore(candidate) {
      this.offered++
      held = held ?? candidate
      return held
    },
  }
}

const URL_ = 'https://vault.test/user/profile'

describe('createDPoPSigner', () => {
  afterEach(() => vi.unstubAllGlobals())

  describe('the proof the server has to accept', () => {
    it('carries the public key and nothing the server refuses in the header', async () => {
      const { header } = decode(await createDPoPSigner(memoryStore()).proof('GET', URL_, null))

      expect(header.typ).toBe('dpop+jwt')
      expect(header.alg).toBe('ES256')
      expect(Object.keys(header.jwk).sort()).toEqual(['crv', 'kty', 'x', 'y'])
      expect(header.jwk.kty).toBe('EC')
      expect(header.jwk.crv).toBe('P-256')
      expect(header).not.toHaveProperty('kid')
      expect(header).not.toHaveProperty('crit')
    })

    it('names the method and the URI without its query or fragment', async () => {
      const { payload } = decode(await createDPoPSigner(memoryStore()).proof('put', `${URL_}?a=1#b`, null))

      expect(payload.htm).toBe('PUT')
      expect(payload.htu).toBe(URL_)
    })

    it('is dated now in whole seconds', async () => {
      const before = Math.floor(Date.now() / 1000)
      const { payload } = decode(await createDPoPSigner(memoryStore()).proof('GET', URL_, null))

      expect(Number.isInteger(payload.iat)).toBe(true)
      expect(payload.iat).toBeGreaterThanOrEqual(before)
      expect(payload.iat).toBeLessThanOrEqual(before + 5)
    })

    it('never reuses a jti, because the server refuses a second use', async () => {
      const signer = createDPoPSigner(memoryStore())
      const first = decode(await signer.proof('GET', URL_, null)).payload.jti
      const second = decode(await signer.proof('GET', URL_, null)).payload.jti

      expect(first).toBeTruthy()
      expect(second).not.toBe(first)
    })

    it('hashes the access token it travels with into ath', async () => {
      const { payload } = decode(await createDPoPSigner(memoryStore()).proof('GET', URL_, 'the-token'))

      expect(payload.ath).toBe(await sha256b64url('the-token'))
    })

    it('leaves ath out when no token travels with it', async () => {
      const { payload } = decode(await createDPoPSigner(memoryStore()).proof('POST', URL_, null))

      expect(payload).not.toHaveProperty('ath')
    })

    it('is signed by the key it presents, in the raw form JWS requires', async () => {
      const { header, signature, signed } = decode(await createDPoPSigner(memoryStore()).proof('GET', URL_, null))
      const key = await crypto.subtle.importKey('jwk', header.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])

      expect(signature.byteLength).toBe(64)
      expect(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, signed)).toBe(true)
    })
  })

  describe('the key', () => {
    const jwkOf = async (signer: ReturnType<typeof createDPoPSigner>) =>
      decode(await signer.proof('GET', URL_, null)).header.jwk

    it('stays the same for every proof', async () => {
      const signer = createDPoPSigner(memoryStore())
      expect(await jwkOf(signer)).toEqual(await jwkOf(signer))
    })

    // A refresh token is bound to the key that opened its family, so a new key after a
    // reload would be refused and end the session.
    it('survives a reload through the store', async () => {
      const store = memoryStore()
      expect(await jwkOf(createDPoPSigner(store))).toEqual(await jwkOf(createDPoPSigner(store)))
    })

    it('cannot be read out of the browser', async () => {
      const store = memoryStore()
      await createDPoPSigner(store).proof('GET', URL_, null)
      const pair = await store.getOrStore(null as unknown as CryptoKeyPair)

      expect(pair.privateKey.extractable).toBe(false)
    })

    it('is settled once when proofs race', async () => {
      const store = memoryStore()
      const signer = createDPoPSigner(store)
      const [a, b] = await Promise.all([signer.proof('GET', URL_, null), signer.proof('GET', URL_, null)])

      expect(store.offered).toBe(1)
      expect(decode(a).header.jwk).toEqual(decode(b).header.jwk)
    })

    it('still signs when the store fails, for the life of the page', async () => {
      const signer = createDPoPSigner({ getOrStore: () => Promise.reject(new Error('no storage')) })

      expect(await jwkOf(signer)).toEqual(await jwkOf(signer))
    })

    it('refuses rather than falling back to bearer when WebCrypto is missing', async () => {
      vi.stubGlobal('crypto', {})
      await expect(createDPoPSigner(memoryStore()).proof('GET', URL_, null)).rejects.toThrow()
    })
  })
})

describe('the IndexedDB store', () => {
  afterEach(() => vi.unstubAllGlobals())

  /**
   * Just enough of IndexedDB to run the store's own logic, with one record kept across opens.
   * `fail` makes the open, the put or the commit go wrong the way a browser's would.
   */
  function fakeIndexedDB(fail: { open?: Error; put?: Error; commit?: Error } = {}) {
    const records = new Map<string, unknown>()
    const seen = { aborted: 0, closed: 0 }
    let stores = 0
    return {
      records,
      seen,
      open() {
        const request: Record<string, unknown> = {}
        const db = {
          createObjectStore() { stores++ },
          close() { seen.closed++ },
          transaction() {
            let aborted = false
            const tx: Record<string, unknown> = {
              abort() {
                aborted = true
                seen.aborted++
              },
            }
            const settle = () => {
              if (aborted) return
              if (fail.commit) {
                tx.error = fail.commit
                ;(tx.onerror as () => void)()
                return
              }
              ;(tx.oncomplete as () => void)()
            }
            const objectStore = {
              get(key: string) {
                const read: Record<string, unknown> = {}
                queueMicrotask(() => {
                  read.result = records.get(key)
                  ;(read.onsuccess as () => void)()
                  queueMicrotask(settle)
                })
                return read
              },
              put(value: unknown, key: string) {
                if (fail.put) throw fail.put
                records.set(key, value)
              },
            }
            tx.objectStore = () => objectStore
            return tx
          },
        }
        queueMicrotask(() => {
          if (fail.open) {
            request.error = fail.open
            ;(request.onerror as () => void)()
            return
          }
          request.result = db
          if (stores === 0) (request.onupgradeneeded as () => void)()
          ;(request.onsuccess as () => void)()
        })
        return request
      },
    }
  }

  async function twoProofs(): Promise<[Record<string, string>, Record<string, string>]> {
    const signer = createDPoPSigner()
    const first = decode(await signer.proof('GET', URL_, null)).header.jwk
    return [first, decode(await signer.proof('GET', URL_, null)).header.jwk]
  }

  it('hands a later page the key the first one stored', async () => {
    const idb = fakeIndexedDB()
    vi.stubGlobal('indexedDB', idb)

    const first = decode(await createDPoPSigner().proof('GET', URL_, null)).header.jwk
    const second = decode(await createDPoPSigner().proof('GET', URL_, null)).header.jwk

    expect(idb.records.size).toBe(1)
    expect(second).toEqual(first)
  })

  it('does without it where the browser has none', async () => {
    vi.stubGlobal('indexedDB', undefined)
    const signer = createDPoPSigner()
    const first = decode(await signer.proof('GET', URL_, null)).header.jwk

    expect(decode(await signer.proof('GET', URL_, null)).header.jwk).toEqual(first)
  })

  it('does without it when the database refuses to open', async () => {
    vi.stubGlobal('indexedDB', fakeIndexedDB({ open: new DOMException('blocked', 'UnknownError') }))

    const [first, second] = await twoProofs()

    expect(second).toEqual(first)
  })

  // Some private modes cannot clone a CryptoKey into storage.
  it('aborts the write and does without it when the key cannot be stored', async () => {
    const idb = fakeIndexedDB({ put: new DOMException('could not be cloned', 'DataCloneError') })
    vi.stubGlobal('indexedDB', idb)

    const [first, second] = await twoProofs()

    expect(idb.seen.aborted).toBe(1)
    expect(idb.seen.closed).toBe(1)
    expect(idb.records.size).toBe(0)
    expect(second).toEqual(first)
  })

  it('closes the database and does without it when the write fails to commit', async () => {
    const idb = fakeIndexedDB({ commit: new DOMException('disk full', 'QuotaExceededError') })
    vi.stubGlobal('indexedDB', idb)

    const [first, second] = await twoProofs()

    expect(idb.seen.closed).toBe(1)
    expect(second).toEqual(first)
  })
})

describe('isSenderConstrained', () => {
  const token = (payload: object) => `h.${btoa(JSON.stringify(payload)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}.s`

  it('is true for a token carrying a confirmation thumbprint', () => {
    expect(isSenderConstrained(token({ cnf: { jkt: 'abc' } }))).toBe(true)
  })

  it.each([
    ['no cnf', token({ sub: 'u' })],
    ['an empty thumbprint', token({ cnf: { jkt: '' } })],
    ['a cnf of another shape', token({ cnf: 'x' })],
    ['something that is not a JWT', 'opaque'],
    ['a payload that is not JSON', 'h.!!!.s'],
  ])('is false for %s', (_name, value) => {
    expect(isSenderConstrained(value)).toBe(false)
  })
})
