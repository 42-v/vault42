import { base64urlToBuffer, bufferToBase64url } from './base64url'

/**
 * DPoP proofs (RFC 9449), so a stolen access or refresh token is useless without the key
 * that lives in this browser.
 *
 * The private key is non-extractable: a script running on the page can ask it to sign,
 * but cannot carry it away. It is kept in IndexedDB because a refresh token stays bound
 * to the key that opened its family, and a new key after a reload would be refused and
 * end the session. Where IndexedDB is unavailable the key lasts as long as the page.
 */

const DB_NAME = 'vault42-dpop'
const STORE_NAME = 'keys'
const KEY_ID = 'default'
const ES256 = { name: 'ECDSA', namedCurve: 'P-256' } as const

/** Where the key pair is kept. The first pair offered wins, so tabs agree on one. */
export interface DPoPKeyStore {
  getOrStore(candidate: CryptoKeyPair): Promise<CryptoKeyPair>
}

function indexedDBStore(): DPoPKeyStore {
  return {
    getOrStore: (candidate) => new Promise((resolve, reject) => {
      const open = indexedDB.open(DB_NAME, 1)
      open.onupgradeneeded = () => {
        open.result.createObjectStore(STORE_NAME)
      }
      open.onerror = () => reject(open.error)
      open.onsuccess = () => {
        const db = open.result
        // One read-write transaction around the read and the write, which is what stops
        // two tabs opening at once from each keeping a key of their own.
        const tx = db.transaction(STORE_NAME, 'readwrite')
        const store = tx.objectStore(STORE_NAME)
        let kept = candidate
        const read = store.get(KEY_ID)
        read.onsuccess = () => {
          if (read.result) {
            kept = read.result as CryptoKeyPair
            return
          }
          try {
            store.put(candidate, KEY_ID)
          } catch (e) {
            // A browser that cannot clone a CryptoKey, which some private modes cannot.
            // An explicit abort() fires neither oncomplete nor onerror, so the connection
            // is closed here or it stays open until the page is collected.
            tx.abort()
            db.close()
            reject(e)
          }
        }
        tx.oncomplete = () => {
          db.close()
          resolve(kept)
        }
        tx.onerror = () => {
          db.close()
          reject(tx.error)
        }
      }
    }),
  }
}

function base64urlText(value: string): string {
  return bufferToBase64url(new TextEncoder().encode(value).buffer as ArrayBuffer)
}

/** Signs proofs with one key for the life of the signer. */
export function createDPoPSigner(store: DPoPKeyStore = indexedDBStore()) {
  let keys: Promise<CryptoKeyPair> | null = null

  async function settleKeys(): Promise<CryptoKeyPair> {
    const candidate = await crypto.subtle.generateKey(ES256, false, ['sign', 'verify'])
    try {
      return await store.getOrStore(candidate)
    } catch {
      return candidate
    }
  }

  function currentKeys(): Promise<CryptoKeyPair> {
    keys ??= settleKeys().catch((e: unknown) => {
      keys = null
      throw e
    })
    return keys
  }

  /**
   * @param method - The HTTP method of the request this proof goes on.
   * @param url - Its absolute URL. The server compares origin and path only.
   * @param accessToken - The token travelling with it, whatever its scheme, because the
   * server checks `ath` whenever an `Authorization` header is present.
   * @returns The compact proof, for the `DPoP` header. Good for this one request.
   * @throws if WebCrypto is missing, which it is outside a secure context.
   */
  async function proof(method: string, url: string, accessToken: string | null): Promise<string> {
    const { publicKey, privateKey } = await currentKeys()
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
    const target = new URL(url)

    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } }
    const payload: Record<string, string | number> = {
      jti: crypto.randomUUID(),
      htm: method.toUpperCase(),
      htu: `${target.origin}${target.pathname}`,
      iat: Math.floor(Date.now() / 1000),
    }
    if (accessToken) {
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken))
      payload.ath = bufferToBase64url(digest)
    }

    const signingInput = `${base64urlText(JSON.stringify(header))}.${base64urlText(JSON.stringify(payload))}`
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(signingInput),
    )
    return `${signingInput}.${bufferToBase64url(signature)}`
  }

  return { proof }
}

/**
 * Whether the server bound this access token to a key, read from its `cnf.jkt`. Only
 * decides which authorization scheme to present: the server verifies the token itself.
 */
export function isSenderConstrained(token: string): boolean {
  try {
    const payload = JSON.parse(new TextDecoder().decode(base64urlToBuffer(token.split('.')[1])))
    return typeof payload?.cnf?.jkt === 'string' && payload.cnf.jkt !== ''
  } catch {
    return false
  }
}
