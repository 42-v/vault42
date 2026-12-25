import { bufferToBase64url } from './base64url'

/**
 * The browser's half of a social sign-in (V42C-16).
 *
 * The server binds the leg to the provider. Nothing bound the leg from the server's
 * callback back to this tab, so a code or a challenge planted by a link the user never
 * started was taken like any other. `begin` keeps a random state and a PKCE verifier in
 * sessionStorage, which belongs to this tab and this origin; `take` hands them back
 * once and removes them, whatever the caller then decides.
 */

const STATE_KEY = 'vault42.oauth.state'
const VERIFIER_KEY = 'vault42.oauth.verifier'

/** What a started flow left behind. */
export interface OAuthFlow {
  state: string
  verifier: string
}

function randomToken(): string {
  return bufferToBase64url(crypto.getRandomValues(new Uint8Array(32)).buffer as ArrayBuffer)
}

/** Starts a flow and returns the parameters the authorize request carries for it. */
export async function beginOAuthFlow(): Promise<{ app_state: string; code_challenge: string }> {
  const state = randomToken()
  const verifier = randomToken()
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  sessionStorage.setItem(STATE_KEY, state)
  sessionStorage.setItem(VERIFIER_KEY, verifier)
  return { app_state: state, code_challenge: bufferToBase64url(digest) }
}

/** Returns the flow this tab started, once, or null when there is none. */
export function takeOAuthFlow(): OAuthFlow | null {
  const state = sessionStorage.getItem(STATE_KEY)
  const verifier = sessionStorage.getItem(VERIFIER_KEY)
  sessionStorage.removeItem(STATE_KEY)
  sessionStorage.removeItem(VERIFIER_KEY)
  return state && verifier ? { state, verifier } : null
}
