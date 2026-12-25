import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, h, watch } from 'vue'
import type { VaultClient } from '../client'

// A restore is a refresh and a profile call. On a slow network a person can sign in, sign
// out, or do either in another tab before those two answer. The answers then belong to a
// session that is no longer the current one. useAuth.test.ts covers the rest.

const mockFetch = vi.fn()
vi.stubGlobal('fetch', mockFetch)

const profile = (id: string) => ({ id, email: `${id}@example.com` })
const caps = { registration_enabled: true, mfa_required: false, oauth_providers: [] }

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
const token = (value: string) => json({ access_token: value, token_type: 'Bearer', expires_in: 900 })
const refused = () => json({ error: 'token_expired' }, 401)

type Answer = Response | Error
type Route = () => Answer | Promise<Answer>

let routes: Record<string, Route>

/** A route whose calls stay open until the test answers each one. */
function held() {
  const calls: ((answer: Answer) => void)[] = []
  const route: Route = () => new Promise<Answer>((resolve) => { calls.push(resolve) })
  return { route, calls }
}

const callsTo = (path: string) =>
  mockFetch.mock.calls.filter(([url]) => new URL(url as string).pathname === path)
const bearerOf = (call: unknown[]) =>
  ((call[1] as RequestInit).headers as Record<string, string>).Authorization

/** Lets everything that is not held run to its end. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 10))

let auth: typeof import('../composables/useAuth')
let plugin: typeof import('../plugin')

beforeEach(async () => {
  // The state is module-level, so each test needs its own copy of the module.
  vi.resetModules()
  auth = await import('../composables/useAuth')
  plugin = await import('../plugin')
  routes = {
    '/auth/capabilities': () => json(caps),
    '/auth/login': () => token('new'),
    '/auth/logout': () => json({ status: 'logged_out' }),
    '/user/profile': () => json(profile('new')),
  }
  mockFetch.mockReset()
  mockFetch.mockImplementation(async (url: string) => {
    const path = new URL(url).pathname
    if (!routes[path]) throw new Error(`unrouted fetch: ${path}`)
    const answer = await routes[path]()
    if (answer instanceof Error) throw answer
    return answer
  })
})

function mountAuth() {
  let session!: ReturnType<typeof auth.useAuth>
  let client!: VaultClient
  mount(defineComponent({
    setup() {
      session = auth.useAuth()
      client = plugin.useVaultClient()
      return () => h('div')
    },
  }), { global: { plugins: [plugin.createVaultPlugin({ baseURL: 'https://vault42.example.com' })] } })
  return { session, client }
}

type Mounted = ReturnType<typeof mountAuth>

function expectSignedInAsNew({ session, client }: Mounted) {
  expect(session.accessToken.value).toBe('new')
  expect(client.accessToken).toBe('new')
  expect(session.user.value).toEqual(profile('new'))
  expect(session.initialized.value).toBe(true)
  expect(session.isLoading.value).toBe(false)
}

function expectSignedOut({ session, client }: Mounted) {
  expect(session.accessToken.value).toBeNull()
  expect(client.accessToken).toBeNull()
  expect(session.user.value).toBeNull()
}

describe('a sign-in while the restore is pending', () => {
  it.each([
    ['is refused', refused],
    ['never reaches the server', () => new TypeError('Failed to fetch')],
    ['brings back the earlier session', () => token('old')],
  ])('is kept when the refresh %s afterwards', async (_name, late) => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    const signedIn = mounted.session.login('new@example.com', 'correct horse battery staple')
    await settle()
    refresh.calls[0](late())
    await Promise.all([restored, signedIn])

    expectSignedInAsNew(mounted)
  })

  // The refresh cookie is HttpOnly, so nothing here can repair it afterwards: a refused
  // refresh deletes it and a successful one replaces it. The sign-in has to answer last.
  it('is sent after the refresh has answered, so its cookie is the one that stays', async () => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const { session } = mountAuth()

    void session.init()
    const signedIn = session.login('new@example.com', 'correct horse battery staple')
    await settle()
    expect(callsTo('/auth/login')).toHaveLength(0)

    refresh.calls[0](refused())
    await signedIn
    expect(callsTo('/auth/login')).toHaveLength(1)
  })

  it('is not given the profile of the session it replaced', async () => {
    const profiles = held()
    routes['/auth/refresh'] = () => token('old')
    routes['/user/profile'] = profiles.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    await settle()
    const signedIn = mounted.session.login('new@example.com', 'correct horse battery staple')
    await settle()
    profiles.calls[1](json(profile('new')))
    await signedIn
    profiles.calls[0](json(profile('old')))
    await restored

    expectSignedInAsNew(mounted)
  })

  it('is kept when that profile call ends its own session', async () => {
    const profiles = held()
    routes['/auth/refresh'] = () => token('old')
    routes['/user/profile'] = profiles.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    await settle()
    // The old token is refused, and the refresh that follows is refused too.
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    profiles.calls[0](refused())
    await settle()
    const signedIn = mounted.session.login('new@example.com', 'correct horse battery staple')
    routes['/user/profile'] = () => json(profile('new'))
    await settle()
    refresh.calls[0](refused())
    await Promise.all([restored, signedIn])

    expectSignedInAsNew(mounted)
  })

  it('is kept when a request of the earlier session was waiting on that refresh', async () => {
    const refresh = held()
    routes['/user/profile'] = refused
    routes['/auth/refresh'] = refresh.route
    const { client } = mountAuth()
    client.accessToken = 'old'

    const request = expect(client.getProfile()).rejects.toMatchObject({ code: 'session_expired' })
    await settle()
    client.accessToken = 'new'
    refresh.calls[0](refused())
    await request

    expect(client.accessToken).toBe('new')
  })

  it.each([
    ['refused', refused],
    ['successful', () => token('old')],
  ])('is kept when a %s refresh() is what comes back late', async (_name, late) => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const { session, client } = mountAuth()

    const refreshed = session.refresh()
    await settle()
    // Not every way in is login(): the OAuth exchange arms the client itself.
    client.accessToken = 'new'
    session.accessToken.value = 'new'
    refresh.calls[0](late())
    await refreshed

    expect(session.accessToken.value).toBe('new')
    expect(client.accessToken).toBe('new')
    expect(session.error.value).toBeNull()
  })
})

describe('a second factor while the restore is pending', () => {
  it.each([
    ['refused', refused],
    ['successful', () => token('old')],
  ])('goes out on the challenge and signs in after a %s refresh', async (_name, late) => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    routes['/auth/2fa/totp/verify'] = () => token('new')
    const mounted = mountAuth()
    const { session } = mounted

    const restored = session.init()
    await settle()
    // What the OAuth callback view does with a challenge from the provider round trip.
    session.requires2FA.value = true
    session.challengeToken.value = 'challenge'
    session.availableMethods.value = ['totp']
    const verified = session.verify2FA('123456')
    await settle()
    refresh.calls[0](late())
    await Promise.all([restored, verified])

    expect(callsTo('/auth/2fa/totp/verify').map(bearerOf)).toEqual(['Bearer challenge'])
    expect(session.requires2FA.value).toBe(false)
    expectSignedInAsNew(mounted)
  })

  it('keeps the challenge armed for a resend that is under way', async () => {
    const refresh = held()
    const resend = held()
    routes['/auth/refresh'] = refresh.route
    routes['/auth/2fa/email-otp/resend'] = resend.route
    const { session, client } = mountAuth()

    const restored = session.init()
    await settle()
    session.requires2FA.value = true
    session.challengeToken.value = 'challenge'
    const resent = session.resend2FAEmailOTP()
    await settle()
    refresh.calls[0](token('old'))
    await restored
    expect(client.accessToken).toBe('challenge')
    expect(session.accessToken.value).toBeNull()

    resend.calls[0](json({ status: 'sent' }))
    await resent
    expect(session.challengeToken.value).toBe('challenge')
    expect(session.requires2FA.value).toBe(true)
  })
})

describe('a sign-out while the restore is pending', () => {
  it('does not bring the session back, and asks the server again before it settles', async () => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    await mounted.session.logout()
    refresh.calls[0](token('old'))
    await settle()
    expectSignedOut(mounted)
    expect(mounted.session.initialized.value).toBe(false)

    refresh.calls[1](refused())
    await restored
    expectSignedOut(mounted)
    expect(mounted.session.initialized.value).toBe(true)
    expect(callsTo('/auth/refresh')).toHaveLength(2)
  })

  it('does the same when it happened in another tab', async () => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    const otherTab = new BroadcastChannel('vault42-auth')
    otherTab.postMessage({ type: 'logout' })
    await settle()
    otherTab.close()
    refresh.calls[0](token('old'))
    await settle()
    expectSignedOut(mounted)
    expect(mounted.session.initialized.value).toBe(false)

    refresh.calls[1](refused())
    await restored
    expectSignedOut(mounted)
    expect(mounted.session.initialized.value).toBe(true)
  })

  it('does not load the profile of the session it ended', async () => {
    const profiles = held()
    routes['/auth/refresh'] = () => token('old')
    routes['/user/profile'] = profiles.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    await settle()
    routes['/auth/refresh'] = refused
    await mounted.session.logout()
    profiles.calls[0](json(profile('old')))
    await restored

    expectSignedOut(mounted)
    expect(mounted.session.initialized.value).toBe(true)
  })

  it('does not hand a restore started afterwards the refresh from before it', async () => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const mounted = mountAuth()

    const before = mounted.session.init()
    await mounted.session.logout()
    const after = mounted.session.init()
    refresh.calls[0](token('old'))
    await settle()
    refresh.calls[1](refused())
    await Promise.all([before, after])

    expectSignedOut(mounted)
    expect(callsTo('/auth/refresh')).toHaveLength(2)
  })

  it('leaves a sign-in that followed it alone', async () => {
    const refresh = held()
    routes['/auth/refresh'] = refresh.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    await mounted.session.logout()
    const signedIn = mounted.session.login('new@example.com', 'correct horse battery staple')
    await settle()
    refresh.calls[0](refused())
    await Promise.all([restored, signedIn])

    expectSignedInAsNew(mounted)
  })
})

describe('a sign-out and a new sign-in while only the capabilities are pending', () => {
  it('settles on the new session without another refresh', async () => {
    const capabilities = held()
    routes['/auth/refresh'] = refused
    routes['/auth/capabilities'] = capabilities.route
    const mounted = mountAuth()

    const restored = mounted.session.init()
    await settle()
    await mounted.session.logout()
    await mounted.session.login('new@example.com', 'correct horse battery staple')
    capabilities.calls[0](json(caps))
    await restored

    expectSignedInAsNew(mounted)
    expect(callsTo('/auth/refresh')).toHaveLength(1)
  })
})

describe('init() from a watcher on initialized, as the web app calls it', () => {
  it('runs once per sign-out while the server is unreachable', async () => {
    routes['/auth/refresh'] = () => new TypeError('Failed to fetch')
    routes['/auth/capabilities'] = () => new TypeError('Failed to fetch')
    routes['/auth/logout'] = () => new TypeError('Failed to fetch')
    const mounted = mountAuth()
    watch(mounted.session.initialized, (ready) => { if (!ready) void mounted.session.init() })

    await mounted.session.init()
    await settle()
    expect(callsTo('/auth/refresh')).toHaveLength(1)

    await mounted.session.logout()
    await settle()
    expect(callsTo('/auth/refresh')).toHaveLength(2)
    expect(mounted.session.initialized.value).toBe(true)
    expectSignedOut(mounted)
  })
})
