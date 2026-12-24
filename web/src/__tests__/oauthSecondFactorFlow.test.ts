import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { createVaultPlugin, createI18nPlugin, VaultLoginForm } from '@vault42/vue'
import OAuthCallbackView from '../views/OAuthCallbackView.vue'
import en from '../locales/en.json'

// Nothing of the SDK is faked here. Every view test mocks useAuth, and the dead end this
// pins lived in the gap between them: the callback set refs the form read, the mocks set
// them too, and only the real pair showed a form with nothing on it.
//
// The package name resolves to a built dist, which may predate the source. Pointing it
// at the source keeps this about the code in the tree.
vi.mock('@vault42/vue', () => import('../../../packages/vue/src/index'))

const mockReplace = vi.fn()
vi.mock('vue-router', () => ({
  useRouter: () => ({ replace: mockReplace }),
}))

const fetchMock = vi.fn()

const Flow = defineComponent({
  setup() {
    return () => h('div', [h(OAuthCallbackView), h(VaultLoginForm)])
  },
})

async function landOnCallback(fragment: string) {
  // The state this tab's own authorize() left behind: the SDK drops a challenge that
  // arrives without it.
  sessionStorage.setItem('vault42.oauth.state', 'tab-state')
  sessionStorage.setItem('vault42.oauth.verifier', 'tab-verifier')
  window.history.replaceState(null, '', `/oauth/callback${fragment}`)
  const wrapper = mount(Flow, {
    global: {
      plugins: [
        createVaultPlugin({ baseURL: 'https://vault.test' }),
        createI18nPlugin({ locale: 'en', fallbackLocale: 'en', messages: { en } }),
      ],
      stubs: { RouterLink: true },
    },
  })
  await flushPromises()
  return wrapper
}

describe('a social sign-in that owes a second factor', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock)
    fetchMock.mockReset()
    mockReplace.mockReset()
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('reaches a form that can finish it, and the code goes out on the challenge', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ access_token: 'a.b.c', token_type: 'Bearer', expires_in: 900 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    const wrapper = await landOnCallback('#requires_2fa=true&challenge_token=challenge-1&mfa_methods=totp&state=tab-state')

    expect(mockReplace).toHaveBeenCalledWith('/login')
    const input = wrapper.find('#vault42-totp-code')
    expect(input.exists()).toBe(true)

    await input.setValue('123456')
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    const verify = fetchMock.mock.calls.find(([url]) => String(url).endsWith('/auth/2fa/totp/verify'))
    expect(verify, 'the code was never sent').toBeTruthy()
    expect(new Headers((verify![1] as RequestInit).headers).get('Authorization')).toBe('Bearer challenge-1')
  })

  it('refuses a challenge planted by a flow this tab did not start', async () => {
    const wrapper = await landOnCallback('#requires_2fa=true&challenge_token=planted&mfa_methods=totp&state=other')

    expect(mockReplace).not.toHaveBeenCalled()
    expect(wrapper.find('#vault42-totp-code').exists()).toBe(false)
  })

  it('says so when the server named nothing that can finish it', async () => {
    const wrapper = await landOnCallback('#requires_2fa=true&challenge_token=challenge-1&state=tab-state')

    expect(wrapper.find('input').exists()).toBe(false)
    expect(wrapper.find('[role="alert"]').text()).toContain('none can be used here')
    expect(wrapper.find('[data-testid="vault42-2fa-cancel"]').exists()).toBe(true)
  })
})
