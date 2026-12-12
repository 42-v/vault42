import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'
import { ref, defineComponent, h } from 'vue'
import AccountView from '../views/AccountView.vue'
import en from '../locales/en.json'

const mockUpdateProfile = vi.fn()
const mockExportData = vi.fn()
const mockFetchSocial = vi.fn()
const mockUnlink = vi.fn()
const mockDeleteAccount = vi.fn()
const mockLogout = vi.fn()
const mockReplace = vi.fn()

const mockSocial = ref<Array<{ id: string; provider: string; email?: string; created_at: string }>>([])
const mockIsLoading = ref(false)
const mockIsSaving = ref(false)
const mockError = ref<{ code: string } | null>(null)
const mockUser = ref<Record<string, unknown> | null>(null)
// Drives the VaultAuthGuard stub: true = auth session still resolving.
const mockGuardLoading = ref(false)

vi.mock('@vault42/vue', () => ({
  useAccount: () => ({
    socialAccounts: mockSocial,
    isLoading: mockIsLoading,
    isSaving: mockIsSaving,
    error: mockError,
    updateProfile: mockUpdateProfile,
    exportData: mockExportData,
    fetchSocialAccounts: mockFetchSocial,
    unlinkSocialAccount: mockUnlink,
    deleteAccount: mockDeleteAccount,
  }),
  useAuth: () => ({ user: mockUser, logout: mockLogout }),
  useT: () => ({
    t: (key: string) => (en as Record<string, string>)[key] ?? key,
    formatDate: (d: Date) => d.toISOString().slice(0, 10),
  }),
  VaultAuthGuard: defineComponent({
    setup(_, { slots }) {
      return () => {
        if (mockGuardLoading.value) return slots.loading ? slots.loading() : h('div')
        return slots.default ? slots.default() : h('div')
      }
    },
  }),
}))

vi.mock('vue-router', () => ({
  useRouter: () => ({ replace: mockReplace }),
}))

function mountView() {
  return mount(AccountView, { global: { stubs: { Teleport: true } } })
}

const button = (wrapper: ReturnType<typeof mountView>, text: string) =>
  wrapper.findAll('button').find(b => b.text() === text)

describe('AccountView', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockSocial.value = []
    mockIsLoading.value = false
    mockIsSaving.value = false
    mockError.value = null
    mockUser.value = { id: 'u1', email: 'jane@example.com', display_name: 'Jane' }
    mockGuardLoading.value = false
    mockFetchSocial.mockResolvedValue(undefined)
    mockLogout.mockResolvedValue(undefined)
  })

  it('reads the linked accounts when it opens', () => {
    mountView()
    expect(mockFetchSocial).toHaveBeenCalledOnce()
  })

  it('shows a spinner instead of the page while the session is still resolving', () => {
    mockGuardLoading.value = true
    const wrapper = mountView()

    expect(wrapper.find('.vault42-spinner').exists()).toBe(true)
    expect(wrapper.find('#account-display-name').exists()).toBe(false)
  })

  describe('profile', () => {
    it('starts from the current display name', () => {
      const wrapper = mountView()
      expect((wrapper.find('#account-display-name').element as HTMLInputElement).value).toBe('Jane')
    })

    it('fills in once the session has loaded the profile', async () => {
      mockUser.value = null
      const wrapper = mountView()
      mockUser.value = { id: 'u1', display_name: 'Late' }
      await flushPromises()
      expect((wrapper.find('#account-display-name').element as HTMLInputElement).value).toBe('Late')
    })

    // Sending the field absent would change nothing; an empty string is what was on screen.
    it('saves an empty name for an account that never set one', async () => {
      mockUser.value = { id: 'u1', email: 'jane@example.com' }
      mockUpdateProfile.mockResolvedValue({ id: 'u1', display_name: '' })
      const wrapper = mountView()

      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockUpdateProfile).toHaveBeenCalledWith({ display_name: '' })
    })

    it('saves the name, says so, and updates the name the rest of the app shows', async () => {
      const updated = { id: 'u1', display_name: 'Janet' }
      mockUpdateProfile.mockResolvedValue(updated)
      const wrapper = mountView()

      await wrapper.find('#account-display-name').setValue('Janet')
      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(mockUpdateProfile).toHaveBeenCalledWith({ display_name: 'Janet' })
      expect(mockUser.value).toEqual(updated)
      expect(wrapper.find('[role="status"]').text()).toBe('Your profile has been updated.')
    })

    it('does not claim a failed save worked', async () => {
      mockUpdateProfile.mockImplementation(async () => {
        mockError.value = { code: 'invalid_request' }
        return null
      })
      const wrapper = mountView()

      await wrapper.find('form').trigger('submit')
      await flushPromises()

      expect(wrapper.find('[role="status"]').exists()).toBe(false)
      expect(wrapper.find('[role="alert"]').exists()).toBe(true)
      expect(mockUser.value).toMatchObject({ display_name: 'Jane' })
    })
  })

  describe('data export', () => {
    let created: Blob[]
    const realCreate = URL.createObjectURL
    const realRevoke = URL.revokeObjectURL

    beforeEach(() => {
      created = []
      URL.createObjectURL = vi.fn((b: Blob) => {
        created.push(b)
        return 'blob:test'
      }) as typeof URL.createObjectURL
      URL.revokeObjectURL = vi.fn()
    })

    afterEach(() => {
      URL.createObjectURL = realCreate
      URL.revokeObjectURL = realRevoke
    })

    it('downloads what the server sent, as JSON', async () => {
      mockExportData.mockResolvedValue({ profile: { id: 'u1' } })
      const wrapper = mountView()

      await button(wrapper, 'Download my data')!.trigger('click')
      await flushPromises()

      expect(created).toHaveLength(1)
      expect(created[0].type).toBe('application/json')
      expect(JSON.parse(await created[0].text())).toEqual({ profile: { id: 'u1' } })
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:test')
    })

    it('downloads nothing when the export failed', async () => {
      mockExportData.mockResolvedValue(null)
      const wrapper = mountView()

      await button(wrapper, 'Download my data')!.trigger('click')
      await flushPromises()

      expect(created).toHaveLength(0)
    })
  })

  describe('linked accounts', () => {
    const github = { id: 'a1', provider: 'github', email: 'j@example.com', created_at: '2026-01-01T00:00:00Z' }

    it('says when none are linked', () => {
      expect(mountView().text()).toContain('No accounts are linked.')
    })

    it('lists each with what the provider reported', () => {
      mockSocial.value = [github]
      const text = mountView().text()
      expect(text).toContain('github')
      expect(text).toContain('j@example.com')
      expect(text).not.toContain('No accounts are linked.')
    })

    // The server has no last-credential guard, so this warning is all that stands between
    // someone and an account they can no longer reach.
    it('warns before unlinking and does nothing until told to', async () => {
      mockSocial.value = [github]
      mockUnlink.mockResolvedValue(true)
      const wrapper = mountView()

      await button(wrapper, 'Unlink')!.trigger('click')

      expect(wrapper.find('[role="dialog"]').text()).toContain('you will not be able to sign in again')
      expect(mockUnlink).not.toHaveBeenCalled()

      const inDialog = wrapper.find('[role="dialog"]').findAll('button')
      await inDialog.find(b => b.text() === 'Unlink')!.trigger('click')
      await flushPromises()

      expect(mockUnlink).toHaveBeenCalledWith('a1')
      expect(wrapper.find('[role="dialog"]').exists()).toBe(false)
    })

    it('can back out of the warning', async () => {
      mockSocial.value = [github]
      const wrapper = mountView()

      await button(wrapper, 'Unlink')!.trigger('click')
      await wrapper.find('[role="dialog"]').findAll('button').find(b => b.text() === 'Cancel')!.trigger('click')

      expect(mockUnlink).not.toHaveBeenCalled()
      expect(wrapper.find('[role="dialog"]').exists()).toBe(false)
    })

    it('backs out of the warning on a click beside it', async () => {
      mockSocial.value = [github]
      const wrapper = mountView()

      await button(wrapper, 'Unlink')!.trigger('click')
      await wrapper.find('.vault42-modal-overlay').trigger('click')

      expect(mockUnlink).not.toHaveBeenCalled()
      expect(wrapper.find('[role="dialog"]').exists()).toBe(false)
    })

    it('backs out of the warning on Escape', async () => {
      mockSocial.value = [github]
      const wrapper = mountView()

      await button(wrapper, 'Unlink')!.trigger('click')
      await flushPromises()
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))
      await flushPromises()

      expect(mockUnlink).not.toHaveBeenCalled()
      expect(wrapper.find('[role="dialog"]').exists()).toBe(false)
      wrapper.unmount()
    })

    it('unlinks once when the warning is confirmed twice before it closes', async () => {
      mockSocial.value = [github]
      mockUnlink.mockResolvedValue(true)
      const wrapper = mountView()

      await button(wrapper, 'Unlink')!.trigger('click')
      const confirm = wrapper.find('[role="dialog"]').findAll('button').find(b => b.text() === 'Unlink')!
      ;(confirm.element as HTMLButtonElement).click()
      ;(confirm.element as HTMLButtonElement).click()
      await flushPromises()

      expect(mockUnlink).toHaveBeenCalledOnce()
    })
  })

  describe('deleting the account', () => {
    it('will not submit without a password', async () => {
      const wrapper = mountView()
      expect(button(wrapper, 'Delete my account')!.attributes('disabled')).toBeDefined()
    })

    // Enter in the empty password field submits the form past the disabled button.
    it('will not erase when the form is submitted without a password', async () => {
      const wrapper = mountView()

      await wrapper.findAll('form')[1].trigger('submit')
      await flushPromises()

      expect(mockDeleteAccount).not.toHaveBeenCalled()
    })

    it('erases, signs out everywhere and lands on the sign-in page saying what happened', async () => {
      mockDeleteAccount.mockResolvedValue(true)
      const wrapper = mountView()

      await wrapper.find('#account-delete-password').setValue('correct horse')
      await button(wrapper, 'Delete my account')!.trigger('click')
      await flushPromises()

      expect(mockDeleteAccount).toHaveBeenCalledWith('correct horse')
      expect(mockLogout).toHaveBeenCalledOnce()
      expect(mockReplace).toHaveBeenCalledWith({ path: '/login', query: { reason: 'account_deleted' } })
    })

    it('stays put and says why when the password is wrong', async () => {
      mockDeleteAccount.mockImplementation(async () => {
        mockError.value = { code: 'invalid_password' }
        return false
      })
      const wrapper = mountView()

      await wrapper.find('#account-delete-password').setValue('typo')
      await button(wrapper, 'Delete my account')!.trigger('click')
      await flushPromises()

      expect(mockLogout).not.toHaveBeenCalled()
      expect(mockReplace).not.toHaveBeenCalled()
      expect(wrapper.find('[role="alert"]').exists()).toBe(true)
      expect((wrapper.find('#account-delete-password').element as HTMLInputElement).value).toBe('')
    })
  })
})
