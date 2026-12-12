import { describe, it, expect, vi, beforeEach } from 'vitest'
import { mount } from '@vue/test-utils'
import { defineComponent, h } from 'vue'
import { useAccount } from '../composables/useAccount'
import { createVaultPlugin, useVaultClient } from '../plugin'
import type { VaultClient } from '../client'

const mockFetch = vi.fn()
vi.stubGlobal('fetch', mockFetch)

function answer(status: number, body?: unknown) {
  return new Response(body === undefined ? '' : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function setup() {
  let composable!: ReturnType<typeof useAccount>
  let client!: VaultClient
  mount(defineComponent({
    setup() {
      composable = useAccount()
      client = useVaultClient()
      return () => h('div')
    },
  }), { global: { plugins: [createVaultPlugin({ baseURL: 'https://vault.test' })] } })
  client.accessToken = 'live-token'
  return { composable, client }
}

function lastCall(): { path: string; method: string; body: unknown } {
  const [url, init] = mockFetch.mock.calls[mockFetch.mock.calls.length - 1]
  const request = init as RequestInit
  return {
    path: new URL(String(url)).pathname,
    method: String(request.method),
    body: request.body ? JSON.parse(String(request.body)) : undefined,
  }
}

describe('useAccount', () => {
  beforeEach(() => mockFetch.mockReset())

  describe('updateProfile', () => {
    it('sends only what changed and returns the profile the server answered with', async () => {
      mockFetch.mockResolvedValue(answer(200, { id: 'u1', display_name: 'Jane' }))
      const { composable } = setup()

      const updated = await composable.updateProfile({ display_name: 'Jane' })

      expect(lastCall()).toEqual({ path: '/user/profile', method: 'PUT', body: { display_name: 'Jane' } })
      expect(updated).toEqual({ id: 'u1', display_name: 'Jane' })
      expect(composable.error.value).toBeNull()
    })

    it('answers null and records the failure', async () => {
      mockFetch.mockResolvedValue(answer(400, { error: 'invalid_request' }))
      const { composable } = setup()

      expect(await composable.updateProfile({ display_name: 'x' })).toBeNull()
      expect(composable.error.value?.code).toBe('invalid_request')
    })
  })

  describe('exportData', () => {
    it('returns the export as the server sent it', async () => {
      mockFetch.mockResolvedValue(answer(200, { profile: { id: 'u1' }, login_countries: [] }))
      const { composable } = setup()

      expect(await composable.exportData()).toEqual({ profile: { id: 'u1' }, login_countries: [] })
      expect(lastCall()).toMatchObject({ path: '/user/data-export', method: 'GET' })
    })

    it('answers null and records the failure', async () => {
      mockFetch.mockResolvedValue(answer(429, { error: 'rate_limit_exceeded' }))
      const { composable } = setup()

      expect(await composable.exportData()).toBeNull()
      expect(composable.error.value?.code).toBe('rate_limit_exceeded')
    })
  })

  describe('linked accounts', () => {
    const github = { id: 'a1', provider: 'github', email: 'j@example.com', created_at: '2026-01-01T00:00:00Z' }
    const google = { id: 'a2', provider: 'google', created_at: '2026-01-02T00:00:00Z' }

    it('lists what the server holds', async () => {
      mockFetch.mockResolvedValue(answer(200, { accounts: [github, google], total: 2 }))
      const { composable } = setup()

      await composable.fetchSocialAccounts()

      expect(composable.socialAccounts.value).toEqual([github, google])
      expect(composable.isLoading.value).toBe(false)
    })

    it.each([
      ['an empty body', undefined],
      ['a body without the list', {}],
    ])('empties the list when the server answers with %s', async (_name, body) => {
      mockFetch.mockResolvedValueOnce(answer(200, { accounts: [github] }))
      const { composable } = setup()
      await composable.fetchSocialAccounts()
      mockFetch.mockResolvedValueOnce(answer(200, body))

      await composable.fetchSocialAccounts()

      expect(composable.socialAccounts.value).toEqual([])
      expect(composable.error.value).toBeNull()
    })

    it('records a failed listing instead of showing an empty list as the truth', async () => {
      mockFetch.mockResolvedValue(answer(500, { error: 'internal_error' }))
      const { composable } = setup()

      await composable.fetchSocialAccounts()

      expect(composable.error.value?.code).toBe('internal_error')
    })

    it('removes an unlinked account from the list', async () => {
      mockFetch.mockResolvedValueOnce(answer(200, { accounts: [github, google] }))
      const { composable } = setup()
      await composable.fetchSocialAccounts()
      mockFetch.mockResolvedValueOnce(answer(204))

      expect(await composable.unlinkSocialAccount('a1')).toBe(true)

      expect(lastCall()).toMatchObject({ path: '/user/social/a1', method: 'DELETE' })
      expect(composable.socialAccounts.value).toEqual([google])
    })

    it('keeps the account listed when the unlink fails', async () => {
      mockFetch.mockResolvedValueOnce(answer(200, { accounts: [github] }))
      const { composable } = setup()
      await composable.fetchSocialAccounts()
      mockFetch.mockResolvedValueOnce(answer(404, { error: 'not_found' }))

      expect(await composable.unlinkSocialAccount('a1')).toBe(false)

      expect(composable.socialAccounts.value).toEqual([github])
      expect(composable.error.value?.code).toBe('not_found')
    })

    it('refuses an id that would change the path, without calling out', async () => {
      const { composable } = setup()

      expect(await composable.unlinkSocialAccount('../account')).toBe(false)

      expect(mockFetch).not.toHaveBeenCalled()
      expect(composable.error.value?.code).toBe('invalid_resource_id')
    })
  })

  describe('deleteAccount', () => {
    it('sends the password and reports success', async () => {
      mockFetch.mockResolvedValue(answer(200, { status: 'deleted' }))
      const { composable } = setup()

      expect(await composable.deleteAccount('correct horse')).toBe(true)

      expect(lastCall()).toEqual({ path: '/user/account', method: 'DELETE', body: { password: 'correct horse' } })
    })

    it('keeps the session when the password is wrong, so the person can try again', async () => {
      mockFetch.mockResolvedValue(answer(401, { error: 'invalid_password' }))
      const { composable, client } = setup()

      expect(await composable.deleteAccount('typo')).toBe(false)

      expect(composable.error.value?.code).toBe('invalid_password')
      expect(client.accessToken).toBe('live-token')
      expect(mockFetch).toHaveBeenCalledOnce()
    })
  })
})
