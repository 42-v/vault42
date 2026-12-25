import { describe, it, expect, vi, beforeEach } from 'vitest'
import { flushPromises } from '@vue/test-utils'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, resolve as resolvePath } from 'node:path'

/**
 * The admin gateway's dashboard is one plain script without a test runner of
 * its own. These run it as the login page does, against a stubbed API.
 */
const adminJs = readFileSync(
  resolvePath(dirname(fileURLToPath(import.meta.url)), '../../../internal/adminapi/static/admin.js'),
  'utf8',
)

const mockFetch = vi.fn()
let location: { search: string; href: string }

function openPage(page: string, body: string) {
  // A document per page: the script binds its listeners to it for good.
  const doc = document.implementation.createHTMLDocument('')
  doc.body.dataset.page = page
  doc.body.innerHTML = body
  location = { search: '', href: '' }
  new Function('window', 'document', 'fetch', adminJs)({ location }, doc, mockFetch)
  doc.dispatchEvent(new Event('DOMContentLoaded'))
  return doc
}

function openLogin() {
  return openPage('login', `
    <form id="loginForm">
      <input id="username" value="root">
      <input id="password" value="made-up">
      <input id="totp_code" value="">
      <div id="loginError"></div>
      <button type="submit">Sign In</button>
    </form>`)
}

function answer(status: number, body: unknown) {
  mockFetch.mockResolvedValue({ status, json: () => Promise.resolve(body) })
}

describe('admin dashboard login', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    sessionStorage.clear()
  })

  it('says the credentials are wrong and stays on the page', async () => {
    answer(401, { error: 'invalid_credentials' })
    const doc = openLogin()
    doc.getElementById('loginForm')!.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()

    expect(mockFetch).toHaveBeenCalledOnce()
    expect(doc.getElementById('loginError')!.textContent).toBe('Invalid credentials')
    expect(location.href).toBe('')
  })

  it('still sends an ended session back to the login page', async () => {
    sessionStorage.setItem('admin_token', 'ended')
    answer(401, { error: 'invalid_session' })
    openPage('dashboard', '')
    await flushPromises()

    expect(location.href).toBe('/admin/login?expired=1')
    expect(sessionStorage.getItem('admin_token')).toBeNull()
  })
})
