/**
 * Admin gateway authentication helpers for Playwright E2E tests.
 *
 * Required env vars:
 *   ADMIN_FIRST_PASSWORD: the first-boot super_admin password. The gateway writes it to
 *                         the file VAULT_FIRST_BOOT_CREDENTIAL_FILE names, never to its log.
 *   ADMIN_CLIENT_CERT,
 *   ADMIN_CLIENT_KEY:     the operator certificate the gateway asks for
 *                         (scripts/generate-admin-certs.sh). Read by playwright.config.ts.
 *
 * Optional env vars:
 *   ADMIN_URL:            gateway URL (default: https://admin.localhost)
 *   ADMIN_USERNAME:       admin username (default: admin)
 */

import type { Page, APIRequestContext } from '@playwright/test';
import { readFileSync, writeFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { generateTOTP } from './totp';

const __dirname = dirname(fileURLToPath(import.meta.url));

const ADMIN_URL = process.env.ADMIN_URL || 'https://admin.localhost';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_FIRST_PASSWORD || '';

const TOTP_PERIOD_MS = 30_000;

/**
 * What has to outlive a worker, which Playwright replaces after every failed test, and a
 * run: the enrolled secret exists nowhere else, the gateway takes each code once, and it
 * takes ten logins a minute. Not in test-results, which Playwright empties at the start of
 * a run.
 */
interface AdminState {
  secret?: string;
  lastCounter?: number;
  token?: string;
}

const STATE_FILE = join(__dirname, '../../.admin-state.json');

function readState(): AdminState {
  try {
    return JSON.parse(readFileSync(STATE_FILE, 'utf-8')) as AdminState;
  } catch {
    return {};
  }
}

function updateState(changes: AdminState): void {
  writeFileSync(STATE_FILE, JSON.stringify({ ...readState(), ...changes }), { mode: 0o600 });
}

/**
 * A code the gateway has not seen yet, or '' before enrolment. Waits for the next
 * 30-second period when this one's code is spent.
 */
export async function nextAdminTOTP(secret = readState().secret): Promise<string> {
  if (!secret) return '';
  const last = readState().lastCounter ?? 0;
  const wait = (last + 1) * TOTP_PERIOD_MS - Date.now();
  if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
  const now = new Date();
  updateState({ lastCounter: Math.floor(now.getTime() / TOTP_PERIOD_MS) });
  return generateTOTP(secret, now);
}

interface LoginResponse {
  token?: string;
  error?: string;
  requires_2fa?: boolean;
}

/**
 * Opens a new admin session through the API and enrols TOTP on the first one. Can wait up
 * to 30 seconds for a fresh code, so a test that calls it needs a longer timeout.
 */
export async function loginAdmin(request: APIRequestContext): Promise<string> {
  if (!ADMIN_PASSWORD) {
    throw new Error('ADMIN_FIRST_PASSWORD env var is required for admin tests');
  }

  const resp = await request.post(`${ADMIN_URL}/admin/auth/login`, {
    data: {
      username: ADMIN_USERNAME,
      password: ADMIN_PASSWORD,
      totp_code: await nextAdminTOTP(),
    },
  });
  const data: LoginResponse = await resp.json();
  if (!data.token) {
    throw new Error(`Admin login failed: ${data.error ?? 'no token in the response'}`);
  }

  if (data.requires_2fa) await setupTOTP(request, data.token);
  return data.token;
}

/** The session the admin specs share, opened again only when it stopped being valid. */
export async function getAdminToken(request: APIRequestContext): Promise<string> {
  const { token } = readState();
  if (token) {
    const status = await request.get(`${ADMIN_URL}/admin/status`, {
      headers: { 'Authorization': `Bearer ${token}` },
    });
    if (status.ok()) return token;
  }
  const fresh = await loginAdmin(request);
  updateState({ token: fresh });
  return fresh;
}

/** Enrols TOTP on the admin account, which the gateway demands before anything else. */
async function setupTOTP(request: APIRequestContext, token: string): Promise<void> {
  const headers = { 'Authorization': `Bearer ${token}` };

  const setupResp = await request.post(`${ADMIN_URL}/admin/admins/me/totp/setup`, { headers });
  const { secret }: { secret?: string } = await setupResp.json();
  if (!secret) throw new Error('TOTP setup returned no secret');

  // A new secret has no spent codes, whatever an earlier deployment left behind.
  updateState({ secret, lastCounter: 0 });
  const verifyResp = await request.post(`${ADMIN_URL}/admin/admins/me/totp/verify`, {
    data: { code: await nextAdminTOTP(secret) },
    headers,
  });
  if (!verifyResp.ok()) throw new Error(`TOTP verify failed: ${await verifyResp.text()}`);
}

/**
 * Signs the page in the way the login form does: the token goes to sessionStorage, and
 * admin.js sends it with every API call. The pages themselves are served without one.
 */
export async function authenticateAdminPage(page: Page, token: string): Promise<void> {
  // The login page is public and gives sessionStorage its origin.
  await page.goto('/admin/login');
  await page.evaluate((t) => sessionStorage.setItem('admin_token', t), token);
}

/**
 * Navigate to an admin page (assumes authenticateAdminPage was already called).
 */
export async function gotoAdminPage(page: Page, path: string): Promise<void> {
  await page.goto(path);
  await page.waitForLoadState('networkidle');
}
