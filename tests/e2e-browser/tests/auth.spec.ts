import { test, expect } from '@playwright/test';
import { uniqueEmail, testPassword, register, registerAndVerify, login, logout } from './helpers/auth';
import { deleteAllMessages, waitForCode } from './helpers/mailpit';

test.describe('Authentication', () => {
  test.beforeEach(async () => {
    await deleteAllMessages();
  });

  test('register new user', async ({ page }) => {
    const email = uniqueEmail();
    await register(page, email, testPassword());

    // Should see success message
    await expect(page.getByText('Account Created')).toBeVisible();
    await expect(page.getByText('Check your email')).toBeVisible();
  });

  test('login with valid credentials', async ({ page }) => {
    const email = uniqueEmail();
    const pw = testPassword();
    await registerAndVerify(page, email, pw);
    await deleteAllMessages();

    await login(page, email, pw);

    // Should be logged in — nav bar shows Sign Out and email
    await expect(page.getByText('Sign Out')).toBeVisible();
    await expect(page.getByRole('navigation').getByText(email)).toBeVisible();
  });

  test('login with wrong password shows error', async ({ page }) => {
    const email = uniqueEmail();
    await registerAndVerify(page, email, testPassword());

    await page.goto('/login');
    await page.locator('#vault42-login-email').fill(email);
    await page.locator('#vault42-login-password').fill('wrongpassword12345');
    await page.locator('button[type="submit"]:has-text("Sign In")').click();

    await expect(page.getByText('Invalid email or password')).toBeVisible({ timeout: 10_000 });
  });

  test('login with email OTP', async ({ page }) => {
    const email = uniqueEmail();
    const pw = testPassword();
    await registerAndVerify(page, email, pw);
    await deleteAllMessages();

    await page.goto('/login');
    await page.locator('#vault42-login-email').fill(email);
    await page.locator('#vault42-login-password').fill(pw);
    await page.locator('button[type="submit"]:has-text("Sign In")').click();

    // Should see email OTP form (not TOTP)
    await expect(page.locator('#vault42-email-otp-code')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('Email Verification Code')).toBeVisible();

    // The TOTP form label should NOT be visible
    await expect(page.getByText('Authentication Code')).not.toBeVisible();

    // Get OTP from Mailpit
    const code = await waitForCode(email);
    await page.locator('#vault42-email-otp-code').fill(code);
    await page.locator('button:has-text("Verify Code")').click();

    // Should be logged in (may land on MFA onboarding or home)
    await expect(page.getByText('Sign Out')).toBeVisible({ timeout: 10_000 });
  });

  test('logout redirects to login', async ({ page }) => {
    const email = uniqueEmail();
    const pw = testPassword();
    await registerAndVerify(page, email, pw);
    await deleteAllMessages();
    await login(page, email, pw);

    await logout(page);

    // Should be on login page
    await expect(page.locator('#vault42-login-email')).toBeVisible();
  });

  test('a social sign-in callback nobody asked for is refused', async ({ page }) => {
    const exchanges: string[] = [];
    page.on('request', (r) => {
      if (r.url().includes('/auth/oauth2/exchange')) exchanges.push(r.url());
    });

    for (const fragment of ['code=planted', 'code=planted&state=', 'code=planted&state=made-up']) {
      await page.goto('/login');
      await page.goto(`/oauth/callback#${fragment}`);
      await expect(page.getByRole('main').getByRole('alert')).toBeVisible({ timeout: 10_000 });
    }
    expect(exchanges).toEqual([]);
  });
});
