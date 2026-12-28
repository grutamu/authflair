// Walks through the interface in a real browser with a virtual passkey, against `wrangler dev`.
//   npm run build && CHROMIUM=/path/to/chromium npm run test:e2e
// Set SCREENSHOTS to a directory to keep pictures of the pages.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from '@playwright/test';
import * as oidc from 'openid-client';

const ORIGIN = 'http://localhost:8787';
const APP = 'http://localhost:8788';
const SETUP_TOKEN = 'local-dev-only-setup-token';
const state = await mkdtemp(path.join(tmpdir(), 'authflair-e2e-'));
const server = spawn('npx', ['wrangler', 'dev', '--port', '8787', '--persist-to', state, '--var', `SETUP_TOKEN:${SETUP_TOKEN}`, '--var', 'ENCRYPTION_KEY:local-dev-only-0123456789abcdef0123456789abcdef'], { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
let log = '';
for (const stream of [server.stdout, server.stderr]) stream.on('data', (chunk) => (log += chunk));

// The app that people sign in to. It only has to show the callback it received.
let resolveCallback;
const app = createServer((request, response) => {
  response.setHeader('content-type', 'text/html');
  response.end('<!doctype html><title>Photos</title><h1>Welcome to Photos</h1>');
  if (request.url.startsWith('/callback')) resolveCallback?.(new URL(request.url, APP));
}).listen(8788);

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
const problems = [];

async function device(options = {}) {
  const context = await browser.newContext({ viewport: { width: 1180, height: 860 }, ...options });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('console', (message) => message.type() === 'error' && !/status of 40[0139]/.test(message.text()) && problems.push(message.text()));
  page.on('pageerror', (error) => problems.push(String(error)));
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
  return page;
}

const shot = async (page, name) => {
  if (!process.env.SCREENSHOTS) return;
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(150);
  await page.screenshot({ path: path.join(process.env.SCREENSHOTS, `${name}.png`), fullPage: true });
};
const step = async (name, run) => {
  try {
    await run();
    console.log(`ok   ${name}`);
  } catch (error) {
    console.error(`FAIL ${name}`);
    throw error;
  }
};
const click = (page, name) => page.getByRole('button', { name, exact: true }).click();
/**
 * Clicks a button the moment `open` makes it appear, and again as the window comes to the front. Neither may reach the server, because the person can't
 * have read the page by then (GHSA-hc9r-cfgp-8fg8).
 */
const ignoresEarlyClicks = async (page, name, endpoint, open) => {
  const sent = [];
  const onRequest = (request) => request.method() === 'POST' && endpoint.test(request.url()) && sent.push(request.url());
  page.on('request', onRequest);
  const script = await page.addInitScript((label) => {
    new MutationObserver((_changes, observer) => {
      const button = [...document.querySelectorAll('button')].find((candidate) => candidate.textContent === label);
      if (!button) return;
      observer.disconnect();
      button.click();
      window.clickedOnAppearing = true;
    }).observe(document, { childList: true, subtree: true });
  }, name);
  await open();
  await page.waitForFunction(() => window.clickedOnAppearing);
  await script.dispose();
  await page.waitForTimeout(300);
  assert.deepEqual(sent, [], `"${name}" accepted a click the moment it appeared`);

  const button = page.getByRole('button', { name, exact: true });
  // The trial waits until the button accepts clicks, so only the focus event can make it ignore the next one.
  await button.click({ trial: true });
  await button.evaluate((element) => {
    window.dispatchEvent(new Event('focus'));
    element.click();
  });
  await page.waitForTimeout(300);
  assert.deepEqual(sent, [], `"${name}" accepted a click as the window came to the front`);
  page.off('request', onRequest);
};
const heading = (page, name) => page.getByRole('heading', { name, exact: true }).waitFor();

let failed = false;
try {
  for (let i = 0; ; i++) {
    if (await fetch(`${ORIGIN}/healthz`).then((r) => r.ok, () => false)) break;
    if (i > 120) throw new Error('wrangler dev did not start');
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  const page = await device();

  await step('set up the first admin with a passkey', async () => {
    await page.goto(ORIGIN);
    await heading(page, 'Set up Authflair');
    await shot(page, 'setup');
    await page.getByLabel('Setup token').fill(SETUP_TOKEN);
    await page.getByLabel('Username').fill('ada');
    await page.getByLabel('Email').fill('ada@example.com');
    await page.getByLabel('First name').fill('Ada');
    await page.getByLabel('Last name').fill('Lovelace');
    await click(page, 'Create admin account');
    await heading(page, 'Add a passkey');
    await click(page, 'Add passkey');
    await heading(page, 'Apps');
  });

  await step('add a group, a user and a claim', async () => {
    await page.goto(`${ORIGIN}/admin/groups`);
    await click(page, 'Add group');
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name', { exact: true }).fill('Family');
    await dialog.getByLabel('Name sent to apps').fill('family');
    await dialog.getByRole('button', { name: 'Add group' }).click();
    await heading(page, 'Members');

    await page.goto(`${ORIGIN}/admin/users`);
    await click(page, 'Add user');
    await dialog.getByLabel('First name').fill('Grace');
    await dialog.getByLabel('Last name').fill('Hopper');
    await dialog.getByLabel('Username').fill('grace');
    await dialog.getByLabel('Email', { exact: true }).fill('grace@example.com');
    await dialog.getByRole('button', { name: 'Add user' }).click();
    await heading(page, 'Grace Hopper');
    await page.getByLabel('Family').check();
    await click(page, 'Save groups');
    await page.getByText('Groups saved').waitFor();
    await click(page, 'Add claim');
    await page.getByLabel('Claim name').fill('photo_role');
    await page.getByLabel('Claim value').fill('editor');
    await click(page, 'Save claims');
    await page.getByText('Claims saved').waitFor();
    await shot(page, 'admin-user');
  });

  let loginLink;
  await step('create a login link', async () => {
    await click(page, 'Create login link');
    loginLink = await page.locator('.reveal code').innerText();
    assert.match(loginLink, /^http:\/\/localhost:8787\/lc\//);
  });

  let clientId;
  let secret;
  await step('add an app', async () => {
    await page.goto(`${ORIGIN}/admin/apps`);
    await click(page, 'Add app');
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name', { exact: true }).fill('Photos');
    await dialog.getByLabel('Callback URLs').fill(`${APP}/callback`);
    await dialog.getByLabel('Launch URL').fill(APP);
    await shot(page, 'admin-add-app');
    await dialog.getByRole('button', { name: 'Add app' }).click();
    await heading(page, 'Photos was added');
    [clientId, secret] = await page.locator('.reveal code').allInnerTexts();
    await page.getByRole('link', { name: 'Open settings' }).click();
    await heading(page, 'Connection');
    await page.getByLabel('Limit to groups').check();
    await page.getByLabel('Family').check();
    await click(page, 'Save access');
    await page.getByText('Access saved').waitFor();
    await shot(page, 'admin-app');
  });

  const config = await oidc.discovery(new URL(ORIGIN), clientId, secret, undefined, { execute: [oidc.allowInsecureRequests] });
  const signInToApp = async (target, during) => {
    const verifier = oidc.randomPKCECodeVerifier();
    const expected = { pkceCodeVerifier: verifier, expectedState: oidc.randomState(), expectedNonce: oidc.randomNonce(), idTokenExpected: true };
    const callback = new Promise((resolve) => (resolveCallback = resolve));
    const open = async () => target.goto(oidc.buildAuthorizationUrl(config, {
      redirect_uri: `${APP}/callback`, scope: 'openid profile email groups offline_access', state: expected.expectedState, nonce: expected.expectedNonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256',
    }).href);
    await (during ? during(open) : open());
    const url = await Promise.race([callback, new Promise((_, reject) => setTimeout(() => reject(new Error('The app got no callback')), 10_000))]);
    return oidc.authorizationCodeGrant(config, url, expected);
  };

  const phone = await device({ viewport: { width: 390, height: 844 } });
  await step('sign a user in with the link, and have them add a passkey', async () => {
    await ignoresEarlyClicks(phone, 'Sign in', /\/one-time-access-token$/, () => phone.goto(loginLink));
    await heading(phone, 'Use your login link');
    await click(phone, 'Sign in');
    await heading(phone, 'Add a passkey');
    await shot(phone, 'phone-add-passkey');
    await click(phone, 'Add passkey');
    await heading(phone, 'Apps');
    await shot(phone, 'phone-apps');
  });

  await step('sign in to the app with a certified OIDC client library', async () => {
    const tokens = await signInToApp(phone, async (open) => {
      await ignoresEarlyClicks(phone, 'Allow', /\/api\/oidc\/interactions\//, open);
      await heading(phone, 'Allow Photos?');
      await shot(phone, 'phone-consent');
      await click(phone, 'Allow');
      await heading(phone, 'Welcome to Photos');
    });
    const claims = tokens.claims();
    assert.deepEqual([claims.preferred_username, claims.groups, claims.photo_role], ['grace', ['family'], 'editor']);
    const info = await oidc.fetchUserInfo(config, tokens.access_token, claims.sub);
    assert.equal(info.email, 'grace@example.com');
    const refreshed = await oidc.refreshTokenGrant(config, tokens.refresh_token);
    assert.ok(refreshed.access_token);
  });

  await step('sign in from the app with a passkey and no second permission screen', async () => {
    await phone.goto(`${ORIGIN}/logout`);
    await click(phone, 'Sign out');
    await heading(phone, 'You’re signed out');
    await signInToApp(phone, async (open) => {
      await open();
      await heading(phone, 'Sign in to Photos');
      await shot(phone, 'phone-login');
      await click(phone, 'Sign in with a passkey');
      await heading(phone, 'Welcome to Photos');
    });
  });

  await step('keep people without the group out', async () => {
    const callback = signInToApp(page, async (open) => {
      await open();
      await heading(page, 'No access to Photos');
      await shot(page, 'no-access');
      await click(page, 'Back to Photos');
    });
    await assert.rejects(callback, { error: 'access_denied' });
  });

  await step('sign in another device by approving it', async () => {
    const tv = await device();
    await tv.goto(`${ORIGIN}/login`);
    await shot(tv, 'login');
    await click(tv, 'Approve on another device');
    const code = await tv.locator('.user-code').innerText();
    await shot(tv, 'login-other-device');
    await ignoresEarlyClicks(phone, 'Sign it in', /\/verification\/decision$/, () => phone.goto(`${ORIGIN}/link?code=${code}`));
    await heading(phone, 'Sign in another device?');
    await shot(phone, 'phone-link');
    await click(phone, 'Sign it in');
    await heading(phone, 'Signed in');
    await heading(tv, 'Apps');
    await tv.context().close();
  });

  await step('ask for the passkey again before a sensitive change', async () => {
    await page.goto(`${ORIGIN}/account`);
    await click(page, 'Create key');
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name').fill('Assistant');
    await dialog.getByLabel('users:read').check();
    // Stands in for waiting 15 minutes. The server's own check is covered by the unit tests.
    let answered = false;
    await page.route('**/api/api-keys', async (route) => {
      if (answered || route.request().method() !== 'POST') return route.continue();
      answered = true;
      await route.fulfill({ status: 403, contentType: 'application/problem+json', body: JSON.stringify({ code: 'sudo_required', detail: 'Confirm' }) });
    });
    await dialog.getByRole('button', { name: 'Create key' }).click();
    await heading(page, 'Confirm it’s you');
    await shot(page, 'confirm');
    await click(page, 'Use passkey');
    await page.getByText('Your new API key').waitFor();
    await shot(page, 'account');
  });

  await step('look right in every remaining page, also in dark mode', async () => {
    for (const [name, url, title] of [['apps', '/', 'Apps'], ['activity', '/activity', 'Activity'], ['admin-users', '/admin/users', 'Users'], ['admin-apps', '/admin/apps', 'Apps'], ['admin-invites', '/admin/invites', 'Invites'], ['admin-audit', '/admin/audit', 'Audit log'], ['admin-settings', '/admin/settings', 'Settings'], ['error', '/error?code=invalid_redirect_uri', 'Sign-in failed']]) {
      await page.goto(ORIGIN + url);
      await heading(page, title);
      await page.waitForLoadState('networkidle');
      await shot(page, name);
    }
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.goto(`${ORIGIN}/admin/apps/${clientId}`);
    await heading(page, 'Connection');
    await shot(page, 'dark-admin-app');
    await phone.emulateMedia({ colorScheme: 'dark' });
    await phone.goto(`${ORIGIN}/account`);
    await heading(phone, 'Passkeys');
    await phone.waitForLoadState('networkidle');
    await shot(phone, 'dark-phone-account');
    for (const target of [page, phone]) {
      const overflow = await target.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.equal(overflow, 0, 'The page scrolls sideways');
    }
  });

  assert.deepEqual(problems, [], 'The browser console has errors');
} catch (error) {
  failed = true;
  console.error(error);
  console.error('Browser console:', problems);
  console.error(log.slice(-3000));
  for (const context of browser.contexts()) for (const [i, target] of context.pages().entries()) if (process.env.SCREENSHOTS) await target.screenshot({ path: path.join(process.env.SCREENSHOTS, `failure-${browser.contexts().indexOf(context)}-${i}.png`) }).catch(() => {});
} finally {
  await browser.close();
  app.close();
  process.kill(-server.pid);
  await rm(state, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
