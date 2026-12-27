// Signs in to a real, throwaway Grafana through a local Authflair, with roles taken from a group.
//   npm run build && CHROMIUM=/path/to/chromium node test/e2e/grafana.mjs [grafana-version]
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from '@playwright/test';

const ORIGIN = 'http://localhost:8787';
const GRAFANA = 'http://localhost:3000';
const CONTAINER = 'authflair-e2e-grafana';
const version = process.argv[2] ?? 'latest';
const state = await mkdtemp(path.join(tmpdir(), 'authflair-grafana-'));
const server = spawn('npx', ['wrangler', 'dev', '--port', '8787', '--persist-to', state, '--var', 'SETUP_TOKEN:local-dev-only-setup-token', '--var', 'ENCRYPTION_KEY:local-dev-only-0123456789abcdef0123456789abcdef'], { stdio: 'ignore', detached: true });
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const up = async (url) => {
  for (let i = 0; i < 120; i++) {
    if (await fetch(url).then((r) => r.ok, () => false)) return;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`${url} did not start`);
};

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
let failed = false;
try {
  await up(`${ORIGIN}/healthz`);
  const page = await (await browser.newContext()).newPage();
  page.setDefaultTimeout(15_000);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
  await page.goto(ORIGIN);
  await page.getByLabel('Setup token').fill('local-dev-only-setup-token');
  await page.getByLabel('Username').fill('ada');
  await page.getByLabel('Email').fill('ada@example.com');
  await page.getByRole('button', { name: 'Create admin account' }).click();
  await page.getByRole('button', { name: 'Add passkey' }).click();
  await page.getByRole('heading', { name: 'Apps', exact: true }).waitFor();

  const api = (method, url, body) => page.evaluate(async ([m, u, b]) => {
    const r = await fetch(u, { method: m, headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
    if (!r.ok) throw new Error(`${u}: ${r.status} ${await r.text()}`);
    return r.status === 204 ? undefined : r.json();
  }, [method, url, body]);
  const client = await api('POST', '/api/admin/clients', { name: 'grafana', callbackURLs: [`${GRAFANA}/login/generic_oauth`], launchURL: GRAFANA });
  const group = await api('POST', '/api/admin/user-groups', { name: 'grafana-admins', friendlyName: 'Grafana admins' });
  const me = await page.evaluate(() => fetch('/api/users/me').then((r) => r.json()));
  await api('PUT', `/api/admin/user-groups/${group.id}/users`, { userIds: [me.id] });

  const settings = {
    GF_SERVER_ROOT_URL: GRAFANA, GF_AUTH_GENERIC_OAUTH_ENABLED: 'true', GF_AUTH_GENERIC_OAUTH_NAME: 'Authflair', GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP: 'true',
    GF_AUTH_GENERIC_OAUTH_CLIENT_ID: client.id, GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET: client.createdSecret.secret, GF_AUTH_GENERIC_OAUTH_SCOPES: 'openid profile email groups',
    GF_AUTH_GENERIC_OAUTH_AUTH_URL: `${ORIGIN}/authorize`, GF_AUTH_GENERIC_OAUTH_TOKEN_URL: `${ORIGIN}/api/oidc/token`, GF_AUTH_GENERIC_OAUTH_API_URL: `${ORIGIN}/api/oidc/userinfo`,
    GF_AUTH_GENERIC_OAUTH_USE_PKCE: 'true', GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH: "contains(groups[*], 'grafana-admins') && 'Admin' || 'Viewer'",
  };
  docker('run', '-d', '--rm', '--name', CONTAINER, '--network', 'host', ...Object.entries(settings).flatMap(([k, v]) => ['-e', `${k}=${v}`]), `grafana/grafana:${version}`);
  await up(`${GRAFANA}/api/health`);

  await page.goto(`${GRAFANA}/login/generic_oauth`);
  await page.getByRole('button', { name: 'Allow', exact: true }).click();
  await page.waitForURL((url) => url.origin === GRAFANA && !url.pathname.startsWith('/login'));
  const user = await page.evaluate(() => fetch('/api/user').then((r) => r.json()));
  const orgs = await page.evaluate(() => fetch('/api/user/orgs').then((r) => r.json()));
  assert.deepEqual([user.email, orgs[0].role], ['ada@example.com', 'Admin']);
  console.log(`ok   Grafana ${version}: signed in as ${user.login} with the role ${orgs[0].role}, taken from the group`);
  // Leaves first, because Grafana keeps loading and would interrupt the next navigation.
  await page.goto('about:blank');
  await page.context().clearCookies({ name: 'grafana_session' });
  await page.goto(`${GRAFANA}/login/generic_oauth`);
  await page.waitForURL((url) => url.origin === GRAFANA && !url.pathname.startsWith('/login'));
  console.log('ok   Signed in again without another permission screen');
} catch (error) {
  failed = true;
  console.error(error);
  try { console.error(docker('logs', '--tail', '25', CONTAINER)); } catch { /* Not started */ }
} finally {
  await browser.close();
  try { docker('rm', '-f', CONTAINER); } catch { /* Not started */ }
  process.kill(-server.pid);
  await rm(state, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
