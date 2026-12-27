// Runs the OpenID Foundation's official conformance suite against a local Authflair, and plays the person in front of the browser.
//   npm run build && CHROMIUM=/path/to/chromium npm run test:conformance
// Needs Docker, and the ports 8080, 8443, 8787 and 27017. The suite's reports end up in .conformance/.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium, request } from '@playwright/test';

const SUITE_VERSION = 'release-v5.3.6';
const SUITE = 'https://localhost.emobix.co.uk:8443';
const ORIGIN = 'https://localhost:8787';
const OUTPUT_DIR = path.resolve('.conformance');
const SETUP_TOKEN = 'local-dev-only-setup-token';
const client = '[client_registration=static_client]';
const plans = {
  basic: `oidcc-basic-certification-test-plan[server_metadata=discovery]${client}`,
  config: 'oidcc-config-certification-test-plan',
  'form-post': `oidcc-formpost-basic-certification-test-plan[server_metadata=discovery]${client}`,
  'rp-initiated-logout': `oidcc-rp-initiated-logout-certification-test-plan${client}[response_type=code]`,
};
// What a page has to show before its picture is sent as proof, by the condition that asks for it.
const proofs = {
  ExpectRedirectUriErrorPage: /^Sign-in failed$/,
  ExpectSecondLoginPage: /^(Confirm it’s you|Sign in to .+)$/,
  ExpectSuccessfulLogoutPage: /^You’re signed out$/,
  ExpectInvalidIdTokenHintErrorPage: /^Sign out\?$/,
  ExpectIdTokenHintRequiredErrorPage: /^Sign out\?$/,
  ExpectPostLogoutRedirectUriNotRegisteredErrorPage: /^(Sign out\?|You’re signed out)$/,
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const ok = async (response) => {
  if (!response.ok()) throw new Error(`${response.url()} failed: ${response.status()} ${await response.text()}`);
  return response;
};
async function compose(args, output = 'inherit') {
  const child = spawn('docker', ['compose', '-f', 'test/conformance/docker-compose.yml', ...args], { stdio: ['ignore', output, output], env: { ...process.env, SUITE_VERSION, OUTPUT_DIR } });
  return (await once(child, 'exit'))[0];
}

async function withAuthenticator(context, credentials = []) {
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
  // Every browser holds a copy of the same passkey. Later copies have to count higher than the ones before.
  for (const credential of credentials) await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: { ...credential, signCount: Math.floor((Date.now() - 1798000000000) / 50) } });
  return { page, export: async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials };
}

/** Clicks through whatever Authflair shows, like a person who agrees to everything. */
async function followPages(page, onPage) {
  const action = page.getByRole('button', { name: /^(Sign in with a passkey|Use passkey|Allow|Continue as .+|Sign out)$/, disabled: false }).first();
  const callback = page.getByRole('heading', { name: 'Response received' });
  const end = page.getByRole('heading', { name: /^(Sign-in failed|You’re signed out)$/ });
  for (;;) {
    await action.or(end).or(callback).first().waitFor();
    if (await callback.isVisible()) return;
    const heading = await page.locator('.badge h1').innerText();
    await onPage(heading);
    if (await end.isVisible()) return;
    await action.click();
    // Until the next page has replaced this one
    await page.waitForFunction((old) => document.querySelector('.badge h1')?.textContent !== old, heading);
  }
}

async function visit(page, suite, moduleId, { url, method }) {
  const log = await (await suite.get(`/api/log/${moduleId}`)).json();
  const wanted = log.find((entry) => entry.upload);
  if (method === 'POST') {
    await page.evaluate((href) => {
      const target = new URL(href);
      const form = Object.assign(document.createElement('form'), { method: 'POST', action: target.origin + target.pathname });
      for (const [name, value] of target.searchParams) form.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }));
      document.body.append(form);
      form.submit();
    }, url);
  } else {
    await page.goto(url);
  }
  let picture;
  await followPages(page, async (heading) => {
    if (wanted && proofs[wanted.src]?.test(heading)) picture = await page.screenshot({ type: 'jpeg', quality: 80 });
  });
  if (picture) await ok(await suite.post(`/api/log/${moduleId}/images/${wanted.upload}`, { headers: { 'content-type': 'text/plain' }, data: `data:image/jpeg;base64,${picture.toString('base64')}` }));
}

async function playUser(browser, suite, moduleId, credentials) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
  context.setDefaultTimeout(15_000);
  const { page } = await withAuthenticator(context, credentials);
  try {
    let last = Date.now();
    for (;;) {
      const { status } = await (await suite.get(`/api/info/${moduleId}`)).json();
      if (status === 'FINISHED' || status === 'INTERRUPTED') return;
      const { browser: asked } = await (await suite.get(`/api/runner/${moduleId}`)).json();
      const next = asked.urlsWithMethod[0];
      if (!next) {
        if (Date.now() - last > 60_000) throw new Error('the page it wants a picture of never came');
        await sleep(200);
        continue;
      }
      await suite.post(`/api/runner/browser/${moduleId}/visit`, { params: { url: next.url } });
      await visit(page, suite, moduleId, next);
      last = Date.now();
    }
  } catch (error) {
    await page.screenshot({ path: path.join(OUTPUT_DIR, `stuck-${moduleId}.png`) }).catch(() => {});
    await suite.delete(`/api/runner/${moduleId}`);
    throw new Error(`Module ${moduleId} got stuck at ${page.url().slice(0, 100)}: ${String(error).split('\n')[0]}`);
  } finally {
    await context.close();
  }
}

rmSync(OUTPUT_DIR, { recursive: true, force: true });
mkdirSync(OUTPUT_DIR, { recursive: true });
const state = await mkdtemp(path.join(tmpdir(), 'authflair-conformance-'));
const server = spawn('npx', ['wrangler', 'dev', '--port', '8787', '--local-protocol', 'https', '--persist-to', state, '--var', `APP_URL:${ORIGIN}`, '--var', `SETUP_TOKEN:${SETUP_TOKEN}`, '--var', 'ENCRYPTION_KEY:local-dev-only-0123456789abcdef0123456789abcdef'], {
  stdio: ['ignore', openSync(path.join(OUTPUT_DIR, 'authflair.log'), 'w'), 'inherit'], detached: true,
});
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
let exitCode = 1;
try {
  const app = await request.newContext({ baseURL: ORIGIN, ignoreHTTPSErrors: true });
  for (let i = 0; ; i++) {
    if (await app.get('/healthz').then((r) => r.ok(), () => false)) break;
    if (i > 100) throw new Error('wrangler dev did not start');
    await sleep(500);
  }
  await compose(['down', '-v']);
  if (await compose(['up', '-d', '--wait', 'server', 'nginx'])) throw new Error('The conformance suite did not start');

  const setup = await browser.newContext({ ignoreHTTPSErrors: true });
  const admin = await withAuthenticator(setup);
  await admin.page.goto(ORIGIN);
  await admin.page.getByLabel('Setup token').fill(SETUP_TOKEN);
  await admin.page.getByLabel('Username').fill('ada');
  await admin.page.getByLabel('Email').fill('ada@example.com');
  await admin.page.getByLabel('First name').fill('Ada');
  await admin.page.getByLabel('Last name').fill('Lovelace');
  await admin.page.getByRole('button', { name: 'Create admin account' }).click();
  await admin.page.getByRole('button', { name: 'Add passkey' }).click();
  await admin.page.getByRole('heading', { name: 'Apps', exact: true }).waitFor();
  const credentials = await admin.export();

  const createClient = async (alias, name) => {
    const base = `${SUITE}/test/a/${alias}`;
    const created = await admin.page.evaluate(async (body) => {
      const response = await fetch('/api/admin/clients', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      return response.json();
    }, { name, callbackURLs: [`${base}/callback`], logoutCallbackURLs: [`${base}/post_logout_redirect`] });
    return { client_id: created.id, client_secret: created.createdSecret.secret };
  };
  for (const alias of Object.keys(plans)) {
    const first = await createClient(alias, `Conformance ${alias}`);
    writeFileSync(path.join(OUTPUT_DIR, `${alias}.json`), JSON.stringify({
      alias, description: `Authflair ${alias}`, server: { discoveryUrl: `${ORIGIN}/.well-known/openid-configuration` },
      client: first, client_secret_post: first, client2: await createClient(alias, `Conformance ${alias} 2`),
    }));
  }

  let finished;
  // One module at a time, because all of them share one address and would run into the rate limits.
  const runner = compose(['run', '--build', '--rm', 'runner', '--no-parallel', '--verbose', '--expected-failures-file=/expected/failures.json', '--expected-skips-file=/expected/skips.json', ...process.argv.slice(2), ...Object.entries(plans).flatMap(([alias, plan]) => [plan, `${alias}.json`])])
    .then((code) => (finished = code));
  const suite = await request.newContext({ baseURL: SUITE, ignoreHTTPSErrors: true });
  const modules = new Map();
  const errors = [];
  while (finished === undefined) {
    const running = await suite.get('/api/runner/running').then((r) => r.json(), () => []);
    for (const id of running) if (!modules.has(id)) modules.set(id, playUser(browser, suite, id, credentials).catch((error) => errors.push(error.message)));
    await sleep(200);
  }
  await Promise.all([runner, ...modules.values()]);
  const { data } = await (await suite.get('/api/plan?length=100')).json();
  for (const plan of data) writeFileSync(path.join(OUTPUT_DIR, `${plan.config.alias}.zip`), await (await ok(await suite.get(`/api/plan/exporthtml/${plan._id}`))).body());
  for (const error of errors) console.error(error);
  exitCode = errors.length ? 1 : finished;
} catch (error) {
  console.error(error);
} finally {
  await browser.close();
  await compose(['logs', '--no-color', 'server'], openSync(path.join(OUTPUT_DIR, 'suite.log'), 'w'));
  await compose(['down', '-v']);
  process.kill(-server.pid);
  await rm(state, { recursive: true, force: true });
}
process.exit(exitCode);
