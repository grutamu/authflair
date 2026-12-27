// Has the OpenID Foundation's conformance suite test a local Authflair, with a browser that does what the suite asks a person to do.
//   npm run build && CHROMIUM=/path/to/chromium npm run test:conformance [-- basic config form-post logout]
// Needs Docker and the ports 8080, 8443, 8787 and 27017. The suite's reports go to .conformance/.
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { chromium } from '@playwright/test';
import { known } from './known.mjs';

const AUTHFLAIR = 'https://localhost:8787';
const SUITE = 'https://localhost.emobix.co.uk:8443';
const SETUP_TOKEN = 'local-dev-only-setup-token';
const REPORTS = path.resolve('.conformance');
const PATIENCE = 60_000;

const registered = { client_registration: 'static_client' };
const PROFILES = {
  basic: ['oidcc-basic-certification-test-plan', { ...registered, server_metadata: 'discovery' }],
  config: ['oidcc-config-certification-test-plan'],
  'form-post': ['oidcc-formpost-basic-certification-test-plan', { ...registered, server_metadata: 'discovery' }],
  logout: ['oidcc-rp-initiated-logout-certification-test-plan', { ...registered, response_type: 'code' }],
};

// What a person who agrees to everything clicks, by the title of the page. Without a button, that page is the end of the road.
const PAGES = [
  [/^Sign in to /, 'Sign in with a passkey'],
  [/^Confirm it’s you$/, 'Use passkey'],
  [/^Continue to /, /^Continue as /],
  [/^Allow .+\?$/, 'Allow'],
  [/^Sign out\?$/, 'Sign out'],
  [/^You’re signed out$/, null],
  [/^Sign-in failed$/, null],
];

// The page that has to be in a picture the suite wants, by the name of its check. The suite itself takes any picture. The first match counts.
const EVIDENCE = [
  [/SecondLogin/, /^(Confirm it’s you|Sign in to .+)$/],
  [/SuccessfulLogout/, /^You’re signed out$/],
  [/NotRegistered/, /^(Sign out\?|You’re signed out)$/],
  [/IdTokenHint/, /^Sign out\?$/],
  [/RedirectUri/, /^Sign-in failed$/],
];

async function until(what, check, patience = PATIENCE) {
  for (const deadline = Date.now() + patience; Date.now() < deadline; await pause(250)) {
    const found = await check().catch(() => undefined);
    if (found) return found;
  }
  throw new Error(`Gave up waiting for ${what}`);
}

const docker = (args, stdio = 'inherit') =>
  execFileSync('docker', ['compose', '-f', 'test/conformance/suite.yml', ...args], { stdio, env: { ...process.env, SUITE_VERSION: 'release-v5.3.6' } });

/** One browser with one passkey, for the whole run. */
class Person {
  static async meet(browser) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
    context.setDefaultTimeout(PATIENCE / 2);
    const page = await context.newPage();
    const devtools = await context.newCDPSession(page);
    await devtools.send('WebAuthn.enable');
    await devtools.send('WebAuthn.addVirtualAuthenticator', { options: { transport: 'internal', protocol: 'ctap2', isUserVerified: true, hasUserVerification: true, hasResidentKey: true } });
    return Object.assign(new Person(), { context, page });
  }

  async becomeAdmin() {
    const { page } = this;
    await page.goto(AUTHFLAIR);
    for (const [label, value] of [['Setup token', SETUP_TOKEN], ['Username', 'ada'], ['Email', 'ada@example.com'], ['First name', 'Ada'], ['Last name', 'Lovelace']]) {
      await page.getByLabel(label).fill(value);
    }
    await page.getByRole('button', { name: 'Create admin account' }).click();
    await page.getByRole('button', { name: 'Add passkey' }).click();
    await page.getByRole('heading', { name: 'Apps', exact: true }).waitFor();
  }

  async addApp(profile, name) {
    const callbackURLs = [`${SUITE}/test/a/${profile}/callback`];
    const logoutCallbackURLs = [`${SUITE}/test/a/${profile}/post_logout_redirect`];
    const response = await this.context.request.post(`${AUTHFLAIR}/api/admin/clients`, { headers: { origin: AUTHFLAIR }, data: { name, callbackURLs, logoutCallbackURLs } });
    if (!response.ok()) throw new Error(`Adding an app returned ${response.status()}: ${await response.text()}`);
    const { id, createdSecret } = await response.json();
    return { client_id: id, client_secret: createdSecret.secret };
  }

  async startOver() {
    await this.page.goto('about:blank');
    await this.context.clearCookies();
  }

  /** Opens an address of Authflair and answers each page that comes up. Returns their titles and pictures, in order. */
  async open({ url, method }) {
    const { page } = this;
    if (method === 'POST') {
      const target = new URL(url);
      await page.setContent('<form method="post"></form>');
      await page.locator('form').evaluate((form, { action, fields }) => {
        form.action = action;
        for (const [name, value] of fields) {
          const input = form.appendChild(document.createElement('input'));
          input.name = name;
          input.value = value;
        }
        form.submit();
      }, { action: target.origin + target.pathname, fields: [...target.searchParams] });
    } else {
      await page.goto(url);
    }

    const seen = [];
    for (;;) {
      const title = await this.nextPage(seen.at(-1)?.title);
      if (title === undefined) {
        // The suite's own page still has to pass on what it received.
        await page.waitForLoadState('networkidle');
        return seen;
      }
      seen.push({ title, picture: await page.screenshot({ type: 'jpeg', quality: 75 }) });
      const [, button] = PAGES.find(([pattern]) => pattern.test(title));
      if (button === null) return seen;
      await page.getByRole('button', { name: button, exact: true }).click();
    }
  }

  /** The title of the next page that needs an answer, or undefined at the suite. */
  async nextPage(previous) {
    const found = await until(`the page after "${previous ?? 'the start'}"`, async () => {
      if (this.page.url().startsWith(SUITE)) return { arrived: true };
      const title = await this.page.locator('.badge h1').innerText({ timeout: 500 });
      return title !== previous && PAGES.some(([pattern]) => pattern.test(title)) && { title };
    }, PATIENCE / 2);
    return found.title;
  }
}

/** The part of the suite's REST API that a run needs. */
class Suite {
  constructor(http) {
    this.http = http;
  }

  async call(method, address, { query, ...options } = {}) {
    const params = Object.fromEntries(Object.entries(query ?? {}).map(([key, value]) => [key, typeof value === 'string' ? value : JSON.stringify(value)]));
    const response = await this.http.fetch(`${SUITE}/api/${address}`, { method, params, ...options });
    if (!response.ok()) throw new Error(`The suite answered ${response.status()} to ${method} ${address}: ${(await response.text()).slice(0, 300)}`);
    return response;
  }

  json = async (...args) => (await this.call(...args)).json();

  async test(plan, { testModule, variant }, person) {
    const { id } = await this.json('POST', 'runner', { query: { test: testModule, plan, ...(variant ? { variant } : {}) }, headers: { 'content-type': 'application/json' } });
    try {
      await person.startOver();
      for (;;) {
        const step = await until('the suite', async () => {
          const { status } = await this.json('GET', `info/${id}`);
          if (status === 'FINISHED' || status === 'INTERRUPTED') return { status };
          const [visit] = (await this.json('GET', `runner/${id}`)).browser.urlsWithMethod;
          return visit && { visit };
        }, 2 * PATIENCE);
        if (step.status) break;
        // Asked before the visit. Afterwards the suite may already want a picture of the visit after this one.
        const wanted = (await this.json('GET', `log/${id}`)).filter((entry) => entry.upload);
        await this.call('POST', `runner/browser/${id}/visit`, { query: { url: step.visit.url } });
        await this.showEvidence(id, wanted, await person.open(step.visit));
      }
      return this.judge(testModule, (await this.json('GET', `info/${id}`)).result, await this.json('GET', `log/${id}`));
    } catch (error) {
      await person.page.screenshot({ path: path.join(REPORTS, `${testModule}.png`) }).catch(() => {});
      await this.call('DELETE', `runner/${id}`).catch(() => {});
      return [`did not finish: ${error.message.split('\n')[0]}`];
    }
  }

  async showEvidence(id, wanted, seen) {
    // Authflair may answer the app without showing anything. A test that needs a picture anyway never finishes, which is reported too.
    if (!seen.length) return;
    for (const { src, upload } of wanted) {
      const pattern = EVIDENCE.find(([check]) => check.test(src))?.[1];
      const page = pattern && seen.findLast(({ title }) => pattern.test(title));
      if (!page) throw new Error(`${src} wants a picture, but there were only these pages: ${seen.map(({ title }) => title).join(', ')}`);
      await this.call('POST', `log/${id}/images/${upload}`, { headers: { 'content-type': 'text/plain' }, data: `data:image/jpeg;base64,${page.picture.toString('base64')}` });
    }
  }

  /** What is wrong with a finished test, compared with what is known. */
  judge(name, result, log) {
    const { warnings = [], skipped = false } = known[name] ?? {};
    const having = (kind) => [...new Set(log.filter((entry) => entry.result === kind).map((entry) => entry.src))];
    const warned = having('WARNING');
    return [
      ...having('FAILURE').map((check) => `failed ${check}`),
      ...warned.filter((check) => !warnings.includes(check)).map((check) => `warned about ${check}`),
      ...warnings.filter((check) => !warned.includes(check)).map((check) => `no longer warns about ${check}, so take it off the list`),
      ...((result === 'SKIPPED') !== skipped ? [skipped ? 'is no longer skipped, so take it off the list' : 'was skipped'] : []),
      ...(['PASSED', 'WARNING', 'REVIEW', 'SKIPPED'].includes(result) ? [] : [`ended as ${result}`]),
    ];
  }
}

const profiles = process.argv.length > 2 ? process.argv.slice(2) : Object.keys(PROFILES);
const unknown = profiles.filter((name) => !Object.hasOwn(PROFILES, name));
if (unknown.length) {
  console.error(`No such profile: ${unknown.join(', ')}. There are ${Object.keys(PROFILES).join(', ')}.`);
  process.exit(1);
}

rmSync(REPORTS, { recursive: true, force: true });
mkdirSync(REPORTS);
const state = mkdtempSync(path.join(tmpdir(), 'authflair-conformance-'));
const vars = { APP_URL: AUTHFLAIR, SETUP_TOKEN, ENCRYPTION_KEY: 'local-dev-only-0123456789abcdef0123456789abcdef' };
const log = openSync(path.join(REPORTS, 'authflair.log'), 'w');
const server = spawn('npx', ['wrangler', 'dev', '--port', '8787', '--local-protocol', 'https', '--persist-to', state, ...Object.entries(vars).flatMap(([name, value]) => ['--var', `${name}:${value}`])], { stdio: ['ignore', log, log], detached: true });
let browser;
let problems = 0;
try {
  docker(['up', '--detach']);
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  const person = await Person.meet(browser);
  const suite = new Suite(person.context.request);
  await until('Authflair to start', async () => (await person.context.request.get(`${AUTHFLAIR}/healthz`)).ok());
  await until('the suite to start', () => suite.json('GET', 'runner/available'), 4 * PATIENCE);

  await person.becomeAdmin();
  const plans = [];
  for (const profile of profiles) {
    const [planName, variant] = PROFILES[profile];
    const client = await person.addApp(profile, `Suite ${profile}`);
    const data = {
      alias: profile, description: `Authflair, ${profile}`, server: { discoveryUrl: `${AUTHFLAIR}/.well-known/openid-configuration` },
      client, client_secret_post: client, client2: await person.addApp(profile, `Suite ${profile}, second app`),
    };
    plans.push({ profile, ...(await suite.json('POST', 'plan', { query: { planName, ...(variant ? { variant } : {}) }, data })) });
  }

  for (const { profile, id, modules } of plans) {
    // One at a time. They all come from one address, which Authflair limits.
    for (const module of modules) {
      const wrong = await suite.test(id, module, person);
      problems += wrong.length;
      console.log(`${wrong.length ? 'FAIL' : 'ok  '} ${profile}: ${module.testModule}${wrong.map((problem) => `\n       ${problem}`).join('')}`);
    }
    writeFileSync(path.join(REPORTS, `${profile}.zip`), await (await suite.call('GET', `plan/exporthtml/${id}`)).body());
  }
  console.log(problems ? `${problems} problems` : `All ${plans.reduce((sum, { modules }) => sum + modules.length, 0)} tests ended as expected`);
} catch (error) {
  problems++;
  console.error(error);
} finally {
  await browser?.close();
  docker(['logs', '--no-color', 'suite'], ['ignore', openSync(path.join(REPORTS, 'suite.log'), 'w'), 'inherit']);
  docker(['down', '--volumes']);
  process.kill(-server.pid);
  rmSync(state, { recursive: true, force: true, maxRetries: 5 });
}
process.exit(problems ? 1 : 0);
