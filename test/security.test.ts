/** Regression tests for the problems independent reviews found. */
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { env, exports } from 'cloudflare:workers';
import bcrypt from 'bcryptjs';
import { beforeEach, describe, expect, it } from 'vitest';
import { confirm, type App, type Principal } from '../src/server/app.ts';
import { createApiKey, createApiKeySchema, createLoginCode, createSignupToken, createSignupTokenSchema } from '../src/server/services/access.ts';
import { createClient, createClientSchema, createSecret, createSecretSchema } from '../src/server/services/clients.ts';
import { parseNetworks } from '../src/server/network.ts';
import { setProfilePicture, sniffImage } from '../src/server/services/images.ts';
import type { SessionRow } from '../src/server/services/sessions.ts';
import { getUserRow } from '../src/server/services/users.ts';
import { RateLimiter } from '../src/server/util.ts';
import { ACCOUNT_SCOPES, ADMIN_SCOPES, SESSION_SCOPES, type Scope } from '../src/shared/scopes.ts';
import {
  addClient, addUser, authorize, authorizeUrl, b64url, Browser, CALLBACK, decode, exchange, locationOf, ORIGIN, reauthenticate, refreshWith, registerPasskey, setUp, sha256, signIn,
  token, userinfo, type Person,
} from './helpers.ts';

let admin: Person;
beforeEach(async () => {
  admin = await setUp();
});
const sql = (query: string) => runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (_, state) => state.storage.sql.exec(query).toArray());
const staleCookie = () => sql('UPDATE sessions SET sudo_at = 0');
const status = async (browser: Browser, path: string, init: RequestInit & { json?: unknown } = {}) => (await browser.fetch(path, init)).status;
const patch = (browser: Browser, path: string, json: unknown) => status(browser, path, { method: 'PATCH', json });
const makeKey = async (scopes: string[], owner = admin.browser) =>
  (await owner.post('/api/api-keys', { name: 'test key', scopes, expiresAt: new Date(Date.now() + 1e8).toISOString() })).token as string;
const withKey = (key: string, path: string, init: RequestInit & { json?: unknown } = {}) => status(new Browser(), path, { ...init, headers: { 'x-api-key': key } });

describe('identity', () => {
  it('users can’t choose their own username or email', async () => {
    const bob = await addUser(admin.browser, 'bob');
    expect(await patch(bob.browser, '/api/users/me', { username: 'root' })).toBe(403);
    expect(await patch(bob.browser, '/api/users/me', { email: 'x@example.com' })).toBe(403);
    expect(await patch(bob.browser, '/api/users/me', { username: 'bob', firstName: 'Robert' })).toBe(200);
  });

  it('a username can’t be someone’s email, or the other way round', async () => {
    expect(await status(admin.browser, '/api/admin/users', { json: { username: 'ada@example.com', email: 'x@example.com' } })).toBe(409);
    await admin.browser.post('/api/admin/users', { username: 'bob@corp.example', email: 'bob@example.com' });
    expect(await patch(admin.browser, `/api/admin/users/${admin.user.id}`, { email: 'bob@corp.example' })).toBe(409);
  });

  it('people who sign up can’t take privileged or former names', async () => {
    const bob = await addUser(admin.browser, 'bob');
    await patch(admin.browser, `/api/admin/users/${bob.user.id}`, { username: 'robert' });
    const carol = await addUser(admin.browser, 'carol');
    await admin.browser.json(`/api/admin/users/${carol.user.id}`, { method: 'DELETE' });
    const { token: link } = await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h', usageLimit: 5 });
    const signUp = (username: string, email: string) => status(new Browser(), '/api/signup', { json: { username, email, token: link } });
    expect(await signUp('Root', 'a@example.com')).toBe(409);
    expect(await signUp('bob', 'b@example.com')).toBe(409);
    expect(await signUp('boss@family.example', 'd@example.com')).toBe(400);
    expect(await signUp('carol', 'c@example.com')).toBe(409);
    expect(await signUp('dave', 'carol@example.com')).toBe(409);
    expect(await signUp('dave', 'dave@example.com')).toBe(200);
  });

  it('an email from a signup only reaches apps once an admin confirmed it', async () => {
    const { token: link } = await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h', usageLimit: 1 });
    const guest = new Browser();
    const user = await guest.post('/api/signup', { username: 'guest1', email: 'boss@family.example', token: link });
    await registerPasskey(guest);
    const client = await addClient(admin.browser, { skipConsent: true });
    const claims = async () => decode((await exchange((await authorize(guest, client.id)).get('code')!, client)).body.id_token);
    expect(await claims()).not.toHaveProperty('email');
    await patch(admin.browser, `/api/admin/users/${user.id}`, { displayName: 'Guest' });
    expect(await claims()).not.toHaveProperty('email');
    await patch(admin.browser, `/api/admin/users/${user.id}`, { emailVerified: true });
    expect(await claims()).toMatchObject({ email: 'boss@family.example', email_verified: true });
  });
});

describe('a stolen admin cookie without the passkey', () => {
  it('can’t change users, groups, claims or access', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const group = await admin.browser.post('/api/admin/user-groups', { name: 'admins', friendlyName: 'Admins' });
    await staleCookie();
    const put = (path: string, json: unknown) => status(admin.browser, path, { method: 'PUT', json });
    const attempts = {
      renameSelf: patch(admin.browser, '/api/users/me', { username: 'other' }),
      emailSelf: patch(admin.browser, `/api/admin/users/${admin.user.id}`, { email: 'other@example.com' }),
      emailBob: patch(admin.browser, `/api/admin/users/${bob.user.id}`, { email: 'ada2@example.com' }),
      createUser: status(admin.browser, '/api/admin/users', { json: { username: 'x', email: 'x@example.com' } }),
      deleteUser: status(admin.browser, `/api/admin/users/${bob.user.id}`, { method: 'DELETE' }),
      userGroups: put(`/api/admin/users/${bob.user.id}/user-groups`, { userGroupIds: [group.id] }),
      members: put(`/api/admin/user-groups/${group.id}/users`, { userIds: [bob.user.id] }),
      groupClients: put(`/api/admin/user-groups/${group.id}/allowed-clients`, { clientIds: [] }),
      userClaims: put(`/api/admin/custom-claims/user/${bob.user.id}`, []),
      groupClaims: put(`/api/admin/custom-claims/user-group/${group.id}`, []),
      createGroup: status(admin.browser, '/api/admin/user-groups', { json: { name: 'yy', friendlyName: 'yy' } }),
      renameGroup: patch(admin.browser, `/api/admin/user-groups/${group.id}`, { name: 'zz' }),
      deleteGroup: status(admin.browser, `/api/admin/user-groups/${group.id}`, { method: 'DELETE' }),
      invite: status(admin.browser, '/api/admin/signup-tokens', { json: { ttl: '1h' } }),
      loginCode: status(admin.browser, `/api/admin/users/${bob.user.id}/one-time-access-token`, { json: { ttl: '1h' } }),
      settings: patch(admin.browser, '/api/admin/application-configuration', { allowUserSignups: 'open' }),
    };
    for (const [name, attempt] of Object.entries(attempts)) expect(await attempt, name).toBe(403);
  });

  it('can’t be turned into access that outlives the session', async () => {
    const verifier = 'v'.repeat(50);
    const client = await addClient(admin.browser, { deviceCodeEnabled: true, isPublic: true });
    const pkce = { code_challenge: b64url(await sha256(verifier)), code_challenge_method: 'S256', scope: 'openid offline_access' };
    const device = async (scope: string) =>
      (await (await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, { method: 'POST', body: new URLSearchParams({ client_id: client.id, scope }) }))).json()) as { device_code: string; user_code: string };
    const { user_code } = await device('openid');
    await staleCookie();
    await expect(authorize(admin.browser, client.id, pkce)).rejects.toThrow('Unexpected step reauthenticate');
    const trusted = await sql(`UPDATE clients SET skip_consent = 1 RETURNING id`);
    expect(trusted).toHaveLength(1);
    const location = locationOf(await admin.browser.fetch(authorizeUrl(client.id, pkce)));
    expect(location.pathname).toMatch(/^\/interaction\//);
    expect(await status(admin.browser, '/api/oidc/device/verify', { json: { code: user_code, approve: true } })).toBe(403);
  });
});

describe('sessions and grants', () => {
  it('a device without offline_access is signed out with the session that approved it', async () => {
    const client = await addClient(admin.browser, { deviceCodeEnabled: true });
    const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, { method: 'POST', body: new URLSearchParams({ client_id: client.id, client_secret: client.secret, scope: 'openid' }) }));
    const { device_code, user_code } = (await response.json()) as { device_code: string; user_code: string };
    await admin.browser.post('/api/oidc/device/verify', { code: user_code, approve: true });
    const { body } = await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, client);
    expect((await userinfo(body.access_token)).status).toBe(200);
    await admin.browser.post('/api/webauthn/logout');
    expect((await userinfo(body.access_token)).status).toBe(401);
  });

  it('signing out all other sessions also ends their offline access', async () => {
    const client = await addClient(admin.browser);
    const thief = new Browser();
    await signIn(thief, admin.passkey);
    const { body } = await exchange((await authorize(thief, client.id, { scope: 'openid offline_access' })).get('code')!, client);
    await admin.browser.json('/api/sessions', { method: 'DELETE' });
    expect((await refreshWith(body.refresh_token, client)).body.error).toBe('invalid_grant');
  });

  it('of two tokens from one refresh, using both revokes the grant', async () => {
    const client = await addClient(admin.browser);
    const first = (await exchange((await authorize(admin.browser, client.id)).get('code')!, client)).body;
    const mine = (await refreshWith(first.refresh_token, client)).body;
    const stolen = (await refreshWith(first.refresh_token, client)).body;
    const next = await refreshWith(mine.refresh_token, client);
    expect(next.status).toBe(200);
    expect((await refreshWith(stolen.refresh_token, client)).body.error).toBe('invalid_grant');
    expect((await refreshWith(next.body.refresh_token, client)).body.error).toBe('invalid_grant');
  });

  it('a thief who refreshes twice before the app does is still noticed', async () => {
    const client = await addClient(admin.browser);
    const first = (await exchange((await authorize(admin.browser, client.id)).get('code')!, client)).body;
    const stolen = (await refreshWith(first.refresh_token, client)).body;
    const next = (await refreshWith(stolen.refresh_token, client)).body;
    expect((await refreshWith(first.refresh_token, client)).body.error).toBe('invalid_grant');
    expect((await refreshWith(next.refresh_token, client)).body.error).toBe('invalid_grant');
  });

  it('signing a user out everywhere cancels device codes they approved', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const client = await addClient(admin.browser, { deviceCodeEnabled: true });
    const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, { method: 'POST', body: new URLSearchParams({ client_id: client.id, client_secret: client.secret, scope: 'openid offline_access' }) }));
    const { device_code, user_code } = (await response.json()) as { device_code: string; user_code: string };
    await bob.browser.post('/api/oidc/device/verify', { code: user_code, approve: true });
    await admin.browser.json(`/api/admin/users/${bob.user.id}/sessions`, { method: 'DELETE' });
    expect((await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, client)).body.error).toBe('invalid_grant');
  });

  it('strangers’ guesses don’t lock out an app with an imported bcrypt secret', async () => {
    const client = await addClient(admin.browser);
    const hashed = bcrypt.hashSync(client.secret, 4);
    await sql(`UPDATE client_secrets SET algorithm = 'bcrypt', hash = '${hashed}'`);
    const guess = (ip: string, secret: string) =>
      exports.default.fetch(new Request(`${ORIGIN}/api/oidc/introspect`, { method: 'POST', headers: { 'cf-connecting-ip': ip }, body: new URLSearchParams({ client_id: client.id, client_secret: secret, token: 'x' }) })).then((r) => r.status);
    for (let net = 0; net < 5; net++) for (let i = 0; i < 9; i++) expect(await guess(`2001:db8:${net}::${i}`, 'wrong')).toBe(401);
    for (let i = 0; i < 2; i++) await guess(`2001:db8:0::${i}`, 'wrong');
    expect(await guess('2001:db8:0::99', 'wrong')).toBe(429);
    expect(await guess('198.51.100.1', client.secret)).toBe(200);
    expect((await sql('SELECT algorithm FROM client_secrets'))[0]!.algorithm).toBe('sha256');
    expect(await guess('2001:db8:0::99', client.secret)).toBe(200);
  });

  it('disconnecting an app also cancels a device code that was just approved', async () => {
    const client = await addClient(admin.browser, { deviceCodeEnabled: true });
    const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, { method: 'POST', body: new URLSearchParams({ client_id: client.id, client_secret: client.secret }) }));
    const { device_code, user_code } = (await response.json()) as { device_code: string; user_code: string };
    await admin.browser.post('/api/oidc/device/verify', { code: user_code, approve: true });
    await admin.browser.json(`/api/users/me/authorized-clients/${client.id}`, { method: 'DELETE' });
    expect((await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, client)).body.error).toBe('invalid_grant');
  });

  it('a callback URL stops working as soon as it is removed', async () => {
    const client = await addClient(admin.browser);
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    await admin.browser.json(`/api/admin/clients/${client.id}`, { method: 'PATCH', json: { callbackURLs: ['https://app.example.com/new'] } });
    expect(await status(admin.browser, `/api/oidc/interactions/${id}`)).toBe(404);
    expect(locationOf(await admin.browser.fetch(`/authorize?interaction=${id}`)).pathname).toBe('/error');
  });

  it('a changed interaction is refused', async () => {
    const client = await addClient(admin.browser);
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    const [payload, signature] = id.split('.') as [string, string];
    const forged = b64url(JSON.stringify({ ...decode(`x.${payload}.x`), consentUser: admin.user.id }));
    expect(locationOf(await admin.browser.fetch(`/authorize?interaction=${forged}.${signature}`)).pathname).toBe('/error');
  });
});

describe('API keys with few permissions', () => {
  it('can’t change an admin, not even the one they belong to', async () => {
    const key = await makeKey(['users:write', 'account:write']);
    const me = `/api/admin/users/${admin.user.id}`;
    expect(await withKey(key, me, { method: 'PATCH', json: { email: 'evil@example.com' } })).toBe(403);
    expect(await withKey(key, '/api/users/me', { method: 'PATCH', json: { username: 'other' } })).toBe(403);
    expect(await withKey(key, '/api/users/me', { method: 'PATCH', json: { displayName: 'Ada L.' } })).toBe(200);
  });
  it('can’t hand out groups without permission for groups', async () => {
    const group = await admin.browser.post('/api/admin/user-groups', { name: 'proxmox-admins', friendlyName: 'Proxmox' });
    const bob = await addUser(admin.browser, 'bob');
    const key = await makeKey(['users:invite', 'users:write']);
    expect(await withKey(key, '/api/admin/signup-tokens', { json: { ttl: '1h', userGroupIds: [group.id] } })).toBe(403);
    expect(await withKey(key, '/api/admin/signup-tokens', { json: { ttl: '1h' } })).toBe(201);
    expect(await withKey(key, `/api/admin/users/${bob.user.id}/user-groups`, { method: 'PUT', json: { userGroupIds: [group.id] } })).toBe(403);
    expect(await withKey(key, `/api/admin/users/${bob.user.id}`, { method: 'PATCH', json: { userGroupIds: [group.id] } })).toBe(403);
    expect(await withKey(key, '/api/admin/users', { json: { username: 'zed', email: 'z@example.com', userGroupIds: [group.id] } })).toBe(403);
  });
});

describe('strangers', () => {
  it('leave nothing in the database', async () => {
    const client = await addClient(admin.browser);
    const count = async () => {
      const tables = await sql(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite%'`);
      let rows = 0;
      for (const { name } of tables) rows += Number((await sql(`SELECT COUNT(*) AS n FROM "${name}"`))[0]!.n);
      return rows;
    };
    const before = await count();
    const stranger = new Browser('192.0.2.50');
    for (let i = 0; i < 5; i++) {
      await stranger.fetch(authorizeUrl(client.id));
      await stranger.post('/api/webauthn/login/start');
      await stranger.fetch('/api/one-time-access-token', { json: { token: 'nope' } });
    }
    expect(await count()).toBe(before);
  });

  it('can’t send large bodies, with or without a declared length', async () => {
    for (const path of ['/authorize', '/api/oidc/token', '/api/oidc/introspect', '/api/session', '/api/setup/import']) {
      let sent = 0;
      const body = new ReadableStream({
        pull(controller) {
          sent += 65536;
          if (sent > 20 * 1024 * 1024) controller.close();
          else controller.enqueue(new Uint8Array(65536));
        },
      });
      const response = await exports.default.fetch(new Request(ORIGIN + path, { method: 'POST', body, headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN } }));
      expect(response.status, path).toBe(413);
      expect(sent, path).toBeLessThan(2 * 1024 * 1024);
    }
  });

  it('can’t get around the origin check with an Authorization header', async () => {
    const headers = { origin: 'https://evil.auth.test', authorization: 'Basic eDp5' };
    expect(await status(admin.browser, '/api/webauthn/logout', { method: 'POST', headers })).toBe(403);
  });

  it('can’t make the wrong-host redirect leave this site', async () => {
    const response = await exports.default.fetch(new Request('https://other.test//evil.example/x', { redirect: 'manual' }));
    expect(new URL(response.headers.get('location')!).host).toBe('auth.test');
  });
});

describe('apps that always need the passkey', () => {
  it('don’t accept a login code instead', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const client = await addClient(admin.browser, { skipConsent: true, requiresReauthentication: true });
    const { token: code } = await admin.browser.post(`/api/admin/users/${bob.user.id}/one-time-access-token`, { ttl: '15m' });
    const other = new Browser();
    const id = locationOf(await other.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    await other.post('/api/one-time-access-token', { token: code });
    expect((await other.get(`/api/oidc/interactions/${id}`)).step).toBe('reauthenticate');
    const { interaction } = await signIn(other, bob.passkey, '', id);
    expect((await other.get(`/api/oidc/interactions/${interaction}`)).step).toBe('done');
  });
});

describe('demotion', () => {
  it('beats a request that was started before it', async () => {
    const eve = await addUser(admin.browser, 'eve', { isAdmin: true });
    let send!: () => void;
    const ready = new Promise<void>((resolve) => (send = resolve));
    const body = new ReadableStream({
      async start(controller) {
        controller.enqueue(new TextEncoder().encode('{"isAdmin":true,'));
        await ready;
        controller.enqueue(new TextEncoder().encode('"disabled":false}'));
        controller.close();
      },
    });
    const stalled = eve.browser.fetch(`/api/admin/users/${eve.user.id}`, { method: 'PATCH', body, headers: { 'content-type': 'application/json' } });
    expect(await patch(admin.browser, `/api/admin/users/${eve.user.id}`, { isAdmin: false, disabled: true })).toBe(200);
    send();
    expect((await stalled).status).toBe(401);
    expect(await admin.browser.get(`/api/admin/users/${eve.user.id}`)).toMatchObject({ isAdmin: false, disabled: true });
  });
});

it('recognizes SVG files in linear time', () => {
  const image = (text: string) => sniffImage(new TextEncoder().encode(text), true);
  expect(image('<?xml version="1.0"?><!-- a --><!DOCTYPE svg><!-- b -->\n<svg xmlns="x"/>')).toBe('image/svg+xml');
  const start = performance.now();
  expect(image('<!---->'.repeat(580))).toBeUndefined();
  expect(performance.now() - start).toBeLessThan(200);
  expect(image('<html><svg></svg></html>')).toBeUndefined();
});

it('keeps the callback usable for apps that send long state values', async () => {
  const client = await addClient(admin.browser, { skipConsent: true });
  const state = 'x'.repeat(3000);
  const location = locationOf(await admin.browser.fetch(authorizeUrl(client.id, { state })));
  expect(location.href.startsWith(CALLBACK)).toBe(true);
  expect(location.searchParams.get('state')).toBe(state);
});

describe('a stolen cookie and apps', () => {
  const stale = () => sql('UPDATE sessions SET sudo_at = 0, authenticated_at = authenticated_at - 3600000');
  const stepOf = async (browser: Browser, id: string) => (await browser.get(`/api/oidc/interactions/${id}`)).step;
  const start = async (browser: Browser, client: string, params = {}) => locationOf(await browser.fetch(authorizeUrl(client, params))).pathname.split('/')[2]!;

  it('can’t allow a new app, or give an app more than it had', async () => {
    const client = await addClient(admin.browser);
    expect((await authorize(admin.browser, client.id, { scope: 'openid' })).get('code')).toBeTruthy();
    await stale();
    expect((await authorize(admin.browser, client.id, { scope: 'openid' })).get('code')).toBeTruthy();
    const id = await start(admin.browser, client.id, { scope: 'openid email' });
    expect(await stepOf(admin.browser, id)).toBe('reauthenticate');
    expect((await admin.browser.post(`/api/oidc/interactions/${id}`, { action: 'consent' })).step).toBe('reauthenticate');
    expect(locationOf(await admin.browser.fetch(`/authorize?interaction=${id}`)).searchParams.get('code')).toBeNull();
    await reauthenticate(admin.browser, admin.passkey, id);
    expect(await stepOf(admin.browser, id)).toBe('consent');
  });

  it('can’t use a passkey that was asked for by something else', async () => {
    const client = await addClient(admin.browser, { skipConsent: true, requiresReauthentication: true });
    const thief = new Browser('198.51.100.77');
    for (const [name, value] of admin.browser.cookies) thief.cookies.set(name, value);
    for (const params of [{}, { prompt: 'login' }, { max_age: '0' }]) {
      const id = await start(thief, client.id, params);
      await reauthenticate(admin.browser, admin.passkey);
      // Even with the session's new cookie, the request still wants a proof of its own.
      thief.cookies.set('__Host-session', admin.browser.cookies.get('__Host-session')!);
      expect(await stepOf(thief, id)).toBe('reauthenticate');
      expect(locationOf(await thief.fetch(`/authorize?interaction=${id}`)).searchParams.get('code')).toBeNull();
    }
    const own = await start(admin.browser, client.id);
    expect(await stepOf(admin.browser, (await reauthenticate(admin.browser, admin.passkey, own))!)).toBe('done');
  });
});

describe('groups with admins in them', () => {
  it('can’t be changed by a key that may not act on admins', async () => {
    const make = (name: string) => admin.browser.post('/api/admin/user-groups', { name, friendlyName: name });
    const [group, other] = [await make('operators'), await make('family')];
    await admin.browser.json(`/api/admin/user-groups/${group.id}/users`, { method: 'PUT', json: { userIds: [admin.user.id] } });
    const attempts = async (key: string, id: string) => [
      await withKey(key, `/api/admin/custom-claims/user-group/${id}`, { method: 'PUT', json: [{ key: 'role', value: 'root' }] }),
      await withKey(key, `/api/admin/user-groups/${id}`, { method: 'PATCH', json: { name: `x${id.slice(0, 8)}` } }),
      await withKey(key, `/api/admin/user-groups/${id}`, { method: 'DELETE' }),
    ];
    const key = await makeKey(['groups:write']);
    expect(await attempts(key, group.id)).toEqual([403, 403, 403]);
    expect((await attempts(key, other.id)).every((code) => code < 300)).toBe(true);
    expect((await attempts(await makeKey(['groups:write', 'admin-access:write']), group.id)).every((code) => code < 300)).toBe(true);
  });
});

describe('what a request leaves behind', () => {
  it('using a code again is logged once, however often it is tried', async () => {
    const client = await addClient(admin.browser);
    const code = (await authorize(admin.browser, client.id)).get('code')!;
    expect((await exchange(code, client)).status).toBe(200);
    for (let i = 0; i < 5; i++) expect((await exchange(code, client)).body.error).toBe('invalid_grant');
    expect((await admin.browser.get('/api/admin/audit-logs?filters[event]=TOKEN_REUSE_DETECTED')).pagination.totalItems).toBe(1);
  });

  it('one account can’t create codes without end', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    const codes = await Promise.all(Array.from({ length: 70 }, () => status(admin.browser, authorizeUrl(client.id))));
    expect(codes.filter((code) => code === 429).length).toBeGreaterThan(0);
  });

  it('settings changed through MCP are logged', async () => {
    const response = await exports.default.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${await makeKey(['config:write'])}`, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'update_application_configuration', arguments: { settings: { appName: 'Door' } } } }),
    }));
    expect(response.status).toBe(200);
    expect((await admin.browser.get('/api/admin/audit-logs?filters[event]=CONFIG_UPDATED')).pagination.totalItems).toBe(1);
  });
});

describe('losing permission halfway', () => {
  const png = () => {
    const bytes = new Uint8Array(1_500_000);
    bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const body = new FormData();
    body.set('file', new File([bytes], 'logo.png', { type: 'image/png' }));
    return body;
  };

  it('stops an upload', async () => {
    const eve = await addUser(admin.browser, 'eve', { isAdmin: true });
    const client = await addClient(admin.browser);
    const upload = eve.browser.fetch(`/api/admin/clients/${client.id}/logo`, { method: 'POST', body: png() });
    expect(await patch(admin.browser, `/api/admin/users/${eve.user.id}`, { isAdmin: false, disabled: true })).toBe(200);
    expect((await upload).status).toBeGreaterThanOrEqual(400);
    expect(await sql('SELECT logo_type FROM clients')).toEqual([{ logo_type: null }]);
  });

  // The gap is too short to hit from outside, so this calls the services as someone whose permission is gone by the time they write.
  it('stops API keys, apps, secrets, codes and links that are still being made', async () => {
    const client = await addClient(admin.browser);
    const count = 'SELECT (SELECT COUNT(*) FROM api_keys) + (SELECT COUNT(*) FROM clients) + (SELECT COUNT(*) FROM client_secrets) + (SELECT COUNT(*) FROM login_codes) + (SELECT COUNT(*) FROM signup_tokens) + (SELECT COUNT(*) FROM signing_keys) AS n';
    const [before] = await sql(count);
    const failures = await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const now = Date.now();
      const principal: Principal = {
        kind: 'session', user: getUserRow(app.db, admin.user.id)!, session: { id: 'x', sudo_at: now, created_at: now, may_enroll: 0 } as SessionRow,
        scopes: new Set([...ADMIN_SCOPES, ...ACCOUNT_SCOPES, ...SESSION_SCOPES]), meta: { ip: '', country: '', city: '', userAgent: '' }, used: new Set(), reload: () => undefined,
      };
      const code = (error: unknown) => (error as { code?: string }).code;
      return Promise.all([
        createApiKey(app, principal, createApiKeySchema.parse({ name: 'late key', scopes: ['users:read'], expiresAt: new Date(now + 1e8).toISOString() })),
        createClient(app, principal, createClientSchema.parse({ name: 'late', callbackURLs: [CALLBACK] })),
        createSecret(app, principal, client.id, createSecretSchema.parse({ name: 'late' })),
        createLoginCode(app, principal, admin.user.id, 60_000),
        createSignupToken(app, principal, createSignupTokenSchema.parse({ ttl: '1h', usageLimit: 1 })),
        app.keys.rotate(() => confirm(principal)),
      ].map((attempt) => (attempt as Promise<unknown>).then(() => 'done', code)));
    });
    expect(failures).toEqual(Array(6).fill('not_signed_in'));
    expect((await sql(count))[0]).toEqual(before);
  });
});

describe('tokens without offline_access', () => {
  it('stop working when the session ran out', async () => {
    const client = await addClient(admin.browser, { skipConsent: true, accessTokenDurationMinutes: 120 });
    const { body } = await exchange((await authorize(admin.browser, client.id)).get('code')!, client);
    expect((await userinfo(body.access_token)).status).toBe(200);
    await sql('UPDATE sessions SET expires_at = 1');
    expect((await userinfo(body.access_token)).status).toBe(401);
    await runDurableObjectAlarm(env.AUTH.get(env.AUTH.idFromName('main')));
    expect(await sql('SELECT id FROM grants')).toEqual([]);
  });
});

describe('the rate limiter', () => {
  it('neither grows nor slows down with the number of networks', () => {
    const limiter = new RateLimiter();
    const started = performance.now();
    for (let i = 0; i < 200_000; i++) limiter.check(`login:${i}`, 1, 60_000);
    expect(limiter.size).toBe(RateLimiter.MAX_WINDOWS);
    expect(performance.now() - started).toBeLessThan(5000);
    expect(() => limiter.check('login:199999', 1, 60_000)).toThrow('Too many attempts');
  });
});

describe('what the Worker lets through', () => {
  it('nothing over plain HTTP', async () => {
    const send = (init: RequestInit) => exports.default.fetch(new Request('http://auth.test/api/oidc/token', { redirect: 'manual', ...init }));
    expect((await send({ method: 'POST', body: 'grant_type=x' })).status).toBe(421);
    expect((await send({})).headers.get('location')).toBe(`${ORIGIN}/api/oidc/token`);
  });

  it('large bodies only for pictures by someone who is signed in', async () => {
    const send = async (path: string, headers: Record<string, string> = {}, type = 'multipart/form-data; boundary=x') =>
      (await exports.default.fetch(new Request(ORIGIN + path, { method: 'POST', headers: { origin: ORIGIN, 'content-type': type, ...headers }, body: new Uint8Array(1_000_000) }))).status;
    const cookie = [...admin.browser.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    expect(await send('/api/nonexistent/logo', { cookie })).toBe(413);
    expect(await send('/api/admin/clients/x/logo')).toBe(413);
    expect(await send('/api/admin/clients/x/logo', { cookie: '__Host-session=a.b' })).toBe(413);
    expect(await send('/api/admin/clients/x/logo', { 'x-api-key': 'made-up' })).toBe(413);
    expect(await send('/api/admin/clients/x/logo', { cookie }, 'application/json')).toBe(413);
    expect(await send('/api/admin/clients/x/logo', { cookie })).toBe(404);
  });

  it('a malformed passkey answer is refused like a wrong one', async () => {
    const stranger = new Browser();
    const { sessionId } = await stranger.post('/api/webauthn/login/start');
    expect(await status(stranger, '/api/webauthn/login/finish', { json: { sessionId, response: { id: b64url(admin.passkey.id), response: { userHandle: '!!!' } } } })).toBe(401);
  });
});

describe('apps', () => {
  it('can’t use device codes unless an admin allowed it', async () => {
    const client = await addClient(admin.browser, { isPublic: true });
    const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, { method: 'POST', body: new URLSearchParams({ client_id: client.id, scope: 'openid' }) }));
    expect(((await response.json()) as { error: string }).error).toBe('unauthorized_client');
  });

  it('can’t sign people out once they are disabled', async () => {
    const client = await addClient(admin.browser, { skipConsent: true, logoutCallbackURLs: ['https://app.example.com/bye'] });
    const { body } = await exchange((await authorize(admin.browser, client.id)).get('code')!, client);
    await patch(admin.browser, `/api/admin/clients/${client.id}`, { disabled: true });
    const response = await admin.browser.fetch(`/api/oidc/end-session?${new URLSearchParams({ id_token_hint: body.id_token, post_logout_redirect_uri: 'https://app.example.com/bye' })}`);
    expect(locationOf(response).href).toBe(`${ORIGIN}/logout`);
    expect(await status(admin.browser, '/api/users/me')).toBe(200);
  });
});

describe('a stolen cookie and the victim’s passkey', () => {
  const steal = () => {
    const thief = new Browser('198.51.100.77');
    for (const [name, value] of admin.browser.cookies) thief.cookies.set(name, value);
    return thief;
  };

  it('proving a passkey signs out copies of the cookie, for whatever it was asked', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    const prove: ((id?: string) => Promise<unknown>)[] = [
      () => reauthenticate(admin.browser, admin.passkey),
      async () => reauthenticate(admin.browser, admin.passkey, locationOf(await admin.browser.fetch(authorizeUrl(client.id, { prompt: 'login' }))).pathname.split('/')[2]!),
      () => registerPasskey(admin.browser),
    ];
    for (const run of prove) {
      const thief = steal();
      expect(await status(thief, '/api/users/me')).toBe(200);
      await run();
      expect(await status(thief, '/api/users/me')).toBe(401);
      expect(await status(thief, '/api/webauthn/register/start', { method: 'POST' })).toBe(401);
      expect(await status(admin.browser, '/api/users/me')).toBe(200);
    }
  });

  it('keeps the session itself, and what was signed in with it', async () => {
    const client = await addClient(admin.browser);
    const { body } = await exchange((await authorize(admin.browser, client.id)).get('code')!, client);
    await reauthenticate(admin.browser, admin.passkey);
    expect((await userinfo(body.access_token)).status).toBe(200);
    expect(await admin.browser.get('/api/sessions')).toHaveLength(1);
  });

  it('can’t open apps the user never used, even if those ask nobody for permission', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    await sql('UPDATE sessions SET sudo_at = 0, authenticated_at = authenticated_at - 3600000');
    expect(locationOf(await admin.browser.fetch(authorizeUrl(client.id))).searchParams.get('code')).toBeNull();
  });

  it('can’t delete signup links', async () => {
    const { id } = await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h' });
    await staleCookie();
    expect(await status(admin.browser, `/api/admin/signup-tokens/${id}`, { method: 'DELETE' })).toBe(403);
    await reauthenticate(admin.browser, admin.passkey);
    expect(await status(admin.browser, `/api/admin/signup-tokens/${id}`, { method: 'DELETE' })).toBe(204);
  });
});

describe('API keys of admins', () => {
  const day = 86400_000;
  const onlyFrom = (list: string) => runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (instance) => {
    (instance as unknown as { app: { adminNetworks: unknown } }).app.adminNetworks = parseNetworks(list);
  });

  it('can’t be renewed from where admin permissions don’t work', async () => {
    const { apiKey } = await admin.browser.post('/api/api-keys', { name: 'at home', scopes: ['users:write'], expiresAt: new Date(Date.now() + day).toISOString() });
    await onlyFrom('203.0.113.0/24');
    const away = new Browser('198.51.100.20');
    await signIn(away, admin.passkey);
    const renew = { json: { expiresAt: new Date(Date.now() + 2 * day).toISOString() } };
    expect(await status(away, `/api/api-keys/${apiKey.id}/renew`, renew)).toBe(400);
    expect(await status(admin.browser, `/api/api-keys/${apiKey.id}/renew`, renew)).toBe(200);
  });

  it('don’t get admin permissions when the admin is demoted in the meantime', async () => {
    const outcome = await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const now = Date.now();
      let looked = 0;
      const all = new Set([...ADMIN_SCOPES, ...ACCOUNT_SCOPES, ...SESSION_SCOPES]);
      const principal: Principal = {
        kind: 'session', user: getUserRow(app.db, admin.user.id)!, session: { id: 'x', sudo_at: now } as SessionRow, scopes: all,
        meta: { ip: '', country: '', city: '', userAgent: '' }, used: new Set(['account:session']),
        // Demoted after the first look.
        reload: () => ({ scopes: looked++ < 2 ? all : new Set([...ACCOUNT_SCOPES, ...SESSION_SCOPES]) }),
      };
      const input = createApiKeySchema.parse({ name: 'late key', scopes: ['users:write'], expiresAt: new Date(now + day).toISOString() });
      return createApiKey(app, principal, input).then(() => 'created', (error: { code?: string }) => error.code);
    });
    expect(outcome).toBe('invalid_api_key_scope');
    expect(await sql('SELECT id FROM api_keys')).toEqual([]);
  });
});

describe('what one account can store', () => {
  /** As if enough time had passed. */
  const forgetLimits = () => runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (instance) => void (instance as unknown as { app: App }).app.accountLimiter['windows'].clear());
  const count = async (table: string) => (await sql(`SELECT COUNT(*) AS n FROM ${table}`))[0]!.n as number;

  it('is limited for refresh tokens, and using an old one again is still noticed', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    let { refresh_token: current } = (await exchange((await authorize(admin.browser, client.id, { scope: 'openid offline_access' })).get('code')!, client)).body;
    const used: string[] = [];
    for (let i = 0; i < 70; i++) {
      if (i % 25 === 24) await forgetLimits();
      used.push(current);
      const response = await refreshWith(current, client);
      expect(response.status).toBe(200);
      current = response.body.refresh_token;
    }
    expect(await count('refresh_tokens')).toBeLessThanOrEqual(52);
    // The very first one is long gone from the database.
    expect((await refreshWith(used[0]!, client)).body.error).toBe('invalid_grant');
    expect((await refreshWith(current, client)).body.error).toBe('invalid_grant');
    expect((await admin.browser.get('/api/admin/audit-logs?filters[event]=TOKEN_REUSE_DETECTED')).pagination.totalItems).toBe(1);
  });

  it('is limited for sign-ins to an app, sessions, and refreshes per hour', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const client = await addClient(admin.browser, { skipConsent: true });
    const tokens: string[] = [];
    for (let i = 0; i < 55; i++) {
      if (i % 25 === 24) await forgetLimits();
      tokens.push((await exchange((await authorize(bob.browser, client.id)).get('code')!, client)).body.refresh_token);
    }
    expect(await count('grants')).toBe(50);
    expect((await refreshWith(tokens[0]!, client)).status).toBe(400);
    expect((await refreshWith(tokens.at(-1)!, client)).status).toBe(200);
    for (let i = 0; i < 55; i++) await signIn(new Browser(`198.51.100.${i}`), bob.passkey);
    expect(await sql(`SELECT COUNT(*) AS n FROM sessions WHERE user_id = '${bob.user.id}'`)).toEqual([{ n: 50 }]);
  });
});

describe('a user’s own activity log', () => {
  it('doesn’t say who or where the admins are', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const log = JSON.stringify(await bob.browser.get('/api/audit-logs?search=203.0.113.7&sort[column]=ipAddress'));
    expect(log).toContain('ACCOUNT_CREATED');
    expect(log).toContain(bob.browser.ip);
    for (const secret of [admin.browser.ip + '"', admin.user.id, 'ada']) expect(log).not.toContain(secret);
  });
});

describe('small things', () => {
  it('a token asked for without offline_access ends with the session, and revoking it still works', async () => {
    const client = await addClient(admin.browser, { skipConsent: true, accessTokenDurationMinutes: 120 });
    const { body } = await exchange((await authorize(admin.browser, client.id, { scope: 'openid offline_access' })).get('code')!, client);
    const narrow = (await refreshWith(body.refresh_token, client, { scope: 'openid' })).body;
    await sql('UPDATE sessions SET expires_at = 1');
    expect((await userinfo(narrow.access_token)).status).toBe(401);
    await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/revoke`, { method: 'POST', body: new URLSearchParams({ token: narrow.access_token, client_id: client.id, client_secret: client.secret }) }));
    expect(await sql('SELECT id FROM grants')).toEqual([]);
  });

  it('people who may not edit their profile can’t change their picture either', async () => {
    const bob = await addUser(admin.browser, 'bob');
    await patch(admin.browser, '/api/admin/application-configuration', { allowOwnAccountEdit: 'false' });
    const body = new FormData();
    body.set('file', new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])], 'a.png'));
    expect(await status(bob.browser, '/api/users/me/profile-picture', { method: 'PUT', body })).toBe(403);
    expect(await status(bob.browser, '/api/users/me/profile-picture', { method: 'DELETE' })).toBe(403);
  });
});

describe('a picture upload checks again before it is saved', () => {
  const pngRequest = () => {
    const bytes = new Uint8Array(128);
    bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const body = new FormData();
    body.set('file', new File([bytes], 'pic.png', { type: 'image/png' }));
    return new Request(`${ORIGIN}/api/users/me/profile-picture`, { method: 'PUT', body });
  };

  it('when the person became an admin and the key lost that permission', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const result = await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const initialScopes = new Set<Scope>(['users:write', 'admin-access:write']);
      let currentScopes = new Set<Scope>(['users:write', 'admin-access:write']);

      const originalPut = app.env.IMAGES.put.bind(app.env.IMAGES);
      let mutated = false;
      app.env.IMAGES.put = (async (...args: Parameters<typeof originalPut>) => {
        if (!mutated) {
          mutated = true;
          app.db.run('UPDATE users SET is_admin = 1 WHERE id = ?', bob.user.id);
          currentScopes = new Set<Scope>(['users:write']);
        }
        return originalPut(...args);
      }) as typeof app.env.IMAGES.put;

      const principal: Principal = {
        kind: 'api_key',
        user: getUserRow(app.db, admin.user.id)!,
        scopes: initialScopes,
        meta: { ip: '203.0.113.7', country: '', city: '', userAgent: '' },
        used: new Set<Scope>(['users:write']),
        reload: () => ({ scopes: currentScopes }),
      };
      return setProfilePicture(app, principal, bob.user.id, pngRequest()).then(() => 'allowed', (e: { code?: string }) => e.code ?? 'error');
    });
    expect(result).toBe('forbidden');
  });

  it('when people may no longer edit themselves', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const result = await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const originalPut = app.env.IMAGES.put.bind(app.env.IMAGES);
      let mutated = false;
      app.env.IMAGES.put = (async (...args: Parameters<typeof originalPut>) => {
        if (!mutated) {
          mutated = true;
          app.db.run(`INSERT INTO config (key, value) VALUES ('allowOwnAccountEdit', 'false') ON CONFLICT (key) DO UPDATE SET value = 'false'`);
        }
        return originalPut(...args);
      }) as typeof app.env.IMAGES.put;

      const scopes = new Set<Scope>([...ACCOUNT_SCOPES, ...SESSION_SCOPES]);
      const principal: Principal = {
        kind: 'session',
        user: getUserRow(app.db, bob.user.id)!,
        session: { id: 's', sudo_at: Date.now() } as never,
        scopes,
        meta: { ip: '203.0.113.8', country: '', city: '', userAgent: '' },
        used: new Set<Scope>(['account:write']),
        reload: () => ({ scopes }),
      };
      return setProfilePicture(app, principal, bob.user.id, pngRequest()).then(() => 'allowed', (e: { code?: string }) => e.code ?? 'error');
    });
    expect(result).toBe('forbidden');
  });
});

describe('limits', () => {
  it('of an account can’t be reset by strangers', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    for (let i = 0; i < 30; i++) expect(await status(admin.browser, authorizeUrl(client.id))).toBe(302);
    await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (instance) => {
      const { limiter } = (instance as unknown as { app: App }).app;
      for (let i = 0; i < RateLimiter.MAX_WINDOWS; i++) limiter.check(`login:${i}`, 1, 60_000);
    });
    expect(await status(admin.browser, authorizeUrl(client.id))).toBe(429);
    // One app at its limit doesn't keep anyone out of the others.
    const other = await addClient(admin.browser, { skipConsent: true });
    expect(await status(admin.browser, authorizeUrl(other.id))).toBe(302);
  });

  it('for writes also count over MCP', async () => {
    const key = await makeKey(['groups:write']);
    await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (instance) =>
      void (instance as unknown as { app: App }).app.accountLimiter['windows'].set(`write:${admin.user.id}`, { count: 3000, resetsAt: Date.now() + 3600_000 }));
    const response = await exports.default.fetch(new Request(`${ORIGIN}/mcp`, {
      method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'create_group', arguments: { name: 'over', friendlyName: 'Over' } } }),
    }));
    expect(((await response.json()) as { result: { isError?: boolean } }).result.isError).toBe(true);
  });
});

describe('removing passkeys and API keys', () => {
  it('takes a browser session with a passkey proof', async () => {
    await registerPasskey(admin.browser);
    const [passkey] = await admin.browser.get('/api/webauthn/credentials');
    const { apiKey, token: key } = await admin.browser.post('/api/api-keys', { name: 'some key', scopes: ['account:passkeys', 'account:api-keys'], expiresAt: new Date(Date.now() + 1e8).toISOString() });
    const paths = [`/api/webauthn/credentials/${passkey.id}`, `/api/api-keys/${apiKey.id}`];
    for (const path of paths) expect(await withKey(key, path, { method: 'DELETE' })).toBe(403);
    await staleCookie();
    for (const path of paths) expect(await status(admin.browser, path, { method: 'DELETE' })).toBe(403);
    await reauthenticate(admin.browser, admin.passkey);
    for (const path of paths) expect(await status(admin.browser, path, { method: 'DELETE' })).toBe(204);
  });
});

describe('signup links', () => {
  it('are logged when they are made', async () => {
    await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h' });
    expect((await admin.browser.get('/api/admin/audit-logs?filters[event]=SIGNUP_LINK_CREATED')).pagination.totalItems).toBe(1);
  });
});

describe('leftovers', () => {
  it('polling for a device code without end writes nothing', async () => {
    const client = await addClient(admin.browser, { isPublic: true, deviceCodeEnabled: true });
    const start = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '198.51.100.10' },
      body: new URLSearchParams({ client_id: client.id, scope: 'openid' }),
    }));
    const { device_code } = (await start.json()) as { device_code: string };

    for (let i = 0; i < 13; i++) {
      await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, { id: client.id });
    }
    const [before] = await sql('SELECT poll_interval, last_poll_at FROM device_codes');
    expect(before!.poll_interval).toBe(60);

    await new Promise((r) => setTimeout(r, 20));
    const slow = await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, { id: client.id });
    expect(slow.body.error).toBe('slow_down');

    const [after] = await sql('SELECT poll_interval, last_poll_at FROM device_codes');
    expect(after!.last_poll_at).toBe(before!.last_poll_at);
  });

  it('using an old refresh token again is noticed after it expired, too', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    const first = (await exchange((await authorize(admin.browser, client.id, { scope: 'openid offline_access' })).get('code')!, client)).body;
    const second = (await refreshWith(first.refresh_token, client)).body;

    await sql('UPDATE refresh_tokens SET expires_at = 1, rotated_at = rotated_at - 120000 WHERE rotated_at IS NOT NULL');

    expect((await refreshWith(first.refresh_token, client)).body.error).toBe('invalid_grant');
    expect((await refreshWith(second.refresh_token, client)).body.error).toBe('invalid_grant');
    expect((await admin.browser.get('/api/admin/audit-logs?filters[event]=TOKEN_REUSE_DETECTED')).pagination.totalItems).toBe(1);
  });

  it('signing out everywhere else cancels what an ended session approved', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const client = await addClient(admin.browser, { deviceCodeEnabled: true });

    const other = new Browser('198.51.100.50');
    await signIn(other, bob.passkey);
    const start = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '198.51.100.51' },
      body: new URLSearchParams({ client_id: client.id, client_secret: client.secret, scope: 'openid offline_access' }),
    }));
    const { device_code, user_code } = (await start.json()) as { device_code: string; user_code: string };
    await other.post('/api/oidc/device/verify', { code: user_code, approve: true });

    // The session ends and is cleaned up while the code is still waiting for the device.
    const sessions = await bob.browser.get('/api/sessions');
    const otherId = sessions.find((s: { current: boolean }) => !s.current).id as string;
    await sql(`UPDATE sessions SET expires_at = 1 WHERE id = '${otherId}'`);
    await runDurableObjectAlarm(env.AUTH.get(env.AUTH.idFromName('main')));

    await bob.browser.json('/api/sessions', { method: 'DELETE' });

    const exchanged = await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, client);
    expect(exchanged.body.error).toBe('invalid_grant');
  });

  it('the health check says whether administration works from where it is asked', async () => {
    const health = await admin.browser.get('/.well-known/authflair-health');
    expect(health).toMatchObject({ adminLimited: false, adminFromHere: true });
  });
});
