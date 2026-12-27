/** Regression tests for the problems an independent review found before the first deployment. */
import { runInDurableObject } from 'cloudflare:test';
import { env, exports } from 'cloudflare:workers';
import bcrypt from 'bcryptjs';
import { beforeEach, describe, expect, it } from 'vitest';
import { sniffImage } from '../src/server/services/images.ts';
import {
  addClient, addUser, authorize, authorizeUrl, b64url, Browser, CALLBACK, decode, exchange, locationOf, ORIGIN, refreshWith, registerPasskey, setUp, sha256, signIn,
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
    const client = await addClient(admin.browser, { isPublic: true });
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
    const client = await addClient(admin.browser);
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
    const client = await addClient(admin.browser);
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
    const client = await addClient(admin.browser);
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
    await signIn(other, bob.passkey);
    expect((await other.get(`/api/oidc/interactions/${id}`)).step).toBe('done');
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
