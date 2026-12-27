import { runInDurableObject } from 'cloudflare:test';
import { env, exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { inNetworks, parseNetworks } from '../src/server/network.ts';
import { addClient, addUser, Browser, ORIGIN, Passkey, reauthenticate, registerPasskey, SETUP_TOKEN, setUp, signIn, type Person } from './helpers.ts';

let admin: Person;
beforeEach(async () => {
  admin = await setUp();
});
const sql = (query: string) => runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (_, state) => state.storage.sql.exec(query).toArray());
const loseSudo = () => sql('UPDATE sessions SET sudo_at = 0');
const status = async (browser: Browser, path: string, init: RequestInit & { json?: unknown } = {}) => (await browser.fetch(path, init)).status;

describe('setup', () => {
  it('needs the token and works once', async () => {
    const other = new Browser();
    const input = { username: 'eve', email: 'eve@example.com' };
    expect(await status(other, '/api/signup/setup', { json: { ...input, setupToken: 'wrong' } })).toBe(401);
    expect(await status(other, '/api/signup/setup', { json: { ...input, setupToken: SETUP_TOKEN } })).toBe(409);
  });
  it('can recover an admin, and only with the token', async () => {
    const other = new Browser();
    const recover = (token: string) => other.fetch('/api/setup/recover', { json: {}, headers: { authorization: `Bearer ${token}` } });
    expect((await recover('wrong')).status).toBe(401);
    const { url } = (await (await recover(SETUP_TOKEN)).json()) as { url: string };
    await other.post('/api/one-time-access-token', { token: url.split('/lc/')[1] });
    expect((await other.get('/api/users/me')).username).toBe('ada');
    await registerPasskey(other);
  });
});

describe('passkeys', () => {
  it('sign a user in with a hardened cookie', async () => {
    const browser = new Browser();
    const { sessionId, options } = await browser.post('/api/webauthn/login/start');
    const response = await browser.fetch('/api/webauthn/login/finish', { json: { sessionId, response: await admin.passkey.authenticate(options) } });
    expect(response.headers.get('set-cookie')).toMatch(/^__Host-session=[^;]+; Path=\/; HttpOnly; SameSite=Lax; Secure; Max-Age=3600$/);
    const short = new Browser();
    await signIn(short, admin.passkey, '?remember=false');
    expect((await short.get('/api/sessions')).filter((s: { current: boolean }) => s.current)).toHaveLength(1);
  });

  it('reject replayed challenges, other origins, missing verification, rewound counters and unknown passkeys', async () => {
    const browser = new Browser();
    const attempt = async (make: (options: never) => Promise<unknown>) => {
      const { sessionId, options } = await browser.post('/api/webauthn/login/start');
      return status(browser, '/api/webauthn/login/finish', { json: { sessionId, response: await make(options as never) } });
    };
    const synced = await registerPasskey(admin.browser, false);
    const { sessionId, options } = await browser.post('/api/webauthn/login/start');
    const response = await synced.authenticate(options);
    expect(await status(browser, '/api/webauthn/login/finish', { json: { sessionId, response } })).toBe(200);
    expect(await status(browser, '/api/webauthn/login/finish', { json: { sessionId, response } })).toBe(400);
    expect(await attempt((o) => admin.passkey.authenticate(o, { origin: 'https://evil.test' }))).toBe(401);
    expect(await attempt((o) => admin.passkey.authenticate(o, { flags: 0x01 }))).toBe(401);
    expect(await attempt(async (o) => (await Passkey.create()).authenticate(o))).toBe(401);
    admin.passkey.counter = 0;
    expect(await attempt((o) => admin.passkey.authenticate(o))).toBe(401);
  });

  it('can only be added or removed after proving one', async () => {
    await loseSudo();
    expect(await status(admin.browser, '/api/webauthn/register/start', { method: 'POST' })).toBe(403);
    await reauthenticate(admin.browser, admin.passkey);
    await registerPasskey(admin.browser);
    const [first, second] = await admin.browser.get('/api/webauthn/credentials');
    expect(await status(admin.browser, `/api/webauthn/credentials/${second.id}`, { method: 'DELETE' })).toBe(204);
    expect(await status(admin.browser, `/api/webauthn/credentials/${first.id}`, { method: 'DELETE' })).toBe(403);
  });

  it('of another user can’t confirm a session', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const { sessionId, options } = await admin.browser.post('/api/webauthn/reauthenticate/start');
    expect(await status(admin.browser, '/api/webauthn/reauthenticate/finish', { json: { sessionId, response: await bob.passkey.authenticate(options) } })).toBe(401);
  });
});

describe('login codes', () => {
  it('work once, and not after the user becomes an admin', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const make = async () => (await admin.browser.post(`/api/admin/users/${bob.user.id}/one-time-access-token`, { ttl: '15m' })).token as string;
    const code = await make();
    const other = new Browser();
    await other.post('/api/one-time-access-token', { token: code.toLowerCase().replaceAll('-', '') });
    expect(await status(other, '/api/one-time-access-token', { json: { token: code } })).toBe(400);
    const stale = await make();
    await admin.browser.json(`/api/admin/users/${bob.user.id}`, { method: 'PATCH', json: { isAdmin: true } });
    expect(await status(other, '/api/one-time-access-token', { json: { token: stale } })).toBe(400);
  });
  it('are rate limited', async () => {
    const other = new Browser();
    const results = [];
    for (let i = 0; i < 12; i++) results.push(await status(other, '/api/one-time-access-token', { json: { token: 'ABCD' } }));
    expect(results.at(-1)).toBe(429);
  });
});

describe('signup links', () => {
  it('are required, limited, and assign groups', async () => {
    const group = await admin.browser.post('/api/admin/user-groups', { name: 'guests', friendlyName: 'Guests' });
    const { token } = await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h', usageLimit: 1, userGroupIds: [group.id] });
    const guest = new Browser();
    const input = { username: 'guest', email: 'guest@example.com', isAdmin: true };
    expect(await status(guest, '/api/signup', { json: input })).toBe(403);
    const user = await guest.post('/api/signup', { ...input, token });
    expect(user).toMatchObject({ isAdmin: false, userGroups: [{ name: 'guests' }] });
    await registerPasskey(guest);
    expect(await status(new Browser(), '/api/signup', { json: { username: 'two', email: 'two@example.com', token } })).toBe(400);
  });
  it('are not used up by a failed signup', async () => {
    const { token } = await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h', usageLimit: 1 });
    const guest = new Browser();
    expect(await status(guest, '/api/signup', { json: { username: 'ada', email: 'x@example.com', token } })).toBe(409);
    await guest.post('/api/signup', { username: 'guest', email: 'x@example.com', token });
  });
});

describe('signing in from another device', () => {
  it('needs a fresh passkey proof and the browser that asked', async () => {
    const tv = new Browser();
    const request = await tv.post('/api/device-login/requests');
    const exchangePath = `/api/device-login/requests/${request.id}/exchange`;
    expect(await status(tv, exchangePath, { method: 'POST' })).toBe(202);
    await loseSudo();
    const approve = () => status(admin.browser, '/api/device-login/verification/decision', { json: { code: request.userCode, decision: 'approve' } });
    expect(await approve()).toBe(403);
    await reauthenticate(admin.browser, admin.passkey);
    expect(await approve()).toBe(204);
    expect(await status(new Browser(), exchangePath, { method: 'POST' })).toBe(400);
    expect((await tv.post(exchangePath)).username).toBe('ada');
    expect(await status(tv, exchangePath, { method: 'POST' })).toBe(400);
  });
});

describe('API keys', () => {
  const create = async (scopes: string[]) =>
    (await admin.browser.post('/api/api-keys', { name: 'test key', scopes, expiresAt: new Date(Date.now() + 1e8).toISOString() })).token as string;
  const withKey = (key: string, path: string, init: RequestInit & { json?: unknown } = {}) =>
    status(new Browser(), path, { ...init, headers: { 'x-api-key': key, origin: 'https://elsewhere.test' } });

  it('hold only their scopes and never manage keys or passkeys', async () => {
    const key = await create(['users:read']);
    expect(await withKey(key, '/api/admin/users')).toBe(200);
    expect(await withKey(key, '/api/admin/clients')).toBe(403);
    expect(await withKey(key, '/api/admin/users', { json: { username: 'x', email: 'x@example.com' } })).toBe(403);
    expect(await withKey(key, '/api/api-keys', { json: {} })).toBe(403);
    expect(await withKey(key, '/api/webauthn/register/start', { method: 'POST' })).toBe(403);
    expect(await withKey('nope', '/api/admin/users')).toBe(401);
  });
  it('can’t touch admins without the extra permission', async () => {
    const key = await create(['users:write', 'users:login-codes']);
    expect(await withKey(key, '/api/admin/users', { json: { username: 'x', email: 'x@example.com', isAdmin: true } })).toBe(403);
    const other = await addUser(admin.browser, 'second', { isAdmin: true });
    expect(await withKey(key, `/api/admin/users/${other.user.id}`, { method: 'PATCH', json: { email: 'evil@example.com' } })).toBe(403);
    expect(await withKey(key, `/api/admin/users/${other.user.id}/one-time-access-token`, { json: { ttl: '15m' } })).toBe(403);
  });
  it('lose admin scopes with their user', async () => {
    const other = await addUser(admin.browser, 'second', { isAdmin: true });
    const { token } = await other.browser.post('/api/api-keys', { name: 'theirs', scopes: ['users:read', 'account:read'], expiresAt: new Date(Date.now() + 1e8).toISOString() });
    expect(await withKey(token, '/api/admin/users')).toBe(200);
    await admin.browser.json(`/api/admin/users/${other.user.id}`, { method: 'PATCH', json: { isAdmin: false } });
    expect(await withKey(token, '/api/admin/users')).toBe(403);
    expect(await withKey(token, '/api/users/me')).toBe(200);
  });
  it('drive the MCP endpoint', async () => {
    const key = await create(['users:read', 'clients:write', 'clients:read']);
    const call = async (method: string, params: unknown = {}) => {
      const response = await exports.default.fetch(new Request(`${ORIGIN}/mcp`, {
        method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      }));
      return ((await response.json()) as { result: any }).result;
    };
    expect((await call('initialize', { protocolVersion: '2025-06-18' })).protocolVersion).toBe('2025-06-18');
    const names = (await call('tools/list')).tools.map((tool: { name: string }) => tool.name);
    expect(names).toContain('search_users');
    expect(names).not.toContain('delete_user');
    expect(JSON.parse((await call('tools/call', { name: 'search_users', arguments: {} })).content[0].text).data[0].username).toBe('ada');
    expect((await call('tools/call', { name: 'delete_user', arguments: { id: admin.user.id } })).isError).toBe(true);
    const created = JSON.parse((await call('tools/call', { name: 'create_client', arguments: { name: 'Made by MCP', callbackURLs: ['https://a.example.com/cb'] } })).content[0].text);
    expect(created.createdSecret.secret).toHaveLength(43);
    expect((await exports.default.fetch(new Request(`${ORIGIN}/mcp`, { method: 'POST' }))).status).toBe(401);
  });
});

describe('authorization and cross-site protection', () => {
  it('keeps normal users out of the admin API', async () => {
    const bob = await addUser(admin.browser, 'bob');
    for (const path of ['users', 'user-groups', 'clients', 'audit-logs', 'application-configuration', 'signup-tokens']) {
      expect(await status(bob.browser, `/api/admin/${path}`), path).toBe(403);
      expect(await status(new Browser(), `/api/admin/${path}`), path).toBe(401);
    }
    expect(await status(bob.browser, `/api/users/me`, { method: 'PATCH', json: { email: 'other@example.com' } })).toBe(403);
    const me = await bob.browser.json('/api/users/me', { method: 'PATCH', json: { displayName: 'Bobby', isAdmin: true } });
    expect(me).toMatchObject({ displayName: 'Bobby', isAdmin: false });
  });
  it('blocks writes from other origins and wrong hosts', async () => {
    const json = { username: 'x', email: 'x@example.com' };
    expect(await status(admin.browser, '/api/admin/users', { json, headers: { origin: 'https://evil.test' } })).toBe(403);
    expect(await status(admin.browser, '/api/webauthn/logout', { method: 'POST', headers: { origin: 'null' } })).toBe(403);
    expect((await exports.default.fetch(new Request('https://other.test/api/session', { redirect: 'manual' }))).status).toBe(308);
    expect((await exports.default.fetch(new Request('https://other.test/api/oidc/token', { method: 'POST' }))).status).toBe(421);
  });
  it('ignores client-supplied location headers', async () => {
    await admin.browser.fetch('/api/webauthn/logout', { method: 'POST' });
    const spoof = new Browser('198.51.100.9');
    const { sessionId, options } = await spoof.post('/api/webauthn/login/start');
    await spoof.fetch('/api/webauthn/login/finish', { json: { sessionId, response: await admin.passkey.authenticate(options) }, headers: { 'x-authflair-ip': '1.1.1.1' } });
    expect((await spoof.get('/api/sessions'))[0].ipAddress).toBe('198.51.100.9');
  });
  it('protects the last admin', async () => {
    expect(await status(admin.browser, `/api/admin/users/${admin.user.id}`, { method: 'PATCH', json: { isAdmin: false } })).toBe(403);
    expect(await status(admin.browser, `/api/admin/users/${admin.user.id}`, { method: 'PATCH', json: { disabled: true } })).toBe(403);
    expect(await status(admin.browser, `/api/admin/users/${admin.user.id}`, { method: 'DELETE' })).toBe(403);
  });
  it('wants the passkey again before sensitive changes', async () => {
    await loseSudo();
    const response = await admin.browser.fetch('/api/admin/clients', { json: { name: 'x', callbackURLs: [] } });
    expect(await response.json()).toMatchObject({ status: 403, code: 'sudo_required' });
  });
  it('expires sessions', async () => {
    await sql('UPDATE sessions SET expires_at = 1');
    expect(await status(admin.browser, '/api/users/me')).toBe(401);
  });
});

describe('Pocket ID API compatibility', () => {
  it('answers what tools for Pocket ID ask for', async () => {
    expect(await status(new Browser(), '/livez')).toBe(204);
    const bob = await addUser(admin.browser, 'bob');
    await admin.browser.json(`/api/admin/custom-claims/user/${bob.user.id}`, { method: 'PUT', json: [{ key: 'role', value: 'x' }] });
    expect(await admin.browser.get('/api/admin/custom-claims/suggestions')).toEqual(['role']);
    const updated = await admin.browser.json(`/api/admin/users/${bob.user.id}`, { method: 'PUT', json: { displayName: 'Bob', emailVerified: null, disabled: null, userGroupIds: null } });
    expect(updated).toMatchObject({ displayName: 'Bob', email: 'bob@example.com', disabled: false });
    expect(await admin.browser.get('/api/admin/audit-logs/filters/users')).toEqual({ [admin.user.id]: 'ada', [bob.user.id]: 'bob' });
    expect(await admin.browser.get('/api/admin/audit-logs/filters/client-names')).toEqual([]);
    const [passkey] = await admin.browser.get(`/api/admin/users/${bob.user.id}/webauthn-credentials`);
    expect(await status(bob.browser, `/api/admin/users/${bob.user.id}/webauthn-credentials/${passkey.id}`, { method: 'DELETE' })).toBe(403);
    expect(await status(admin.browser, `/api/admin/users/${bob.user.id}/webauthn-credentials/${passkey.id}`, { method: 'DELETE' })).toBe(204);
    expect(await admin.browser.get(`/api/admin/users/${bob.user.id}/webauthn-credentials`)).toEqual([]);
  });
});

describe('administration from certain networks', () => {
  const limitTo = (list: string) =>
    runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (instance) => void ((instance as unknown as { app: { adminNetworks: unknown } }).app.adminNetworks = parseNetworks(list)));

  it('takes admin permissions away everywhere else, but nothing more', async () => {
    const { token: key } = await admin.browser.post('/api/api-keys', { name: 'key', scopes: ['users:read', 'account:read'], expiresAt: new Date(Date.now() + 1e8).toISOString() });
    await limitTo('203.0.113.0/24');
    expect(await status(admin.browser, '/api/admin/users')).toBe(200);
    expect((await admin.browser.get('/api/session')).canAdminister).toBe(true);

    const away = new Browser('198.51.100.20');
    await signIn(away, admin.passkey);
    expect(await status(away, '/api/users/me')).toBe(200);
    expect((await away.get('/api/session')).canAdminister).toBe(false);
    const paths = ['users', 'user-groups', 'clients', 'audit-logs', 'application-configuration', 'signup-tokens'];
    for (const path of paths) expect(await (await away.fetch(`/api/admin/${path}`)).json(), path).toMatchObject({ status: 403, code: 'admin_network_required' });
    expect(await status(away, '/api/users/me', { method: 'PATCH', json: { username: 'other' } })).toBe(403);
    expect(await status(away, '/api/api-keys', { json: { name: 'mine', scopes: ['users:write'], expiresAt: new Date(Date.now() + 1e8).toISOString() } })).toBe(400);

    // The same session can't take its admin permissions along, and neither can an API key.
    away.cookies = new Map(admin.browser.cookies);
    expect(await status(away, '/api/admin/users')).toBe(403);
    const withKey = (ip: string, path: string) => status(new Browser(ip), path, { headers: { 'x-api-key': key } });
    expect(await withKey('203.0.113.99', '/api/admin/users')).toBe(200);
    expect(await withKey('198.51.100.20', '/api/admin/users')).toBe(403);
    expect(await withKey('198.51.100.20', '/api/users/me')).toBe(200);
    const recover = (ip: string) => status(new Browser(ip), '/api/setup/recover', { json: {}, headers: { authorization: `Bearer ${SETUP_TOKEN}` } });
    expect(await recover('198.51.100.20')).toBe(403);
    expect(await recover('203.0.113.7')).toBe(200);
  });

  it('understands addresses and ranges', () => {
    const allowed = (list: string, address: string) => inNetworks(parseNetworks(list), address);
    expect(allowed('203.0.113.7', '203.0.113.7')).toBe(true);
    expect(allowed('203.0.113.7', '203.0.113.8')).toBe(false);
    expect(allowed('203.0.113.7', '::ffff:203.0.113.7')).toBe(true);
    expect(allowed('10.0.0.0/8, 2001:db8:1::/48', '2001:db8:1:ffff::1')).toBe(true);
    expect(allowed('10.0.0.0/8, 2001:db8:1::/48', '2001:db8:2::1')).toBe(false);
    expect(allowed('0.0.0.0/0', '2001:db8::1')).toBe(false);
    expect(allowed('::/0', '1.2.3.4')).toBe(false);
    expect(allowed('0.0.0.0/0,::/0', '1.2.3.4')).toBe(true);
    for (const address of ['', 'unknown', '1.2.3', '1.2.3.4.5', '1.2.3.999', '::1::', '1:2:3:4:5:6:7:8:9', 'g::1']) expect(allowed('0.0.0.0/0,::/0', address), address).toBe(false);
    for (const list of ['203.0.113.7/33', 'home', '1.2.3.4/', '1.2.3.4/8/8', '2001:db8::/129', '1.2.3.4/-1']) expect(() => parseNetworks(list), list).toThrow('ADMIN_NETWORKS');
  });
});

describe('claims and images', () => {
  it('refuses reserved claims', async () => {
    const path = `/api/admin/custom-claims/user/${admin.user.id}`;
    for (const key of ['sub', 'email', 'Groups', 'aud']) expect(await status(admin.browser, path, { method: 'PUT', json: [{ key, value: 'x' }] })).toBe(400);
  });
  it('checks what an image really is and serves it inert', async () => {
    const upload = (path: string, method: string, content: string, name: string) => {
      const body = new FormData();
      body.set('file', new File([content], name, { type: 'image/png' }));
      return status(admin.browser, path, { method, body });
    };
    const client = await addClient(admin.browser);
    expect(await upload('/api/users/me/profile-picture', 'PUT', '<html><script>1</script>', 'a.png')).toBe(400);
    expect(await upload('/api/users/me/profile-picture', 'PUT', '<svg xmlns="http://www.w3.org/2000/svg"/>', 'a.png')).toBe(400);
    expect(await upload(`/api/admin/clients/${client.id}/logo`, 'POST', '<svg xmlns="http://www.w3.org/2000/svg"/>', 'a.svg')).toBe(204);
    const logo = await admin.browser.fetch(`/api/clients/${client.id}/logo`);
    expect(logo.headers.get('content-type')).toBe('image/svg+xml');
    expect(logo.headers.get('content-security-policy')).toContain('sandbox');
    await logo.arrayBuffer();
    const picture = await admin.browser.fetch(`/api/users/${admin.user.id}/profile-picture.png`);
    expect(await picture.text()).toContain('>AL<');
  });
});
