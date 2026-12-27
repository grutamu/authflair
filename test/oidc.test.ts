import { evictDurableObject, runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { env, exports } from 'cloudflare:workers';
import { createRemoteJWKSet, customFetch, jwtVerify } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  addClient, addUser, authorize, authorizeUrl, b64url, Browser, CALLBACK, decode, exchange, locationOf, ORIGIN, reauthenticate, refreshWith, setUp, sha256,
  signIn, token, userinfo, type Person,
} from './helpers.ts';

let admin: Person;
beforeEach(async () => {
  admin = await setUp();
});

const stub = () => env.AUTH.get(env.AUTH.idFromName('main'));
const sql = (query: string, ...params: unknown[]) => runInDurableObject(stub(), (_, state) => state.storage.sql.exec(query, ...(params as string[])).toArray());

describe('discovery', () => {
  it('uses the same endpoints as Pocket ID', async () => {
    const metadata = await admin.browser.get('/.well-known/openid-configuration');
    expect(metadata).toMatchObject({
      issuer: ORIGIN, authorization_endpoint: `${ORIGIN}/authorize`, token_endpoint: `${ORIGIN}/api/oidc/token`,
      userinfo_endpoint: `${ORIGIN}/api/oidc/userinfo`, jwks_uri: `${ORIGIN}/.well-known/jwks.json`, end_session_endpoint: `${ORIGIN}/api/oidc/end-session`,
    });
  });
  it('tests itself', async () => {
    const response = await admin.browser.fetch('/.well-known/authflair-health');
    const body = (await response.json()) as { checks: Record<string, boolean> };
    expect(body.checks).toMatchObject({ accounts: true, signing: true, passkeys: true });
    await sql(`UPDATE signing_keys SET private_jwk = 'AAAA'`);
    await evictDurableObject(stub());
    const broken = await admin.browser.fetch('/.well-known/authflair-health');
    expect(broken.status).toBe(503);
    expect(((await broken.json()) as { healthy: boolean }).healthy).toBe(false);
  });
  it('never publishes private key material', async () => {
    const { keys } = await admin.browser.get('/.well-known/jwks.json');
    expect(keys).toHaveLength(1);
    expect(Object.keys(keys[0]).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
    const [row] = await sql('SELECT private_jwk FROM signing_keys');
    expect(row!.private_jwk).not.toContain('"d"');
  });
});

describe('authorization code flow', () => {
  it('signs a user in and releases the claims of the granted scopes', async () => {
    const group = await admin.browser.post('/api/admin/user-groups', { name: 'family', friendlyName: 'Family' });
    await admin.browser.json(`/api/admin/users/${admin.user.id}/user-groups`, { method: 'PUT', json: { userGroupIds: [group.id] } });
    await admin.browser.json(`/api/admin/custom-claims/user/${admin.user.id}`, { method: 'PUT', json: [{ key: 'immich_role', value: 'admin' }] });
    const client = await addClient(admin.browser);

    const params = await authorize(admin.browser, client.id);
    expect(params.get('state')).toBe('st');
    expect(params.get('iss')).toBe(ORIGIN);
    const { status, body } = await exchange(params.get('code')!, client, {}, true);
    expect(status).toBe(200);
    expect(body).toMatchObject({ token_type: 'bearer', expires_in: 3600, scope: 'openid profile email groups' });

    const jwks = createRemoteJWKSet(new URL(`${ORIGIN}/.well-known/jwks.json`), { [customFetch]: ((url: string, init: RequestInit) => exports.default.fetch(new Request(url, init))) as never });
    const { payload } = await jwtVerify(body.id_token, jwks, { issuer: ORIGIN, audience: client.id });
    expect(payload).toMatchObject({
      sub: admin.user.id, nonce: 'no', amr: ['phr'], email: 'ada@example.com', email_verified: false, preferred_username: 'ada', name: 'Ada Lovelace',
      groups: ['family'], immich_role: 'admin',
    });
    expect(payload.at_hash).toBe(b64url((await sha256(body.access_token)).slice(0, 16)));

    const info = await userinfo(body.access_token);
    expect(info.body).toMatchObject({ sub: admin.user.id, email: 'ada@example.com', groups: ['family'], immich_role: 'admin' });
  });

  it('only releases claims for granted scopes', async () => {
    const client = await addClient(admin.browser);
    const code = (await authorize(admin.browser, client.id, { scope: 'openid unknown' })).get('code')!;
    const { body } = await exchange(code, client);
    expect(body.scope).toBe('openid');
    expect((await userinfo(body.access_token)).body).toEqual({ sub: admin.user.id });
  });

  it('skips consent the second time, and lets the user remove scopes the first time', async () => {
    const client = await addClient(admin.browser);
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    const answered = await admin.browser.post(`/api/oidc/interactions/${id}`, { action: 'consent', scopes: ['profile', 'offline_access'] });
    const code = locationOf(await admin.browser.fetch(`/authorize?interaction=${answered.id}`)).searchParams.get('code')!;
    expect((await exchange(code, client)).body.scope).toBe('openid profile');

    const again = locationOf(await admin.browser.fetch(authorizeUrl(client.id, { scope: 'openid profile' })));
    expect(again.href.startsWith(CALLBACK)).toBe(true);
    const more = locationOf(await admin.browser.fetch(authorizeUrl(client.id)));
    expect(more.pathname).toMatch(/^\/interaction\//);
  });

  it('returns access_denied when the user says no', async () => {
    const client = await addClient(admin.browser);
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    const answered = await admin.browser.post(`/api/oidc/interactions/${id}`, { action: 'deny' });
    const location = locationOf(await admin.browser.fetch(`/authorize?interaction=${answered.id}`));
    expect(location.searchParams.get('error')).toBe('access_denied');
    expect(location.searchParams.get('state')).toBe('st');
  });

  it('keeps custom schemes intact', async () => {
    const client = await addClient(admin.browser, { callbackURLs: ['app.immich:///oauth-callback'], skipConsent: true });
    const response = await admin.browser.fetch(authorizeUrl(client.id, { redirect_uri: 'app.immich:///oauth-callback' }));
    expect(response.headers.get('location')).toMatch(/^app\.immich:\/\/\/oauth-callback\?code=/);
  });

  it('supports the fragment and form_post response modes', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    const fragment = locationOf(await admin.browser.fetch(authorizeUrl(client.id, { response_mode: 'fragment' })));
    expect(new URLSearchParams(fragment.hash.slice(1)).get('code')).toBeTruthy();
    expect(fragment.search).toBe('');
    const form = await admin.browser.fetch(authorizeUrl(client.id, { response_mode: 'form_post', state: '"><script>alert(1)</script>' }));
    const html = await form.text();
    expect(html).toContain(`action="${CALLBACK}"`);
    expect(html).not.toContain('<script>alert');
    expect(form.headers.get('content-security-policy')).toContain("default-src 'none'");
  });
});

describe('rejected authorization requests', () => {
  it('refuses request objects the way the app asked to be answered, and ignores the rest of them', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    const object = `e30.${b64url(JSON.stringify({ response_mode: 'fragment', state: 'inner', redirect_uri: 'https://evil.example/', scope: 'openid' }))}.`;
    const url = authorizeUrl(client.id, { request: object }).replace('&state=st', '');
    const location = locationOf(await admin.browser.fetch(url));
    expect(location.origin + location.pathname).toBe(CALLBACK);
    expect(Object.fromEntries(new URLSearchParams(location.hash.slice(1)))).toMatchObject({ error: 'request_not_supported', state: 'inner' });
  });

  it('never redirects to a callback URL that is not registered', async () => {
    const client = await addClient(admin.browser);
    for (const params of [{ redirect_uri: 'https://evil.example/cb' }, { redirect_uri: '' }, { client_id: 'nope' }] as Record<string, string>[]) {
      const location = locationOf(await admin.browser.fetch(authorizeUrl(client.id, params)));
      expect(location.origin + location.pathname).toBe(`${ORIGIN}/error`);
    }
    const repeated = locationOf(await admin.browser.fetch(`${authorizeUrl(client.id)}&redirect_uri=https://evil.example`));
    expect(repeated.pathname).toBe('/error');
  });

  it.each([
    [{ response_type: 'token' }, 'unsupported_response_type'],
    [{ code_challenge: 'x'.repeat(43), code_challenge_method: 'plain' }, 'invalid_request'],
    [{ code_challenge: 'x'.repeat(43) }, 'invalid_request'],
    [{ prompt: 'none login' }, 'invalid_request'],
    [{ request: 'x' }, 'request_not_supported'],
    [{ max_age: '-1' }, 'invalid_request'],
  ])('reports %o to the app as %s', async (params, error) => {
    const client = await addClient(admin.browser);
    const location = locationOf(await admin.browser.fetch(authorizeUrl(client.id, params as Record<string, string>)));
    expect(location.origin).toBe('https://app.example.com');
    expect(location.searchParams.get('error')).toBe(error);
  });

  it('requires PKCE from public clients', async () => {
    const client = await addClient(admin.browser, { isPublic: true });
    expect(client.secret).toBeUndefined();
    expect(locationOf(await admin.browser.fetch(authorizeUrl(client.id))).searchParams.get('error')).toBe('invalid_request');

    const verifier = 'v'.repeat(50);
    const pkce = { code_challenge: b64url(await sha256(verifier)), code_challenge_method: 'S256' };
    const code = (await authorize(admin.browser, client.id, pkce)).get('code')!;
    expect((await exchange(code, client, { code_verifier: verifier })).status).toBe(200);

    const second = (await authorize(admin.browser, client.id, pkce)).get('code')!;
    expect((await exchange(second, client, { code_verifier: 'w'.repeat(50) })).body.error).toBe('invalid_grant');
    // A wrong guess burns the code.
    expect((await exchange(second, client, { code_verifier: verifier })).body.error).toBe('invalid_grant');
  });

  it('refuses a verifier for a code that was issued without a challenge', async () => {
    const client = await addClient(admin.browser);
    const code = (await authorize(admin.browser, client.id)).get('code')!;
    expect((await exchange(code, client, { code_verifier: 'v'.repeat(50) })).body.error).toBe('invalid_grant');
  });
});

describe('prompt and max_age', () => {
  it('answers prompt=none without showing anything', async () => {
    const client = await addClient(admin.browser);
    const error = async (browser: Browser) => locationOf(await browser.fetch(authorizeUrl(client.id, { prompt: 'none' }))).searchParams.get('error');
    expect(await error(new Browser())).toBe('login_required');
    expect(await error(admin.browser)).toBe('consent_required');
    await authorize(admin.browser, client.id);
    expect(await error(admin.browser)).toBeNull();
  });

  it('asks for the passkey again on prompt=login, and reports the new auth_time', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    await sql('UPDATE sessions SET authenticated_at = authenticated_at - 600000');
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id, { prompt: 'login' }))).pathname.split('/')[2]!;
    expect((await admin.browser.get(`/api/oidc/interactions/${id}`)).step).toBe('reauthenticate');
    // Going back to /authorize doesn't get around it.
    expect(locationOf(await admin.browser.fetch(`/authorize?interaction=${id}`)).pathname).toBe(`/interaction/${id}`);
    const proven = await reauthenticate(admin.browser, admin.passkey, id);
    const code = locationOf(await admin.browser.fetch(`/authorize?interaction=${proven}`)).searchParams.get('code')!;
    const claims = decode((await exchange(code, client)).body.id_token);
    expect(Math.abs(claims.auth_time - Date.now() / 1000)).toBeLessThan(10);
  });

  it('honors max_age and apps that always need the passkey', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    await sql('UPDATE sessions SET authenticated_at = authenticated_at - 600000');
    expect(locationOf(await admin.browser.fetch(authorizeUrl(client.id, { max_age: '60' }))).pathname).toMatch(/^\/interaction\//);
    expect(locationOf(await admin.browser.fetch(authorizeUrl(client.id, { max_age: '6000' }))).searchParams.get('code')).toBeTruthy();
    const strict = await addClient(admin.browser, { skipConsent: true, requiresReauthentication: true });
    expect(locationOf(await admin.browser.fetch(authorizeUrl(strict.id))).pathname).toMatch(/^\/interaction\//);
  });
});

describe('interactions', () => {
  it('belong to the browser that started them', async () => {
    const client = await addClient(admin.browser);
    const victim = await addUser(admin.browser, 'bob');
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    expect((await victim.browser.fetch(`/api/oidc/interactions/${id}`)).status).toBe(404);
    expect(locationOf(await victim.browser.fetch(`/authorize?interaction=${id}`)).pathname).toBe('/error');
  });

  it('do not carry consent over to another account', async () => {
    const client = await addClient(admin.browser);
    const bob = await addUser(admin.browser, 'bob');
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    const answered = await admin.browser.post(`/api/oidc/interactions/${id}`, { action: 'consent' });
    expect(answered.step).toBe('done');
    await signIn(admin.browser, bob.passkey);
    expect((await admin.browser.get(`/api/oidc/interactions/${answered.id}`)).step).toBe('consent');
  });

  it('lets the user pick an account', async () => {
    const client = await addClient(admin.browser, { skipConsent: true });
    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id, { prompt: 'select_account' }))).pathname.split('/')[2]!;
    expect((await admin.browser.get(`/api/oidc/interactions/${id}`)).step).toBe('select_account');
    expect((await admin.browser.post(`/api/oidc/interactions/${id}`, { action: 'continue' })).step).toBe('done');
  });
});

describe('group restrictions', () => {
  it('keep users out unless they are in an allowed group, also for existing grants', async () => {
    const group = await admin.browser.post('/api/admin/user-groups', { name: 'mcp-admins', friendlyName: 'MCP admins' });
    const client = await addClient(admin.browser, { isGroupRestricted: true, skipConsent: true });
    await admin.browser.json(`/api/admin/clients/${client.id}/allowed-user-groups`, { method: 'PUT', json: { userGroupIds: [group.id] } });

    const id = locationOf(await admin.browser.fetch(authorizeUrl(client.id))).pathname.split('/')[2]!;
    expect((await admin.browser.get(`/api/oidc/interactions/${id}`)).step).toBe('denied');

    const members = (userIds: string[]) => admin.browser.json(`/api/admin/user-groups/${group.id}/users`, { method: 'PUT', json: { userIds } });
    await members([admin.user.id]);
    const { body } = await exchange((await authorize(admin.browser, client.id, { scope: 'openid client_groups offline_access' })).get('code')!, client);
    expect((await userinfo(body.access_token)).body.client_groups).toEqual(['mcp-admins']);

    await members([]);
    expect((await userinfo(body.access_token)).status).toBe(401);
    expect((await refreshWith(body.refresh_token, client)).body.error).toBe('invalid_grant');
  });
});

describe('codes and tokens', () => {
  const login = async (extra: Record<string, string> = {}, options = {}) => {
    const client = await addClient(admin.browser, options);
    const code = (await authorize(admin.browser, client.id, extra)).get('code')!;
    return { client, code };
  };

  it('a code works once, and using it again revokes its tokens', async () => {
    const { client, code } = await login();
    const { body } = await exchange(code, client);
    expect((await userinfo(body.access_token)).status).toBe(200);
    expect((await exchange(code, client)).body.error).toBe('invalid_grant');
    expect((await userinfo(body.access_token)).status).toBe(401);
    expect((await refreshWith(body.refresh_token, client)).status).toBe(400);
    const logs = await admin.browser.get('/api/admin/audit-logs?filters[event]=TOKEN_REUSE_DETECTED');
    expect(logs.data).toHaveLength(1);
  });

  it('only one of many parallel exchanges wins', async () => {
    const { client, code } = await login();
    const results = await Promise.all(Array.from({ length: 5 }, () => exchange(code, client)));
    expect(results.filter((result) => result.status === 200).length).toBeLessThanOrEqual(1);
  });

  it('a code only works for its client, callback URL and lifetime', async () => {
    const { client, code } = await login();
    const other = await addClient(admin.browser);
    expect((await exchange(code, other)).body.error).toBe('invalid_grant');
    // Another client's attempt must not burn the code.
    expect((await exchange(code, client)).status).toBe(200);

    const second = (await authorize(admin.browser, client.id)).get('code')!;
    expect((await exchange(second, client, { redirect_uri: 'https://app.example.com/other' })).body.error).toBe('invalid_grant');
    const third = (await authorize(admin.browser, client.id)).get('code')!;
    await sql('UPDATE auth_codes SET expires_at = 1');
    expect((await exchange(third, client)).body.error).toBe('invalid_grant');
  });

  it('rejects wrong, missing and expired client secrets', async () => {
    const { client, code } = await login();
    expect((await exchange(code, { id: client.id, secret: 'wrong' })).body.error).toBe('invalid_client');
    expect((await exchange(code, { id: client.id })).status).toBe(401);
    await sql('UPDATE client_secrets SET expires_at = 1');
    expect((await exchange(code, client)).status).toBe(401);
  });

  it('rotates refresh tokens, tolerates a quick retry and revokes the grant on late reuse', async () => {
    const { client, code } = await login({ scope: 'openid offline_access' });
    const first = (await exchange(code, client)).body;
    const second = (await refreshWith(first.refresh_token, client)).body;
    expect(second.refresh_token).not.toBe(first.refresh_token);
    expect(decode(second.id_token).nonce).toBeUndefined();
    expect((await refreshWith(first.refresh_token, client)).status).toBe(200);

    await sql('UPDATE refresh_tokens SET rotated_at = rotated_at - 120000 WHERE rotated_at IS NOT NULL');
    expect((await refreshWith(first.refresh_token, client)).body.error).toBe('invalid_grant');
    expect((await refreshWith(second.refresh_token, client)).body.error).toBe('invalid_grant');
  });

  it('never widens scopes on refresh', async () => {
    const { client, code } = await login({ scope: 'openid profile' });
    const { body } = await exchange(code, client);
    expect((await refreshWith(body.refresh_token, client, { scope: 'openid email' })).body.error).toBe('invalid_scope');
    expect((await refreshWith(body.refresh_token, client, { scope: 'openid' })).body.scope).toBe('openid');
  });

  it('ends grants with the session, except those with offline_access', async () => {
    const online = await login({ scope: 'openid' });
    const offline = await login({ scope: 'openid offline_access' });
    const onlineTokens = (await exchange(online.code, online.client)).body;
    const offlineTokens = (await exchange(offline.code, offline.client)).body;
    await admin.browser.post('/api/webauthn/logout');
    expect((await refreshWith(onlineTokens.refresh_token, online.client)).body.error).toBe('invalid_grant');
    expect((await userinfo(onlineTokens.access_token)).status).toBe(401);
    expect((await refreshWith(offlineTokens.refresh_token, offline.client)).status).toBe(200);
  });

  it('stops working when the user is disabled', async () => {
    const bob = await addUser(admin.browser, 'bob');
    const client = await addClient(admin.browser);
    const { body } = await exchange((await authorize(bob.browser, client.id, { scope: 'openid offline_access' })).get('code')!, client);
    await admin.browser.json(`/api/admin/users/${bob.user.id}`, { method: 'PATCH', json: { disabled: true } });
    expect((await refreshWith(body.refresh_token, client)).status).toBe(400);
    expect((await userinfo(body.access_token)).status).toBe(401);
    expect((await bob.browser.fetch('/api/users/me')).status).toBe(401);
    await expect(signIn(bob.browser, bob.passkey)).rejects.toThrow('403');
  });

  it('supports introspection and revocation for the client’s own tokens only', async () => {
    const { client, code } = await login();
    const other = await addClient(admin.browser);
    const { body } = await exchange(code, client);
    const call = async (path: string, value: string, as: { id: string; secret: string }) => {
      const response = await exports.default.fetch(new Request(ORIGIN + path, {
        method: 'POST', body: new URLSearchParams({ token: value, client_id: as.id, client_secret: as.secret }),
      }));
      return (await response.text()) || '{}';
    };
    expect(JSON.parse(await call('/api/oidc/introspect', body.access_token, client))).toMatchObject({ active: true, sub: admin.user.id });
    expect(JSON.parse(await call('/api/oidc/introspect', body.refresh_token, client))).toMatchObject({ active: true });
    expect(JSON.parse(await call('/api/oidc/introspect', body.access_token, other))).toEqual({ active: false });
    await call('/api/oidc/revoke', body.refresh_token, other);
    expect((await userinfo(body.access_token)).status).toBe(200);
    await call('/api/oidc/revoke', body.refresh_token, client);
    expect((await userinfo(body.access_token)).status).toBe(401);
  });

  it('does not accept an ID token as an access token', async () => {
    const { client, code } = await login();
    const { body } = await exchange(code, client);
    expect((await userinfo(body.id_token)).status).toBe(401);
    expect((await userinfo(`${body.access_token.slice(0, -4)}AAAA`)).status).toBe(401);
  });

  it('keeps verifying old tokens after the signing key is rotated', async () => {
    const { client, code } = await login();
    const { body } = await exchange(code, client);
    await admin.browser.post('/api/admin/signing-keys/rotate');
    expect((await admin.browser.get('/.well-known/jwks.json')).keys).toHaveLength(2);
    expect((await userinfo(body.access_token)).status).toBe(200);
    const next = (await refreshWith(body.refresh_token, client)).body;
    const kid = (jwt: string) => JSON.parse(atob(jwt.split('.')[0]!)).kid;
    expect(kid(next.access_token)).not.toBe(kid(body.access_token));
  });

  it('cleans up without touching what still works', async () => {
    const { client, code } = await login({ scope: 'openid offline_access' });
    const { body } = await exchange(code, client);
    await sql('UPDATE auth_codes SET expires_at = 1');
    expect(await runDurableObjectAlarm(stub())).toBe(true);
    expect((await refreshWith(body.refresh_token, client)).status).toBe(200);
    expect((await exchange(code, client)).body.error).toBe('invalid_grant');
    expect((await refreshWith(body.refresh_token, client)).status).toBe(400);
  });
});

describe('device code flow', () => {
  const start = async (client: { id: string; secret: string }) => {
    const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/device/authorize`, {
      method: 'POST', body: new URLSearchParams({ client_id: client.id, client_secret: client.secret, scope: 'openid profile' }),
    }));
    return (await response.json()) as { device_code: string; user_code: string };
  };
  const poll = async (client: { id: string; secret: string }, code: string) => {
    await sql('UPDATE device_codes SET last_poll_at = 0');
    return token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: code }, client);
  };

  it('works from start to finish', async () => {
    const client = await addClient(admin.browser, { deviceCodeEnabled: true });
    const { device_code, user_code } = await start(client);
    expect((await poll(client, device_code)).body.error).toBe('authorization_pending');
    expect((await token({ grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code }, client)).body.error).toBe('slow_down');
    expect(await admin.browser.post('/api/oidc/device/info', { code: user_code.toLowerCase() })).toMatchObject({ client: { name: 'Test app' }, scope: ['openid', 'profile'] });
    await admin.browser.post('/api/oidc/device/verify', { code: user_code, approve: true });
    const { status, body } = await poll(client, device_code);
    expect(status).toBe(200);
    expect(decode(body.id_token).sub).toBe(admin.user.id);
    expect((await poll(client, device_code)).body.error).toBe('invalid_grant');
  });

  it('can be denied and turned off', async () => {
    const client = await addClient(admin.browser, { deviceCodeEnabled: true });
    const { device_code, user_code } = await start(client);
    await admin.browser.post('/api/oidc/device/verify', { code: user_code, approve: false });
    expect((await poll(client, device_code)).body.error).toBe('access_denied');
    await admin.browser.json(`/api/admin/clients/${client.id}`, { method: 'PATCH', json: { deviceCodeEnabled: false } });
    expect(await start(client)).toMatchObject({ error: 'unauthorized_client' });
  });
});

describe('logout', () => {
  it('returns to the app with a valid hint, and otherwise asks first', async () => {
    const client = await addClient(admin.browser, { logoutCallbackURLs: ['https://app.example.com/bye'] });
    const { body } = await exchange((await authorize(admin.browser, client.id)).get('code')!, client);
    const logout = (params: Record<string, string>) => admin.browser.fetch(`/api/oidc/end-session?${new URLSearchParams(params)}`);

    expect(locationOf(await logout({})).pathname).toBe('/logout');
    expect(locationOf(await logout({ id_token_hint: body.access_token })).pathname).toBe('/logout');
    expect((await admin.browser.fetch('/api/users/me')).status).toBe(200);

    const done = locationOf(await logout({ id_token_hint: body.id_token, post_logout_redirect_uri: 'https://app.example.com/bye', state: 'x' }));
    expect(done.href).toBe('https://app.example.com/bye?state=x');
    expect((await admin.browser.fetch('/api/users/me')).status).toBe(401);
    const evil = locationOf(await logout({ id_token_hint: body.id_token, post_logout_redirect_uri: 'https://evil.example/' }));
    expect(evil.origin).toBe(ORIGIN);
  });
});
