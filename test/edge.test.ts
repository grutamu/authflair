import { exports } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import type { Env } from '../src/server/env.ts';
import { CACHE_INVALIDATE_HEADER } from '../src/server/http.ts';
import worker from '../src/server/index.ts';
import { CORS_PREFLIGHT_HEADERS, discovery } from '../src/server/oidc/routes.ts';
import { addClient, addUser, Browser, ORIGIN, setUp, type Person } from './helpers.ts';

const PNG_HEADER = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const makePng = (size = 64, marker = 1) => {
  const bytes = new Uint8Array(size);
  bytes.set(PNG_HEADER);
  bytes[size - 1] = marker;
  return bytes;
};
const uploadForm = (content: string | Uint8Array<ArrayBuffer>, name: string, type = 'image/png') => {
  const body = new FormData();
  body.set('file', new File([content], name, { type }));
  return body;
};

/** Builds a minimal Worker env whose AuthDO stub counts calls and runs a custom handler. */
function makeMockEnv(onDoFetch: (request: Request) => Response | Promise<Response>, overrides: Partial<Env> = {}) {
  let doCalls = 0;
  const mockEnv = {
    APP_URL: ORIGIN,
    ENCRYPTION_KEY: 'test-only-0123456789abcdef0123456789abcdef',
    ASSETS: {
      fetch: async (input: RequestInfo | URL) => {
        const pathname = new URL(typeof input === 'string' || input instanceof URL ? input.toString() : input.url).pathname;
        if (pathname === '/') return new Response('<script src="/assets/app.js"></script>', { headers: { 'content-type': 'text/html' } });
        return new Response('console.log(1)', { headers: { 'content-type': 'application/javascript' } });
      },
    } as unknown as Fetcher,
    IMAGES: {} as unknown as R2Bucket,
    AUTH: {
      idFromName: (name: string) => name as unknown as DurableObjectId,
      get: () => ({
        fetch: async (request: Request) => {
          doCalls++;
          return onDoFetch(request);
        },
      }),
    } as unknown as DurableObjectNamespace,
    ...overrides,
  } as Env;
  return { env: mockEnv, getDoCalls: () => doCalls };
}

describe('edge stateless endpoints', () => {
  it('serves health, discovery, CORS preflight, and passkey endpoints without calling AuthDO', async () => {
    const { env: mockEnv, getDoCalls } = makeMockEnv(() => {
      throw new Error('AuthDO should not have been called');
    });
    const call = (path: string, method = 'GET') => worker.fetch(new Request(`${ORIGIN}${path}`, { method }), mockEnv);

    for (const path of ['/healthz', '/livez']) {
      const response = await call(path);
      expect(response.status, path).toBe(204);
      expect(await response.text(), path).toBe('');
      expect(response.headers.get('x-content-type-options'), path).toBe('nosniff');
      expect(response.headers.get('strict-transport-security'), path).toBe('max-age=31536000');
    }

    for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
      const response = await call(path);
      expect(response.status, path).toBe(200);
      expect(response.headers.get('cache-control'), path).toBe('public, max-age=300');
      expect(response.headers.get('access-control-allow-origin'), path).toBe('*');
      expect(response.headers.get('x-content-type-options'), path).toBe('nosniff');
      expect(response.headers.get('strict-transport-security'), path).toBe('max-age=31536000');
      expect(await response.json(), path).toEqual(discovery(ORIGIN));

      const preflight = await call(path, 'OPTIONS');
      expect(preflight.status, `OPTIONS ${path}`).toBe(204);
      for (const [name, value] of Object.entries(CORS_PREFLIGHT_HEADERS)) {
        expect(preflight.headers.get(name), `OPTIONS ${path} ${name}`).toBe(value);
      }
      expect(preflight.headers.get('x-content-type-options'), `OPTIONS ${path}`).toBe('nosniff');
      expect(preflight.headers.get('strict-transport-security'), `OPTIONS ${path}`).toBe('max-age=31536000');
    }

    const jwksPreflight = await call('/.well-known/jwks.json', 'OPTIONS');
    expect(jwksPreflight.status).toBe(204);
    for (const [name, value] of Object.entries(CORS_PREFLIGHT_HEADERS)) {
      expect(jwksPreflight.headers.get(name)).toBe(value);
    }

    const passkey = await call('/.well-known/passkey-endpoints');
    expect(passkey.status).toBe(200);
    expect(passkey.headers.get('x-content-type-options')).toBe('nosniff');
    expect(passkey.headers.get('strict-transport-security')).toBe('max-age=31536000');
    expect(await passkey.json()).toEqual({ enroll: `${ORIGIN}/account`, manage: `${ORIGIN}/account` });

    expect(getDoCalls()).toBe(0);
  });

  it('omits HSTS when APP_URL is plain HTTP', async () => {
    const httpOrigin = 'http://localhost:8787';
    const { env: mockEnv, getDoCalls } = makeMockEnv(() => {
      throw new Error('AuthDO should not have been called');
    }, { APP_URL: httpOrigin });

    const response = await worker.fetch(new Request(`${httpOrigin}/healthz`), mockEnv);
    expect(response.status).toBe(204);
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('strict-transport-security')).toBeNull();
    expect(getDoCalls()).toBe(0);
  });

  it('keeps wrong-host and wrong-scheme redirects and 421s ahead of stateless and cached routes', async () => {
    const { env: mockEnv, getDoCalls } = makeMockEnv(() => {
      throw new Error('AuthDO should not have been called');
    });
    const send = (url: string, method = 'GET') =>
      worker.fetch(new Request(url, { method, redirect: 'manual' }), mockEnv);

    for (const path of [
      '/healthz',
      '/livez',
      '/.well-known/openid-configuration?x=1',
      '/.well-known/oauth-authorization-server',
      '/.well-known/passkey-endpoints',
      '/.well-known/jwks.json',
    ]) {
      const httpRes = await send(`http://auth.test${path}`);
      expect(httpRes.status, `http ${path}`).toBe(308);
      expect(httpRes.headers.get('location'), `http ${path}`).toBe(`${ORIGIN}${path}`);

      const wrongHostRes = await send(`https://other.test${path}`);
      expect(wrongHostRes.status, `other ${path}`).toBe(308);
      expect(wrongHostRes.headers.get('location'), `other ${path}`).toBe(`${ORIGIN}${path}`);
    }

    for (const [url, method] of [
      ['https://other.test/.well-known/openid-configuration', 'OPTIONS'],
      ['http://auth.test/.well-known/oauth-authorization-server', 'OPTIONS'],
      ['https://other.test/healthz', 'POST'],
    ] as const) {
      const res = await send(url, method);
      expect(res.status, `${method} ${url}`).toBe(421);
    }

    expect(getDoCalls()).toBe(0);
  });

  it('always routes authflair-health and stateful endpoints through AuthDO', async () => {
    const { env: mockEnv, getDoCalls } = makeMockEnv((req) => {
      const { pathname } = new URL(req.url);
      if (pathname === '/.well-known/authflair-health') {
        return Response.json({ accounts: true, signing: true, passkeys: true });
      }
      return Response.json({ ok: true }, { headers: { 'cache-control': 'no-store' } });
    });
    const call = (path: string, method = 'GET') => worker.fetch(new Request(`${ORIGIN}${path}`, { method }), mockEnv);

    const healthRes = await call('/.well-known/authflair-health');
    expect(healthRes.status).toBe(200);
    expect(await healthRes.json()).toMatchObject({ healthy: true, checks: { accounts: true, signing: true, passkeys: true, interface: true } });

    const stateful: [string, string][] = [
      ['/authorize', 'GET'],
      ['/api/oidc/token', 'POST'],
      ['/api/oidc/userinfo', 'GET'],
      ['/api/oidc/introspect', 'POST'],
      ['/api/oidc/revoke', 'POST'],
      ['/api/oidc/end-session', 'GET'],
      ['/api/session', 'GET'],
      ['/api/users/me', 'GET'],
      ['/api/admin/users', 'GET'],
    ];
    for (const [path, method] of stateful) {
      const res = await call(path, method);
      expect(res.status, `${method} ${path}`).toBe(200);
    }
    expect(getDoCalls()).toBe(1 + stateful.length);
  });
});

describe('edge caching with caches.default', () => {
  it('serves cached JWKS and image GET 200 responses without calling AuthDO on hits, skips non-200, and refreshes JWKS on version change', async () => {
    const jwksUrl = `${ORIGIN}/.well-known/jwks.json`;
    const logoBase = `/api/clients/cache-unit-client/logo`;
    const pictureBase = `/api/users/11111111-1111-4111-8111-111111111111/profile-picture.png`;
    for (const path of ['/.well-known/jwks.json', logoBase, `${logoBase}?light=false`, `${logoBase}?type=dark`, `${logoBase}?v=2`, pictureBase, `${pictureBase}?v=2`, '/api/clients/missing-client/logo']) {
      await caches.default.delete(new Request(`${ORIGIN}${path}`));
    }

    let version = 'v1';
    const { env: mockEnv, getDoCalls } = makeMockEnv((req) => {
      const { pathname, search } = new URL(req.url);
      if (pathname === '/.well-known/jwks.json') {
        return Response.json({ keys: [{ kid: version }] }, { headers: { 'cache-control': 'public, max-age=300', 'access-control-allow-origin': '*', 'x-authflair-version': version } });
      }
      if (pathname === '/api/clients/missing-client/logo') {
        return new Response('Not found', { status: 404, headers: { 'cache-control': 'no-store' } });
      }
      return new Response(`body:${pathname}${search}`, {
        status: 200,
        headers: {
          'content-type': 'image/svg+xml',
          'cache-control': 'public, max-age=300',
          'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox",
        },
      });
    }, { VERSION_ID: 'v1' });

    const call = (path: string, envOverride = mockEnv) => worker.fetch(new Request(`${ORIGIN}${path}`), envOverride);

    // JWKS miss -> hit -> version bump refresh
    const jwks1 = await call('/.well-known/jwks.json');
    expect(jwks1.status).toBe(200);
    expect(jwks1.headers.get('x-authflair-version')).toBe('v1');
    expect(jwks1.headers.get('access-control-allow-origin')).toBe('*');
    expect(jwks1.headers.get('cache-control')).toBe('public, max-age=300');
    expect(jwks1.headers.get('x-content-type-options')).toBe('nosniff');
    expect(jwks1.headers.get('strict-transport-security')).toBe('max-age=31536000');
    expect(await jwks1.json()).toEqual({ keys: [{ kid: 'v1' }] });
    expect(getDoCalls()).toBe(1);

    const jwks2 = await call('/.well-known/jwks.json');
    expect(await jwks2.json()).toEqual({ keys: [{ kid: 'v1' }] });
    expect(jwks2.headers.get('x-authflair-version')).toBe('v1');
    expect(getDoCalls()).toBe(1);

    version = 'v2';
    const jwks3 = await call('/.well-known/jwks.json', { ...mockEnv, VERSION_ID: 'v2' });
    expect(await jwks3.json()).toEqual({ keys: [{ kid: 'v2' }] });
    expect(jwks3.headers.get('x-authflair-version')).toBe('v2');
    expect(getDoCalls()).toBe(2);

    // Logo variants and profile pictures: each distinct query caches independently and hits without DO
    for (const path of [logoBase, `${logoBase}?light=false`, `${logoBase}?type=dark`, `${logoBase}?v=2`, pictureBase, `${pictureBase}?v=2`]) {
      const before = getDoCalls();
      const miss = await call(path);
      expect(miss.status, path).toBe(200);
      expect(miss.headers.get('content-security-policy'), path).toContain('sandbox');
      expect(miss.headers.get('x-content-type-options'), path).toBe('nosniff');
      expect(miss.headers.get('strict-transport-security'), path).toBe('max-age=31536000');
      expect(await miss.text(), path).toBe(`body:${path}`);
      expect(getDoCalls(), `miss ${path}`).toBe(before + 1);

      const hit = await call(path);
      expect(await hit.text(), path).toBe(`body:${path}`);
      expect(hit.headers.get('content-security-policy'), path).toContain('sandbox');
      expect(getDoCalls(), `hit ${path}`).toBe(before + 1);
    }

    // 404 responses are never cached
    const before404 = getDoCalls();
    expect((await call('/api/clients/missing-client/logo')).status).toBe(404);
    expect((await call('/api/clients/missing-client/logo')).status).toBe(404);
    expect(getDoCalls()).toBe(before404 + 2);
    expect(await caches.default.match(new Request(`${ORIGIN}/api/clients/missing-client/logo`))).toBeUndefined();

    await caches.default.delete(new Request(jwksUrl));
  });
});

describe('end-to-end edge caching and invalidation', () => {
  let admin: Person;

  beforeEach(async () => {
    admin = await setUp();
  });

  it('caches JWKS and invalidates it immediately when signing keys rotate (and not on failed rotation)', async () => {
    const jwksKey = new Request(`${ORIGIN}/.well-known/jwks.json`);
    expect(await caches.default.match(jwksKey)).toBeUndefined();

    const first = await exports.default.fetch(new Request(`${ORIGIN}/.well-known/jwks.json`));
    expect(first.status).toBe(200);
    expect(first.headers.get('cache-control')).toBe('public, max-age=300');
    expect(first.headers.get('access-control-allow-origin')).toBe('*');
    expect(first.headers.get('x-authflair-version')).toBe('dev');
    expect(first.headers.get('x-content-type-options')).toBe('nosniff');
    expect(first.headers.get('strict-transport-security')).toBe('max-age=31536000');
    const firstBody = (await first.json()) as { keys: { kid: string }[] };
    expect(firstBody.keys).toHaveLength(1);

    const cached = await caches.default.match(jwksKey);
    expect(cached).toBeDefined();
    expect(((await cached!.json()) as { keys: { kid: string }[] }).keys).toHaveLength(1);

    // Non-admin 403 rotation must not evict the cached JWKS
    const bob = await addUser(admin.browser, 'bob');
    const denied = await bob.browser.fetch('/api/admin/signing-keys/rotate', { method: 'POST', json: {} });
    expect(denied.status).toBe(403);
    expect(await caches.default.match(jwksKey)).toBeDefined();

    // Successful admin rotation evicts cached JWKS immediately
    const rotated = await admin.browser.fetch('/api/admin/signing-keys/rotate', { method: 'POST', json: {} });
    expect(rotated.status).toBe(204);
    expect(await caches.default.match(jwksKey)).toBeUndefined();

    const second = await admin.browser.get('/.well-known/jwks.json');
    expect(second.keys).toHaveLength(2);
    expect(await caches.default.match(jwksKey)).toBeDefined();
  });

  it('caches client logos across light, dark, and versioned queries and invalidates on upload, delete, and client removal', async () => {
    const client = await addClient(admin.browser);
    const lightPath = `/api/clients/${client.id}/logo`;
    const lightTruePath = `${lightPath}?light=true`;
    const darkPath = `${lightPath}?light=false`;
    const versionedPath = `${lightPath}?light=true&v=1`;

    // Missing logo 404 is not cached
    expect((await admin.browser.fetch(lightPath)).status).toBe(404);
    expect(await caches.default.match(new Request(`${ORIGIN}${lightPath}`))).toBeUndefined();

    // Upload light and dark logos
    const lightSvg1 = '<svg xmlns="http://www.w3.org/2000/svg"><text>L1</text></svg>';
    const darkSvg1 = '<svg xmlns="http://www.w3.org/2000/svg"><text>D1</text></svg>';
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo`, { method: 'POST', body: uploadForm(lightSvg1, 'light.svg', 'image/svg+xml') })).status).toBe(204);
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo?light=false`, { method: 'POST', body: uploadForm(darkSvg1, 'dark.svg', 'image/svg+xml') })).status).toBe(204);

    // Fetch and cache all variants
    for (const [path, expected] of [[lightPath, lightSvg1], [lightTruePath, lightSvg1], [darkPath, darkSvg1], [versionedPath, lightSvg1]] as const) {
      const res = await admin.browser.fetch(path);
      expect(res.status, path).toBe(200);
      expect(res.headers.get('content-type'), path).toBe('image/svg+xml');
      expect(res.headers.get('cache-control'), path).toBe('public, max-age=300');
      expect(res.headers.get('content-security-policy'), path).toContain('sandbox');
      expect(res.headers.get('x-content-type-options'), path).toBe('nosniff');
      expect(res.headers.get('strict-transport-security'), path).toBe('max-age=31536000');
      expect(await res.text(), path).toBe(expected);
      expect(await caches.default.match(new Request(`${ORIGIN}${path}`)), `cached ${path}`).toBeDefined();
    }

    // Invalid upload (400) must not evict cached logos
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo`, { method: 'POST', body: uploadForm('not-an-image', 'bad.png') })).status).toBe(400);
    expect(await caches.default.match(new Request(`${ORIGIN}${lightPath}`))).toBeDefined();

    // Replacing light logo invalidates light unversioned entries, keeps dark cache warm
    const lightSvg2 = '<svg xmlns="http://www.w3.org/2000/svg"><text>L2</text></svg>';
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo`, { method: 'POST', body: uploadForm(lightSvg2, 'light2.svg', 'image/svg+xml') })).status).toBe(204);
    expect(await caches.default.match(new Request(`${ORIGIN}${lightPath}`))).toBeUndefined();
    expect(await caches.default.match(new Request(`${ORIGIN}${lightTruePath}`))).toBeUndefined();
    expect(await caches.default.match(new Request(`${ORIGIN}${darkPath}`))).toBeDefined();
    expect(await (await admin.browser.fetch(lightPath)).text()).toBe(lightSvg2);
    expect(await (await admin.browser.fetch(lightTruePath)).text()).toBe(lightSvg2);

    // Replacing dark logo invalidates dark unversioned entry
    const darkSvg2 = '<svg xmlns="http://www.w3.org/2000/svg"><text>D2</text></svg>';
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo?light=false`, { method: 'POST', body: uploadForm(darkSvg2, 'dark2.svg', 'image/svg+xml') })).status).toBe(204);
    expect(await caches.default.match(new Request(`${ORIGIN}${darkPath}`))).toBeUndefined();
    expect(await (await admin.browser.fetch(darkPath)).text()).toBe(darkSvg2);

    // Deleting dark and light logos invalidates their respective unversioned entries
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo?light=false`, { method: 'DELETE' })).status).toBe(204);
    expect(await caches.default.match(new Request(`${ORIGIN}${darkPath}`))).toBeUndefined();
    expect((await admin.browser.fetch(darkPath)).status).toBe(404);

    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo`, { method: 'DELETE' })).status).toBe(204);
    expect(await caches.default.match(new Request(`${ORIGIN}${lightPath}`))).toBeUndefined();
    expect(await caches.default.match(new Request(`${ORIGIN}${lightTruePath}`))).toBeUndefined();
    expect((await admin.browser.fetch(lightPath)).status).toBe(404);

    // Re-upload both, warm caches, then delete client -> all unversioned logo entries invalidated
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo`, { method: 'POST', body: uploadForm(lightSvg1, 'l.svg', 'image/svg+xml') })).status).toBe(204);
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}/logo?light=false`, { method: 'POST', body: uploadForm(darkSvg1, 'd.svg', 'image/svg+xml') })).status).toBe(204);
    await (await admin.browser.fetch(lightPath)).arrayBuffer();
    await (await admin.browser.fetch(lightTruePath)).arrayBuffer();
    await (await admin.browser.fetch(darkPath)).arrayBuffer();
    expect((await admin.browser.fetch(`/api/admin/clients/${client.id}`, { method: 'DELETE' })).status).toBe(204);
    expect(await caches.default.match(new Request(`${ORIGIN}${lightPath}`))).toBeUndefined();
    expect(await caches.default.match(new Request(`${ORIGIN}${lightTruePath}`))).toBeUndefined();
    expect(await caches.default.match(new Request(`${ORIGIN}${darkPath}`))).toBeUndefined();
  });

  it('caches profile pictures and invalidates via self-service, admin routes, and user deletion without leaking internal headers', async () => {
    const myPath = `/api/users/${admin.user.id}/profile-picture.png`;
    const myKey = new Request(`${ORIGIN}${myPath}`);

    // Initials SVG is cached with security headers
    const initials = await admin.browser.fetch(myPath);
    expect(initials.status).toBe(200);
    expect(initials.headers.get('content-type')).toBe('image/svg+xml');
    expect(initials.headers.get('cache-control')).toBe('public, max-age=300');
    expect(initials.headers.get('content-security-policy')).toContain('sandbox');
    expect(initials.headers.get('x-content-type-options')).toBe('nosniff');
    expect(initials.headers.get('strict-transport-security')).toBe('max-age=31536000');
    expect(await initials.text()).toContain('>AL<');
    expect(await caches.default.match(myKey)).toBeDefined();

    // Self-service PUT invalidates cached initials and strips internal header
    const png1 = makePng(1024 * 1024, 42);
    const putMe = await admin.browser.fetch('/api/users/me/profile-picture', { method: 'PUT', body: uploadForm(png1, 'me.png') });
    expect(putMe.status).toBe(204);
    expect(putMe.headers.get(CACHE_INVALIDATE_HEADER)).toBeNull();
    expect(await caches.default.match(myKey)).toBeUndefined();

    // Large PNG caches cleanly via .clone() and returns identical bytes on miss and hit
    const uploadedMiss = await admin.browser.fetch(myPath);
    expect(uploadedMiss.status).toBe(200);
    expect(uploadedMiss.headers.get('content-type')).toBe('image/png');
    const missBytes = new Uint8Array(await uploadedMiss.arrayBuffer());
    expect(missBytes.byteLength).toBe(png1.byteLength);
    expect(missBytes[missBytes.byteLength - 1]).toBe(42);
    expect(await caches.default.match(myKey)).toBeDefined();

    const uploadedHit = await admin.browser.fetch(myPath);
    const hitBytes = new Uint8Array(await uploadedHit.arrayBuffer());
    expect(hitBytes.byteLength).toBe(png1.byteLength);
    expect(hitBytes[hitBytes.byteLength - 1]).toBe(42);

    // Failed self-service upload does not invalidate cache
    const badPut = await admin.browser.fetch('/api/users/me/profile-picture', { method: 'PUT', body: uploadForm('<html>bad</html>', 'bad.png') });
    expect(badPut.status).toBe(400);
    expect(badPut.headers.get(CACHE_INVALIDATE_HEADER)).toBeNull();
    expect(await caches.default.match(myKey)).toBeDefined();

    // Self-service DELETE invalidates cached PNG -> returns initials SVG again
    const delMe = await admin.browser.fetch('/api/users/me/profile-picture', { method: 'DELETE' });
    expect(delMe.status).toBe(204);
    expect(delMe.headers.get(CACHE_INVALIDATE_HEADER)).toBeNull();
    expect(await caches.default.match(myKey)).toBeUndefined();
    const afterDelete = await admin.browser.fetch(myPath);
    expect(afterDelete.headers.get('content-type')).toBe('image/svg+xml');
    expect(await afterDelete.text()).toContain('>AL<');

    // Admin PUT / DELETE / user deletion for another user
    const bob = await addUser(admin.browser, 'bob');
    const bobPath = `/api/users/${bob.user.id}/profile-picture.png`;
    const bobKey = new Request(`${ORIGIN}${bobPath}`);
    expect((await admin.browser.fetch(bobPath)).headers.get('content-type')).toBe('image/svg+xml');
    expect(await caches.default.match(bobKey)).toBeDefined();

    const bobPng = makePng(128, 99);
    expect((await admin.browser.fetch(`/api/admin/users/${bob.user.id}/profile-picture`, { method: 'PUT', body: uploadForm(bobPng, 'bob.png') })).status).toBe(204);
    expect(await caches.default.match(bobKey)).toBeUndefined();
    const bobUploaded = await admin.browser.fetch(bobPath);
    expect(bobUploaded.headers.get('content-type')).toBe('image/png');
    expect(new Uint8Array(await bobUploaded.arrayBuffer())[127]).toBe(99);
    expect(await caches.default.match(bobKey)).toBeDefined();

    expect((await admin.browser.fetch(`/api/admin/users/${bob.user.id}/profile-picture`, { method: 'DELETE' })).status).toBe(204);
    expect(await caches.default.match(bobKey)).toBeUndefined();
    expect((await admin.browser.fetch(bobPath)).headers.get('content-type')).toBe('image/svg+xml');
    expect(await caches.default.match(bobKey)).toBeDefined();

    expect((await admin.browser.fetch(`/api/admin/users/${bob.user.id}`, { method: 'DELETE' })).status).toBe(204);
    expect(await caches.default.match(bobKey)).toBeUndefined();
    expect((await admin.browser.fetch(bobPath)).status).toBe(404);
  });

  it('serves healthz, livez, discovery, and passkey-endpoints end-to-end via Worker export', async () => {
    const anon = new Browser();
    expect((await anon.fetch('/healthz')).status).toBe(204);
    expect((await anon.fetch('/livez')).status).toBe(204);
    expect(await anon.get('/.well-known/openid-configuration')).toEqual(discovery(ORIGIN));
    expect(await anon.get('/.well-known/oauth-authorization-server')).toEqual(discovery(ORIGIN));
    expect(await anon.get('/.well-known/passkey-endpoints')).toEqual({ enroll: `${ORIGIN}/account`, manage: `${ORIGIN}/account` });
    const preflight = await anon.fetch('/.well-known/openid-configuration', { method: 'OPTIONS' });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe('*');
  });
});
