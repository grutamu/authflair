import { DurableObject } from 'cloudflare:workers';
import { apiRoutes } from './api.ts';
import { App } from './app.ts';
import type { Env } from './env.ts';
import { CACHE_INVALIDATE_HEADER, errorResponse, newRouter, type Ctx } from './http.ts';
import { handleMcp } from './mcp.ts';
import { CORS_PREFLIGHT_HEADERS, discovery, oidcRoutes } from './oidc/routes.ts';
import { pruneAuditLogs } from './services/audit.ts';
import { ApiError, HOUR, rateLimitKey, safeEqual } from './util.ts';

const CLIENT_HEADERS = { ip: 'x-authflair-ip', country: 'x-authflair-country', city: 'x-authflair-city' };

/** Holds all state. One instance serves everything, so SQLite transactions are all the locking there is to think about. */
export class AuthDO extends DurableObject<Env> {
  private app: App;
  private router = newRouter();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const app = (this.app = new App(env, ctx.storage));
    this.router.use(async (c, next) => {
      const header = (name: string) => decodeURIComponent(c.req.header(name) ?? '');
      c.set('meta', {
        ip: header(CLIENT_HEADERS.ip), country: header(CLIENT_HEADERS.country), city: header(CLIENT_HEADERS.city),
        userAgent: c.req.header('user-agent') ?? '',
      });
      await next();
    });
    this.router.route('/', oidcRoutes(app));
    this.router.route('/', apiRoutes(app));
    this.router.all('/mcp', (c) => handleMcp(c, app));
    this.router.notFound((c) => errorResponse(c as Ctx, app, new ApiError(404, 'not_found', 'Not found')));
    this.router.onError((error, c) => errorResponse(c as Ctx, app, error));

    ctx.blockConcurrencyWhile(async () => {
      if ((await ctx.storage.getAlarm()) === null) await ctx.storage.setAlarm(Date.now() + HOUR);
    });
  }

  override async fetch(request: Request): Promise<Response> {
    return this.router.fetch(request);
  }

  /** Hourly cleanup. Everything it deletes has already stopped working. */
  override async alarm(): Promise<void> {
    const { db, keys } = this.app;
    const now = Date.now();
    for (const table of ['used_challenges', 'sessions', 'login_codes', 'signup_tokens', 'device_logins', 'access_tokens', 'refresh_tokens', 'grants', 'device_codes']) {
      db.run(`DELETE FROM ${table} WHERE expires_at < ?`, now);
    }
    // Grants without offline_access end with their session.
    db.run(`DELETE FROM grants WHERE session_id IS NOT NULL AND session_id NOT IN (SELECT id FROM sessions) AND ' ' || scope || ' ' NOT LIKE '% offline_access %'`);
    // Used codes stay as long as their grant, so using one again is still noticed.
    db.run('DELETE FROM auth_codes WHERE expires_at < ? AND (grant_id IS NULL OR grant_id NOT IN (SELECT id FROM grants))', now);
    pruneAuditLogs(db);
    keys.prune();
    await this.ctx.storage.setAlarm(now + HOUR);
  }
}

const SERVER_PATHS = /^\/(api|\.well-known|mcp|healthz|livez|authorize)(\/|$)/;
const CLIENT_LOGO_PATH = /^\/api\/clients\/[^/]+\/logo$/;
const PROFILE_PICTURE_PATH = /^\/api\/users\/[^/]+\/profile-picture\.png$/;
const ADMIN_PROFILE_PICTURE_PATH = /^\/api\/admin\/users\/([^/]+)\/profile-picture$/;
const ADMIN_USER_PATH = /^\/api\/admin\/users\/([^/]+)$/;
const ADMIN_CLIENT_LOGO_PATH = /^\/api\/admin\/clients\/([^/]+)\/logo$/;
const ADMIN_CLIENT_PATH = /^\/api\/admin\/clients\/([^/]+)$/;

const PAGE_HEADERS: Record<string, string> = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'permissions-policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
};

/** The most a request body may be, by path. Only the import needs a lot, and only whoever has the setup token may send that much. */
function bodyLimit(request: Request, pathname: string, env: Env): number {
  if (pathname === '/api/setup/import' && env.SETUP_TOKEN && safeEqual(request.headers.get('authorization') ?? '', `Bearer ${env.SETUP_TOKEN}`)) {
    return 50 * 1024 * 1024;
  }
  // Only uploads get more, and only from someone who at least claims to be signed in.
  const upload = /^\/api\/(users\/me\/profile-picture|admin\/users\/[^/]+\/profile-picture|admin\/clients\/[^/]+\/logo)$/.test(pathname);
  if (upload && (request.headers.has('cookie') || request.headers.has('x-api-key'))) return 2 * 1024 * 1024 + 64 * 1024;
  return pathname.startsWith('/api/oidc/') || pathname === '/authorize' ? 64 * 1024 : 256 * 1024;
}

/**
 * Reads the body here and not in the Durable Object, which everyone shares. Large or slow uploads then only cost their sender's request.
 * Returns undefined when it is too large.
 */
async function readBody(request: Request, limit: number): Promise<Uint8Array<ArrayBuffer> | undefined> {
  if (Number(request.headers.get('content-length') ?? 0) > limit) return undefined;
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of request.body ?? []) {
    size += chunk.byteLength;
    if (size > limit) return undefined;
    chunks.push(chunk);
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

/** Adds whether the page and its script are really there. A missing file would come back as the page itself. */
async function health(env: Env, server: Response): Promise<Response> {
  const asset = (path: string) => env.ASSETS.fetch(new URL(path, env.APP_URL));
  const script = /src="(\/assets\/[^"]+\.js)"/.exec(await (await asset('/')).text())?.[1];
  const page = script !== undefined && ((await asset(script)).headers.get('content-type') ?? '').includes('javascript');
  const checks: Record<string, boolean> = server.ok ? { ...((await server.json()) as Record<string, boolean>), interface: page } : { server: false };
  const healthy = Object.values(checks).every(Boolean);
  return Response.json({ healthy, version: env.VERSION_ID ?? 'dev', adminLimited: !!env.ADMIN_NETWORKS, checks }, { status: healthy ? 200 : 503, headers: { 'cache-control': 'no-store' } });
}

/** Completely stateless responses served directly at the edge without touching AuthDO. */
function statelessResponse(request: Request, url: URL, issuerOrigin: string): Response | undefined {
  const { method } = request;
  const { pathname } = url;
  if (method === 'GET' && (pathname === '/healthz' || pathname === '/livez')) {
    return new Response(null, { status: 204 });
  }
  if (pathname === '/.well-known/openid-configuration' || pathname === '/.well-known/oauth-authorization-server') {
    if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_PREFLIGHT_HEADERS });
    if (method === 'GET') {
      return Response.json(discovery(issuerOrigin), {
        headers: { 'cache-control': 'public, max-age=300', 'access-control-allow-origin': '*' },
      });
    }
  }
  if (method === 'OPTIONS' && pathname === '/.well-known/jwks.json') {
    return new Response(null, { status: 204, headers: CORS_PREFLIGHT_HEADERS });
  }
  if (method === 'GET' && pathname === '/.well-known/passkey-endpoints') {
    return Response.json({ enroll: `${issuerOrigin}/account`, manage: `${issuerOrigin}/account` });
  }
  return undefined;
}

/** Canonical edge cache key for public read-only GET endpoints. */
function cacheKeyFor(request: Request, url: URL, issuerOrigin: string): Request | undefined {
  if (request.method !== 'GET') return undefined;
  if (url.pathname === '/.well-known/jwks.json') return new Request(`${issuerOrigin}/.well-known/jwks.json`);
  if (CLIENT_LOGO_PATH.test(url.pathname) || PROFILE_PICTURE_PATH.test(url.pathname)) return new Request(url.href);
  return undefined;
}

function normalizeSegment(segment: string): string {
  try {
    return encodeURIComponent(decodeURIComponent(segment));
  } catch {
    return segment;
  }
}

/** Unversioned cache paths to evict after a successful (2xx) mutation. */
function invalidationPaths(method: string, url: URL): string[] {
  if (method === 'POST' && (url.pathname === '/api/admin/signing-keys/rotate' || url.pathname === '/api/signup/setup' || url.pathname === '/api/setup/import')) {
    return ['/.well-known/jwks.json'];
  }
  const adminPicture = ADMIN_PROFILE_PICTURE_PATH.exec(url.pathname);
  if (adminPicture && (method === 'PUT' || method === 'DELETE')) {
    return [`/api/users/${normalizeSegment(adminPicture[1]!)}/profile-picture.png`];
  }
  const adminUser = ADMIN_USER_PATH.exec(url.pathname);
  if (adminUser && (method === 'DELETE' || method === 'PUT' || method === 'PATCH')) {
    return [`/api/users/${normalizeSegment(adminUser[1]!)}/profile-picture.png`];
  }
  const clientLogo = ADMIN_CLIENT_LOGO_PATH.exec(url.pathname);
  if (clientLogo && (method === 'POST' || method === 'DELETE')) {
    const id = normalizeSegment(clientLogo[1]!);
    return url.searchParams.get('light') === 'false'
      ? [`/api/clients/${id}/logo?light=false`]
      : [`/api/clients/${id}/logo`, `/api/clients/${id}/logo?light=true`];
  }
  const adminClient = ADMIN_CLIENT_PATH.exec(url.pathname);
  if (adminClient && method === 'DELETE') {
    const id = normalizeSegment(adminClient[1]!);
    return [`/api/clients/${id}/logo`, `/api/clients/${id}/logo?light=true`, `/api/clients/${id}/logo?light=false`];
  }
  return [];
}

function withSecurityHeaders(response: Response, issuer: URL): Response {
  response.headers.set('x-content-type-options', 'nosniff');
  if (issuer.protocol === 'https:') response.headers.set('strict-transport-security', 'max-age=31536000');
  return response;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const issuer = new URL(env.APP_URL);
    // Passkeys and the issuer only work on one hostname, so nothing is served on any other.
    // The scheme counts too: secrets sent over plain HTTP must not be accepted, whatever the zone's settings are.
    if (url.origin !== issuer.origin) {
      if (request.method !== 'GET') return new Response('Wrong host', { status: 421 });
      issuer.pathname = url.pathname;
      issuer.search = url.search;
      return Response.redirect(issuer.href, 308);
    }

    const stateless = statelessResponse(request, url, issuer.origin);
    if (stateless) return withSecurityHeaders(stateless, issuer);

    let response: Response;
    if (SERVER_PATHS.test(url.pathname)) {
      const cache = caches.default;
      const cacheKey = cacheKeyFor(request, url, issuer.origin);
      if (cacheKey) {
        const cached = await cache.match(cacheKey);
        const cachedVersion = cached?.headers.get('x-authflair-version');
        const staleVersion = url.pathname === '/.well-known/jwks.json' && cachedVersion != null && cachedVersion !== (env.VERSION_ID ?? 'dev');
        if (cached && !staleVersion) return withSecurityHeaders(new Response(cached.body, cached), issuer);
      }

      const headers = new Headers(request.headers);
      const cf = request.cf as { country?: string; city?: string } | undefined;
      headers.set(CLIENT_HEADERS.ip, encodeURIComponent(request.headers.get('cf-connecting-ip') ?? ''));
      headers.set(CLIENT_HEADERS.country, encodeURIComponent(cf?.country ?? ''));
      headers.set(CLIENT_HEADERS.city, encodeURIComponent(cf?.city ?? ''));
      // The Durable Object handles one request after the other, so a flood from one network has to stop here.
      const allowed = await env.REQUESTS?.limit({ key: rateLimitKey(request.headers.get('cf-connecting-ip') ?? '') });
      if (allowed && !allowed.success) {
        return Response.json({ title: 'Too Many Requests', status: 429, detail: 'Too many requests. Wait a minute and try again.', code: 'rate_limited' }, { status: 429, headers: { 'retry-after': '60' } });
      }
      const body = request.body ? await readBody(request, bodyLimit(request, url.pathname, env)) : null;
      if (body === undefined) return Response.json({ title: 'Payload Too Large', status: 413, detail: 'The request is too large', code: 'invalid_request_body' }, { status: 413 });
      headers.delete('content-length');
      const stub = env.AUTH.get(env.AUTH.idFromName('main'));
      if (url.pathname === '/.well-known/authflair-health') return withSecurityHeaders(await health(env, await stub.fetch(new Request(url, { headers }))), issuer);
      response = await stub.fetch(new Request(request.url, { method: request.method, headers, body, redirect: 'manual' }));
      response = withSecurityHeaders(new Response(response.body, response), issuer);

      const headerInvalidations = response.headers.get(CACHE_INVALIDATE_HEADER);
      response.headers.delete(CACHE_INVALIDATE_HEADER);

      if (cacheKey && response.status === 200 && !response.headers.has('set-cookie')) {
        await cache.put(cacheKey, response.clone());
      } else if (response.ok) {
        const toInvalidate = new Set<string>(invalidationPaths(request.method, url));
        if (headerInvalidations) {
          for (const path of headerInvalidations.split(',')) {
            const trimmed = path.trim();
            if (trimmed.startsWith('/')) toInvalidate.add(trimmed);
          }
        }
        if (toInvalidate.size > 0) {
          await Promise.all([...toInvalidate].map((path) => cache.delete(new Request(new URL(path, issuer.origin).href))));
        }
      }
      return response;
    }

    response = await env.ASSETS.fetch(request);
    response = new Response(response.body, response);
    for (const [name, value] of Object.entries(PAGE_HEADERS)) response.headers.set(name, value);
    return withSecurityHeaders(response, issuer);
  },
} satisfies ExportedHandler<Env>;
