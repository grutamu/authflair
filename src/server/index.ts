import { DurableObject } from 'cloudflare:workers';
import { apiRoutes } from './api.ts';
import { App } from './app.ts';
import type { Env } from './env.ts';
import { errorResponse, newRouter, type Ctx } from './http.ts';
import { handleMcp } from './mcp.ts';
import { oidcRoutes } from './oidc/routes.ts';
import { pruneAuditLogs } from './services/audit.ts';
import { ApiError, DAY } from './util.ts';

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
      if ((await ctx.storage.getAlarm()) === null) await ctx.storage.setAlarm(Date.now() + DAY);
    });
  }

  override async fetch(request: Request): Promise<Response> {
    return this.router.fetch(request);
  }

  /** Daily cleanup. Everything it deletes has already stopped working. */
  override async alarm(): Promise<void> {
    const { db, keys } = this.app;
    const now = Date.now();
    for (const table of ['webauthn_challenges', 'sessions', 'login_codes', 'signup_tokens', 'device_logins', 'interactions', 'access_tokens', 'refresh_tokens', 'grants', 'device_codes']) {
      db.run(`DELETE FROM ${table} WHERE expires_at < ?`, now);
    }
    // Used codes stay as long as their grant, so using one again is still noticed.
    db.run('DELETE FROM auth_codes WHERE expires_at < ? AND (grant_id IS NULL OR grant_id NOT IN (SELECT id FROM grants))', now);
    pruneAuditLogs(db);
    keys.prune();
    await this.ctx.storage.setAlarm(now + DAY);
  }
}

const SERVER_PATHS = /^\/(api|\.well-known|mcp|healthz|authorize)(\/|$)/;

const PAGE_HEADERS: Record<string, string> = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'permissions-policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const issuer = new URL(env.APP_URL);
    // Passkeys and the issuer only work on one hostname, so nothing is served on any other.
    if (url.host !== issuer.host) {
      return request.method === 'GET' ? Response.redirect(new URL(url.pathname + url.search, issuer).href, 308) : new Response('Wrong host', { status: 421 });
    }

    let response: Response;
    if (SERVER_PATHS.test(url.pathname)) {
      const headers = new Headers(request.headers);
      const cf = request.cf as { country?: string; city?: string } | undefined;
      headers.set(CLIENT_HEADERS.ip, encodeURIComponent(request.headers.get('cf-connecting-ip') ?? ''));
      headers.set(CLIENT_HEADERS.country, encodeURIComponent(cf?.country ?? ''));
      headers.set(CLIENT_HEADERS.city, encodeURIComponent(cf?.city ?? ''));
      const stub = env.AUTH.get(env.AUTH.idFromName('main'));
      response = await stub.fetch(new Request(request, { headers, redirect: 'manual' }));
      response = new Response(response.body, response);
    } else {
      response = await env.ASSETS.fetch(request);
      response = new Response(response.body, response);
      for (const [name, value] of Object.entries(PAGE_HEADERS)) response.headers.set(name, value);
    }
    response.headers.set('x-content-type-options', 'nosniff');
    if (issuer.protocol === 'https:') response.headers.set('strict-transport-security', 'max-age=31536000');
    return response;
  },
} satisfies ExportedHandler<Env>;
