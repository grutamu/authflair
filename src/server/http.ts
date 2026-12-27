import { Hono, type Context } from 'hono';
import { ZodError } from 'zod';
import { requireScope, type App, type Principal } from './app.ts';
import type { ListQuery } from './db.ts';
import type { Scope } from '../shared/scopes.ts';
import { authenticateApiKey, isAdminElsewhere, sessionScopes } from './services/access.ts';
import { getActiveSession, validateSession } from './services/sessions.ts';
import { getUserRow } from './services/users.ts';
import { ApiError, forbidden, notSignedIn, OAuthError, rateLimitKey, type Meta } from './util.ts';

export type Vars = { Variables: { meta: Meta; principal?: Principal } };
export type Ctx = Context<Vars>;

export const SESSION_COOKIE = 'session';
export const BROWSER_COOKIE = 'browser';
/** Internal DO-to-Worker header listing relative cache paths to evict from `caches.default`. Stripped before responding. */
export const CACHE_INVALIDATE_HEADER = 'x-authflair-cache-invalidate';

export function invalidateCache(c: Ctx, ...paths: string[]): void {
  for (const path of paths) c.header(CACHE_INVALIDATE_HEADER, path, { append: true });
}

export function readCookie(c: Ctx, app: App, name: string): string | undefined {
  const wanted = `${app.cookieName(name)}=`;
  return c.req.header('cookie')?.split(/;\s*/).find((part) => part.startsWith(wanted))?.slice(wanted.length) || undefined;
}

/** Without `maxAge` the cookie lasts until the browser closes. */
export function setCookie(c: Ctx, app: App, name: string, value: string, maxAge?: number): void {
  const attributes = ['Path=/', 'HttpOnly', 'SameSite=Lax', ...(app.secure ? ['Secure'] : []), ...(maxAge === undefined ? [] : [`Max-Age=${maxAge}`])];
  c.header('set-cookie', `${app.cookieName(name)}=${value}; ${attributes.join('; ')}`, { append: true });
}

export async function sessionPrincipal(c: Ctx, app: App): Promise<Principal | undefined> {
  const token = readCookie(c, app, SESSION_COOKIE);
  const session = token ? await validateSession(app.db, token) : undefined;
  const user = session && getUserRow(app.db, session.user_id);
  if (!session || !user || user.disabled) return undefined;
  const { meta } = c.var;
  return {
    kind: 'session', user, session, scopes: sessionScopes(app, user, meta), adminElsewhere: isAdminElsewhere(app, user, meta), meta, used: new Set(),
    reload: () => {
      const current = getActiveSession(app.db, session.id) && getUserRow(app.db, user.id);
      return current && !current.disabled ? { scopes: sessionScopes(app, current, meta) } : undefined;
    },
  };
}

/** The caller, by API key or session cookie. Throws unless they hold the scope. */
export async function authorize(c: Ctx, app: App, scope: Scope): Promise<Principal> {
  const key = c.req.header('x-api-key');
  if (key !== undefined) app.limiter.check(`key:${rateLimitKey(c.var.meta.ip)}`, 600, 60_000);
  const principal = key !== undefined ? await authenticateApiKey(app, key, c.var.meta) : await sessionPrincipal(c, app);
  if (!principal) throw notSignedIn();
  requireScope(principal, scope);
  return principal;
}

/** Only pages of this origin may change anything with cookies or start a session. API keys are not sent by browsers on their own. */
export function assertSameOrigin(c: Ctx, app: App): void {
  const origin = c.req.header('origin');
  if (origin ? origin !== app.issuer : c.req.header('sec-fetch-site') !== 'same-origin') throw forbidden('Cross-origin request blocked');
}

export async function readJson(c: Ctx, maxSize = 256 * 1024): Promise<unknown> {
  if (!/^application\/json\b/i.test(c.req.header('content-type') ?? '')) throw new ApiError(415, 'invalid_request_body', 'Send the request body as application/json');
  const tooLarge = () => new ApiError(413, 'invalid_request_body', 'The request body is too large');
  if (Number(c.req.header('content-length') ?? 0) > maxSize) throw tooLarge();
  const text = await c.req.text();
  if (text.length > maxSize) throw tooLarge();
  try {
    return JSON.parse(text);
  } catch {
    throw new ApiError(400, 'invalid_request_body', 'The request body is not valid JSON');
  }
}

/** Clients of Pocket ID's API send null for fields they leave out. Only these can really be emptied. */
const CLEARABLE = new Set(['email', 'locale', 'launchURL']);

export async function readFields(c: Ctx): Promise<unknown> {
  const body = await readJson(c);
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return body;
  return Object.fromEntries(Object.entries(body).filter(([key, value]) => value !== null || CLEARABLE.has(key)));
}

export function listQuery(c: Ctx): ListQuery {
  const number = (name: string) => Number(c.req.query(name)) || undefined;
  return {
    page: number('pagination[page]'),
    limit: number('pagination[limit]'),
    search: c.req.query('search')?.slice(0, 200) || undefined,
    sortColumn: c.req.query('sort[column]'),
    sortDirection: c.req.query('sort[direction]'),
  };
}

const TITLES: Record<number, string> = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 409: 'Conflict', 413: 'Payload Too Large', 415: 'Unsupported Media Type', 429: 'Too Many Requests', 500: 'Internal Server Error' };

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  if (error instanceof ZodError) {
    const fields = error.issues.map((issue) => ({ field: issue.path.join('.'), code: issue.code ?? 'custom', message: issue.message }));
    const first = fields[0];
    return new ApiError(400, 'validation_failed', first ? `${first.field ? `${first.field}: ` : ''}${first.message}` : 'Request validation failed', fields);
  }
  console.error('Unhandled error', error);
  return new ApiError(500, 'internal_error', 'Something went wrong');
}

export function errorResponse(c: Ctx, app: App, error: unknown): Response {
  if (error instanceof OAuthError) {
    const scheme = error.error === 'invalid_client' ? 'Basic' : 'Bearer';
    return c.json({ error: error.error, error_description: error.description }, error.status as 400, {
      'cache-control': 'no-store',
      ...(error.status === 401 ? { 'www-authenticate': `${scheme} realm="${app.issuer}", error="${error.error}", error_description="${error.description}"` } : {}),
    });
  }
  const problem = toApiError(error);
  return c.json(
    { title: TITLES[problem.status] ?? 'Error', status: problem.status, detail: problem.message, code: problem.code, ...(problem.fields ? { errors: problem.fields } : {}) },
    problem.status as 400,
    { 'content-type': 'application/problem+json', 'cache-control': 'no-store', ...(problem.retryAfter ? { 'retry-after': String(problem.retryAfter) } : {}) },
  );
}

export const newRouter = () => new Hono<Vars>();
