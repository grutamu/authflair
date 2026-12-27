import type { App } from '../app.ts';
import { BROWSER_COOKIE, newRouter, readCookie, SESSION_COOKIE, sessionPrincipal, setCookie, type Ctx } from '../http.ts';
import { startLogin } from '../services/passkeys.ts';
import { isSetUp } from '../services/access.ts';
import { rateLimitKey } from '../util.ts';
import { OIDC_SCOPES } from '../../shared/scopes.ts';
import { handleAuthorize, startDeviceAuthorization, type AuthorizeOutcome, type Browser } from './authorize.ts';
import { handleEndSession } from './logout.ts';
import { DEVICE_GRANT, handleIntrospect, handleRevoke, handleToken, handleUserInfo } from './tokens.ts';

/** Same endpoint paths as Pocket ID, so apps configured for it keep working. */
export function discovery(issuer: string) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/api/oidc/token`,
    userinfo_endpoint: `${issuer}/api/oidc/userinfo`,
    end_session_endpoint: `${issuer}/api/oidc/end-session`,
    introspection_endpoint: `${issuer}/api/oidc/introspect`,
    revocation_endpoint: `${issuer}/api/oidc/revoke`,
    device_authorization_endpoint: `${issuer}/api/oidc/device/authorize`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    grant_types_supported: ['authorization_code', 'refresh_token', DEVICE_GRANT],
    scopes_supported: OIDC_SCOPES,
    claims_supported: [
      'sub', 'given_name', 'family_name', 'name', 'display_name', 'email', 'email_verified', 'preferred_username', 'picture', 'locale',
      'groups', 'client_groups', 'auth_time', 'amr',
    ],
    response_types_supported: ['code'],
    response_modes_supported: ['query', 'fragment', 'form_post'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    authorization_response_iss_parameter_supported: true,
    code_challenge_methods_supported: ['S256'],
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    claims_parameter_supported: false,
    prompt_values_supported: ['none', 'login', 'consent', 'select_account'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    introspection_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
    revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
  };
}

const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

function respondToApp(c: Ctx, outcome: Extract<AuthorizeOutcome, { type: 'respond' }>): Response {
  c.header('cache-control', 'no-store');
  c.header('referrer-policy', 'no-referrer');
  if (outcome.mode === 'form_post') {
    const nonce = crypto.randomUUID();
    const inputs = Object.entries(outcome.params).map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`).join('');
    c.header('content-security-policy', `default-src 'none'; script-src 'nonce-${nonce}'; frame-ancestors 'none'; base-uri 'none'`);
    return c.html(
      `<!doctype html><meta charset="utf-8"><title>Signing in</title><form method="post" action="${escapeHtml(outcome.redirectUri)}">${inputs}<noscript><button>Continue</button></noscript></form><script nonce="${nonce}">document.forms[0].submit()</script>`,
    );
  }
  const url = new URL(outcome.redirectUri);
  if (outcome.mode === 'fragment') url.hash = new URLSearchParams(outcome.params).toString();
  else for (const [name, value] of Object.entries(outcome.params)) url.searchParams.set(name, value);
  return new Response(null, { status: 302, headers: withLocation(c, url.href) });
}

export async function browserOf(c: Ctx, app: App): Promise<Browser> {
  const principal = await sessionPrincipal(c, app);
  return { session: principal?.session, user: principal?.user, secret: readCookie(c, app, BROWSER_COOKIE) };
}

export const CORS_PREFLIGHT_HEADERS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST',
  'access-control-allow-headers': 'authorization, content-type',
  'access-control-max-age': '86400',
};

export function oidcRoutes(app: App) {
  const router = newRouter();
  const limit = (c: Ctx, name: string, perMinute: number) => app.limiter.check(`${name}:${rateLimitKey(c.var.meta.ip)}`, perMinute, 60_000);

  // These carry no cookies, so any origin may call them. Browser-based apps depend on it.
  const crossOrigin = ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server', '/.well-known/jwks.json', '/api/oidc/token', '/api/oidc/userinfo', '/api/oidc/revoke', '/api/oidc/device/authorize'];
  for (const path of crossOrigin) {
    router.use(path, async (c, next) => {
      if (c.req.method === 'OPTIONS') return c.body(null, 204, CORS_PREFLIGHT_HEADERS);
      c.header('access-control-allow-origin', '*');
      await next();
    });
  }

  const metadata = (c: Ctx) => c.json(discovery(app.issuer), 200, { 'cache-control': 'public, max-age=300' });
  router.get('/.well-known/openid-configuration', metadata);
  router.get('/.well-known/oauth-authorization-server', metadata);
  router.get('/.well-known/jwks.json', async (c) => c.json(await app.keys.jwks(), 200, { 'cache-control': 'public, max-age=300', 'x-authflair-version': app.env.VERSION_ID ?? 'dev' }));
  // Runs the parts a sign-in needs, for the check after a deployment. The Worker adds the interface to it.
  router.get('/.well-known/authflair-health', async (c) => {
    limit(c, 'health', 60);
    const token = await app.keys.sign({ iss: app.issuer, exp: Math.floor(Date.now() / 1000) + 60 }, 'health');
    const checks = {
      accounts: isSetUp(app.db),
      signing: await app.keys.verify(token, app.issuer, 'health').then(() => true, () => false),
      passkeys: (await startLogin(app)).options.rpId === app.rpId,
    };
    return c.json(checks, 200, { 'cache-control': 'no-store' });
  });
  router.get('/.well-known/passkey-endpoints', (c) => c.json({ enroll: `${app.issuer}/account`, manage: `${app.issuer}/account` }));

  router.get('/authorize', async (c) => {
    limit(c, 'authorize', 120);
    const outcome = await handleAuthorize(app, new URL(c.req.url).searchParams, await browserOf(c, app), c.var.meta);
    if (outcome.type === 'respond') return respondToApp(c, outcome);
    if (outcome.type === 'error') return c.redirect(`/error?code=${outcome.code}`, 302);
    if (outcome.secret) setCookie(c, app, BROWSER_COOKIE, outcome.secret, 180 * 86400);
    c.header('cache-control', 'no-store');
    return c.redirect(`/interaction/${outcome.interactionId}`, 302);
  });
  // A cross-site POST arrives without the SameSite cookies, so it continues as a GET, which has them.
  const asGet = (path: string) => async (c: Ctx) => {
    const body = await c.req.text();
    return body.length > 8 * 1024 ? c.redirect('/error?code=invalid_request', 303) : c.redirect(`${path}?${new URLSearchParams(body)}`, 303);
  };
  router.post('/authorize', asGet('/authorize'));

  router.post('/api/oidc/token', async (c) => {
    limit(c, 'token', 600);
    return c.json(await handleToken(app, c.req.raw, c.var.meta), 200, { 'cache-control': 'no-store', pragma: 'no-cache' });
  });
  router.on(['GET', 'POST'], '/api/oidc/userinfo', async (c) => c.json(await handleUserInfo(app, c.req.raw), 200, { 'cache-control': 'no-store' }));
  router.post('/api/oidc/introspect', async (c) => {
    limit(c, 'introspect', 600);
    return c.json(await handleIntrospect(app, c.req.raw, c.var.meta), 200, { 'cache-control': 'no-store' });
  });
  router.post('/api/oidc/revoke', async (c) => {
    limit(c, 'revoke', 120);
    await handleRevoke(app, c.req.raw, c.var.meta);
    return c.body(null, 200);
  });
  router.post('/api/oidc/device/authorize', async (c) => {
    app.limiter.check(`device-authorize:${rateLimitKey(c.var.meta.ip)}`, 10, 10 * 60_000);
    return c.json(await startDeviceAuthorization(app, c.req.raw, c.var.meta), 200, { 'cache-control': 'no-store' });
  });

  router.get('/api/oidc/end-session', async (c) => {
    const result = await handleEndSession(app, new URL(c.req.url).searchParams, await sessionPrincipal(c, app));
    if (result.signedOut) setCookie(c, app, SESSION_COOKIE, '', 0);
    c.header('cache-control', 'no-store');
    return new Response(null, { status: 302, headers: withLocation(c, result.location) });
  });
  router.post('/api/oidc/end-session', asGet('/api/oidc/end-session'));
  return router;
}

function withLocation(c: Ctx, location: string): Headers {
  const headers = new Headers(c.res.headers);
  headers.set('location', location);
  return headers;
}
