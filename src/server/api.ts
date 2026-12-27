import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { z } from 'zod';
import { confirm, requireAdminAccess, type App, type Principal } from './app.ts';
import type { Scope } from '../shared/scopes.ts';
import { assertSameOrigin, authorize, BROWSER_COOKIE, listQuery, newRouter, readCookie, readFields, readJson, SESSION_COOKIE, sessionPrincipal, setCookie, type Ctx } from './http.ts';
import { importData } from './importer.ts';
import { answerInteraction, decideDeviceCode, getInteraction, inspectDeviceCode, recordProof } from './oidc/authorize.ts';
import { browserOf } from './oidc/routes.ts';
import * as access from './services/access.ts';
import { audit, auditFilterValues, changeSettings, listAuditLogs, listOwnAuditLogs } from './services/audit.ts';
import * as clients from './services/clients.ts';
import { listConfig } from './services/config.ts';
import * as groups from './services/groups.ts';
import * as images from './services/images.ts';
import * as passkeys from './services/passkeys.ts';
import { listSessions, revokeAllSessions, revokeSession } from './services/sessions.ts';
import * as users from './services/users.ts';
import { isUuid, MINUTE, notFound, rateLimitKey } from './util.ts';
import { VERSION } from './version.ts';

const DEVICE_LOGIN_COOKIE = 'device_login';
const ids = (field: string) => z.object({ [field]: z.array(z.string()).max(10_000) });

export function apiRoutes(app: App) {
  const { db } = app;
  const router = newRouter();
  const limit = (c: Ctx, name: string, perMinute: number) => app.limiter.check(`${name}:${rateLimitKey(c.var.meta.ip)}`, perMinute, MINUTE);

  router.use('/api/*', async (c, next) => {
    c.header('cache-control', 'no-store');
    // Requests that carry their own secret can't be forged by another site. Everything else has to come from our pages.
    const ownSecret = c.req.header('x-api-key') !== undefined || c.req.path === '/api/setup/recover' || c.req.path === '/api/setup/import';
    if (!['GET', 'HEAD'].includes(c.req.method) && !ownSecret) assertSameOrigin(c, app);
    await next();
  });

  /** Registers a route that needs a scope. */
  const on = (method: string | string[], path: string, scope: Scope, handler: (c: Ctx, principal: Principal) => unknown) =>
    router.on([method].flat(), path, async (c) => {
      // Read first, so permissions are looked up right before they are used and not while the client is still sending.
      if (/^application\/json\b/i.test(c.req.header('content-type') ?? '')) await c.req.text();
      const principal = await authorize(c, app, scope);
      // Keeps one account from using up the database's daily writes.
      if (c.req.method !== 'GET') app.limiter.check(`write:${principal.user.id}`, principal.user.is_admin ? 3000 : 300, 60 * MINUTE);
      const result = await handler(c, principal);
      return result instanceof Response ? result : result === undefined ? c.body(null, 204) : c.json(result);
    });
  /** Like `on`, for actions that only make sense in a browser session. */
  const session = (method: string, path: string, handler: (c: Ctx, principal: Principal) => unknown) => on(method, path, 'account:session', handler);
  const param = (c: Ctx, name = 'id') => c.req.param(name)!;

  // Health and version

  router.on('GET', ['/healthz', '/livez'], (c) => c.body(null, 204));
  on('GET', '/api/version/current', 'account:read', () => ({ currentVersion: VERSION }));
  on('GET', '/api/features', 'account:read', () =>
    Object.fromEntries(
      [['apiKeys', true], ['customClaims', true], ['apis', false], ['cimd', false], ['claimMappings', false], ['federatedCredentials', false], ['ldap', false], ['scim', false]]
        .map(([name, enabled]) => [name as string, { enabled, inUse: enabled }]),
    ));

  // Signing in

  const signedIn = (c: Ctx, result: { user: users.UserRow; session: { token: string; maxAge: number | undefined } }, extra?: object) => {
    setCookie(c, app, SESSION_COOKIE, result.session.token, result.session.maxAge);
    return c.json({ ...users.userDto(db, result.user), ...extra });
  };
  /** `interaction` is the app's sign-in request the passkey was used for, if there is one. */
  type PasskeyAnswer = { sessionId: string; response: AuthenticationResponseJSON; interaction?: unknown };
  const proofFor = async (c: Ctx, body: PasskeyAnswer, sessionId: string) =>
    typeof body?.interaction === 'string' ? { interaction: await recordProof(app, body.interaction, readCookie(c, app, BROWSER_COOKIE), sessionId) } : undefined;
  const remember = (c: Ctx) => c.req.query('remember') !== 'false';

  router.get('/api/session', async (c) => {
    const principal = await sessionPrincipal(c, app);
    return c.json({
      user: principal ? users.userDto(db, principal.user) : null,
      hasPasskey: principal ? passkeys.listPasskeys(db, principal.user.id).length > 0 : false,
      setUp: access.isSetUp(db),
      canAdminister: principal ? principal.scopes.has('users:read') : false,
      notice: app.env.NOTICE ?? '',
      config: Object.fromEntries(listConfig(db, false).map(({ key, value }) => [key, value])),
    });
  });

  router.post('/api/webauthn/login/start', async (c) => {
    limit(c, 'login-start', 60);
    return c.json(await passkeys.startLogin(app));
  });
  router.post('/api/webauthn/login/finish', async (c) => {
    limit(c, 'login', 30);
    const body = ((await readJson(c)) ?? {}) as PasskeyAnswer;
    const result = await passkeys.finishLogin(app, c.var.meta, String(body?.sessionId), body?.response, remember(c));
    return signedIn(c, result, await proofFor(c, body, result.session.id));
  });
  router.post('/api/one-time-access-token', async (c) => {
    limit(c, 'login-code', 10);
    const { token } = z.object({ token: z.string().max(100) }).parse(await readJson(c));
    return signedIn(c, await access.exchangeLoginCode(app, c.var.meta, token, remember(c)));
  });
  router.post('/api/webauthn/logout', async (c) => {
    const principal = await sessionPrincipal(c, app);
    if (principal) revokeSession(app, principal, principal.user.id, principal.session!.id);
    setCookie(c, app, SESSION_COOKIE, '', 0);
    return c.body(null, 204);
  });

  session('POST', '/api/webauthn/reauthenticate/start', (_c, p) => passkeys.startReauthentication(app, p));
  session('POST', '/api/webauthn/reauthenticate/finish', async (c, p) => {
    limit(c, 'login', 30);
    const body = ((await readJson(c)) ?? {}) as PasskeyAnswer;
    const renewed = await passkeys.finishReauthentication(app, p, String(body?.sessionId), body?.response);
    setCookie(c, app, SESSION_COOKIE, renewed.token, renewed.maxAge);
    return proofFor(c, body, p.session!.id);
  });
  session('POST', '/api/webauthn/register/start', (_c, p) => passkeys.startRegistration(app, p));
  session('POST', '/api/webauthn/register/finish', async (c, p) => {
    const body = (await readJson(c)) as { sessionId: string; response: RegistrationResponseJSON };
    const { passkey, session: renewed } = await passkeys.finishRegistration(app, p, String(body?.sessionId), body?.response);
    setCookie(c, app, SESSION_COOKIE, renewed.token, renewed.maxAge);
    return passkey;
  });
  on('GET', '/api/webauthn/credentials', 'account:passkeys', (_c, p) => passkeys.listPasskeys(db, p.user.id));
  on('PATCH', '/api/webauthn/credentials/:id', 'account:passkeys', async (c, p) =>
    passkeys.renamePasskey(db, p.user.id, param(c), ((await readJson(c)) as { name?: unknown })?.name));
  on('DELETE', '/api/webauthn/credentials/:id', 'account:passkeys', (c, p) => passkeys.deletePasskey(app, p, param(c)));

  // Signing in by approving on another device

  router.post('/api/device-login/requests', async (c) => {
    app.limiter.check(`device-login:${rateLimitKey(c.var.meta.ip)}`, 5, 10 * MINUTE);
    const { secret, request } = await access.startDeviceLogin(app, c.var.meta);
    setCookie(c, app, DEVICE_LOGIN_COOKIE, secret, 600);
    return c.json(request, 201);
  });
  router.post('/api/device-login/requests/:id/exchange', async (c) => {
    const result = await access.exchangeDeviceLogin(app, c.var.meta, param(c), readCookie(c, app, DEVICE_LOGIN_COOKIE) ?? '', remember(c));
    if (!result) return c.json({ status: 'pending' }, 202);
    setCookie(c, app, DEVICE_LOGIN_COOKIE, '', 0);
    return signedIn(c, result);
  });
  const code = z.object({ code: z.string().max(100) });
  session('POST', '/api/device-login/verification', async (c, p) => {
    app.limiter.check(`user-code:${p.user.id}`, 20, MINUTE);
    return access.inspectDeviceLogin(db, code.parse(await readJson(c)).code);
  });
  session('POST', '/api/device-login/verification/decision', async (c, p) => {
    app.limiter.check(`user-code:${p.user.id}`, 20, MINUTE);
    const body = code.extend({ decision: z.enum(['approve', 'deny']) }).parse(await readJson(c));
    access.decideDeviceLogin(app, p, body.code, body.decision === 'approve');
  });

  // Setup, recovery, import and signup

  const bearer = (c: Ctx) => /^bearer (.+)$/i.exec(c.req.header('authorization') ?? '')?.[1];
  router.post('/api/signup/setup', async (c) => {
    limit(c, 'setup', 10);
    return signedIn(c, await access.setUpFirstAdmin(app, c.var.meta, await readJson(c)));
  });
  router.post('/api/setup/recover', async (c) => {
    limit(c, 'setup', 10);
    const body = (await readJson(c)) as { username?: unknown } | null;
    return c.json(await access.recoverAdmin(app, c.var.meta, bearer(c), body?.username));
  });
  router.post('/api/setup/import', async (c) => {
    limit(c, 'setup', 10);
    await access.assertSetupToken(app, bearer(c), c.var.meta);
    return c.json(await importData(app, c.var.meta, await readJson(c, 50 * 1024 * 1024)));
  });
  router.post('/api/signup', async (c) => {
    limit(c, 'signup', 10);
    return signedIn(c, await access.signUp(app, c.var.meta, await readJson(c)));
  });
  on('GET', '/api/admin/signup-tokens', 'users:invite', () => {
    const data = access.listSignupTokens(db);
    return { data, pagination: { totalPages: 1, totalItems: data.length, currentPage: 1, itemsPerPage: data.length } };
  });
  on('POST', '/api/admin/signup-tokens', 'users:invite', async (c, p) =>
    c.json(await access.createSignupToken(app, p, access.createSignupTokenSchema.parse(await readJson(c))), 201));
  on('DELETE', '/api/admin/signup-tokens/:id', 'users:invite', (c, p) => access.deleteSignupToken(app, p, param(c)));

  // Sign-in requests from apps

  router.get('/api/oidc/interactions/:id', async (c) => c.json(await getInteraction(app, param(c), await browserOf(c, app))));
  router.post('/api/oidc/interactions/:id', async (c) => {
    const answer = (await readJson(c)) as { action?: unknown } | null;
    return c.json(await answerInteraction(app, param(c), await browserOf(c, app), await sessionPrincipal(c, app), answer ?? {}));
  });
  session('POST', '/api/oidc/device/info', async (c, p) => {
    app.limiter.check(`user-code:${p.user.id}`, 20, MINUTE);
    return inspectDeviceCode(app, p, code.parse(await readJson(c)).code);
  });
  session('POST', '/api/oidc/device/verify', async (c, p) => {
    app.limiter.check(`user-code:${p.user.id}`, 20, MINUTE);
    const body = code.extend({ approve: z.boolean(), scopes: z.array(z.string()).optional() }).parse(await readJson(c));
    decideDeviceCode(app, p, body.code, body);
  });

  // The signed-in user

  on('GET', '/api/users/me', 'account:read', (_c, p) => users.userDto(db, p.user));
  on(['PUT', 'PATCH'], '/api/users/me', 'account:write', async (c, p) => users.updateOwnProfile(app, p, users.profileSchema.parse(await readFields(c))));
  on('PUT', '/api/users/me/profile-picture', 'account:write', (c, p) => {
    users.assertMayEditSelf(db, p.user);
    return images.setProfilePicture(app, p, p.user.id, c.req.raw);
  });
  on('DELETE', '/api/users/me/profile-picture', 'account:write', (_c, p) => {
    users.assertMayEditSelf(db, p.user);
    return images.deleteProfilePicture(app, p.user.id);
  });
  on('GET', '/api/users/me/clients', 'account:apps', (c, p) => clients.listAccessibleClients(db, p.user.id, listQuery(c)));
  on('GET', '/api/users/me/authorized-clients', 'account:apps', (c, p) => clients.listAuthorizedClients(db, p.user.id, listQuery(c)));
  on('DELETE', '/api/users/me/authorized-clients/:clientId', 'account:apps', (c, p) => clients.revokeAuthorization(app, p, param(c, 'clientId')));
  on('GET', '/api/audit-logs', 'account:audit-logs', (c, p) => listOwnAuditLogs(db, p.user.id, listQuery(c)));
  router.get('/api/users/:id/profile-picture.png', (c) => {
    if (!isUuid(param(c))) throw notFound('Picture');
    return images.getProfilePicture(app, param(c));
  });

  session('GET', '/api/sessions', (_c, p) => listSessions(db, p.user.id, p.session!.id));
  session('DELETE', '/api/sessions', (_c, p) => revokeAllSessions(app, p, p.user.id, p.session!.id));
  session('DELETE', '/api/sessions/:id', (c, p) => {
    revokeSession(app, p, p.user.id, param(c));
    if (param(c) === p.session!.id) setCookie(c, app, SESSION_COOKIE, '', 0);
  });

  on('GET', '/api/api-keys', 'account:api-keys', (_c, p) => {
    const data = access.listApiKeys(db, p.user.id);
    return { data, pagination: { totalPages: 1, totalItems: data.length, currentPage: 1, itemsPerPage: data.length } };
  });
  session('POST', '/api/api-keys', async (c, p) => c.json(await access.createApiKey(app, p, access.createApiKeySchema.parse(await readJson(c))), 201));
  on(['PUT', 'PATCH'], '/api/api-keys/:id', 'account:session', async (c, p) => access.updateApiKey(app, p, param(c), access.updateApiKeySchema.parse(await readJson(c))));
  session('POST', '/api/api-keys/:id/renew', async (c, p) => access.renewApiKey(app, p, param(c), access.renewApiKeySchema.parse(await readJson(c))));
  on('DELETE', '/api/api-keys/:id', 'account:api-keys', (c, p) => access.revokeApiKey(app, p, param(c)));

  // Administration

  const userId = (c: Ctx) => {
    const id = param(c);
    if (!users.getUserRow(db, id)) throw notFound('User');
    return id;
  };
  on('GET', '/api/admin/users', 'users:read', (c) => users.listUsers(db, listQuery(c)));
  on('POST', '/api/admin/users', 'users:write', async (c, p) => c.json(users.createUser(app, p, users.createUserSchema.parse(await readFields(c))), 201));
  on('GET', '/api/admin/users/:id', 'users:read', (c) => users.getUser(db, param(c)));
  on(['PUT', 'PATCH'], '/api/admin/users/:id', 'users:write', async (c, p) => users.updateUser(app, p, param(c), users.userSchema.parse(await readFields(c))));
  on('DELETE', '/api/admin/users/:id', 'users:write', (c, p) => users.deleteUser(app, p, param(c)));
  on('GET', '/api/admin/users/:id/groups', 'users:read', (c) => users.getUser(db, param(c)).userGroups);
  on('PUT', '/api/admin/users/:id/user-groups', 'users:write', async (c, p) =>
    users.setUserGroups(app, p, param(c), ids('userGroupIds').parse(await readJson(c)).userGroupIds!));
  on('GET', '/api/admin/users/:id/webauthn-credentials', 'users:read', (c) => passkeys.listPasskeys(db, userId(c)));
  on('DELETE', '/api/admin/users/:id/webauthn-credentials/:credentialId', 'users:write', (c, p) => {
    const user = users.getUserRow(db, userId(c))!;
    users.protectAdmin(p, user);
    passkeys.deleteUserPasskey(app, p, user, param(c, 'credentialId'));
  });
  on('GET', '/api/admin/users/:id/sessions', 'users:read', (c, p) => listSessions(db, userId(c), p.session?.id));
  on('DELETE', '/api/admin/users/:id/sessions', 'users:write', (c, p) => {
    users.protectAdmin(p, users.getUserRow(db, userId(c))!);
    revokeAllSessions(app, p, param(c));
  });
  on('DELETE', '/api/admin/users/:id/sessions/:sessionId', 'users:write', (c, p) => {
    users.protectAdmin(p, users.getUserRow(db, userId(c))!);
    revokeSession(app, p, param(c), param(c, 'sessionId'));
  });
  on('GET', '/api/admin/users/:id/authorized-clients', 'users:read', (c) => clients.listAuthorizedClients(db, userId(c), listQuery(c)));
  on('PUT', '/api/admin/custom-claims/user/:id', 'users:write', async (c, p) => groups.setClaims(app, p, 'user', param(c), groups.claimsSchema.parse(await readJson(c))));
  on('PUT', '/api/admin/custom-claims/user-group/:id', 'groups:write', async (c, p) => groups.setClaims(app, p, 'group', param(c), groups.claimsSchema.parse(await readJson(c))));
  on('GET', '/api/admin/custom-claims/suggestions', 'users:read', () => groups.claimNames(db));
  on('PUT', '/api/admin/users/:id/profile-picture', 'users:write', (c, p) => {
    users.protectAdmin(p, users.getUserRow(db, userId(c))!);
    return images.setProfilePicture(app, p, param(c), c.req.raw);
  });
  on('DELETE', '/api/admin/users/:id/profile-picture', 'users:write', (c, p) => {
    users.protectAdmin(p, users.getUserRow(db, userId(c))!);
    return images.deleteProfilePicture(app, param(c));
  });
  on('POST', '/api/admin/users/:id/one-time-access-token', 'users:login-codes', async (c, p) => {
    const { ttl } = z.object({ ttl: access.ttlSchema }).parse(await readJson(c));
    return c.json(await access.createLoginCode(app, p, param(c), ttl), 201);
  });

  on('GET', '/api/admin/user-groups', 'groups:read', (c) => groups.listGroups(db, listQuery(c)));
  on('POST', '/api/admin/user-groups', 'groups:write', async (c, p) => c.json(groups.createGroup(app, p, groups.createGroupSchema.parse(await readFields(c))), 201));
  on('GET', '/api/admin/user-groups/:id', 'groups:read', (c) => groups.getGroup(db, param(c)));
  on(['PUT', 'PATCH'], '/api/admin/user-groups/:id', 'groups:write', async (c, p) => groups.updateGroup(app, p, param(c), groups.updateGroupSchema.parse(await readFields(c))));
  on('DELETE', '/api/admin/user-groups/:id', 'groups:write', (c, p) => groups.deleteGroup(app, p, param(c)));
  on('PUT', '/api/admin/user-groups/:id/users', 'groups:write', async (c, p) => groups.setGroupUsers(app, p, param(c), ids('userIds').parse(await readJson(c)).userIds!));
  on('PUT', '/api/admin/user-groups/:id/allowed-clients', 'groups:write', async (c, p) =>
    groups.setGroupClients(app, p, param(c), ids('clientIds').parse(await readJson(c)).clientIds!));

  on('GET', '/api/admin/clients', 'clients:read', (c) => clients.listClients(db, listQuery(c)));
  on('POST', '/api/admin/clients', 'clients:write', async (c, p) => c.json(await clients.createClient(app, p, clients.createClientSchema.parse(await readFields(c))), 201));
  on('GET', '/api/admin/clients/:id', 'clients:read', (c) => clients.getClient(db, param(c)));
  on(['PUT', 'PATCH'], '/api/admin/clients/:id', 'clients:write', async (c, p) => clients.updateClient(app, p, param(c), clients.updateClientSchema.parse(await readFields(c))));
  on('DELETE', '/api/admin/clients/:id', 'clients:write', (c, p) => clients.deleteClient(app, p, param(c)));
  on('PUT', '/api/admin/clients/:id/allowed-user-groups', 'clients:write', async (c, p) =>
    clients.setClientGroups(app, p, param(c), ids('userGroupIds').parse(await readJson(c)).userGroupIds!));
  on('GET', '/api/admin/clients/:id/secrets', 'clients:read', (c) => clients.getClient(db, param(c)).credentials.secrets);
  on('POST', '/api/admin/clients/:id/secrets', 'clients:write', async (c, p) =>
    c.json(await clients.createSecret(app, p, param(c), clients.createSecretSchema.parse(c.req.header('content-type') ? await readJson(c) : {})), 201));
  on('DELETE', '/api/admin/clients/:id/secrets/:secretId', 'clients:write', (c, p) => clients.deleteSecret(app, p, param(c), param(c, 'secretId')));
  const variant = (c: Ctx) => (c.req.query('light') === 'false' ? 'dark' : 'light');
  router.get('/api/clients/:id/logo', (c) => images.getClientLogo(app, param(c), variant(c)));
  on('POST', '/api/admin/clients/:id/logo', 'clients:write', (c, p) => images.setClientLogo(app, p, param(c), variant(c), c.req.raw));
  on('DELETE', '/api/admin/clients/:id/logo', 'clients:write', (c, p) => images.deleteClientLogo(app, p, param(c), variant(c)));

  on('GET', '/api/admin/audit-logs/filters/client-names', 'audit-logs:read', () => auditFilterValues(db).clientNames);
  on('GET', '/api/admin/audit-logs/filters/users', 'audit-logs:read', () => auditFilterValues(db).users);
  on('GET', '/api/admin/audit-logs', 'audit-logs:read', (c) =>
    listAuditLogs(db, listQuery(c), { userId: c.req.query('filters[userID]'), event: c.req.query('filters[event]'), clientName: c.req.query('filters[clientName]') }));

  router.get('/api/application-configuration', (c) => c.json(listConfig(db, false)));
  on('GET', '/api/admin/application-configuration', 'config:read', () => listConfig(db, true));
  on(['PUT', 'PATCH'], '/api/admin/application-configuration', 'config:write', async (c, p) => {
    return changeSettings(app, p, await readJson(c));
  });
  on('POST', '/api/admin/signing-keys/rotate', 'config:write', async (_c, p) => {
    requireAdminAccess(p);
    await app.keys.rotate(() => confirm(p));
    audit(db, 'SIGNING_KEY_ROTATED', p.meta, null, {}, p);
  });
  return router;
}
