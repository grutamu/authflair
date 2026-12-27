/** Stateless MCP endpoint (Streamable HTTP, JSON responses) that lets an assistant administrate Authflair with an API key. */
import { z } from 'zod';
import { requireScope, type App, type Principal } from './app.ts';
import type { Scope } from '../shared/scopes.ts';
import { invalidateCache, readJson, toApiError, type Ctx } from './http.ts';
import * as access from './services/access.ts';
import { AUDIT_EVENTS, changeSettings, listAuditLogs } from './services/audit.ts';
import * as clients from './services/clients.ts';
import { CONFIG_KEYS, listConfig } from './services/config.ts';
import * as groups from './services/groups.ts';
import { listSessions, revokeAllSessions, revokeSession } from './services/sessions.ts';
import * as users from './services/users.ts';
import { ApiError, notFound, rateLimitKey } from './util.ts';
import { VERSION } from './version.ts';

const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'];

interface Tool {
  name: string;
  description: string;
  scope: Scope;
  effect: 'read' | 'write' | 'destructive';
  schema: z.ZodObject;
  run: (app: App, principal: Principal, input: never) => unknown;
}

function tool<S extends z.ZodObject>(
  name: string, effect: Tool['effect'], scope: Scope, description: string, schema: S, run: (app: App, principal: Principal, input: z.output<S>) => unknown,
): Tool {
  return { name, effect, scope, description, schema, run };
}

const id = (what: string) => z.string().describe(`ID of the ${what}`);
const list = z.object({
  search: z.string().optional().describe('Text to match. Lists everything when omitted'),
  page: z.number().int().positive().optional(),
  limit: z.number().int().min(1).max(100).optional(),
});

const TOOLS: Tool[] = [
  tool('get_my_account', 'read', 'account:read', 'Get the account the API key belongs to.', z.object({}), (app, p) => users.userDto(app.db, p.user)),

  tool('search_users', 'read', 'users:read', 'Search users by username, email or name.', list, (app, _p, q) => users.listUsers(app.db, q)),
  tool('get_user', 'read', 'users:read', 'Get a user with their groups and custom claims.', z.object({ id: id('user') }), (app, _p, q) => users.getUser(app.db, q.id)),
  tool('create_user', 'write', 'users:write', 'Create a user. Send them a link from create_login_link afterwards so they can add a passkey.', users.createUserSchema.omit({ id: true }), (app, p, q) => users.createUser(app, p, q)),
  tool('update_user', 'write', 'users:write', 'Update a user. Only the given fields change. Set disabled to block sign-in without deleting the account.', users.userSchema.extend({ id: id('user') }), (app, p, { id, ...q }) => users.updateUser(app, p, id, q)),
  tool('delete_user', 'destructive', 'users:write', 'Delete a user permanently, with their passkeys and sessions. Prefer disabling them with update_user.', z.object({ id: id('user') }), (app, p, q) => users.deleteUser(app, p, q.id)),
  tool('set_user_custom_claims', 'write', 'users:write', 'Replace all custom claims of a user.', z.object({ id: id('user'), claims: groups.claimsSchema }), (app, p, q) => groups.setClaims(app, p, 'user', q.id, q.claims)),
  tool('create_login_link', 'write', 'users:login-codes', 'Create a single-use link that signs a user in without a passkey.', z.object({ userId: id('user'), ttl: z.string().default('15m').describe('How long it works, such as 15m or 24h') }), (app, p, q) => access.createLoginCode(app, p, q.userId, access.ttlSchema.parse(q.ttl))),
  tool('list_user_sessions', 'read', 'users:read', 'List where a user is signed in.', z.object({ userId: id('user') }), (app, _p, q) => listSessions(app.db, q.userId)),
  tool('revoke_user_session', 'destructive', 'users:write', 'End one session of a user.', z.object({ userId: id('user'), sessionId: id('session') }), (app, p, q) => {
    protect(app, p, q.userId);
    revokeSession(app, p, q.userId, q.sessionId);
  }),
  tool('revoke_all_user_sessions', 'destructive', 'users:write', 'Sign a user out everywhere, including in apps.', z.object({ userId: id('user') }), (app, p, q) => {
    protect(app, p, q.userId);
    revokeAllSessions(app, p, q.userId);
  }),

  tool('search_groups', 'read', 'groups:read', 'Search user groups by name.', list, (app, _p, q) => groups.listGroups(app.db, q)),
  tool('get_group', 'read', 'groups:read', 'Get a group with its members, claims and allowed apps.', z.object({ id: id('group') }), (app, _p, q) => groups.getGroup(app.db, q.id)),
  tool('create_group', 'write', 'groups:write', 'Create a user group.', groups.createGroupSchema, (app, p, q) => groups.createGroup(app, p, q)),
  tool('update_group', 'write', 'groups:write', 'Update a group. Only the given fields change.', groups.updateGroupSchema.extend({ id: id('group') }), (app, p, { id, ...q }) => groups.updateGroup(app, p, id, q)),
  tool('delete_group', 'destructive', 'groups:write', 'Delete a group. Members lose access to apps limited to it.', z.object({ id: id('group') }), (app, p, q) => groups.deleteGroup(app, p, q.id)),
  tool('set_group_members', 'write', 'groups:write', 'Replace the members of a group.', z.object({ id: id('group'), userIds: z.array(z.string()) }), (app, p, q) => groups.setGroupUsers(app, p, q.id, q.userIds)),
  tool('set_group_custom_claims', 'write', 'groups:write', 'Replace all custom claims of a group.', z.object({ id: id('group'), claims: groups.claimsSchema }), (app, p, q) => groups.setClaims(app, p, 'group', q.id, q.claims)),

  tool('search_clients', 'read', 'clients:read', 'Search OIDC clients (apps) by name.', list, (app, _p, q) => clients.listClients(app.db, q)),
  tool('get_client', 'read', 'clients:read', 'Get an OIDC client. Secret values are never returned.', z.object({ id: id('client') }), (app, _p, q) => clients.getClient(app.db, q.id)),
  tool('create_client', 'write', 'clients:write', 'Create an OIDC client. The result contains its secret, which can’t be read again later.', clients.createClientSchema, (app, p, q) => clients.createClient(app, p, q)),
  tool('update_client', 'write', 'clients:write', 'Update an OIDC client. Only the given fields change.', clients.updateClientSchema.extend({ id: id('client') }), (app, p, { id, ...q }) => clients.updateClient(app, p, id, q)),
  tool('delete_client', 'destructive', 'clients:write', 'Delete an OIDC client. Nobody can sign in to the app afterwards.', z.object({ id: id('client') }), (app, p, q) => clients.deleteClient(app, p, q.id)),
  tool('set_client_groups', 'write', 'clients:write', 'Replace the groups allowed to use a client. They only apply while isGroupRestricted is set.', z.object({ id: id('client'), userGroupIds: z.array(z.string()) }), (app, p, q) => clients.setClientGroups(app, p, q.id, q.userGroupIds)),
  tool('create_client_secret', 'write', 'clients:write', 'Add a secret to a client. Existing ones keep working. The value can’t be read again later.', z.object({ id: id('client'), expiresAt: z.string().optional().describe('RFC 3339 time') }), (app, p, q) => clients.createSecret(app, p, q.id, clients.createSecretSchema.parse({ expiresAt: q.expiresAt }))),
  tool('delete_client_secret', 'destructive', 'clients:write', 'Delete a client secret, which stops working immediately.', z.object({ id: id('client'), secretId: id('secret') }), (app, p, q) => clients.deleteSecret(app, p, q.id, q.secretId)),

  tool('list_signup_links', 'read', 'users:invite', 'List signup links and how often they were used.', z.object({}), (app) => access.listSignupTokens(app.db)),
  tool('create_signup_link', 'write', 'users:invite', 'Create a link that lets someone create an account.', z.object({ ttl: z.string().default('24h'), usageLimit: z.number().int().min(1).max(100).default(1), userGroupIds: z.array(z.string()).default([]) }), (app, p, q) => access.createSignupToken(app, p, access.createSignupTokenSchema.parse(q))),
  tool('delete_signup_link', 'destructive', 'users:invite', 'Delete a signup link.', z.object({ id: id('signup link') }), (app, _p, q) => access.deleteSignupToken(app.db, q.id)),

  tool('search_audit_logs', 'read', 'audit-logs:read', 'Search the audit log, newest first.', list.extend({ userId: z.string().optional(), event: z.enum(AUDIT_EVENTS).optional(), clientName: z.string().optional() }), (app, _p, { userId, event, clientName, ...q }) => listAuditLogs(app.db, q, { userId, event, clientName })),
  tool('get_application_configuration', 'read', 'config:read', 'Read all settings.', z.object({}), (app) => listConfig(app.db, true)),
  tool('update_application_configuration', 'write', 'config:write', `Change settings. Values are strings. Keys: ${CONFIG_KEYS.join(', ')}.`, z.object({ settings: z.record(z.string(), z.string()) }), (app, p, q) => changeSettings(app, p, q.settings)),
];

function protect(app: App, principal: Principal, userId: string): void {
  const user = users.getUserRow(app.db, userId);
  if (!user) throw notFound('User');
  users.protectAdmin(principal, user);
}

const describe = ({ name, description, effect, schema }: Tool) => ({
  name,
  description,
  inputSchema: z.toJSONSchema(schema, { io: 'input', unrepresentable: 'any' }),
  annotations: { readOnlyHint: effect === 'read', destructiveHint: effect === 'destructive', openWorldHint: false },
});

async function callTool(c: Ctx, app: App, principal: Principal, params: { name?: unknown; arguments?: unknown }) {
  const text = (value: string, isError = false) => ({ content: [{ type: 'text', text: value }], ...(isError ? { isError } : {}) });
  const found = TOOLS.find((candidate) => candidate.name === params.name);
  if (!found) return text('Unknown tool', true);
  try {
    requireScope(principal, found.scope);
    const parsed = found.schema.parse(params.arguments ?? {}) as { id?: string };
    const result = await found.run(app, principal, parsed as never);
    if ((found.name === 'delete_user' || found.name === 'update_user') && typeof parsed.id === 'string') {
      invalidateCache(c, `/api/users/${encodeURIComponent(parsed.id)}/profile-picture.png`);
    } else if (found.name === 'delete_client' && typeof parsed.id === 'string') {
      const id = encodeURIComponent(parsed.id);
      invalidateCache(c, `/api/clients/${id}/logo`, `/api/clients/${id}/logo?light=true`, `/api/clients/${id}/logo?light=false`);
    }
    return text(result === undefined ? 'Done' : JSON.stringify(result));
  } catch (error) {
    return text(toApiError(error).message, true);
  }
}

export async function handleMcp(c: Ctx, app: App): Promise<Response> {
  app.limiter.check(`mcp:${rateLimitKey(c.var.meta.ip)}`, 600, 60_000);
  const key = c.req.header('x-api-key') ?? /^bearer (.+)$/i.exec(c.req.header('authorization') ?? '')?.[1];
  if (!key) throw new ApiError(401, 'no_api_key_provided', 'Send an API key in the X-API-Key header or as a bearer token');
  if (c.req.method !== 'POST') return c.body(null, 405, { allow: 'POST' });

  const message = (await readJson(c)) as { jsonrpc?: string; id?: string | number; method?: string; params?: Record<string, unknown> };
  // Looked up after the body arrived, so the permissions are current.
  const principal = await access.authenticateApiKey(app, key, c.var.meta);
  if (Array.isArray(message) || message?.jsonrpc !== '2.0' || typeof message.method !== 'string') {
    return c.json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } }, 400);
  }
  if (message.id === undefined) return c.body(null, 202);
  const reply = (result: unknown) => c.json({ jsonrpc: '2.0', id: message.id, result });
  switch (message.method) {
    case 'initialize': {
      const requested = String(message.params?.protocolVersion);
      return reply({
        protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
        capabilities: { tools: {} },
        serverInfo: { name: 'authflair', title: 'Authflair', version: VERSION },
        instructions: 'Authflair is a passkey-only OpenID Connect provider. These tools manage its users, groups, apps and settings. Only tools the API key has permission for are listed.',
      });
    }
    case 'ping':
      return reply({});
    case 'tools/list':
      return reply({ tools: TOOLS.filter((candidate) => principal.scopes.has(candidate.scope)).map(describe) });
    case 'tools/call':
      return reply(await callTool(c, app, principal, message.params ?? {}));
    default:
      return c.json({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } });
  }
}
