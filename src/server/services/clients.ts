import { z } from 'zod';
import { confirm, requireSudo, type App, type Principal } from '../app.ts';
import { likePattern, paginate, paginateBatch, queryIn, type DB, type ListQuery, type SqlValue } from '../db.ts';
import { validateCallbackPattern } from '../oidc/redirect.ts';
import { ApiError, hash, invalid, iso, isoOrNull, notFound, randomToken } from '../util.ts';
import { audit } from './audit.ts';
import { loadGroupDetails, type GroupMinimalDto, type GroupRow } from './groups.ts';

export interface ClientRow {
  id: string;
  name: string;
  notes: string;
  callback_urls: string;
  logout_callback_urls: string;
  launch_url: string | null;
  is_public: number;
  pkce_enabled: number;
  pkce_supported: number;
  requires_reauthentication: number;
  skip_consent: number;
  device_code_enabled: number;
  is_group_restricted: number;
  disabled: number;
  access_token_minutes: number;
  refresh_token_minutes: number;
  logo_type: string | null;
  dark_logo_type: string | null;
  logo_version: number;
  created_at: number;
}

export interface SecretRow {
  id: string;
  client_id: string;
  algorithm: 'sha256' | 'bcrypt';
  hash: string;
  prefix: string;
  created_at: number;
  expires_at: number | null;
}

const MAX_SECRETS = 20;

const callbackUrls = z.array(
  z.string().trim().superRefine((value, ctx) => {
    const problem = validateCallbackPattern(value);
    if (problem) ctx.addIssue({ code: 'custom', message: `${value} ${problem}` });
  }),
).max(1000);
const minutes = z.number().int().min(1).max(365 * 24 * 60);
const launchUrl = z.union([
  z.literal('').transform(() => null),
  z.null(),
  z.string().max(2048).refine((v) => URL.canParse(v) && /^https?:$/.test(new URL(v).protocol), 'must be an http or https URL'),
]);

export const updateClientSchema = z.object({
  name: z.string().trim().min(1).max(50).transform((v) => v.normalize('NFC')).optional(),
  notes: z.string().max(5000).optional(),
  callbackURLs: callbackUrls.optional(),
  logoutCallbackURLs: callbackUrls.optional(),
  launchURL: launchUrl.optional(),
  isPublic: z.boolean().optional(),
  pkceEnabled: z.boolean().optional(),
  requiresReauthentication: z.boolean().optional(),
  skipConsent: z.boolean().optional(),
  deviceCodeEnabled: z.boolean().optional(),
  isGroupRestricted: z.boolean().optional(),
  disabled: z.boolean().optional(),
  accessTokenDurationMinutes: minutes.optional(),
  refreshTokenDurationMinutes: minutes.optional(),
});
export const createClientSchema = updateClientSchema.extend({
  id: z.string().regex(/^[a-zA-Z0-9._~-]{2,128}$/, 'may only contain letters, digits, dots, hyphens, underscores and tildes').optional(),
  name: z.string().trim().min(1).max(50).transform((v) => v.normalize('NFC')),
});

export const getClientRow = (db: DB, id: string) => db.get<ClientRow>('SELECT * FROM clients WHERE id = ?', id);
export const callbackUrlsOf = (client: ClientRow) => JSON.parse(client.callback_urls) as string[];
export const logoutUrlsOf = (client: ClientRow) => JSON.parse(client.logout_callback_urls) as string[];

export const clientMetaDto = (row: ClientRow) => ({
  id: row.id,
  name: row.name,
  hasLogo: !!row.logo_type,
  hasDarkLogo: !!row.dark_logo_type,
  logoVersion: row.logo_version,
  launchURL: row.launch_url,
  requiresReauthentication: !!row.requires_reauthentication,
  clientType: 'standard',
});
export type ClientMetaDto = ReturnType<typeof clientMetaDto>;

const secretDto = (row: SecretRow, now = Date.now()) => ({
  id: row.id,
  prefix: row.prefix,
  createdAt: iso(row.created_at),
  expiresAt: isoOrNull(row.expires_at),
  isActive: row.expires_at === null || row.expires_at > now,
});
export type ClientSecretDto = ReturnType<typeof secretDto>;

const allowedGroups = (db: DB, clientId: string) =>
  db.all<GroupRow>('SELECT g.* FROM groups g JOIN client_groups c ON c.group_id = g.id WHERE c.client_id = ? ORDER BY g.name', clientId);

function formatClient(row: ClientRow, secrets: ClientSecretDto[], allowedUserGroups: GroupMinimalDto[]) {
  return {
    ...clientMetaDto(row),
    notes: row.notes,
    callbackURLs: callbackUrlsOf(row),
    logoutCallbackURLs: logoutUrlsOf(row),
    backchannelLogoutURL: '',
    isPublic: !!row.is_public,
    pkceEnabled: !!row.pkce_enabled,
    pkceSupported: !!row.pkce_supported,
    requiresPushedAuthorizationRequests: false,
    skipConsent: !!row.skip_consent,
    deviceCodeEnabled: !!row.device_code_enabled,
    tokenSigningAlg: '',
    credentials: { secrets },
    isGroupRestricted: !!row.is_group_restricted,
    accessTokenDurationMinutes: row.access_token_minutes,
    refreshTokenDurationMinutes: row.refresh_token_minutes,
    claimMappingPolicyId: '',
    disabled: !!row.disabled,
    createdAt: iso(row.created_at),
    allowedUserGroups,
  };
}

function clientDto(db: DB, row: ClientRow) {
  const groups = allowedGroups(db, row.id);
  const toGroup = loadGroupDetails(db, groups.map((group) => group.id));
  return formatClient(row, listSecrets(db, row.id), groups.map(toGroup));
}
export type ClientDto = ReturnType<typeof clientDto>;

function clientDtos(db: DB, rows: ClientRow[]): ClientDto[] {
  if (rows.length === 0) return [];
  const clientIds = rows.map((row) => row.id);
  const now = Date.now();
  const secretsByClient = new Map<string, ClientSecretDto[]>();
  for (const row of queryIn<SecretRow>(
    db,
    clientIds,
    (placeholders) => `SELECT * FROM client_secrets WHERE client_id IN (${placeholders}) ORDER BY created_at DESC`,
  )) {
    let list = secretsByClient.get(row.client_id);
    if (!list) {
      list = [];
      secretsByClient.set(row.client_id, list);
    }
    list.push(secretDto(row, now));
  }
  const groupsByClient = new Map<string, GroupRow[]>();
  const allGroupIds = new Set<string>();
  for (const { allowed_client_id, ...group } of queryIn<GroupRow & { allowed_client_id: string }>(
    db,
    clientIds,
    (placeholders) =>
      `SELECT c.client_id AS allowed_client_id, g.* FROM groups g JOIN client_groups c ON c.group_id = g.id WHERE c.client_id IN (${placeholders}) ORDER BY g.name`,
  )) {
    allGroupIds.add(group.id);
    let list = groupsByClient.get(allowed_client_id);
    if (!list) {
      list = [];
      groupsByClient.set(allowed_client_id, list);
    }
    list.push(group);
  }
  const toGroup = loadGroupDetails(db, allGroupIds);
  return rows.map((row) =>
    formatClient(
      row,
      secretsByClient.get(row.id) ?? [],
      (groupsByClient.get(row.id) ?? []).map(toGroup),
    ),
  );
}

export function getClient(db: DB, id: string): ClientDto {
  const row = getClientRow(db, id);
  if (!row) throw notFound('App');
  return clientDto(db, row);
}

export function listClients(db: DB, query: ListQuery) {
  const params: SqlValue[] = [];
  let from = 'clients';
  if (query.search) {
    from += ` WHERE name LIKE ? ESCAPE '\\'`;
    params.push(likePattern(query.search));
  }
  return paginateBatch<ClientRow, ClientDto>(
    db, from, params, query,
    { name: 'name COLLATE NOCASE', createdAt: 'created_at', disabled: 'disabled', isGroupRestricted: 'is_group_restricted', pkceEnabled: 'pkce_enabled' },
    'name COLLATE NOCASE', (rows) => clientDtos(db, rows),
  );
}

function save(db: DB, id: string, input: z.output<typeof updateClientSchema>): void {
  const columns: [string, SqlValue | undefined][] = [
    ['name', input.name],
    ['notes', input.notes],
    ['callback_urls', input.callbackURLs && JSON.stringify([...new Set(input.callbackURLs)])],
    ['logout_callback_urls', input.logoutCallbackURLs && JSON.stringify([...new Set(input.logoutCallbackURLs)])],
    ['launch_url', input.launchURL],
    ['access_token_minutes', input.accessTokenDurationMinutes],
    ['refresh_token_minutes', input.refreshTokenDurationMinutes],
    ...(
      [
        ['is_public', input.isPublic], ['pkce_enabled', input.pkceEnabled], ['requires_reauthentication', input.requiresReauthentication],
        ['skip_consent', input.skipConsent], ['device_code_enabled', input.deviceCodeEnabled], ['is_group_restricted', input.isGroupRestricted],
        ['disabled', input.disabled],
      ] as const
    ).map(([column, value]) => [column, value === undefined ? undefined : value ? 1 : 0] as [string, number | undefined]),
  ];
  const changes = columns.filter((entry): entry is [string, SqlValue] => entry[1] !== undefined);
  if (changes.length === 0) return;
  db.run(`UPDATE clients SET ${changes.map(([column]) => `${column} = ?`).join(', ')} WHERE id = ?`, ...changes.map(([, value]) => value), id);
}

/** Creates a client. A confidential one gets its first secret right away, which is only ever shown in this response. */
export async function createClient(app: App, principal: Principal, input: z.output<typeof createClientSchema>) {
  requireSudo(principal);
  const { db } = app;
  const id = input.id ?? crypto.randomUUID();
  const secret = input.isPublic ? undefined : await newSecret(id);
  db.tx(() => {
    confirm(principal);
    if (getClientRow(db, id)) throw new ApiError(409, 'client_id_already_exists', 'This client ID is already in use');
    db.run('INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)', id, input.name, Date.now());
    // Few apps need device codes, and anyone who knows a public app's ID could send people approval links for it.
    save(db, id, { ...input, deviceCodeEnabled: input.deviceCodeEnabled ?? false });
    if (secret) insertSecret(db, secret.row);
    audit(db, 'CLIENT_CREATED', principal.meta, null, { clientID: id, clientName: input.name }, principal);
  });
  return { ...getClient(db, id), createdSecret: secret ? { ...secretDto(secret.row), secret: secret.value } : null };
}

export function updateClient(app: App, principal: Principal, id: string, input: z.output<typeof updateClientSchema>): ClientDto {
  requireSudo(principal);
  const { db } = app;
  db.tx(() => {
    if (!getClientRow(db, id)) throw notFound('App');
    save(db, id, input);
    const updated = getClientRow(db, id)!;
    if (updated.is_public) db.run('DELETE FROM client_secrets WHERE client_id = ?', id);
    if (updated.disabled) db.run('DELETE FROM grants WHERE client_id = ?', id);
    audit(db, 'CLIENT_UPDATED', principal.meta, null, { clientID: id, clientName: updated.name }, principal);
  });
  return getClient(db, id);
}

export async function deleteClient(app: App, principal: Principal, id: string): Promise<void> {
  requireSudo(principal);
  app.db.tx(() => {
    const row = getClientRow(app.db, id);
    if (!row) throw notFound('App');
    app.db.run('DELETE FROM clients WHERE id = ?', id);
    audit(app.db, 'CLIENT_DELETED', principal.meta, null, { clientID: id, clientName: row.name }, principal);
  });
  await app.env.IMAGES.delete([`client/${id}/light`, `client/${id}/dark`]);
}

export function setClientGroups(app: App, principal: Principal, id: string, groupIds: string[]): ClientDto {
  const { db } = app;
  requireSudo(principal);
  db.tx(() => {
    const client = getClientRow(db, id);
    if (!client) throw notFound('App');
    const before = new Map(allowedGroups(db, id).map((g) => [g.id, g.name]));
    db.run('DELETE FROM client_groups WHERE client_id = ?', id);
    for (const groupId of new Set(groupIds)) {
      const group = db.get<GroupRow>('SELECT * FROM groups WHERE id = ?', groupId);
      if (!group) throw notFound('Group');
      db.run('INSERT INTO client_groups (client_id, group_id) VALUES (?, ?)', id, groupId);
      if (!before.delete(groupId)) {
        audit(db, 'CLIENT_GROUP_ADDED', principal.meta, null, { clientID: id, clientName: client.name, groupName: group.name }, principal);
      }
    }
    for (const groupName of before.values()) {
      audit(db, 'CLIENT_GROUP_REMOVED', principal.meta, null, { clientID: id, clientName: client.name, groupName }, principal);
    }
  });
  return getClient(db, id);
}

async function newSecret(clientId: string, value = randomToken(), expiresAt: number | null = null) {
  const row: SecretRow = {
    id: crypto.randomUUID(), client_id: clientId, algorithm: 'sha256', hash: await hash(value),
    prefix: value.slice(0, 4), created_at: Date.now(), expires_at: expiresAt,
  };
  return { value, row };
}

export function insertSecret(db: DB, row: SecretRow): void {
  db.run(
    'INSERT INTO client_secrets (id, client_id, algorithm, hash, prefix, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    row.id, row.client_id, row.algorithm, row.hash, row.prefix, row.created_at, row.expires_at,
  );
}

export const secretRows = (db: DB, clientId: string) =>
  db.all<SecretRow>('SELECT * FROM client_secrets WHERE client_id = ? ORDER BY created_at DESC', clientId);

export const listSecrets = (db: DB, clientId: string) => {
  const now = Date.now();
  return secretRows(db, clientId).map((row) => secretDto(row, now));
};

export const createSecretSchema = z.object({
  secret: z.string().min(16).max(255).regex(/^[\x21-\x7e]+$/).optional(),
  expiresAt: z.iso.datetime({ offset: true }).nullish(),
});

export async function createSecret(app: App, principal: Principal, clientId: string, input: z.output<typeof createSecretSchema>) {
  requireSudo(principal);
  const expiresAt = input.expiresAt ? Date.parse(input.expiresAt) : null;
  if (expiresAt !== null && expiresAt <= Date.now()) throw invalid('The expiry date must be in the future');
  const secret = await newSecret(clientId, input.secret, expiresAt);
  app.db.tx(() => {
    confirm(principal);
    const client = getClientRow(app.db, clientId);
    if (!client) throw notFound('App');
    if (client.is_public) throw invalid('A public app can’t have a secret');
    if (secretRows(app.db, clientId).length >= MAX_SECRETS) throw invalid(`An app can have at most ${MAX_SECRETS} secrets`);
    insertSecret(app.db, secret.row);
    audit(app.db, 'CLIENT_SECRET_CREATED', principal.meta, null, { clientID: clientId, clientName: client.name, prefix: secret.row.prefix }, principal);
  });
  return { ...secretDto(secret.row), secret: secret.value };
}

export function deleteSecret(app: App, principal: Principal, clientId: string, secretId: string): void {
  requireSudo(principal);
  app.db.tx(() => {
    const client = getClientRow(app.db, clientId);
    const secret = app.db.get<SecretRow>('SELECT * FROM client_secrets WHERE id = ? AND client_id = ?', secretId, clientId);
    if (!client || !secret) throw notFound('Secret');
    app.db.run('DELETE FROM client_secrets WHERE id = ?', secretId);
    audit(app.db, 'CLIENT_SECRET_DELETED', principal.meta, null, { clientID: clientId, clientName: client.name, prefix: secret.prefix }, principal);
  });
}

const isAllowed = `(c.is_group_restricted = 0 OR EXISTS (
  SELECT 1 FROM client_groups cg JOIN group_members m ON m.group_id = cg.group_id WHERE cg.client_id = c.id AND m.user_id = ?))`;

export const mayUseClient = (db: DB, userId: string, clientId: string) =>
  db.get(`SELECT 1 FROM clients c WHERE c.id = ?2 AND ${isAllowed.replace('?', '?1')}`, userId, clientId) !== undefined;

/** The apps a user can open, for their dashboard. */
export function listAccessibleClients(db: DB, userId: string, query: ListQuery) {
  const params: SqlValue[] = [userId, userId];
  let from = `clients c LEFT JOIN consents s ON s.client_id = c.id AND s.user_id = ? WHERE c.disabled = 0 AND ${isAllowed}`;
  if (query.search) {
    from += ` AND c.name LIKE ? ESCAPE '\\'`;
    params.push(likePattern(query.search));
  }
  return paginate<ClientRow & { used: number | null }, ClientMetaDto & { lastUsedAt: string | null }>(
    db, from, params, query, { name: 'c.name COLLATE NOCASE', lastUsedAt: 's.last_used_at' }, 'c.name COLLATE NOCASE',
    (row) => ({ ...clientMetaDto(row), lastUsedAt: isoOrNull(row.used) }), 'c.*, s.last_used_at AS used',
  );
}

export function listAuthorizedClients(db: DB, userId: string, query: ListQuery) {
  return paginate<ClientRow & { scopes: string; used: number }, { scope: string; client: ClientMetaDto; lastUsedAt: string }>(
    db, 'consents s JOIN clients c ON c.id = s.client_id WHERE s.user_id = ?', [userId], query,
    { name: 'c.name COLLATE NOCASE', lastUsedAt: 's.last_used_at' }, 's.last_used_at DESC',
    (row) => ({ scope: row.scopes, client: clientMetaDto(row), lastUsedAt: iso(row.used) }), 'c.*, s.scopes, s.last_used_at AS used',
  );
}

export function revokeAuthorization(app: App, principal: Principal, clientId: string): void {
  const { db } = app;
  const userId = principal.user.id;
  db.tx(() => {
    const client = getClientRow(db, clientId);
    if (!client || !db.get('SELECT 1 FROM consents WHERE user_id = ? AND client_id = ?', userId, clientId)) throw notFound('App');
    db.run('DELETE FROM consents WHERE user_id = ? AND client_id = ?', userId, clientId);
    db.run('DELETE FROM auth_codes WHERE user_id = ? AND client_id = ?', userId, clientId);
    db.run('DELETE FROM device_codes WHERE user_id = ? AND client_id = ?', userId, clientId);
    db.run('DELETE FROM grants WHERE user_id = ? AND client_id = ?', userId, clientId);
    audit(db, 'CLIENT_AUTHORIZATION_REVOKED', principal.meta, principal.user, { clientID: clientId, clientName: client.name }, principal);
  });
}
