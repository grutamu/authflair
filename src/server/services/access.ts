/** Ways to get in without a passkey: login codes, signup links, signing in from another device, first setup, and API keys. */
import { z } from 'zod';
import { confirm, requireAdminAccess, requireScope, requireSudo, type App, type Principal } from '../app.ts';
import type { DB } from '../db.ts';
import { ACCOUNT_SCOPES, ADMIN_SCOPES, SESSION_SCOPES, type Scope } from '../../shared/scopes.ts';
import {
  ApiError, DAY, deviceName, forbidden, formatCode, hash, HOUR, invalid, iso, isoOrNull, MINUTE, normalizeCode, notFound, randomCode,
  randomToken, safeEqual, type Meta,
} from '../util.ts';
import { audit } from './audit.ts';
import { configFlag, getConfig } from './config.ts';
import { groupMinimalDto, type GroupRow } from './groups.ts';
import { createSession, isSessionActive } from './sessions.ts';
import { assertFreeToChoose, createUserSchema, getUserRow, insertUser, profileSchema, username, type UserRow } from './users.ts';

const expired = () => new ApiError(400, 'token_invalid_or_expired', 'This code or link is invalid or has expired');

/** Accepts milliseconds-free durations the way Pocket ID's API does: a Go duration string ("15m", "1h30m") or seconds. */
export const ttlSchema = z.union([z.number().positive(), z.string()]).transform((value, ctx) => {
  let ms = NaN;
  if (typeof value === 'number') ms = value * 1000;
  else if (/^(\d+(\.\d+)?(h|m|s))+$/.test(value)) {
    ms = [...value.matchAll(/(\d+(?:\.\d+)?)(h|m|s)/g)].reduce((sum, [, n, unit]) => sum + Number(n) * { h: HOUR, m: MINUTE, s: 1000 }[unit as 'h' | 'm' | 's'], 0);
  }
  if (!(ms >= 1000 && ms <= 31 * DAY)) {
    ctx.addIssue({ code: 'custom', message: 'must be a duration between 1s and 744h' });
    return z.NEVER;
  }
  return ms;
});

// Login codes

const LOGIN_CODE_LENGTH = 16;

async function storeLoginCode(db: DB, userId: string, ttl: number, forbidAdmin: boolean, beforeWrite?: () => void): Promise<string> {
  const code = randomCode(LOGIN_CODE_LENGTH);
  const codeHash = await hash(code);
  beforeWrite?.();
  db.run('INSERT INTO login_codes (code_hash, user_id, forbid_admin, expires_at) VALUES (?, ?, ?, ?)', codeHash, userId, forbidAdmin ? 1 : 0, Date.now() + ttl);
  return formatCode(code);
}

export async function createLoginCode(app: App, principal: Principal, userId: string, ttl: number) {
  const user = getUserRow(app.db, userId);
  if (!user) throw notFound('User');
  if (user.is_admin) requireAdminAccess(principal);
  else requireSudo(principal);
  // The code must not turn into admin access if the user is promoted before they use it.
  const token = await storeLoginCode(app.db, userId, ttl, !user.is_admin, () => confirm(principal));
  audit(app.db, 'LOGIN_CODE_CREATED', principal.meta, user, { delivery: 'link' }, principal);
  return { token, url: `${app.issuer}/lc/${token}`, expiresAt: iso(Date.now() + ttl) };
}

export async function exchangeLoginCode(app: App, meta: Meta, code: string, remember: boolean) {
  const codeHash = await hash(normalizeCode(code));
  const row = app.db.get<{ user_id: string; forbid_admin: number }>(
    'DELETE FROM login_codes WHERE code_hash = ? AND expires_at > ? RETURNING user_id, forbid_admin', codeHash, Date.now(),
  );
  const user = row && getUserRow(app.db, row.user_id);
  if (!row || !user || (row.forbid_admin && user.is_admin)) throw expired();
  if (user.disabled) throw new ApiError(403, 'user_disabled', 'Your account is disabled');
  const session = await createSession(app, user.id, 'otp', meta, { remember, mayEnroll: true });
  audit(app.db, 'TOKEN_SIGN_IN', meta, user);
  return { user, session };
}

// Setup and recovery

export async function assertSetupToken(app: App, token: string | undefined, meta: Meta): Promise<void> {
  if (!app.allowsAdminFrom(meta)) throw new ApiError(403, 'admin_network_required', 'Setup only works from the networks this server allows administration from');
  const expected = app.env.SETUP_TOKEN;
  if (!expected || expected.length < 16) throw new ApiError(404, 'setup_not_available', 'Setup is not enabled on this server');
  if (!token || !safeEqual(await hash(token), await hash(expected))) throw new ApiError(401, 'invalid_token', 'The setup token is not correct');
}

export const isSetUp = (db: DB) => db.get('SELECT 1 FROM users') !== undefined;

export async function setUpFirstAdmin(app: App, meta: Meta, input: unknown) {
  const { setupToken, ...profile } = z.object({ setupToken: z.string() }).and(createUserSchema).parse(input);
  await assertSetupToken(app, setupToken, meta);
  const user = app.db.tx(() => {
    if (isSetUp(app.db)) throw new ApiError(409, 'setup_already_completed', 'Setup is already complete');
    const row = insertUser(app.db, { ...profile, isAdmin: true, disabled: false, userGroupIds: [] });
    audit(app.db, 'ACCOUNT_CREATED', meta, row, { via: 'setup' });
    return row;
  });
  return { user, session: await createSession(app, user.id, 'otp', meta, { remember: true, mayEnroll: true }) };
}

/** Lets the operator back in when every admin lost their passkey. Whoever can set SETUP_TOKEN controls the deployment anyway. */
export async function recoverAdmin(app: App, meta: Meta, token: string | undefined, name: unknown) {
  await assertSetupToken(app, token, meta);
  const user = app.db.get<UserRow>(
    'SELECT * FROM users WHERE is_admin = 1 AND disabled = 0 AND (?1 IS NULL OR username = ?1) ORDER BY created_at LIMIT 1',
    typeof name === 'string' ? name : null,
  );
  if (!user) throw notFound('Admin');
  const code = await storeLoginCode(app.db, user.id, 15 * MINUTE, false);
  audit(app.db, 'LOGIN_CODE_CREATED', meta, user, { delivery: 'recovery' });
  return { username: user.username, url: `${app.issuer}/lc/${code}` };
}

// Signup links

interface SignupTokenRow {
  id: string;
  token_hash: string;
  prefix: string;
  usage_limit: number;
  usage_count: number;
  group_ids: string;
  expires_at: number;
  created_at: number;
}

const signupTokenDto = (db: DB, row: SignupTokenRow) => ({
  id: row.id,
  prefix: row.prefix,
  expiresAt: iso(row.expires_at),
  usageLimit: row.usage_limit,
  usageCount: row.usage_count,
  userGroups: (JSON.parse(row.group_ids) as string[])
    .map((id) => db.get<GroupRow>('SELECT * FROM groups WHERE id = ?', id))
    .filter((group) => group !== undefined)
    .map((group) => groupMinimalDto(db, group)),
  createdAt: iso(row.created_at),
});
export type SignupTokenDto = ReturnType<typeof signupTokenDto>;

export const createSignupTokenSchema = z.object({
  ttl: ttlSchema,
  usageLimit: z.number().int().min(1).max(100).default(1),
  userGroupIds: z.array(z.string()).max(1000).default([]),
});

export const listSignupTokens = (db: DB) =>
  db.all<SignupTokenRow>('SELECT * FROM signup_tokens ORDER BY created_at DESC').map((row) => signupTokenDto(db, row));

export async function createSignupToken(app: App, principal: Principal, input: z.output<typeof createSignupTokenSchema>) {
  requireSudo(principal);
  // Otherwise a key that may only invite people could put them, and so its holder, into any group.
  if (input.userGroupIds.length) requireScope(principal, 'groups:write');
  const { db } = app;
  for (const id of input.userGroupIds) if (!db.get('SELECT 1 FROM groups WHERE id = ?', id)) throw notFound('Group');
  const token = randomToken(32);
  const id = crypto.randomUUID();
  const now = Date.now();
  const tokenHash = await hash(token);
  db.tx(() => {
    confirm(principal);
    db.run(
      'INSERT INTO signup_tokens (id, token_hash, prefix, usage_limit, group_ids, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      id, tokenHash, token.slice(0, 4), input.usageLimit, JSON.stringify(input.userGroupIds), now + input.ttl, now,
    );
    audit(db, 'SIGNUP_LINK_CREATED', principal.meta, null, { prefix: token.slice(0, 4), usageLimit: String(input.usageLimit), groups: String(input.userGroupIds.length) }, principal);
  });
  return { ...signupTokenDto(db, db.get<SignupTokenRow>('SELECT * FROM signup_tokens WHERE id = ?', id)!), token, url: `${app.issuer}/signup/${token}` };
}

export function deleteSignupToken(app: App, principal: Principal, id: string): void {
  requireSudo(principal);
  const deleted = app.db.get<{ prefix: string }>('DELETE FROM signup_tokens WHERE id = ? RETURNING prefix', id);
  if (!deleted) throw notFound('Signup link');
  audit(app.db, 'SIGNUP_LINK_DELETED', principal.meta, null, { prefix: deleted.prefix }, principal);
}

export async function signUp(app: App, meta: Meta, input: unknown) {
  const { token, ...profile } = profileSchema.extend({ username, token: z.string().optional() }).parse(input);
  const mode = getConfig(app.db, 'allowUserSignups');
  // A link an admin handed out works even while signups are otherwise off, the same as in Pocket ID's withToken mode.
  if (!token && mode !== 'open') throw new ApiError(403, 'signup_disabled', 'You need an invitation link to sign up');
  const tokenHash = token ? await hash(token) : '';
  const user = app.db.tx(() => {
    if (!isSetUp(app.db)) throw new ApiError(403, 'signup_disabled', 'This server is not set up yet');
    let groupIds: string[] = [];
    if (token) {
      const row = app.db.get<SignupTokenRow>(
        'UPDATE signup_tokens SET usage_count = usage_count + 1 WHERE token_hash = ? AND expires_at > ? AND usage_count < usage_limit RETURNING *',
        tokenHash, Date.now(),
      );
      if (!row) throw expired();
      groupIds = (JSON.parse(row.group_ids) as string[]).filter((id) => app.db.get('SELECT 1 FROM groups WHERE id = ?', id));
    }
    assertFreeToChoose(app.db, profile);
    const row = insertUser(app.db, { ...profile, userGroupIds: groupIds, isAdmin: false, disabled: false, emailVerified: false }, true);
    audit(app.db, 'ACCOUNT_CREATED', meta, row, { via: 'signup' });
    return row;
  });
  return { user, session: await createSession(app, user.id, 'otp', meta, { remember: true, mayEnroll: true }) };
}

// Signing in on this device by approving it on another one

const DEVICE_LOGIN_TTL = 10 * MINUTE;
const MAX_DEVICE_LOGINS = 1000;

interface DeviceLoginRow {
  id: string;
  secret_hash: string;
  user_code: string;
  status: 'pending' | 'approved' | 'denied';
  user_id: string | null;
  session_id: string | null;
  ip: string;
  user_agent: string;
  country: string;
  city: string;
  expires_at: number;
}

function assertDeviceLoginEnabled(db: DB): void {
  if (!configFlag(db, 'deviceLoginEnabled')) throw new ApiError(403, 'device_login_disabled', 'Signing in from another device is turned off');
}

export async function startDeviceLogin(app: App, meta: Meta) {
  assertDeviceLoginEnabled(app.db);
  const live = app.db.get<{ n: number }>('SELECT COUNT(*) AS n FROM device_logins WHERE expires_at > ?', Date.now())!.n;
  if (live >= MAX_DEVICE_LOGINS) throw new ApiError(503, 'rate_limited', 'Too many devices are waiting. Use a passkey or try again in a few minutes.');
  const id = crypto.randomUUID();
  const secret = randomToken();
  const code = randomCode(8);
  const secretHash = await hash(secret);
  const expiresAt = Date.now() + DEVICE_LOGIN_TTL;
  app.db.run(
    'INSERT INTO device_logins (id, secret_hash, user_code, ip, user_agent, country, city, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    id, secretHash, code, meta.ip, meta.userAgent.slice(0, 512), meta.country, meta.city, expiresAt,
  );
  const userCode = formatCode(code);
  return {
    secret,
    request: {
      id, userCode, verificationUri: `${app.issuer}/link`, verificationUriComplete: `${app.issuer}/link?code=${userCode}`,
      expiresAt: iso(expiresAt), interval: 2,
    },
  };
}

function findDeviceLogin(db: DB, code: string): DeviceLoginRow {
  assertDeviceLoginEnabled(db);
  const row = db.get<DeviceLoginRow>(`SELECT * FROM device_logins WHERE user_code = ? AND status = 'pending' AND expires_at > ?`, normalizeCode(code), Date.now());
  if (!row) throw expired();
  return row;
}

export function inspectDeviceLogin(db: DB, code: string) {
  const row = findDeviceLogin(db, code);
  return { userCode: formatCode(row.user_code), device: deviceName(row.user_agent), ipAddress: row.ip, country: row.country, city: row.city, expiresAt: iso(row.expires_at) };
}

export function decideDeviceLogin(app: App, principal: Principal, code: string, approve: boolean): void {
  const row = findDeviceLogin(app.db, code);
  if (approve) requireSudo(principal, 3 * MINUTE);
  app.db.run(
    'UPDATE device_logins SET status = ?, user_id = ?, session_id = ? WHERE id = ?',
    approve ? 'approved' : 'denied', principal.user.id, principal.session!.id, row.id,
  );
}

export async function exchangeDeviceLogin(app: App, meta: Meta, id: string, secret: string, remember: boolean) {
  assertDeviceLoginEnabled(app.db);
  const secretHash = await hash(secret);
  const row = app.db.get<DeviceLoginRow>('SELECT * FROM device_logins WHERE id = ? AND expires_at > ?', id, Date.now());
  if (!row || !safeEqual(row.secret_hash, secretHash)) throw expired();
  if (row.status === 'pending') return undefined;
  app.db.run('DELETE FROM device_logins WHERE id = ?', id);
  if (row.status === 'denied') throw new ApiError(403, 'device_login_denied', 'The request was denied on your other device');
  const user = getUserRow(app.db, row.user_id!);
  if (!user || user.disabled || !isSessionActive(app.db, row.session_id!)) throw expired();
  const session = await createSession(app, user.id, 'mca', meta, { remember });
  audit(app.db, 'REMOTE_SIGN_IN', meta, user);
  return { user, session };
}

// API keys

const MAX_API_KEYS = 100;

interface ApiKeyRow {
  id: string;
  user_id: string;
  name: string;
  description: string | null;
  key_hash: string;
  previous_hash: string | null;
  previous_expires_at: number | null;
  scopes: string;
  expires_at: number;
  last_used_at: number | null;
  created_at: number;
}

const apiKeyDto = (row: ApiKeyRow) => ({
  id: row.id,
  name: row.name,
  description: row.description,
  expiresAt: iso(row.expires_at),
  lastUsedAt: isoOrNull(row.last_used_at),
  createdAt: iso(row.created_at),
  expirationEmailSent: false,
  scopes: JSON.parse(row.scopes) as string[],
  previousKeyExpiresAt: isoOrNull(row.previous_expires_at),
});
export type ApiKeyDto = ReturnType<typeof apiKeyDto>;

/** What a user may do from where they are, apart from what only a browser session may. */
const roleScopes = (app: App, user: UserRow, meta: Meta): Scope[] => [...ACCOUNT_SCOPES, ...(user.is_admin && app.allowsAdminFrom(meta) ? ADMIN_SCOPES : [])];

export const sessionScopes = (app: App, user: UserRow, meta: Meta): Set<Scope> => new Set([...roleScopes(app, user, meta), ...SESSION_SCOPES]);

export const isAdminElsewhere = (app: App, user: UserRow, meta: Meta) => !!user.is_admin && !app.allowsAdminFrom(meta);

const keyName = z.string().trim().min(3).max(50);
const keyScopes = z.array(z.string()).min(1);
export const createApiKeySchema = z.object({
  name: keyName,
  description: z.string().max(1000).nullish(),
  expiresAt: z.iso.datetime({ offset: true }),
  scopes: keyScopes,
});
export const updateApiKeySchema = z.object({ name: keyName.optional(), description: z.string().max(1000).nullish(), scopes: keyScopes.optional() });
export const renewApiKeySchema = z.object({ expiresAt: z.iso.datetime({ offset: true }), gracePeriodHours: z.number().min(0).max(24 * 30).default(0) });

/** Nobody can give a key more than they may do themselves at this moment and from where they are. Call it right before writing. */
function checkScopes(principal: Principal, scopes: string[]): string {
  confirm(principal);
  const grantable = new Set<string>(principal.reload()!.scopes);
  for (const scope of SESSION_SCOPES) grantable.delete(scope);
  const bad = scopes.find((scope) => !grantable.has(scope));
  if (bad) throw new ApiError(400, 'invalid_api_key_scope', `You can’t give a key the ${bad} permission`);
  return JSON.stringify([...new Set(scopes)].sort());
}

function futureDate(value: string): number {
  const ms = Date.parse(value);
  if (ms <= Date.now()) throw new ApiError(400, 'invalid_api_key_expiration', 'The expiry date must be in the future');
  return ms;
}

const apiKeyRow = (db: DB, userId: string, id: string): ApiKeyRow => {
  const row = db.get<ApiKeyRow>('SELECT * FROM api_keys WHERE id = ? AND user_id = ?', id, userId);
  if (!row) throw new ApiError(404, 'api_key_not_found', 'API key not found');
  return row;
};

export const listApiKeys = (db: DB, userId: string) =>
  db.all<ApiKeyRow>('SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC', userId).map(apiKeyDto);

const newApiKey = () => `af_ak_${randomToken()}`;

/** Minting a key needs a browser session with a fresh passkey proof, so a key can never create another one. */
function requireKeyManagement(principal: Principal): void {
  if (principal.kind !== 'session') throw forbidden('API keys can only be managed from a browser session');
  requireSudo(principal);
}

export async function createApiKey(app: App, principal: Principal, input: z.output<typeof createApiKeySchema>) {
  requireKeyManagement(principal);
  const { db } = app;
  const { user } = principal;
  checkScopes(principal, input.scopes);
  const expiresAt = futureDate(input.expiresAt);
  const token = newApiKey();
  const keyHash = await hash(token);
  const id = crypto.randomUUID();
  db.tx(() => {
    const scopes = checkScopes(principal, input.scopes);
    if (listApiKeys(db, user.id).length >= MAX_API_KEYS) throw invalid(`You can have at most ${MAX_API_KEYS} API keys`);
    db.run(
      'INSERT INTO api_keys (id, user_id, name, description, key_hash, scopes, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      id, user.id, input.name, input.description ?? null, keyHash, scopes, expiresAt, Date.now(),
    );
    audit(db, 'API_KEY_CREATED', principal.meta, user, { apiKeyName: input.name }, principal);
  });
  return { apiKey: apiKeyDto(apiKeyRow(db, user.id, id)), token };
}

export function updateApiKey(app: App, principal: Principal, id: string, input: z.output<typeof updateApiKeySchema>): ApiKeyDto {
  requireKeyManagement(principal);
  const { user } = principal;
  const row = apiKeyRow(app.db, user.id, id);
  app.db.run(
    'UPDATE api_keys SET name = ?, description = ?, scopes = ? WHERE id = ?',
    input.name ?? row.name, input.description === undefined ? row.description : input.description,
    input.scopes ? checkScopes(principal, input.scopes) : row.scopes, id,
  );
  audit(app.db, 'API_KEY_UPDATED', principal.meta, user, { apiKeyName: input.name ?? row.name }, principal);
  return apiKeyDto(apiKeyRow(app.db, user.id, id));
}

export async function renewApiKey(app: App, principal: Principal, id: string, input: z.output<typeof renewApiKeySchema>) {
  requireKeyManagement(principal);
  const { db } = app;
  const { user } = principal;
  const expiresAt = futureDate(input.expiresAt);
  const token = newApiKey();
  const keyHash = await hash(token);
  db.tx(() => {
    const row = apiKeyRow(db, user.id, id);
    // A new secret with a new expiry date is as good as a new key.
    checkScopes(principal, JSON.parse(row.scopes) as string[]);
    const graceEnd = Math.min(Date.now() + input.gracePeriodHours * HOUR, row.expires_at);
    const keepOld = graceEnd > Date.now();
    db.run(
      'UPDATE api_keys SET key_hash = ?, previous_hash = ?, previous_expires_at = ?, expires_at = ? WHERE id = ?',
      keyHash, keepOld ? row.key_hash : null, keepOld ? graceEnd : null, expiresAt, id,
    );
    audit(db, 'API_KEY_RENEWED', principal.meta, user, { apiKeyName: row.name }, principal);
  });
  return { apiKey: apiKeyDto(apiKeyRow(db, user.id, id)), token };
}

export function revokeApiKey(app: App, principal: Principal, id: string): void {
  requireKeyManagement(principal);
  const row = apiKeyRow(app.db, principal.user.id, id);
  app.db.run('DELETE FROM api_keys WHERE id = ?', id);
  audit(app.db, 'API_KEY_REVOKED', principal.meta, principal.user, { apiKeyName: row.name }, principal);
}

export async function authenticateApiKey(app: App, key: string, meta: Meta): Promise<Principal> {
  const { db } = app;
  const keyHash = await hash(key);
  // Permissions follow the user's current role, so demoting an admin also demotes their keys.
  const load = () => {
    const now = Date.now();
    const row = db.get<ApiKeyRow>(
      'SELECT * FROM api_keys WHERE (key_hash = ?1 AND expires_at > ?2) OR (previous_hash = ?1 AND previous_expires_at > ?2)', keyHash, now,
    );
    const user = row && getUserRow(db, row.user_id);
    if (!row || !user || user.disabled) return undefined;
    const held = new Set<string>(JSON.parse(row.scopes) as string[]);
    return { row, user, scopes: new Set(roleScopes(app, user, meta).filter((scope) => held.has(scope))) };
  };
  const found = load();
  if (!found) throw new ApiError(401, 'invalid_api_key', 'The API key is invalid or has expired');
  const { row, user, scopes } = found;
  if (Date.now() - (row.last_used_at ?? 0) > 5 * MINUTE) db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', Date.now(), row.id);
  return { kind: 'api_key', user, scopes, adminElsewhere: isAdminElsewhere(app, user, meta), meta, used: new Set(), reload: load };
}
