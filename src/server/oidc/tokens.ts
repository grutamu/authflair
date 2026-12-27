import type { App } from '../app.ts';
import { audit } from '../services/audit.ts';
import { getClientRow, mayUseClient, type ClientRow } from '../services/clients.ts';
import { getActiveSession } from '../services/sessions.ts';
import { getUserRow, type UserRow } from '../services/users.ts';
import { base64url, hash, HOUR, MINUTE, OAuthError, randomToken, sha256, type Meta } from '../util.ts';
import { userClaims } from './claims.ts';
import { authenticateClient, readForm } from './client-auth.ts';

/** A rotated refresh token still works this long, because clients that refresh in parallel or lose a response retry with it. */
const REFRESH_GRACE = MINUTE;
export const ACCESS_TOKEN_TYPE = 'at+jwt';

export interface GrantRow {
  id: string;
  client_id: string;
  user_id: string;
  session_id: string | null;
  scope: string;
  auth_time: number;
  amr: string;
  created_at: number;
  expires_at: number;
}

/** Sign-ins of one user to one app that are kept at once. The oldest one gives way. */
const MAX_GRANTS = 50;
/** Used refresh tokens that are stored per sign-in. Older ones are still recognized by the grant's ID in them. */
const MAX_ROTATED = 50;

/**
 * A refresh token names its grant. The ID is random and appears nowhere else outside the server, so whoever has a token with it once got it from us.
 * That way using an old token again is noticed even after its row is gone.
 */
const newRefreshToken = (grantId: string) => `af_rt_${grantId}_${randomToken()}`;
const grantIdOf = (refreshToken: string) => /^af_rt_([0-9a-f-]{36})_/.exec(refreshToken)?.[1];

const invalidGrant = (description: string) => new OAuthError('invalid_grant', description);

/** Re-checks on every use that the user may still sign in to the app. */
export function assertGrantUsable(app: App, grant: Pick<GrantRow, 'user_id' | 'client_id' | 'session_id' | 'scope'>, offline: boolean): UserRow {
  const user = getUserRow(app.db, grant.user_id);
  if (!user || user.disabled) throw invalidGrant('The user account is not available');
  if (!mayUseClient(app.db, user.id, grant.client_id)) throw invalidGrant('The user is not allowed to access this app');
  // Only offline_access lets an app keep refreshing after the user's session ended.
  const outlivesSession = offline && grant.scope.split(' ').includes('offline_access');
  if (grant.session_id && !outlivesSession && !getActiveSession(app.db, grant.session_id)) {
    throw invalidGrant('The session this grant was issued in has ended');
  }
  return user;
}

function createGrant(app: App, client: ClientRow, input: Omit<GrantRow, 'id' | 'client_id' | 'created_at' | 'expires_at'>): GrantRow {
  const now = Date.now();
  const grant: GrantRow = {
    id: crypto.randomUUID(), client_id: client.id, ...input, created_at: now,
    expires_at: now + Math.max(client.refresh_token_minutes, client.access_token_minutes) * MINUTE,
  };
  app.db.run(
    'INSERT INTO grants (id, client_id, user_id, session_id, scope, auth_time, amr, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    grant.id, grant.client_id, grant.user_id, grant.session_id, grant.scope, grant.auth_time, grant.amr, grant.created_at, grant.expires_at,
  );
  app.db.run(
    'DELETE FROM grants WHERE id IN (SELECT id FROM grants WHERE user_id = ? AND client_id = ? ORDER BY expires_at DESC, rowid DESC LIMIT -1 OFFSET ?)',
    grant.user_id, client.id, MAX_GRANTS,
  );
  return grant;
}

async function issueTokens(app: App, client: ClientRow, grant: GrantRow, user: UserRow, scope: string, { nonce, parentHash }: { nonce?: string | null; parentHash?: string } = {}) {
  const { db, issuer, keys } = app;
  const scopes = scope.split(' ').filter(Boolean);
  const now = Date.now();
  const iat = Math.floor(now / 1000);
  const lifetime = client.access_token_minutes * MINUTE;
  const exp = iat + lifetime / 1000;
  const jti = crypto.randomUUID();
  const refreshToken = newRefreshToken(grant.id);
  const refreshHash = await hash(refreshToken);
  const refreshExpiry = now + client.refresh_token_minutes * MINUTE;

  db.tx(() => {
    // Signing out or revoking may have removed the grant while the hash was being computed.
    if (!db.get('SELECT 1 FROM grants WHERE id = ?', grant.id)) throw invalidGrant('The grant has been revoked');
    db.run('INSERT INTO access_tokens (jti, grant_id, expires_at) VALUES (?, ?, ?)', jti, grant.id, now + lifetime);
    db.run('INSERT INTO refresh_tokens (token_hash, grant_id, parent_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)', refreshHash, grant.id, parentHash ?? null, now, refreshExpiry);
    db.run('UPDATE grants SET expires_at = MAX(expires_at, ?, ?) WHERE id = ?', refreshExpiry, now + lifetime, grant.id);
  });

  const common = { iss: issuer, sub: user.id, iat, exp, ...(grant.session_id ? { sid: grant.session_id } : {}) };
  const accessToken = await keys.sign(
    { ...common, aud: scopes.some((s) => s !== 'offline_access') ? [client.id, issuer] : [client.id], jti, client_id: client.id, scope },
    ACCESS_TOKEN_TYPE,
  );
  const idToken = scopes.includes('openid')
    ? await keys.sign(
        {
          ...userClaims(app, user, client, scopes),
          ...common,
          aud: [client.id],
          jti: crypto.randomUUID(),
          type: 'id-token',
          auth_time: Math.floor(grant.auth_time / 1000),
          amr: [grant.amr],
          at_hash: base64url((await sha256(accessToken)).slice(0, 16)),
          ...(nonce ? { nonce } : {}),
        },
        'JWT',
      )
    : undefined;
  return {
    access_token: accessToken,
    token_type: 'bearer',
    expires_in: lifetime / 1000,
    scope,
    refresh_token: refreshToken,
    ...(idToken ? { id_token: idToken } : {}),
  };
}

interface CodeRow {
  client_id: string;
  user_id: string;
  session_id: string;
  redirect_uri: string;
  scope: string;
  nonce: string | null;
  code_challenge: string | null;
  auth_time: number;
  amr: string;
  grant_id: string | null;
  expires_at: number;
}

async function exchangeCode(app: App, client: ClientRow, form: Map<string, string>, meta: Meta) {
  const { db } = app;
  const codeHash = await hash(form.get('code') ?? '');
  const verifier = form.get('code_verifier');
  const challenge = verifier ? base64url(await sha256(verifier)) : undefined;
  const bad = () => invalidGrant('The authorization code is invalid or has expired');

  type Outcome = { ok: true; grant: GrantRow; user: UserRow; nonce: string | null } | { ok: false; error: OAuthError };
  // Failures are returned instead of thrown, because throwing would roll back the revocation that goes with them.
  const outcome = db.tx((): Outcome => {
    const code = db.get<CodeRow>('SELECT * FROM auth_codes WHERE code_hash = ?', codeHash);
    if (!code || code.client_id !== client.id) return { ok: false, error: bad() };
    if (code.grant_id) {
      // A code that is used twice may have been stolen, so whatever it was exchanged for is revoked (RFC 6749 section 4.1.2).
      db.run('DELETE FROM grants WHERE id = ?', code.grant_id);
      // Forgetting the code keeps further attempts from filling the audit log.
      db.run('DELETE FROM auth_codes WHERE code_hash = ?', codeHash);
      audit(db, 'TOKEN_REUSE_DETECTED', meta, getUserRow(db, code.user_id) ?? null, { clientID: client.id, clientName: client.name });
      return { ok: false, error: bad() };
    }
    const burn = (error: OAuthError): Outcome => {
      db.run('DELETE FROM auth_codes WHERE code_hash = ?', codeHash);
      return { ok: false, error };
    };
    if (code.expires_at <= Date.now()) return burn(bad());
    if (form.get('redirect_uri') !== code.redirect_uri) return burn(invalidGrant('The redirect_uri does not match the authorization request'));
    if (code.code_challenge ? challenge !== code.code_challenge : verifier !== undefined) return burn(invalidGrant('The PKCE code_verifier is not correct'));
    try {
      const user = assertGrantUsable(app, code, false);
      const grant = createGrant(app, client, { user_id: user.id, session_id: code.session_id, scope: code.scope, auth_time: code.auth_time, amr: code.amr });
      db.run('UPDATE auth_codes SET grant_id = ? WHERE code_hash = ?', grant.id, codeHash);
      return { ok: true, grant, user, nonce: code.nonce };
    } catch (error) {
      if (error instanceof OAuthError) return burn(error);
      throw error;
    }
  });
  if (!outcome.ok) throw outcome.error;
  return issueTokens(app, client, outcome.grant, outcome.user, outcome.grant.scope, { nonce: outcome.nonce });
}

async function refresh(app: App, client: ClientRow, form: Map<string, string>, meta: Meta) {
  const { db } = app;
  const presented = form.get('refresh_token') ?? '';
  const tokenHash = await hash(presented);
  const bad = () => invalidGrant('The refresh token is invalid or has expired');

  type Outcome = { ok: true; grant: GrantRow; user: UserRow; scope: string } | { ok: false; error: OAuthError };
  const outcome = db.tx((): Outcome => {
    const token = db.get<{ grant_id: string; parent_hash: string | null; rotated_at: number | null; expires_at: number }>('SELECT * FROM refresh_tokens WHERE token_hash = ?', tokenHash);
    const grant = db.get<GrantRow>('SELECT * FROM grants WHERE id = ?', token?.grant_id ?? grantIdOf(presented) ?? '');
    if (!grant || grant.client_id !== client.id) return { ok: false, error: bad() };
    const reused = (): Outcome => {
      db.run('DELETE FROM grants WHERE id = ?', grant.id);
      audit(db, 'TOKEN_REUSE_DETECTED', meta, getUserRow(db, grant.user_id) ?? null, { clientID: client.id, clientName: client.name });
      return { ok: false, error: bad() };
    };
    if (!token) return reused();
    // A retry is only plausible while nothing that came out of the first attempt has been used.
    const continued = db.get('SELECT 1 FROM refresh_tokens WHERE parent_hash = ? AND rotated_at IS NOT NULL', tokenHash) !== undefined;
    if (token.rotated_at !== null && (continued || Date.now() > token.rotated_at + REFRESH_GRACE)) {
      return reused();
    }
    if (token.expires_at <= Date.now()) return { ok: false, error: bad() };
    app.accountLimiter.check(`refresh:${grant.id}`, 30, 10 * MINUTE);
    app.accountLimiter.check(`refresh-user:${grant.user_id}:${client.id}`, 300, HOUR);
    const requested = form.get('scope')?.split(' ').filter(Boolean);
    const granted = grant.scope.split(' ');
    if (requested?.some((scope) => !granted.includes(scope))) {
      return { ok: false, error: new OAuthError('invalid_scope', 'The requested scope exceeds the original grant') };
    }
    const user = assertGrantUsable(app, grant, true);
    db.run('UPDATE refresh_tokens SET rotated_at = COALESCE(rotated_at, ?) WHERE token_hash = ?', Date.now(), tokenHash);
    // A retry within the grace period leaves two successors, and one could be a thief's. The first one that is used wins,
    // and using the other afterwards counts as reuse.
    if (token.parent_hash) db.run('UPDATE refresh_tokens SET rotated_at = 0 WHERE parent_hash = ? AND token_hash <> ? AND rotated_at IS NULL', token.parent_hash, tokenHash);
    db.run(
      'DELETE FROM refresh_tokens WHERE token_hash IN (SELECT token_hash FROM refresh_tokens WHERE grant_id = ? AND rotated_at IS NOT NULL ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)',
      grant.id, MAX_ROTATED,
    );
    return { ok: true, grant, user, scope: requested?.length ? requested.join(' ') : grant.scope };
  });
  if (!outcome.ok) throw outcome.error;
  return issueTokens(app, client, outcome.grant, outcome.user, outcome.scope, { parentHash: tokenHash });
}

export interface DeviceCodeRow {
  code_hash: string;
  user_code: string;
  client_id: string;
  scope: string;
  status: 'pending' | 'approved' | 'denied';
  user_id: string | null;
  session_id: string | null;
  auth_time: number | null;
  amr: string | null;
  poll_interval: number;
  last_poll_at: number;
  expires_at: number;
}

async function exchangeDeviceCode(app: App, client: ClientRow, form: Map<string, string>) {
  const { db } = app;
  const codeHash = await hash(form.get('device_code') ?? '');
  const row = db.get<DeviceCodeRow>('SELECT * FROM device_codes WHERE code_hash = ?', codeHash);
  if (!row || row.client_id !== client.id) throw invalidGrant('The device code is invalid');
  const now = Date.now();
  if (row.expires_at <= now) throw new OAuthError('expired_token', 'The device code has expired');
  if (row.status === 'denied') throw new OAuthError('access_denied', 'The user denied the request');
  // Leaves a little slack for clients whose timer runs slightly fast.
  if (now - row.last_poll_at < row.poll_interval * 1000 - 500) {
    // Nothing is written at the longest interval, so polling without end costs nothing.
    if (row.poll_interval < 60) db.run('UPDATE device_codes SET last_poll_at = ?, poll_interval = poll_interval + 5 WHERE code_hash = ?', now, codeHash);
    throw new OAuthError('slow_down', 'The client is polling too often');
  }
  if (row.status === 'pending') {
    db.run('UPDATE device_codes SET last_poll_at = ? WHERE code_hash = ?', now, codeHash);
    throw new OAuthError('authorization_pending', 'The user has not finished signing in');
  }
  const { grant, user } = db.tx(() => {
    db.run('DELETE FROM device_codes WHERE code_hash = ?', codeHash);
    const input = { user_id: row.user_id!, session_id: row.session_id, scope: row.scope, auth_time: row.auth_time!, amr: row.amr! };
    const user = assertGrantUsable(app, { ...input, client_id: client.id }, true);
    return { grant: createGrant(app, client, input), user };
  });
  return issueTokens(app, client, grant, user, grant.scope);
}

export const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

export async function handleToken(app: App, request: Request, meta: Meta) {
  const form = await readForm(request);
  const client = await authenticateClient(app, request, form, meta.ip);
  switch (form.get('grant_type')) {
    case 'authorization_code':
      return exchangeCode(app, client, form, meta);
    case 'refresh_token':
      return refresh(app, client, form, meta);
    case DEVICE_GRANT:
      if (!client.device_code_enabled) throw new OAuthError('unauthorized_client', 'This app may not use the device code flow');
      return exchangeDeviceCode(app, client, form);
    case undefined:
      throw new OAuthError('invalid_request', 'The grant_type parameter is missing');
    default:
      throw new OAuthError('unsupported_grant_type', 'This grant type is not supported');
  }
}

/** Verifies an access token, including that neither it nor its grant has been revoked. */
export async function verifyAccessToken(app: App, token: string) {
  const bad = () => new OAuthError('invalid_token', 'The access token is invalid or has expired', 401);
  const payload = await app.keys.verify(token, app.issuer, ACCESS_TOKEN_TYPE).catch(() => {
    throw bad();
  });
  const grant = app.db.get<GrantRow>('SELECT g.* FROM grants g JOIN access_tokens t ON t.grant_id = g.id WHERE t.jti = ? AND t.expires_at > ?', payload.jti ?? '', Date.now());
  const client = grant && getClientRow(app.db, grant.client_id);
  const user = grant && getUserRow(app.db, grant.user_id);
  if (!grant || !client || client.disabled || !user) throw bad();
  try {
    // The token's own scope counts, because an app can ask for one without offline_access.
    assertGrantUsable(app, { ...grant, scope: String(payload.scope ?? '') }, true);
  } catch {
    throw bad();
  }
  return { payload, scopes: String(payload.scope ?? '').split(' ').filter(Boolean), grant, client, user };
}

export async function handleUserInfo(app: App, request: Request) {
  let token = /^bearer (.+)$/i.exec(request.headers.get('authorization') ?? '')?.[1];
  if (!token && request.method === 'POST') token = (await readForm(request)).get('access_token');
  if (!token) throw new OAuthError('invalid_token', 'An access token is required', 401);
  const { scopes, client, user } = await verifyAccessToken(app, token);
  if (!scopes.includes('openid')) throw new OAuthError('insufficient_scope', 'The access token does not have the openid scope', 403);
  return { ...userClaims(app, user, client, scopes), sub: user.id };
}

/** RFC 7662. A client only learns about its own tokens. */
export async function handleIntrospect(app: App, request: Request, meta: Meta) {
  const form = await readForm(request);
  const client = await authenticateClient(app, request, form, meta.ip);
  if (client.is_public) throw new OAuthError('invalid_client', 'Only confidential clients can inspect tokens', 401);
  const token = form.get('token') ?? '';
  const inactive = { active: false };

  if (token.split('.').length === 3) {
    const result = await verifyAccessToken(app, token).catch((error: unknown) => {
      if (error instanceof OAuthError) return undefined;
      throw error;
    });
    if (!result || result.client.id !== client.id) return inactive;
    const { iss, sub, aud, exp, iat, jti, scope } = result.payload;
    return { active: true, token_type: 'bearer', token_use: 'access_token', client_id: client.id, username: result.user.username, iss, sub, aud, exp, iat, jti, scope };
  }
  const row = app.db.get<GrantRow & { token_expiry: number }>(
    'SELECT g.*, t.expires_at AS token_expiry FROM refresh_tokens t JOIN grants g ON g.id = t.grant_id WHERE t.token_hash = ? AND t.rotated_at IS NULL AND t.expires_at > ?',
    await hash(token), Date.now(),
  );
  if (!row || row.client_id !== client.id) return inactive;
  try {
    assertGrantUsable(app, row, true);
  } catch {
    return inactive;
  }
  return { active: true, token_use: 'refresh_token', client_id: client.id, sub: row.user_id, scope: row.scope, iss: app.issuer, exp: Math.floor(row.token_expiry / 1000) };
}

/** RFC 7009. Revoking either kind of token ends the whole grant. */
export async function handleRevoke(app: App, request: Request, meta: Meta): Promise<void> {
  const form = await readForm(request);
  const client = await authenticateClient(app, request, form, meta.ip);
  const token = form.get('token') ?? '';
  let grantId: string | undefined;
  if (token.split('.').length === 3) {
    // Also when the token has stopped working for another reason, since that may not be for good.
    const jti = await app.keys.verify(token, app.issuer, ACCESS_TOKEN_TYPE).then((payload) => payload.jti, () => undefined);
    grantId = jti && app.db.get<{ grant_id: string }>('SELECT grant_id FROM access_tokens WHERE jti = ?', jti)?.grant_id;
  } else {
    grantId = app.db.get<{ grant_id: string }>('SELECT grant_id FROM refresh_tokens WHERE token_hash = ?', await hash(token))?.grant_id ?? grantIdOf(token);
  }
  if (grantId) app.db.run('DELETE FROM grants WHERE id = ? AND client_id = ?', grantId, client.id);
}

