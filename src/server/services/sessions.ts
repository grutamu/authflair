import type { App, Principal } from '../app.ts';
import type { DB } from '../db.ts';
import { describeUserAgent, hash, iso, MINUTE, notFound, notSignedIn, randomToken, safeEqual, type Meta } from '../util.ts';
import { audit } from './audit.ts';
import { getConfig } from './config.ts';

/** A session the user didn't ask to keep ends after this much inactivity. */
const IDLE_TIMEOUT = 20 * MINUTE;
const TOUCH_INTERVAL = MINUTE;

export interface SessionRow {
  id: string;
  user_id: string;
  token_hash: string;
  /** How the user signed in: phr is a passkey, otp a login code, mca another device. */
  amr: string;
  created_at: number;
  last_active_at: number;
  expires_at: number;
  idle_timeout: number | null;
  /** When the user last proved who they are. This becomes the auth_time claim. */
  authenticated_at: number;
  /** When the user last used a passkey, or 0. */
  sudo_at: number;
  may_enroll: number;
  ip: string;
  user_agent: string;
  country: string;
  city: string;
}

/** What the browser gets. Without `maxAge` it forgets the session when it closes. */
export interface SessionCookie {
  id: string;
  token: string;
  maxAge: number | undefined;
}

/** Nobody needs more at once, and every one is stored until it expires. */
const MAX_SESSIONS = 50;

const LIVE = '(expires_at > ?1 AND (idle_timeout IS NULL OR last_active_at + idle_timeout > ?1))';

export async function createSession(
  app: App,
  userId: string,
  amr: 'phr' | 'otp' | 'mca',
  meta: Meta,
  options: { remember: boolean; mayEnroll?: boolean },
): Promise<SessionCookie> {
  const id = randomToken(16);
  const secret = randomToken();
  const tokenHash = await hash(secret);
  const now = Date.now();
  const duration = Number(getConfig(app.db, 'sessionDuration')) * MINUTE;
  const oldest = app.db.all<{ id: string }>('SELECT id FROM sessions WHERE user_id = ? ORDER BY last_active_at DESC LIMIT -1 OFFSET ?', userId, MAX_SESSIONS - 1);
  endSessions(app.db, oldest.map((session) => session.id));
  app.db.run(
    `INSERT INTO sessions (id, user_id, token_hash, amr, created_at, last_active_at, expires_at, idle_timeout,
       authenticated_at, sudo_at, may_enroll, ip, user_agent, country, city)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id, userId, tokenHash, amr, now, now, now + duration, options.remember ? null : IDLE_TIMEOUT,
    now, amr === 'phr' ? now : 0, options.mayEnroll ? 1 : 0, meta.ip, meta.userAgent.slice(0, 512), meta.country, meta.city,
  );
  return { id, token: `${id}.${secret}`, maxAge: options.remember ? Math.floor(duration / 1000) : undefined };
}

export async function validateSession(db: DB, token: string): Promise<SessionRow | undefined> {
  const [id, secret, rest] = token.split('.');
  if (!id || !secret || rest !== undefined) return undefined;
  const tokenHash = await hash(secret);
  const now = Date.now();
  const session = getActiveSession(db, id);
  if (!session || !safeEqual(session.token_hash, tokenHash)) return undefined;
  if (now - session.last_active_at > TOUCH_INTERVAL) db.run('UPDATE sessions SET last_active_at = ? WHERE id = ?', now, id);
  return session;
}

export const getActiveSession = (db: DB, id: string) =>
  db.get<SessionRow>(`SELECT * FROM sessions WHERE id = ?2 AND ${LIVE}`, Date.now(), id);

export const isSessionActive = (db: DB, id: string) => getActiveSession(db, id) !== undefined;

/**
 * Records that the user proved their passkey again, and gives the session a new secret. Whoever copied the cookie before is signed out by that,
 * so they can't use what the proof unlocks. Returns the function that writes it, which has to run without an await before it takes effect.
 */
export async function prepareElevation(db: DB, sessionId: string): Promise<() => SessionCookie> {
  const secret = randomToken();
  const tokenHash = await hash(secret);
  return () => {
    const now = Date.now();
    const session = db.get<SessionRow>(
      `UPDATE sessions SET authenticated_at = ?1, sudo_at = ?1, amr = 'phr', token_hash = ?3 WHERE id = ?2 AND ${LIVE} RETURNING *`, now, sessionId, tokenHash,
    );
    if (!session) throw notSignedIn();
    return { id: sessionId, token: `${sessionId}.${secret}`, maxAge: session.idle_timeout === null ? Math.floor((session.expires_at - now) / 1000) : undefined };
  };
}

export function listSessions(db: DB, userId: string, currentId?: string) {
  return db
    .all<SessionRow>(`SELECT * FROM sessions WHERE user_id = ?2 AND ${LIVE} ORDER BY last_active_at DESC`, Date.now(), userId)
    .map((session) => ({
      id: session.id,
      ...describeUserAgent(session.user_agent),
      userAgent: session.user_agent,
      ipAddress: session.ip,
      country: session.country,
      city: session.city,
      authenticationMethod: session.amr,
      current: session.id === currentId,
      deviceBound: false,
      createdAt: iso(session.created_at),
      lastActiveAt: iso(session.last_active_at),
      expiresAt: iso(session.idle_timeout ? Math.min(session.expires_at, session.last_active_at + session.idle_timeout) : session.expires_at),
    }));
}
export type SessionDto = ReturnType<typeof listSessions>[number];

/** Ends sessions along with the grants issued in them. Grants with offline_access outlive the session by design. */
function endSessions(db: DB, ids: string[]): void {
  db.tx(() => {
    for (const id of ids) {
      db.run('DELETE FROM auth_codes WHERE session_id = ?', id);
      db.run('DELETE FROM device_codes WHERE session_id = ?', id);
      db.run(`DELETE FROM grants WHERE session_id = ? AND ' ' || scope || ' ' NOT LIKE '% offline_access %'`, id);
      db.run('DELETE FROM sessions WHERE id = ?', id);
    }
  });
}

export function revokeSession(app: App, principal: Principal, userId: string, sessionId: string): void {
  const session = app.db.get<SessionRow>('SELECT * FROM sessions WHERE id = ? AND user_id = ?', sessionId, userId);
  if (!session) throw notFound('Session');
  endSessions(app.db, [sessionId]);
  const subject = app.db.get<{ id: string; username: string }>('SELECT id, username FROM users WHERE id = ?', userId)!;
  const own = principal.session?.id === sessionId;
  audit(app.db, own ? 'SIGNED_OUT' : 'SESSION_REVOKED', principal.meta, subject, {}, principal);
}

/** Signs the user out everywhere, including in apps with offline_access. With `exceptId`, that session and its apps stay. */
export function revokeAllSessions(app: App, principal: Principal, userId: string, exceptId?: string): void {
  const ids = app.db.all<{ id: string }>('SELECT id FROM sessions WHERE user_id = ?', userId).map((s) => s.id).filter((id) => id !== exceptId);
  endSessions(app.db, ids);
  if (exceptId) app.db.run('DELETE FROM grants WHERE user_id = ? AND session_id IS NOT ?', userId, exceptId);
  else revokeAllGrants(app.db, userId);
  const subject = app.db.get<{ id: string; username: string }>('SELECT id, username FROM users WHERE id = ?', userId);
  if (!subject) throw notFound('User');
  audit(app.db, 'SESSION_REVOKED', principal.meta, subject, { sessionCount: String(ids.length) }, principal);
}

/** Cuts off every way a user is currently signed in, for example when their account is disabled. */
export function cutOffUser(db: DB, userId: string): void {
  db.tx(() => {
    db.run('DELETE FROM sessions WHERE user_id = ?', userId);
    db.run('DELETE FROM login_codes WHERE user_id = ?', userId);
    db.run('DELETE FROM device_logins WHERE user_id = ?', userId);
    revokeAllGrants(db, userId);
  });
}

function revokeAllGrants(db: DB, userId: string): void {
  db.run('DELETE FROM auth_codes WHERE user_id = ?', userId);
  db.run('DELETE FROM device_codes WHERE user_id = ?', userId);
  db.run('DELETE FROM grants WHERE user_id = ?', userId);
}
