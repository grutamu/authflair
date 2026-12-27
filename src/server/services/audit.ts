import { requireSudo, type App, type Principal } from '../app.ts';
import { likePattern, paginate, type DB, type ListQuery, type SqlValue } from '../db.ts';
import { DAY, deviceName, iso, type Meta } from '../util.ts';
import { getConfig, listConfig, updateConfig } from './config.ts';

export const AUDIT_EVENTS = [
  'SIGN_IN', 'TOKEN_SIGN_IN', 'REMOTE_SIGN_IN', 'ACCOUNT_CREATED', 'CLIENT_AUTHORIZATION', 'NEW_CLIENT_AUTHORIZATION',
  'DEVICE_CODE_AUTHORIZATION', 'NEW_DEVICE_CODE_AUTHORIZATION', 'PASSKEY_ADDED', 'PASSKEY_REMOVED', 'LOGIN_CODE_CREATED',
  'API_KEY_CREATED', 'API_KEY_UPDATED', 'API_KEY_RENEWED', 'SIGNUP_LINK_CREATED', 'SIGNUP_LINK_DELETED', 'API_KEY_REVOKED', 'CLIENT_SECRET_CREATED', 'CLIENT_SECRET_DELETED',
  'SESSION_REVOKED', 'SIGNED_OUT', 'CLIENT_AUTHORIZATION_REVOKED', 'ACCOUNT_DELETED', 'ACCOUNT_DISABLED', 'ACCOUNT_ENABLED',
  'ADMIN_GRANTED', 'ADMIN_REVOKED', 'CLIENT_CREATED', 'CLIENT_UPDATED', 'CLIENT_DELETED', 'CLIENT_GROUP_ADDED',
  'CLIENT_GROUP_REMOVED', 'GROUP_CREATED', 'GROUP_UPDATED', 'GROUP_DELETED', 'GROUP_MEMBER_ADDED', 'GROUP_MEMBER_REMOVED',
  'ACCOUNT_UPDATED', 'CLAIMS_UPDATED', 'CONFIG_UPDATED', 'SIGNING_KEY_ROTATED', 'TOKEN_REUSE_DETECTED', 'DATA_IMPORTED',
] as const;
export type AuditEvent = (typeof AUDIT_EVENTS)[number];

interface AuditRow {
  id: string;
  created_at: number;
  event: string;
  user_id: string | null;
  username: string;
  actor_type: string;
  actor_id: string;
  actor_name: string;
  ip: string;
  user_agent: string;
  country: string;
  city: string;
  data: string;
}

export function audit(
  db: DB,
  event: AuditEvent,
  meta: Meta,
  subject: { id: string; username: string } | null,
  data: Record<string, string> = {},
  actor?: Principal,
): void {
  const by = actor?.user ?? subject;
  db.run(
    `INSERT INTO audit_logs (id, created_at, event, user_id, username, actor_type, actor_id, actor_name, ip, user_agent, country, city, data)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    crypto.randomUUID(), Date.now(), event, subject?.id ?? null, subject?.username ?? '',
    by ? 'user' : 'system', by?.id ?? '', by?.username ?? '',
    meta.ip, meta.userAgent.slice(0, 512), meta.country, meta.city,
    JSON.stringify(actor?.kind === 'api_key' ? { ...data, via: 'api_key' } : data),
  );
}

const toDto = (row: AuditRow) => ({
  id: row.id,
  createdAt: iso(row.created_at),
  event: row.event,
  ipAddress: row.ip,
  country: row.country,
  city: row.city,
  device: deviceName(row.user_agent),
  userID: row.user_id ?? '',
  username: row.username,
  actorType: row.actor_type,
  actorID: row.actor_id,
  actorName: row.actor_name,
  data: JSON.parse(row.data) as Record<string, string>,
});
export type AuditLogDto = ReturnType<typeof toDto>;

export interface AuditFilters {
  userId?: string;
  event?: string;
  clientName?: string;
}

export function listAuditLogs(db: DB, query: ListQuery, filters: AuditFilters) {
  const where: string[] = ['1 = 1'];
  const params: SqlValue[] = [];
  const add = (condition: string, value: string) => {
    where.push(condition);
    params.push(value);
  };
  if (filters.userId) add('user_id = ?', filters.userId);
  if (filters.event) add('event = ?', filters.event);
  if (filters.clientName) add(`json_extract(data, '$.clientName') = ?`, filters.clientName);
  if (query.search) add(`(username || ' ' || event || ' ' || ip || ' ' || data) LIKE ? ESCAPE '\\'`, likePattern(query.search));
  return paginate<AuditRow, AuditLogDto>(
    db, `audit_logs WHERE ${where.join(' AND ')}`, params, query,
    { createdAt: 'seq', event: 'event', ipAddress: 'ip', country: 'country', city: 'city' }, 'seq DESC', toDto,
  );
}

/** What a user sees about their own account. It doesn't tell them who the admins are, or where admins and the servers of apps are. */
export function listOwnAuditLogs(db: DB, userId: string, query: ListQuery) {
  const { data, ...rest } = listAuditLogs(db, { ...query, search: undefined, sortColumn: undefined }, { userId });
  const hidden = { ipAddress: '', country: '', city: '', device: '', actorID: '', actorName: '' };
  return { ...rest, data: data.map((log) => (log.actorID === userId && log.event !== 'TOKEN_REUSE_DETECTED' ? log : { ...log, ...hidden })) };
}

/** What the audit log can be filtered by: app names, and usernames by user ID. */
export const auditFilterValues = (db: DB) => ({
  clientNames: db
    .all<{ name: string }>(`SELECT DISTINCT json_extract(data, '$.clientName') AS name FROM audit_logs WHERE name IS NOT NULL ORDER BY name`)
    .map((row) => row.name),
  users: Object.fromEntries(db.all<{ id: string; username: string }>('SELECT id, username FROM users ORDER BY username').map((row) => [row.id, row.username])),
});

export function pruneAuditLogs(db: DB): void {
  db.run('DELETE FROM audit_logs WHERE created_at < ?', Date.now() - Number(getConfig(db, 'auditLogRetentionDays')) * DAY);
}

/** Used by the REST API and the MCP endpoint alike, so neither can change settings without a trace. */
export function changeSettings(app: App, principal: Principal, input: unknown) {
  requireSudo(principal);
  app.db.tx(() => {
    updateConfig(app.db, input);
    audit(app.db, 'CONFIG_UPDATED', principal.meta, null, { keys: Object.keys(input as object).join(', ').slice(0, 500) }, principal);
  });
  return listConfig(app.db, true);
}
