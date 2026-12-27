import { z } from 'zod';
import { requireAdminAccess, requireScope, requireSudo, type App, type Principal } from '../app.ts';
import { likePattern, paginateBatch, queryIn, type DB, type ListQuery, type SqlValue } from '../db.ts';
import { inUse, invalid, iso, notFound } from '../util.ts';
import { audit } from './audit.ts';
import { clientMetaDto, type ClientRow } from './clients.ts';
import { getClaims, getClaimsMap, getUserRow, protectAdmin, userSummary, type ClaimDto, type UserRow } from './users.ts';

export interface GroupRow {
  id: string;
  name: string;
  friendly_name: string;
  notes: string;
  created_at: number;
}

const text = (min: number, max: number) => z.string().trim().min(min).max(max).transform((v) => v.normalize('NFC'));
export const createGroupSchema = z.object({
  name: text(2, 255),
  friendlyName: text(2, 50),
  notes: z.string().max(5000).optional(),
});
export const updateGroupSchema = createGroupSchema.partial();

export const getGroupRow = (db: DB, id: string) => db.get<GroupRow>('SELECT * FROM groups WHERE id = ?', id);

const formatGroupMinimal = (row: GroupRow, customClaims: ClaimDto[], userCount: number) => ({
  id: row.id,
  friendlyName: row.friendly_name,
  name: row.name,
  customClaims,
  userCount,
  ldapId: null,
  createdAt: iso(row.created_at),
});

export const groupMinimalDto = (db: DB, row: GroupRow) =>
  formatGroupMinimal(
    row,
    getClaims(db, 'group', row.id),
    db.get<{ n: number }>('SELECT COUNT(*) AS n FROM group_members WHERE group_id = ?', row.id)!.n,
  );
export type GroupMinimalDto = ReturnType<typeof groupMinimalDto>;

export function loadGroupDetails(db: DB, groupIds: Iterable<string>): (row: GroupRow) => GroupMinimalDto {
  const ids = [...new Set(groupIds)];
  const claimsByGroup = getClaimsMap(db, 'group', ids);
  const countsByGroup = new Map(
    queryIn<{ group_id: string; n: number }>(
      db,
      ids,
      (placeholders) => `SELECT group_id, COUNT(*) AS n FROM group_members WHERE group_id IN (${placeholders}) GROUP BY group_id`,
    ).map((row) => [row.group_id, row.n]),
  );
  return (row) =>
    formatGroupMinimal(
      row,
      (claimsByGroup.get(row.id) ?? []).map((claim) => ({ ...claim })),
      countsByGroup.get(row.id) ?? 0,
    );
}

export function getGroup(db: DB, id: string) {
  const row = getGroupRow(db, id);
  if (!row) throw notFound('Group');
  return {
    ...groupMinimalDto(db, row),
    notes: row.notes,
    users: db
      .all<UserRow>('SELECT u.* FROM users u JOIN group_members m ON m.user_id = u.id WHERE m.group_id = ? ORDER BY u.username', id)
      .map(userSummary),
    allowedClients: db
      .all<ClientRow>('SELECT c.* FROM clients c JOIN client_groups g ON g.client_id = c.id WHERE g.group_id = ? ORDER BY c.name', id)
      .map(clientMetaDto),
  };
}
export type GroupDto = ReturnType<typeof getGroup>;

export function listGroups(db: DB, query: ListQuery) {
  const params: SqlValue[] = [];
  let from = 'groups';
  if (query.search) {
    from += ` WHERE (name || ' ' || friendly_name) LIKE ? ESCAPE '\\'`;
    params.push(likePattern(query.search));
  }
  return paginateBatch<GroupRow, GroupMinimalDto>(
    db, from, params, query, { name: 'name', friendlyName: 'friendly_name', createdAt: 'created_at' }, 'friendly_name COLLATE NOCASE',
    (rows) => {
      const toDto = loadGroupDetails(db, rows.map((row) => row.id));
      return rows.map(toDto);
    },
  );
}

/** What apps learn about a group's members changes with it, so a group with admins in it takes the permission to act on admins. */
function protectAdminsIn(db: DB, principal: Principal, groupId: string): void {
  requireSudo(principal);
  if (db.get('SELECT 1 FROM group_members m JOIN users u ON u.id = m.user_id WHERE m.group_id = ? AND u.is_admin = 1 LIMIT 1', groupId)) requireAdminAccess(principal);
}

export function createGroup(app: App, principal: Principal, input: z.output<typeof createGroupSchema>): GroupDto {
  requireSudo(principal);
  const id = crypto.randomUUID();
  app.db.tx(() => {
    if (app.db.get('SELECT 1 FROM groups WHERE name = ?', input.name)) throw inUse('Group name');
    app.db.run(
      'INSERT INTO groups (id, name, friendly_name, notes, created_at) VALUES (?, ?, ?, ?, ?)',
      id, input.name, input.friendlyName, input.notes ?? '', Date.now(),
    );
    audit(app.db, 'GROUP_CREATED', principal.meta, null, { groupName: input.name }, principal);
  });
  return getGroup(app.db, id);
}

export function updateGroup(app: App, principal: Principal, id: string, input: z.output<typeof updateGroupSchema>): GroupDto {
  protectAdminsIn(app.db, principal, id);
  app.db.tx(() => {
    const row = getGroupRow(app.db, id);
    if (!row) throw notFound('Group');
    const name = input.name ?? row.name;
    if (app.db.get('SELECT 1 FROM groups WHERE name = ? AND id <> ?', name, id)) throw inUse('Group name');
    app.db.run(
      'UPDATE groups SET name = ?, friendly_name = ?, notes = ? WHERE id = ?',
      name, input.friendlyName ?? row.friendly_name, input.notes ?? row.notes, id,
    );
    audit(app.db, 'GROUP_UPDATED', principal.meta, null, { groupName: name }, principal);
  });
  return getGroup(app.db, id);
}

export function deleteGroup(app: App, principal: Principal, id: string): void {
  protectAdminsIn(app.db, principal, id);
  app.db.tx(() => {
    const row = getGroupRow(app.db, id);
    if (!row) throw notFound('Group');
    app.db.run(`DELETE FROM custom_claims WHERE owner_type = 'group' AND owner_id = ?`, id);
    app.db.run('DELETE FROM groups WHERE id = ?', id);
    audit(app.db, 'GROUP_DELETED', principal.meta, null, { groupName: row.name }, principal);
  });
}

export function setGroupUsers(app: App, principal: Principal, id: string, userIds: string[]): GroupDto {
  const { db } = app;
  requireSudo(principal);
  db.tx(() => {
    const group = getGroupRow(db, id);
    if (!group) throw notFound('Group');
    const before = new Set(db.all<{ user_id: string }>('SELECT user_id FROM group_members WHERE group_id = ?', id).map((m) => m.user_id));
    const after = new Set(userIds);
    for (const userId of new Set([...before, ...after])) {
      if (before.has(userId) === after.has(userId)) continue;
      const user = getUserRow(db, userId);
      if (!user) throw notFound('User');
      protectAdmin(principal, user);
      if (after.has(userId)) db.run('INSERT INTO group_members (group_id, user_id) VALUES (?, ?)', id, userId);
      else db.run('DELETE FROM group_members WHERE group_id = ? AND user_id = ?', id, userId);
      audit(db, after.has(userId) ? 'GROUP_MEMBER_ADDED' : 'GROUP_MEMBER_REMOVED', principal.meta, user, { groupName: group.name }, principal);
    }
  });
  return getGroup(db, id);
}

export function setGroupClients(app: App, principal: Principal, id: string, clientIds: string[]): GroupDto {
  const { db } = app;
  requireScope(principal, 'clients:write');
  requireSudo(principal);
  db.tx(() => {
    const group = getGroupRow(db, id);
    if (!group) throw notFound('Group');
    db.run('DELETE FROM client_groups WHERE group_id = ?', id);
    for (const clientId of new Set(clientIds)) {
      if (!db.get('SELECT 1 FROM clients WHERE id = ?', clientId)) throw notFound('App');
      db.run('INSERT INTO client_groups (client_id, group_id) VALUES (?, ?)', clientId, id);
    }
    audit(db, 'GROUP_UPDATED', principal.meta, null, { groupName: group.name, allowedClients: String(clientIds.length) }, principal);
  });
  return getGroup(db, id);
}

/** Claims the server sets itself. A custom claim must never be able to stand in for one of them. */
const RESERVED_CLAIMS = new Set([
  'iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti', 'auth_time', 'nonce', 'acr', 'amr', 'azp', 'at_hash', 'c_hash', 'sid', 'type',
  'rat', 'scope', 'client_id', 'name', 'given_name', 'family_name', 'display_name', 'preferred_username', 'email', 'email_verified',
  'picture', 'locale', 'groups', 'client_groups',
]);

export const claimsSchema = z.array(z.object({ key: z.string().trim().min(1).max(255), value: z.string().max(10_000) })).max(200);

/** Names in use, the most common first. */
export const claimNames = (db: DB) =>
  db.all<{ key: string }>('SELECT key FROM custom_claims GROUP BY key ORDER BY COUNT(*) DESC, key').map((row) => row.key);

export const isReservedClaim = (key: string) => RESERVED_CLAIMS.has(key.toLowerCase());

export function setClaims(app: App, principal: Principal, type: 'user' | 'group', id: string, claims: z.output<typeof claimsSchema>) {
  const { db } = app;
  const user = type === 'user' ? getUserRow(db, id) : undefined;
  if (type === 'user' ? !user : !getGroupRow(db, id)) throw notFound(type === 'user' ? 'User' : 'Group');
  if (user) protectAdmin(principal, user);
  else protectAdminsIn(db, principal, id);
  const seen = new Set<string>();
  for (const { key } of claims) {
    if (isReservedClaim(key)) throw invalid(`The claim "${key}" is reserved`);
    if (seen.has(key)) throw invalid(`The claim "${key}" is listed twice`);
    seen.add(key);
  }
  db.tx(() => {
    db.run('DELETE FROM custom_claims WHERE owner_type = ? AND owner_id = ?', type, id);
    for (const { key, value } of claims) {
      db.run('INSERT INTO custom_claims (owner_type, owner_id, key, value) VALUES (?, ?, ?, ?)', type, id, key, value);
    }
    const names = claims.map((claim) => claim.key).join(', ').slice(0, 500);
    audit(db, 'CLAIMS_UPDATED', principal.meta, user ?? null, { claims: names, ...(user ? {} : { groupName: getGroupRow(db, id)!.name }) }, principal);
  });
  return getClaims(db, type, id);
}
