import { z } from 'zod';
import { requireAdminAccess, type App, type Principal } from '../app.ts';
import { likePattern, paginate, type DB, type ListQuery, type SqlValue } from '../db.ts';
import { forbidden, inUse, invalid, iso, notFound } from '../util.ts';
import { audit } from './audit.ts';
import { configFlag } from './config.ts';
import { groupMinimalDto, type GroupRow } from './groups.ts';
import { cutOffUser } from './sessions.ts';

export interface UserRow {
  id: string;
  username: string;
  email: string | null;
  email_verified: number;
  first_name: string;
  last_name: string;
  display_name: string;
  is_admin: number;
  disabled: number;
  locale: string | null;
  picture_type: string | null;
  picture_version: number;
  created_at: number;
}

const name = (max: number) => z.string().trim().max(max).transform((v) => v.normalize('NFC'));
export const username = z
  .string().trim().min(1).max(50)
  .regex(/^[a-z0-9]([a-z0-9_.@-]*[a-z0-9])?$/i, 'may only contain letters, digits, dots, hyphens, underscores and @, and must start and end with a letter or digit');
const email = z.union([z.literal('').transform(() => null), z.email().max(254), z.null()]);

export const profileSchema = z.object({
  username: username.optional(),
  email: email.optional(),
  firstName: name(50).optional(),
  lastName: name(50).nullish().transform((v) => (v === null ? '' : v)),
  displayName: name(100).optional(),
  locale: z.string().max(20).regex(/^[a-z]{2,3}([-_][a-z0-9]{2,8})*$/i).nullish(),
});

export const userSchema = profileSchema.extend({
  emailVerified: z.boolean().optional(),
  isAdmin: z.boolean().optional(),
  disabled: z.boolean().optional(),
  userGroupIds: z.array(z.string()).max(1000).optional(),
});
export const createUserSchema = userSchema.extend({ id: z.uuid().optional(), username });

export const getUserRow = (db: DB, id: string) => db.get<UserRow>('SELECT * FROM users WHERE id = ?', id);
export const fullName = (user: UserRow) => `${user.first_name} ${user.last_name}`.trim();

export const userGroups = (db: DB, userId: string) =>
  db.all<GroupRow>('SELECT g.* FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.user_id = ? ORDER BY g.name', userId);

export const getClaims = (db: DB, type: 'user' | 'group', id: string) =>
  db.all<{ key: string; value: string }>('SELECT key, value FROM custom_claims WHERE owner_type = ? AND owner_id = ? ORDER BY key', type, id);

export function userSummary(row: UserRow) {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    emailVerified: !!row.email_verified,
    firstName: row.first_name,
    lastName: row.last_name,
    displayName: row.display_name,
    isAdmin: !!row.is_admin,
    locale: row.locale,
    ldapId: null,
    disabled: !!row.disabled,
  };
}

export function userDto(db: DB, row: UserRow) {
  return {
    ...userSummary(row),
    emailVerificationDeadline: null,
    emailUnconfirmed: false,
    createdAt: iso(row.created_at),
    pictureVersion: row.picture_version,
    customClaims: getClaims(db, 'user', row.id),
    userGroups: userGroups(db, row.id).map((group) => groupMinimalDto(db, group)),
  };
}
export type UserDto = ReturnType<typeof userDto>;

export function getUser(db: DB, id: string): UserDto {
  const row = getUserRow(db, id);
  if (!row) throw notFound('User');
  return userDto(db, row);
}

export function listUsers(db: DB, query: ListQuery) {
  const params: SqlValue[] = [];
  let from = 'users';
  if (query.search) {
    from += ` WHERE (username || ' ' || COALESCE(email, '') || ' ' || first_name || ' ' || last_name || ' ' || display_name) LIKE ? ESCAPE '\\'`;
    params.push(likePattern(query.search));
  }
  return paginate<UserRow, UserDto>(
    db, from, params, query,
    { username: 'username', email: 'email', firstName: 'first_name', lastName: 'last_name', displayName: 'display_name', isAdmin: 'is_admin', disabled: 'disabled', createdAt: 'created_at' },
    'username', (row) => userDto(db, row),
  );
}

function assertUnique(db: DB, id: string, row: { username: string; email: string | null }): void {
  if (db.get('SELECT 1 FROM users WHERE username = ? AND id <> ?', row.username, id)) throw inUse('Username');
  if (row.email && db.get('SELECT 1 FROM users WHERE email = ? AND id <> ?', row.email, id)) throw inUse('Email');
}

export function insertUser(db: DB, input: z.output<typeof createUserSchema>): UserRow {
  if (configFlag(db, 'requireUserEmail') && !input.email) throw invalid('An email address is required');
  const id = input.id ?? crypto.randomUUID();
  if (getUserRow(db, id)) throw inUse('User ID');
  const row = {
    username: input.username,
    email: input.email ?? null,
    first: input.firstName ?? '',
    last: input.lastName ?? '',
  };
  assertUnique(db, id, row);
  db.run(
    `INSERT INTO users (id, username, email, email_verified, first_name, last_name, display_name, is_admin, disabled, locale, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id, row.username, row.email, row.email && (input.emailVerified ?? configFlag(db, 'emailsVerified')) ? 1 : 0, row.first, row.last,
    input.displayName || `${row.first} ${row.last}`.trim() || row.username,
    input.isAdmin ? 1 : 0, input.disabled ? 1 : 0, input.locale ?? null, Date.now(),
  );
  setMemberships(db, id, input.userGroupIds ?? []);
  return getUserRow(db, id)!;
}

export function createUser(app: App, principal: Principal, input: z.output<typeof createUserSchema>): UserDto {
  if (input.isAdmin) requireAdminAccess(principal);
  const user = app.db.tx(() => {
    const row = insertUser(app.db, input);
    audit(app.db, 'ACCOUNT_CREATED', principal.meta, row, {}, principal);
    return row;
  });
  return userDto(app.db, user);
}

/** Anyone acting on an admin's account could take it over, so that needs the same permission as granting admin access. */
export function protectAdmin(principal: Principal, target: UserRow): void {
  if (target.is_admin && target.id !== principal.user.id) requireAdminAccess(principal);
}

function assertNotLastAdmin(db: DB, user: UserRow): void {
  if (!user.is_admin || user.disabled) return;
  if (!db.get('SELECT 1 FROM users WHERE is_admin = 1 AND disabled = 0 AND id <> ?', user.id)) {
    throw forbidden('This is the only active admin. Make someone else an admin first.');
  }
}

/** Only the given fields change. */
export function updateUser(app: App, principal: Principal, id: string, input: z.output<typeof userSchema>): UserDto {
  const { db } = app;
  const current = getUserRow(db, id);
  if (!current) throw notFound('User');
  protectAdmin(principal, current);
  const isAdmin = input.isAdmin ?? !!current.is_admin;
  const disabled = input.disabled ?? !!current.disabled;
  if (isAdmin !== !!current.is_admin) requireAdminAccess(principal);

  db.tx(() => {
    if (!isAdmin || disabled) assertNotLastAdmin(db, current);
    const newEmail = input.email === undefined ? current.email : input.email;
    if (!newEmail && current.email && configFlag(db, 'requireUserEmail')) throw invalid('An email address is required');
    const newUsername = input.username ?? current.username;
    assertUnique(db, id, { username: newUsername, email: newEmail });
    // A changed address is unverified until someone with the permission to say so confirms it.
    const verified = input.emailVerified ?? (newEmail === current.email && !!current.email_verified);
    db.run(
      `UPDATE users SET username = ?, email = ?, email_verified = ?, first_name = ?, last_name = ?, display_name = ?,
         is_admin = ?, disabled = ?, locale = ? WHERE id = ?`,
      newUsername, newEmail, newEmail && verified ? 1 : 0, input.firstName ?? current.first_name, input.lastName ?? current.last_name,
      input.displayName || current.display_name, isAdmin ? 1 : 0, disabled ? 1 : 0,
      input.locale === undefined ? current.locale : input.locale, id,
    );
    if (input.userGroupIds) setMemberships(db, id, input.userGroupIds);
    if (isAdmin !== !!current.is_admin) audit(db, isAdmin ? 'ADMIN_GRANTED' : 'ADMIN_REVOKED', principal.meta, current, {}, principal);
    if (disabled !== !!current.disabled) {
      audit(db, disabled ? 'ACCOUNT_DISABLED' : 'ACCOUNT_ENABLED', principal.meta, current, {}, principal);
      if (disabled) cutOffUser(db, id);
    }
  });
  return getUser(db, id);
}

export async function deleteUser(app: App, principal: Principal, id: string): Promise<void> {
  const { db } = app;
  const user = getUserRow(db, id);
  if (!user) throw notFound('User');
  if (id === principal.user.id) throw forbidden('You can’t delete your own account');
  protectAdmin(principal, user);
  db.tx(() => {
    assertNotLastAdmin(db, user);
    cutOffUser(db, id);
    db.run(`DELETE FROM custom_claims WHERE owner_type = 'user' AND owner_id = ?`, id);
    db.run('DELETE FROM users WHERE id = ?', id);
    audit(db, 'ACCOUNT_DELETED', principal.meta, user, {}, principal);
  });
  await app.env.IMAGES.delete(`profile/${id}`);
}

function setMemberships(db: DB, userId: string, groupIds: string[]): void {
  db.run('DELETE FROM group_members WHERE user_id = ?', userId);
  for (const groupId of new Set(groupIds)) {
    if (!db.get('SELECT 1 FROM groups WHERE id = ?', groupId)) throw notFound('Group');
    db.run('INSERT INTO group_members (group_id, user_id) VALUES (?, ?)', groupId, userId);
  }
}

export function setUserGroups(app: App, principal: Principal, id: string, groupIds: string[]): UserDto {
  const { db } = app;
  const user = getUserRow(db, id);
  if (!user) throw notFound('User');
  protectAdmin(principal, user);
  db.tx(() => {
    const before = new Set(userGroups(db, id).map((g) => g.id));
    setMemberships(db, id, groupIds);
    for (const group of userGroups(db, id)) {
      if (!before.delete(group.id)) audit(db, 'GROUP_MEMBER_ADDED', principal.meta, user, { groupName: group.name }, principal);
    }
    for (const groupId of before) {
      const group = db.get<GroupRow>('SELECT * FROM groups WHERE id = ?', groupId);
      audit(db, 'GROUP_MEMBER_REMOVED', principal.meta, user, { groupName: group?.name ?? groupId }, principal);
    }
  });
  return getUser(db, id);
}
