import { z } from 'zod';
import { requireAdminAccess, requireScope, requireSudo, type App, type Principal } from '../app.ts';
import { likePattern, paginateBatch, queryIn, type DB, type ListQuery, type SqlValue } from '../db.ts';
import { forbidden, inUse, invalid, iso, notFound } from '../util.ts';
import { audit } from './audit.ts';
import { configFlag } from './config.ts';
import { loadGroupDetails, type GroupMinimalDto, type GroupRow } from './groups.ts';
import { cutOffUser } from './sessions.ts';

export interface UserRow {
  id: string;
  username: string;
  email: string | null;
  email_verified: number;
  email_unconfirmed: number;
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

export type ClaimDto = { key: string; value: string };

export const getClaims = (db: DB, type: 'user' | 'group', id: string) =>
  db.all<ClaimDto>('SELECT key, value FROM custom_claims WHERE owner_type = ? AND owner_id = ? ORDER BY key', type, id);

export function getClaimsMap(db: DB, type: 'user' | 'group', ownerIds: Iterable<string>): Map<string, ClaimDto[]> {
  const rows = queryIn<{ owner_id: string; key: string; value: string }>(
    db,
    ownerIds,
    (placeholders) => `SELECT owner_id, key, value FROM custom_claims WHERE owner_type = ? AND owner_id IN (${placeholders}) ORDER BY key`,
    [type],
  );
  const byOwner = new Map<string, ClaimDto[]>();
  for (const row of rows) {
    let list = byOwner.get(row.owner_id);
    if (!list) {
      list = [];
      byOwner.set(row.owner_id, list);
    }
    list.push({ key: row.key, value: row.value });
  }
  return byOwner;
}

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

function formatUser(row: UserRow, customClaims: ClaimDto[], groups: GroupMinimalDto[]) {
  return {
    ...userSummary(row),
    emailVerificationDeadline: null,
    emailUnconfirmed: !!row.email_unconfirmed,
    createdAt: iso(row.created_at),
    pictureVersion: row.picture_version,
    customClaims,
    userGroups: groups,
  };
}

export function userDto(db: DB, row: UserRow) {
  const groups = userGroups(db, row.id);
  const toGroup = loadGroupDetails(db, groups.map((group) => group.id));
  return formatUser(row, getClaims(db, 'user', row.id), groups.map(toGroup));
}
export type UserDto = ReturnType<typeof userDto>;

function userDtos(db: DB, rows: UserRow[]): UserDto[] {
  if (rows.length === 0) return [];
  const userIds = rows.map((row) => row.id);
  const claimsByUser = getClaimsMap(db, 'user', userIds);
  const membershipRows = queryIn<GroupRow & { member_user_id: string }>(
    db,
    userIds,
    (placeholders) =>
      `SELECT m.user_id AS member_user_id, g.* FROM groups g JOIN group_members m ON m.group_id = g.id WHERE m.user_id IN (${placeholders}) ORDER BY g.name`,
  );
  const groupsByUser = new Map<string, GroupRow[]>();
  const allGroupIds = new Set<string>();
  for (const { member_user_id, ...group } of membershipRows) {
    allGroupIds.add(group.id);
    let list = groupsByUser.get(member_user_id);
    if (!list) {
      list = [];
      groupsByUser.set(member_user_id, list);
    }
    list.push(group);
  }
  const toGroup = loadGroupDetails(db, allGroupIds);
  return rows.map((row) =>
    formatUser(
      row,
      claimsByUser.get(row.id) ?? [],
      (groupsByUser.get(row.id) ?? []).map(toGroup),
    ),
  );
}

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
  return paginateBatch<UserRow, UserDto>(
    db, from, params, query,
    { username: 'username', email: 'email', firstName: 'first_name', lastName: 'last_name', displayName: 'display_name', isAdmin: 'is_admin', disabled: 'disabled', createdAt: 'created_at' },
    'username', (rows) => userDtos(db, rows),
  );
}

/** Apps match accounts by either one, so nobody may use what identifies someone else as a username or as an email. */
function assertUnique(db: DB, id: string, row: { username: string; email: string | null }): void {
  const taken = (name: string) => db.get('SELECT 1 FROM users WHERE (username = ?1 OR email = ?1) AND id <> ?2 LIMIT 1', name, id);
  if (taken(row.username)) throw inUse('Username');
  if (row.email && taken(row.email)) throw inUse('Email');
}

/** Names that apps commonly give special meaning to. */
const PRIVILEGED_NAMES = new Set(['root', 'admin', 'administrator', 'system', 'superuser']);

/** What people choose for themselves must not be a name an app could link to someone else. Admins can still assign these. */
export function assertFreeToChoose(db: DB, input: { username: string; email?: string | null }): void {
  const retired = (name: string) => db.get('SELECT 1 FROM retired_names WHERE name = ?', name);
  if (input.username.includes('@')) throw invalid('A username can’t look like an email address');
  if (PRIVILEGED_NAMES.has(input.username.toLowerCase()) || retired(input.username)) throw inUse('Username');
  if (input.email && retired(input.email)) throw inUse('Email');
}

function retireNames(db: DB, user: UserRow, now?: { username: string; email: string | null }): void {
  const kept = [now?.username, now?.email].map((name) => name?.toLowerCase());
  for (const name of [user.username, user.email]) {
    if (name && !kept.includes(name.toLowerCase())) {
      db.run('INSERT INTO retired_names (name, user_id) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET user_id = excluded.user_id', name, user.id);
    }
  }
}

export function insertUser(db: DB, input: z.output<typeof createUserSchema>, emailUnconfirmed = false): UserRow {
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
    `INSERT INTO users (id, username, email, email_verified, email_unconfirmed, first_name, last_name, display_name, is_admin, disabled, locale, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id, row.username, row.email, row.email && (input.emailVerified ?? configFlag(db, 'emailsVerified')) ? 1 : 0, row.email && emailUnconfirmed ? 1 : 0, row.first, row.last,
    input.displayName || `${row.first} ${row.last}`.trim() || row.username,
    input.isAdmin ? 1 : 0, input.disabled ? 1 : 0, input.locale ?? null, Date.now(),
  );
  setMemberships(db, id, input.userGroupIds ?? []);
  return getUserRow(db, id)!;
}

export function createUser(app: App, principal: Principal, input: z.output<typeof createUserSchema>): UserDto {
  requireSudo(principal);
  if (input.isAdmin) requireAdminAccess(principal);
  if (input.userGroupIds?.length) requireScope(principal, 'groups:write');
  const user = app.db.tx(() => {
    const row = insertUser(app.db, input);
    audit(app.db, 'ACCOUNT_CREATED', principal.meta, row, {}, principal);
    return row;
  });
  return userDto(app.db, user);
}

/**
 * Every change an admin makes to an account needs a recent passkey proof. Anyone acting on an admin's account could take it over,
 * so that also needs the permission to grant admin access. This includes an API key that belongs to that same admin.
 */
export function protectAdmin(principal: Principal, target: UserRow): void {
  requireSudo(principal);
  if (target.is_admin) requireAdminAccess(principal);
}

function assertNotLastAdmin(db: DB, user: UserRow): void {
  if (!user.is_admin || user.disabled) return;
  if (!db.get('SELECT 1 FROM users WHERE is_admin = 1 AND disabled = 0 AND id <> ? LIMIT 1', user.id)) {
    throw forbidden('This is the only active admin. Make someone else an admin first.');
  }
}

type UserChanges = z.output<typeof userSchema>;

/** Only the given fields change. */
export function updateUser(app: App, principal: Principal, id: string, input: UserChanges): UserDto {
  const current = getUserRow(app.db, id);
  if (!current) throw notFound('User');
  protectAdmin(principal, current);
  if (input.isAdmin !== undefined && input.isAdmin !== !!current.is_admin) requireAdminAccess(principal);
  if (input.userGroupIds) requireScope(principal, 'groups:write');
  return saveUser(app, principal, current, input);
}

/** What users may change about themselves. Apps identify people by username and email, so those are up to admins. */
export function updateOwnProfile(app: App, principal: Principal, input: z.output<typeof profileSchema>): UserDto {
  const current = getUserRow(app.db, principal.user.id);
  if (!current) throw notFound('User');
  if (!configFlag(app.db, 'allowOwnAccountEdit') && !current.is_admin) throw forbidden('Ask an admin to change your account');
  const renamed = (input.username ?? current.username) !== current.username;
  const readdressed = input.email !== undefined && input.email !== current.email;
  if (renamed || readdressed) {
    if (!current.is_admin) throw forbidden(`Ask an admin to change your ${renamed ? 'username' : 'email address'}`);
    requireAdminAccess(principal);
  }
  return saveUser(app, principal, current, input);
}

function saveUser(app: App, principal: Principal, current: UserRow, input: UserChanges): UserDto {
  const { db } = app;
  const { id } = current;
  const isAdmin = input.isAdmin ?? !!current.is_admin;
  const disabled = input.disabled ?? !!current.disabled;
  db.tx(() => {
    if (!isAdmin || disabled) assertNotLastAdmin(db, current);
    const newEmail = input.email === undefined ? current.email : input.email;
    if (!newEmail && current.email && configFlag(db, 'requireUserEmail')) throw invalid('An email address is required');
    const newUsername = input.username ?? current.username;
    assertUnique(db, id, { username: newUsername, email: newEmail });
    // A changed address is unverified until someone with the permission to say so confirms it.
    const sameEmail = newEmail === current.email;
    const verified = !!newEmail && (input.emailVerified ?? (sameEmail && !!current.email_verified));
    const next = {
      username: newUsername,
      email: newEmail,
      email_verified: verified ? 1 : 0,
      // Only admins get to change or verify an address, so either one confirms it.
      email_unconfirmed: sameEmail && !verified ? current.email_unconfirmed : 0,
      first_name: input.firstName ?? current.first_name,
      last_name: input.lastName ?? current.last_name,
      display_name: input.displayName || current.display_name,
      is_admin: isAdmin ? 1 : 0,
      disabled: disabled ? 1 : 0,
      locale: input.locale === undefined ? current.locale : input.locale,
    };
    const changed = (Object.keys(next) as (keyof typeof next)[]).filter((key) => next[key] !== current[key]);
    if (changed.length) {
      db.run(`UPDATE users SET ${changed.map((key) => `${key} = ?`).join(', ')} WHERE id = ?`, ...changed.map((key) => next[key]), id);
      retireNames(db, current, next);
      const profile = changed.filter((key) => key !== 'is_admin' && key !== 'disabled');
      if (profile.length) audit(db, 'ACCOUNT_UPDATED', principal.meta, current, { fields: profile.join(', ') }, principal);
    }
    if (isAdmin !== !!current.is_admin) audit(db, isAdmin ? 'ADMIN_GRANTED' : 'ADMIN_REVOKED', principal.meta, current, {}, principal);
    if (disabled !== !!current.disabled) {
      audit(db, disabled ? 'ACCOUNT_DISABLED' : 'ACCOUNT_ENABLED', principal.meta, current, {}, principal);
      if (disabled) cutOffUser(db, id);
    }
    if (input.userGroupIds) changeGroups(db, principal, current, input.userGroupIds);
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
    retireNames(db, user);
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

/** Has to run in a transaction. */
function changeGroups(db: DB, principal: Principal, user: UserRow, groupIds: string[]): void {
  const before = new Map(userGroups(db, user.id).map((group) => [group.id, group.name]));
  setMemberships(db, user.id, groupIds);
  for (const group of userGroups(db, user.id)) {
    if (!before.delete(group.id)) audit(db, 'GROUP_MEMBER_ADDED', principal.meta, user, { groupName: group.name }, principal);
  }
  for (const groupName of before.values()) audit(db, 'GROUP_MEMBER_REMOVED', principal.meta, user, { groupName }, principal);
}

export function setUserGroups(app: App, principal: Principal, id: string, groupIds: string[]): UserDto {
  const user = getUserRow(app.db, id);
  if (!user) throw notFound('User');
  requireScope(principal, 'groups:write');
  protectAdmin(principal, user);
  app.db.tx(() => changeGroups(app.db, principal, user, groupIds));
  return getUser(app.db, id);
}
