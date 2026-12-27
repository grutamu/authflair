import type { App } from '../app.ts';
import type { DB } from '../db.ts';
import type { ClientRow } from '../services/clients.ts';
import { isReservedClaim } from '../services/groups.ts';
import { fullName, userGroups, type UserRow } from '../services/users.ts';

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

function parseValue(value: string): Json {
  try {
    const parsed = JSON.parse(value) as Json;
    // A number that would lose digits, such as a long account ID, stays the text the admin entered.
    return typeof parsed === 'number' && !Number.isSafeInteger(parsed) && Number.isInteger(parsed) ? value : parsed;
  } catch {
    return value;
  }
}

/** Merges the user's claims with those of their groups. Several values for one claim become a list without duplicates. */
export function customClaims(db: DB, userId: string): Record<string, Json> {
  const rows = db.all<{ key: string; value: string; own: number }>(
    `SELECT key, value, 1 AS own, '' AS source FROM custom_claims WHERE owner_type = 'user' AND owner_id = ?1
     UNION ALL
     SELECT c.key, c.value, 0 AS own, g.name AS source FROM custom_claims c
     JOIN group_members m ON m.group_id = c.owner_id JOIN groups g ON g.id = c.owner_id
     WHERE c.owner_type = 'group' AND m.user_id = ?1
     ORDER BY source`,
    userId,
  );
  const own = new Set(rows.filter((row) => row.own).map((row) => row.key));
  const values = new Map<string, Json[]>();
  for (const row of rows) {
    // What an admin set on the user takes precedence over what their groups say.
    if ((!row.own && own.has(row.key)) || isReservedClaim(row.key)) continue;
    values.set(row.key, [...(values.get(row.key) ?? []), parseValue(row.value)]);
  }
  const merged: Record<string, Json> = {};
  for (const [key, all] of values) {
    if (all.length === 1) {
      merged[key] = all[0]!;
      continue;
    }
    const unique = new Map(all.flat().map((item) => [JSON.stringify(item), item as Json]));
    merged[key] = unique.size === 1 && !all.some(Array.isArray) ? [...unique.values()][0]! : [...unique.values()];
  }
  return merged;
}

/** The claims Pocket ID's built-in policy releases for each scope, in both the ID token and userinfo. */
export function userClaims(app: App, user: UserRow, client: ClientRow, scopes: string[]): Record<string, Json> {
  const { db } = app;
  const has = (scope: string) => scopes.includes(scope);
  const claims: Record<string, Json> = {};
  if (has('profile')) {
    Object.assign(claims, customClaims(db, user.id), {
      given_name: user.first_name,
      family_name: user.last_name,
      name: fullName(user) || user.display_name,
      display_name: user.display_name,
      preferred_username: user.username,
      picture: `${app.issuer}/api/users/${user.id}/profile-picture.png`,
      ...(user.locale ? { locale: user.locale } : {}),
    });
  }
  // Apps may give access by email alone, so an address that a user only typed in while signing up is not passed on.
  if (has('email') && user.email && !user.email_unconfirmed) Object.assign(claims, { email: user.email, email_verified: !!user.email_verified });
  if (has('groups') || has('client_groups')) {
    const groups = userGroups(db, user.id);
    if (has('groups')) claims.groups = groups.map((group) => group.name);
    if (has('client_groups')) {
      const allowed = new Set(db.all<{ group_id: string }>('SELECT group_id FROM client_groups WHERE client_id = ?', client.id).map((g) => g.group_id));
      claims.client_groups = client.is_group_restricted ? groups.filter((group) => allowed.has(group.id)).map((group) => group.name) : [];
    }
  }
  return claims;
}
