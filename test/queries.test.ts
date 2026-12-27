import { reset, runInDurableObject } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { beforeEach, describe, expect, it } from 'vitest';
import { DB, queryIn, SQL_CHUNK_SIZE, type SqlValue } from '../src/server/db.ts';
import { isSetUp, listSignupTokens } from '../src/server/services/access.ts';
import { getClient, insertSecret, listClients } from '../src/server/services/clients.ts';
import { CONFIG_KEYS, getConfig, listConfig, updateConfig } from '../src/server/services/config.ts';
import { getGroupRow, groupMinimalDto, listGroups } from '../src/server/services/groups.ts';
import { getUser, insertUser, listUsers } from '../src/server/services/users.ts';
import { addClient, addUser, setUp } from './helpers.ts';

interface QueryLog {
  query: string;
  paramCount: number;
  rowsRead: number;
  cursor: SqlStorageCursor<Record<string, SqlStorageValue>>;
}

/** Wraps real DO SQLite storage to record every executed query, bind count, and cursor rowsRead. */
function spyDb(storage: DurableObjectStorage) {
  const logs: QueryLog[] = [];
  const wrappedSql = new Proxy(storage.sql, {
    get(target, prop, receiver) {
      if (prop === 'exec') {
        return (query: string, ...params: SqlValue[]) => {
          const cursor = target.exec(query, ...params);
          const entry: QueryLog = { query, paramCount: params.length, rowsRead: 0, cursor };
          logs.push(entry);
          return new Proxy(cursor, {
            get(cTarget, cProp) {
              const value = Reflect.get(cTarget, cProp, cTarget);
              if (cProp === 'next') {
                return () => {
                  const result = cTarget.next();
                  entry.rowsRead = cTarget.rowsRead;
                  return result;
                };
              }
              if (cProp === 'toArray') {
                return () => {
                  const result = cTarget.toArray();
                  entry.rowsRead = cTarget.rowsRead;
                  return result;
                };
              }
              if (cProp === 'close') {
                return () => {
                  entry.rowsRead = cTarget.rowsRead;
                  return cTarget.close();
                };
              }
              return typeof value === 'function' ? value.bind(cTarget) : value;
            },
          });
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  const wrappedStorage = new Proxy(storage, {
    get(target, prop, receiver) {
      if (prop === 'sql') return wrappedSql;
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  return {
    db: new DB(wrappedStorage),
    logs,
    reset() {
      logs.length = 0;
    },
  };
}

const inDO = <T>(fn: (storage: DurableObjectStorage) => T) =>
  runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (_, state) => fn(state.storage));

function seedUser(
  db: DB,
  input: { username: string; email?: string | null; firstName?: string; lastName?: string; isAdmin?: boolean; disabled?: boolean; userGroupIds?: string[] },
) {
  return insertUser(db, { lastName: '', ...input });
}

function seedGroup(db: DB, id: string, name: string, friendlyName: string, createdAt = 1_700_000_000_000) {
  db.run('INSERT INTO groups (id, name, friendly_name, notes, created_at) VALUES (?, ?, ?, ?, ?)', id, name, friendlyName, '', createdAt);
}

function seedClaim(db: DB, type: 'user' | 'group', ownerId: string, key: string, value: string) {
  db.run('INSERT INTO custom_claims (owner_type, owner_id, key, value) VALUES (?, ?, ?, ?)', type, ownerId, key, value);
}

function seedClient(db: DB, id: string, name: string, options: { isPublic?: boolean; isGroupRestricted?: boolean; createdAt?: number } = {}) {
  db.run(
    'INSERT INTO clients (id, name, is_public, is_group_restricted, created_at) VALUES (?, ?, ?, ?, ?)',
    id, name, options.isPublic ? 1 : 0, options.isGroupRestricted ? 1 : 0, options.createdAt ?? 1_700_000_000_000,
  );
}

function seedSignupToken(db: DB, id: string, groupIds: string[], createdAt: number) {
  db.run(
    'INSERT INTO signup_tokens (id, token_hash, prefix, usage_limit, usage_count, group_ids, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    id, `hash-${id}`, id.slice(0, 4), 5, 1, JSON.stringify(groupIds), createdAt + 86_400_000, createdAt,
  );
}

describe('DB.get, isSetUp, and queryIn', () => {
  beforeEach(async () => {
    await reset();
  });

  it('DB.get reads only the first row and closes the cursor without calling toArray', () => {
    let nextCalls = 0;
    let toArrayCalls = 0;
    let closeCalls = 0;
    const rows = [{ id: 1 }, { id: 2 }, { id: 3 }];
    const fakeStorage = {
      sql: {
        exec() {
          return {
            next() {
              const row = rows[nextCalls++];
              return row ? { done: false as const, value: row } : { done: true as const, value: undefined };
            },
            toArray() {
              toArrayCalls++;
              return rows;
            },
            close() {
              closeCalls++;
            },
          };
        },
      },
    } as unknown as DurableObjectStorage;

    const db = new DB(fakeStorage);
    expect(db.get<{ id: number }>('SELECT id FROM items')).toEqual({ id: 1 });
    expect(nextCalls).toBe(1);
    expect(toArrayCalls).toBe(0);
    expect(closeCalls).toBe(1);

    rows.length = 0;
    nextCalls = 0;
    closeCalls = 0;
    expect(db.get<{ id: number }>('SELECT id FROM items')).toBeUndefined();
    expect(nextCalls).toBe(1);
    expect(toArrayCalls).toBe(0);
    expect(closeCalls).toBe(1);
  });

  it('DB.get and isSetUp only read one row on real Durable Object SQLite and persist RETURNING writes', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);
      expect(isSetUp(db)).toBe(false);
      expect(logs).toHaveLength(1);
      expect(logs[0]!.query).toBe('SELECT 1 FROM users LIMIT 1');

      for (let i = 0; i < 40; i++) {
        seedUser(db, { username: `user${String(i).padStart(2, '0')}`, email: `u${i}@example.com` });
      }

      clearLogs();
      expect(isSetUp(db)).toBe(true);
      const isSetUpLog = { query: logs[0]!.query, rowsRead: logs[0]!.rowsRead };

      clearLogs();
      const firstUser = db.get<{ username: string }>('SELECT username FROM users ORDER BY username');
      const getWithoutLimitRowsRead = logs[0]!.rowsRead;

      clearLogs();
      const allUsers = db.all<{ username: string }>('SELECT username FROM users ORDER BY username');
      const allRowsRead = logs[0]!.rowsRead;

      clearLogs();
      const deleted = db.get<{ id: string }>(
        'DELETE FROM users WHERE username = ? RETURNING id',
        'user00',
      );
      const stillThere = db.get<{ id: string }>('SELECT id FROM users WHERE username = ?', 'user00');

      return { isSetUpLog, firstUser, getWithoutLimitRowsRead, allCount: allUsers.length, allRowsRead, deleted: !!deleted, stillThere };
    });

    expect(result.isSetUpLog).toEqual({ query: 'SELECT 1 FROM users LIMIT 1', rowsRead: 1 });
    expect(result.firstUser).toEqual({ username: 'user00' });
    // Even without LIMIT 1 on a 40-row table, DB.get stops after the first row (1 + lookahead) instead of scanning all 40.
    expect(result.allCount).toBe(40);
    expect(result.allRowsRead).toBe(40);
    expect(result.getWithoutLimitRowsRead).toBeLessThanOrEqual(2);
    expect(result.deleted).toBe(true);
    expect(result.stillThere).toBeUndefined();
  });

  it('queryIn skips empty arrays, deduplicates values, and chunks past SQL_CHUNK_SIZE', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);
      const total = 125;
      const ids: string[] = [];
      for (let i = 0; i < total; i++) {
        const id = `group-${String(i).padStart(3, '0')}`;
        ids.push(id);
        seedGroup(db, id, `g-${String(i).padStart(3, '0')}`, `Group ${i}`);
        seedClaim(db, 'group', id, 'idx', String(i));
      }

      clearLogs();
      expect(queryIn(db, [], (p) => `SELECT * FROM groups WHERE id IN (${p})`)).toEqual([]);
      expect(logs).toHaveLength(0);

      clearLogs();
      const duplicated = [...ids, ids[0]!, ids[1]!, ids[total - 1]!];
      const fetchedGroups = queryIn<{ id: string }>(db, duplicated, (p) => `SELECT id FROM groups WHERE id IN (${p})`);
      const groupChunks = logs.map((l) => l.paramCount);

      clearLogs();
      const fetchedClaims = queryIn<{ owner_id: string; key: string; value: string }>(
        db,
        duplicated,
        (p) => `SELECT owner_id, key, value FROM custom_claims WHERE owner_type = ? AND owner_id IN (${p}) ORDER BY key`,
        ['group'],
      );
      const claimChunks = logs.map((l) => l.paramCount);

      return {
        groupCount: fetchedGroups.length,
        claimCount: fetchedClaims.length,
        groupChunks,
        claimChunks,
      };
    });

    expect(result.groupCount).toBe(125);
    expect(result.claimCount).toBe(125);
    expect(result.groupChunks).toEqual([SQL_CHUNK_SIZE, 125 - SQL_CHUNK_SIZE]);
    // With 1 prefix param ('group'), each chunk carries at most SQL_CHUNK_SIZE total params.
    expect(result.claimChunks).toEqual([SQL_CHUNK_SIZE, 125 - (SQL_CHUNK_SIZE - 1) + 1]);
    expect(Math.max(...result.groupChunks, ...result.claimChunks)).toBeLessThanOrEqual(SQL_CHUNK_SIZE);
  });
});

describe('batched config loading', () => {
  beforeEach(async () => {
    await reset();
  });

  it('listConfig matches getConfig with defaults, overrides, and unknown DB keys in one query', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      // Defaults only (empty config table)
      clearLogs();
      const defaultPublic = listConfig(db, false);
      const defaultPublicQueries = logs.length;

      clearLogs();
      const defaultAll = listConfig(db, true);
      const defaultAllQueries = logs.length;

      const expectedDefaultAll = CONFIG_KEYS.map((key) => ({ key, value: getConfig(db, key) }));

      // Partial overrides + an unknown legacy key in the DB
      updateConfig(db, { appName: 'Custom Auth', allowUserSignups: 'open', sessionDuration: '120', auditLogRetentionDays: '30' });
      db.run('INSERT INTO config (key, value) VALUES (?, ?)', 'unknownLegacyKey', 'ignored');

      clearLogs();
      const updatedPublic = listConfig(db, false);
      const updatedPublicQueries = logs.length;

      clearLogs();
      const updatedAll = listConfig(db, true);
      const updatedAllQueries = logs.length;

      const expectedUpdatedAll = CONFIG_KEYS.map((key) => ({ key, value: getConfig(db, key) }));

      return {
        defaultPublic,
        defaultPublicQueries,
        defaultAll,
        defaultAllQueries,
        expectedDefaultAll,
        updatedPublic,
        updatedPublicQueries,
        updatedAll,
        updatedAllQueries,
        expectedUpdatedAll,
      };
    });

    expect(result.defaultPublicQueries).toBe(1);
    expect(result.defaultAllQueries).toBe(1);
    expect(result.updatedPublicQueries).toBe(1);
    expect(result.updatedAllQueries).toBe(1);

    expect(result.defaultAll.map(({ key, value }) => ({ key, value }))).toEqual(result.expectedDefaultAll);
    expect(result.updatedAll.map(({ key, value }) => ({ key, value }))).toEqual(result.expectedUpdatedAll);
    expect(result.defaultPublic.every((entry) => !('isPublic' in entry))).toBe(true);
    expect(result.defaultAll.every((entry) => typeof entry.isPublic === 'boolean')).toBe(true);
    expect(result.updatedPublic).toEqual(
      result.updatedAll.filter((entry) => entry.isPublic).map(({ key, type, value }) => ({ key, type, value })),
    );
    expect(result.updatedAll.find((entry) => (entry.key as string) === 'unknownLegacyKey')).toBeUndefined();
  });
});

describe('batched admin list endpoints', () => {
  beforeEach(async () => {
    await reset();
  });

  it('handles empty tables in a single query each', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      clearLogs();
      const users = listUsers(db, {});
      const userQueries = logs.length;

      clearLogs();
      const groups = listGroups(db, {});
      const groupQueries = logs.length;

      clearLogs();
      const clients = listClients(db, {});
      const clientQueries = logs.length;

      clearLogs();
      const tokens = listSignupTokens(db);
      const tokenQueries = logs.length;

      return { users, userQueries, groups, groupQueries, clients, clientQueries, tokens, tokenQueries };
    });

    expect(result.users).toEqual({ data: [], pagination: { totalPages: 1, totalItems: 0, currentPage: 1, itemsPerPage: 20 } });
    expect(result.groups).toEqual({ data: [], pagination: { totalPages: 1, totalItems: 0, currentPage: 1, itemsPerPage: 20 } });
    expect(result.clients).toEqual({ data: [], pagination: { totalPages: 1, totalItems: 0, currentPage: 1, itemsPerPage: 20 } });
    expect(result.tokens).toEqual([]);
    expect(result.userQueries).toBe(1);
    expect(result.groupQueries).toBe(1);
    expect(result.clientQueries).toBe(1);
    expect(result.tokenQueries).toBe(1);
  });

  it('listGroups matches groupMinimalDto with fixed query count across claims and member counts', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      const groupIds: string[] = [];
      for (let i = 0; i < 15; i++) {
        const id = `grp-${String(i).padStart(2, '0')}`;
        groupIds.push(id);
        seedGroup(db, id, `team-${String(14 - i).padStart(2, '0')}`, `Team ${String(i).padStart(2, '0')}`, 1_700_000_000_000 + i * 1000);
        if (i % 2 === 0) {
          seedClaim(db, 'group', id, 'zeta', `z-${i}`);
          seedClaim(db, 'group', id, 'alpha', `a-${i}`);
        }
      }

      // Add varied member counts (0, 1, 2, 3) across groups
      for (let u = 0; u < 6; u++) {
        const memberGroups = groupIds.filter((_, idx) => idx % 4 !== 0 && u <= idx % 4);
        seedUser(db, { username: `member${u}`, email: `m${u}@example.com`, userGroupIds: memberGroups });
      }

      clearLogs();
      const page = listGroups(db, { limit: 20 });
      const queryCount = logs.length;

      const singleDtos = page.data.map((item) => groupMinimalDto(db, getGroupRow(db, item.id)!));

      clearLogs();
      const sorted = listGroups(db, { sortColumn: 'name', sortDirection: 'desc', page: 2, limit: 5 });
      const sortedQueryCount = logs.length;
      const sortedSingleDtos = sorted.data.map((item) => groupMinimalDto(db, getGroupRow(db, item.id)!));

      return {
        page,
        singleDtos,
        queryCount,
        sorted,
        sortedSingleDtos,
        sortedQueryCount,
        jsonMatches: JSON.stringify(page.data) === JSON.stringify(singleDtos),
        sortedJsonMatches: JSON.stringify(sorted.data) === JSON.stringify(sortedSingleDtos),
      };
    });

    expect(result.page.data).toHaveLength(15);
    expect(result.page.data).toEqual(result.singleDtos);
    expect(result.jsonMatches).toBe(true);
    expect(result.sorted.data).toHaveLength(5);
    expect(result.sorted.data).toEqual(result.sortedSingleDtos);
    expect(result.sortedJsonMatches).toBe(true);
    expect(result.queryCount).toBe(4);
    expect(result.sortedQueryCount).toBe(4);
  });

  it('listUsers matches getUser identically across multi-group users, custom claims, pagination, and shared group counts', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      const gAlpha = 'grp-alpha';
      const gBeta = 'grp-beta';
      const gGamma = 'grp-gamma';
      seedGroup(db, gGamma, 'gamma', 'Gamma', 1_700_000_003_000);
      seedGroup(db, gAlpha, 'alpha', 'Alpha', 1_700_000_001_000);
      seedGroup(db, gBeta, 'beta', 'Beta', 1_700_000_002_000);
      seedClaim(db, 'group', gAlpha, 'tier', 'gold');
      seedClaim(db, 'group', gAlpha, 'dept', 'eng');
      seedClaim(db, 'group', gGamma, 'region', 'us');

      // 12 users: some with multiple groups, some with none, some with custom claims
      const userIds: string[] = [];
      for (let i = 0; i < 12; i++) {
        const userGroupIds =
          i === 0 ? [] : i % 3 === 0 ? [gGamma, gAlpha] : i % 3 === 1 ? [gBeta, gAlpha, gGamma] : [gAlpha];
        const row = insertUser(db, {
          username: `user${String(i).padStart(2, '0')}`,
          email: `user${i}@example.com`,
          firstName: `First${i}`,
          lastName: `Last${i}`,
          isAdmin: i === 0,
          disabled: i === 11,
          userGroupIds,
        });
        userIds.push(row.id);
        if (i % 2 === 0) {
          seedClaim(db, 'user', row.id, 'z_role', `r-${i}`);
          seedClaim(db, 'user', row.id, 'a_badge', `b-${i}`);
        }
      }

      clearLogs();
      const fullPage = listUsers(db, { limit: 20 });
      const fullQueryCount = logs.length;
      const fullSingles = fullPage.data.map((u) => getUser(db, u.id));

      // Paginated slice: shared group userCount must still reflect ALL members across the DB, not just this page.
      clearLogs();
      const slicedPage = listUsers(db, { page: 1, limit: 3 });
      const slicedQueryCount = logs.length;
      const slicedSingles = slicedPage.data.map((u) => getUser(db, u.id));

      // Search filtering for a user with no groups skips group detail queries
      clearLogs();
      const ungroupedSearch = listUsers(db, { search: 'user00' });
      const ungroupedQueryCount = logs.length;

      return {
        fullPage,
        fullSingles,
        fullQueryCount,
        fullJsonMatches: JSON.stringify(fullPage.data) === JSON.stringify(fullSingles),
        slicedPage,
        slicedSingles,
        slicedQueryCount,
        slicedJsonMatches: JSON.stringify(slicedPage.data) === JSON.stringify(slicedSingles),
        ungroupedSearch,
        ungroupedQueryCount,
      };
    });

    expect(result.fullPage.data).toHaveLength(12);
    expect(result.fullPage.data).toEqual(result.fullSingles);
    expect(result.fullJsonMatches).toBe(true);
    expect(result.fullQueryCount).toBe(6);

    expect(result.slicedPage.data).toHaveLength(3);
    expect(result.slicedPage.data).toEqual(result.slicedSingles);
    expect(result.slicedJsonMatches).toBe(true);
    expect(result.slicedQueryCount).toBe(6);
    // user01 is in alpha, which has 11 total members across all 12 users (everyone except user00).
    expect(result.slicedPage.data[1]!.userGroups.find((g) => g.name === 'alpha')?.userCount).toBe(11);
    expect(result.slicedPage.data[1]!.userGroups.map((g) => g.name)).toEqual(['alpha', 'beta', 'gamma']);

    expect(result.ungroupedSearch.data).toHaveLength(1);
    expect(result.ungroupedSearch.data[0]!.userGroups).toEqual([]);
    // Count + users + user claims + user groups (0 groups found -> skips group claims & counts)
    expect(result.ungroupedQueryCount).toBe(4);
  });

  it('listClients matches getClient identically across secrets, allowed groups, claims, and empty sets', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      const gOps = 'grp-ops';
      const gDev = 'grp-dev';
      seedGroup(db, gOps, 'ops', 'Operations');
      seedGroup(db, gDev, 'dev', 'Developers');
      seedClaim(db, 'group', gOps, 'env', 'prod');
      seedClaim(db, 'group', gDev, 'role', 'builder');
      seedClaim(db, 'group', gDev, 'access', 'repo');
      seedUser(db, { username: 'alice', email: 'alice@example.com', userGroupIds: [gOps, gDev] });
      seedUser(db, { username: 'bob', email: 'bob@example.com', userGroupIds: [gDev] });

      const now = Date.now();
      for (let i = 0; i < 10; i++) {
        const id = `client-${String(i).padStart(2, '0')}`;
        const isPublic = i === 0;
        seedClient(db, id, `App ${String(i).padStart(2, '0')}`, { isPublic, isGroupRestricted: i % 2 === 1, createdAt: 1_700_000_000_000 + i * 1000 });
        if (!isPublic) {
          insertSecret(db, {
            id: `sec-old-${i}`, client_id: id, algorithm: 'sha256', hash: `h1-${i}`, prefix: 'old1',
            created_at: now - 10_000, expires_at: now - 1000,
          });
          insertSecret(db, {
            id: `sec-new-${i}`, client_id: id, algorithm: 'sha256', hash: `h2-${i}`, prefix: 'new2',
            created_at: now - 1000, expires_at: now + 3_600_000,
          });
          insertSecret(db, {
            id: `sec-perm-${i}`, client_id: id, algorithm: 'sha256', hash: `h3-${i}`, prefix: 'prm3',
            created_at: now - 5000, expires_at: null,
          });
        }
        if (i % 3 === 1) {
          db.run('INSERT INTO client_groups (client_id, group_id) VALUES (?, ?)', id, gOps);
          db.run('INSERT INTO client_groups (client_id, group_id) VALUES (?, ?)', id, gDev);
        } else if (i % 3 === 2) {
          db.run('INSERT INTO client_groups (client_id, group_id) VALUES (?, ?)', id, gOps);
        }
      }

      clearLogs();
      const page = listClients(db, { limit: 20 });
      const queryCount = logs.length;
      const singles = page.data.map((c) => getClient(db, c.id));

      clearLogs();
      const publicOnly = listClients(db, { search: 'App 00' });
      const publicOnlyQueryCount = logs.length;

      return {
        page,
        singles,
        queryCount,
        jsonMatches: JSON.stringify(page.data) === JSON.stringify(singles),
        publicOnly,
        publicOnlyQueryCount,
      };
    });

    expect(result.page.data).toHaveLength(10);
    expect(result.page.data).toEqual(result.singles);
    expect(result.jsonMatches).toBe(true);
    expect(result.queryCount).toBe(6);

    // Verify secret ordering (created_at DESC) and active/expired states
    const app01 = result.page.data.find((c) => c.id === 'client-01')!;
    expect(app01.credentials.secrets.map((s) => [s.prefix, s.isActive])).toEqual([
      ['new2', true],
      ['prm3', true],
      ['old1', false],
    ]);
    expect(app01.allowedUserGroups.map((g) => [g.name, g.userCount])).toEqual([
      ['dev', 2],
      ['ops', 1],
    ]);

    // Public client with no allowed groups skips group detail queries
    expect(result.publicOnly.data).toHaveLength(1);
    expect(result.publicOnly.data[0]!.credentials.secrets).toEqual([]);
    expect(result.publicOnly.data[0]!.allowedUserGroups).toEqual([]);
    expect(result.publicOnlyQueryCount).toBe(4);
  });

  it('listSignupTokens batches groups, claims, counts, preserves group order, and handles deleted groups', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      const gZ = 'grp-z';
      const gA = 'grp-a';
      const gDeleted = 'grp-deleted';
      seedGroup(db, gZ, 'zeta', 'Zeta');
      seedGroup(db, gA, 'alpha', 'Alpha');
      seedClaim(db, 'group', gZ, 'k2', 'v2');
      seedClaim(db, 'group', gZ, 'k1', 'v1');
      seedClaim(db, 'group', gA, 'tier', 'free');
      seedUser(db, { username: 'u1', email: 'u1@example.com', userGroupIds: [gZ, gA] });
      seedUser(db, { username: 'u2', email: 'u2@example.com', userGroupIds: [gZ] });

      // Token with no groups only -> 1 query when alone
      seedSignupToken(db, 'tok-empty', [], 1_700_000_001_000);
      clearLogs();
      const emptyOnly = listSignupTokens(db);
      const emptyOnlyQueries = logs.length;

      // Add tokens with multiple groups (non-alphabetical order), shared groups, deleted groups, and only-deleted groups
      seedSignupToken(db, 'tok-multi', [gZ, gA], 1_700_000_002_000);
      seedSignupToken(db, 'tok-mixed-deleted', [gDeleted, gA, gZ], 1_700_000_003_000);
      seedSignupToken(db, 'tok-only-deleted', [gDeleted], 1_700_000_004_000);

      clearLogs();
      const allTokens = listSignupTokens(db);
      const allTokensQueries = logs.length;

      const expectedZ = groupMinimalDto(db, getGroupRow(db, gZ)!);
      const expectedA = groupMinimalDto(db, getGroupRow(db, gA)!);

      return { emptyOnly, emptyOnlyQueries, allTokens, allTokensQueries, expectedZ, expectedA };
    });

    expect(result.emptyOnly).toHaveLength(1);
    expect(result.emptyOnly[0]!.userGroups).toEqual([]);
    expect(result.emptyOnlyQueries).toBe(1);

    expect(result.allTokensQueries).toBe(4);
    expect(result.allTokens.map((t) => t.id)).toEqual(['tok-only-deleted', 'tok-mixed-deleted', 'tok-multi', 'tok-empty']);
    expect(result.allTokens[0]!.userGroups).toEqual([]);
    expect(result.allTokens[1]!.userGroups).toEqual([result.expectedA, result.expectedZ]);
    expect(result.allTokens[2]!.userGroups).toEqual([result.expectedZ, result.expectedA]);
    expect(result.allTokens[3]!.userGroups).toEqual([]);
  });

  it('chunks large IN queries cleanly when listing 100 users and >100 groups across endpoints', async () => {
    const result = await inDO((storage) => {
      const { db, logs, reset: clearLogs } = spyDb(storage);

      const groupIds: string[] = [];
      for (let i = 0; i < 110; i++) {
        const id = `big-grp-${String(i).padStart(3, '0')}`;
        groupIds.push(id);
        seedGroup(db, id, `big-${String(i).padStart(3, '0')}`, `Big ${String(i).padStart(3, '0')}`);
        seedClaim(db, 'group', id, 'n', String(i));
      }

      for (let i = 0; i < 100; i++) {
        const user = seedUser(db, {
          username: `biguser${String(i).padStart(3, '0')}`,
          email: `big${i}@example.com`,
          userGroupIds: [groupIds[i]!, groupIds[(i + 10) % 110]!],
        });
        seedClaim(db, 'user', user.id, 'u', String(i));
      }

      seedSignupToken(db, 'tok-huge', groupIds, 1_700_000_000_000);

      clearLogs();
      const usersPage = listUsers(db, { limit: 100 });
      const maxUserParamCount = Math.max(...logs.map((l) => l.paramCount));

      clearLogs();
      const groupsPage = listGroups(db, { limit: 100 });
      const maxGroupParamCount = Math.max(...logs.map((l) => l.paramCount));

      clearLogs();
      const tokens = listSignupTokens(db);
      const maxTokenParamCount = Math.max(...logs.map((l) => l.paramCount));

      const sampleMatches = [0, 50, 99].every(
        (idx) => JSON.stringify(usersPage.data[idx]) === JSON.stringify(getUser(db, usersPage.data[idx]!.id)),
      );

      return {
        userCount: usersPage.data.length,
        groupCount: groupsPage.data.length,
        tokenGroupCount: tokens[0]!.userGroups.length,
        maxUserParamCount,
        maxGroupParamCount,
        maxTokenParamCount,
        sampleMatches,
      };
    });

    expect(result.userCount).toBe(100);
    expect(result.groupCount).toBe(100);
    expect(result.tokenGroupCount).toBe(110);
    expect(result.maxUserParamCount).toBeLessThanOrEqual(SQL_CHUNK_SIZE);
    expect(result.maxGroupParamCount).toBeLessThanOrEqual(SQL_CHUNK_SIZE);
    expect(result.maxTokenParamCount).toBeLessThanOrEqual(SQL_CHUNK_SIZE);
    expect(result.sampleMatches).toBe(true);
  });

  it('HTTP admin list endpoints match single-item endpoints end-to-end', async () => {
    const admin = await setUp();
    const g1 = await admin.browser.post('/api/admin/user-groups', { name: 'eng', friendlyName: 'Engineering' });
    const g2 = await admin.browser.post('/api/admin/user-groups', { name: 'design', friendlyName: 'Design' });
    await admin.browser.json(`/api/admin/custom-claims/user-group/${g1.id}`, { method: 'PUT', json: [{ key: 'dept', value: 'eng' }] });

    const bob = await addUser(admin.browser, 'bob', { userGroupIds: [g1.id, g2.id] });
    await admin.browser.json(`/api/admin/custom-claims/user/${bob.user.id}`, { method: 'PUT', json: [{ key: 'level', value: 'senior' }] });

    const client = await addClient(admin.browser, { name: 'Dashboard', isGroupRestricted: true });
    await admin.browser.post(`/api/admin/clients/${client.id}/secrets`, {});
    await admin.browser.json(`/api/admin/clients/${client.id}/allowed-user-groups`, { method: 'PUT', json: { userGroupIds: [g1.id, g2.id] } });

    const createdToken = await admin.browser.post('/api/admin/signup-tokens', { ttl: '1h', usageLimit: 2, userGroupIds: [g1.id, g2.id] });
    await admin.browser.json('/api/admin/application-configuration', { method: 'PATCH', json: { appName: 'Authflair Test' } });

    const listedUsers = await admin.browser.get('/api/admin/users');
    for (const item of listedUsers.data) {
      expect(item).toEqual(await admin.browser.get(`/api/admin/users/${item.id}`));
    }

    const listedClients = await admin.browser.get('/api/admin/clients');
    for (const item of listedClients.data) {
      expect(item).toEqual(await admin.browser.get(`/api/admin/clients/${item.id}`));
    }

    const listedGroups = await admin.browser.get('/api/admin/user-groups');
    for (const item of listedGroups.data) {
      const detail = await admin.browser.get(`/api/admin/user-groups/${item.id}`);
      const { notes: _notes, users: _users, allowedClients: _clients, ...minimal } = detail;
      expect(item).toEqual(minimal);
    }

    const listedTokens = await admin.browser.get('/api/admin/signup-tokens');
    const { token: _token, url: _url, ...expectedToken } = createdToken;
    expect(listedTokens.data).toEqual([expectedToken]);

    const adminConfig = await admin.browser.get('/api/admin/application-configuration');
    expect(adminConfig.find((c: { key: string }) => c.key === 'appName')?.value).toBe('Authflair Test');
    const publicConfig = await admin.browser.get('/api/application-configuration');
    expect(publicConfig.find((c: { key: string }) => c.key === 'appName')?.value).toBe('Authflair Test');
  });
});
