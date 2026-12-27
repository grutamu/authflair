import { evictDurableObject, reset, runInDurableObject } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { DB, MIGRATIONS } from '../src/server/db.ts';
import { auditFilterValues, listAuditLogs } from '../src/server/services/audit.ts';
import { addClient, setUp } from './helpers.ts';

const V2_INDEXES = [
  'audit_logs_event',
  'audit_logs_client_name',
  'used_challenges_expires',
  'sessions_expires',
  'login_codes_expires',
  'signup_tokens_expires',
  'device_logins_expires',
  'access_tokens_expires',
  'refresh_tokens_expires',
  'grants_expires',
  'auth_codes_expires',
  'device_codes_expires',
  'api_keys_user',
  'client_groups_group',
  'grants_client',
  'auth_codes_session',
  'auth_codes_user',
  'device_codes_client',
  'device_codes_session',
  'device_codes_user',
  'login_codes_user',
  'device_logins_user',
] as const;

/** Child tables first so foreign keys stay satisfied when resetting a DO to v1. */
const ALL_TABLES_DROP_ORDER = [
  'audit_logs',
  'signing_keys',
  'device_codes',
  'access_tokens',
  'refresh_tokens',
  'auth_codes',
  'grants',
  'consents',
  'client_secrets',
  'client_groups',
  'clients',
  'device_logins',
  'signup_tokens',
  'login_codes',
  'api_keys',
  'sessions',
  'used_challenges',
  'passkeys',
  'custom_claims',
  'group_members',
  'groups',
  'retired_names',
  'users',
  'config',
  'schema_version',
] as const;

const mainStub = () => env.AUTH.get(env.AUTH.idFromName('main'));
const inMain = <T>(fn: (db: DB, storage: DurableObjectStorage) => T) =>
  runInDurableObject(mainStub(), (_, state) => fn(new DB(state.storage), state.storage));

const indexNames = (db: DB) =>
  new Set(db.all<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'index'`).map((row) => row.name));

const explain = (db: DB, sql: string, ...params: (string | number | null)[]) =>
  db.all<{ detail: string }>(`EXPLAIN QUERY PLAN ${sql}`, ...params).map((row) => row.detail);

function resetToV1(storage: DurableObjectStorage): DB {
  const db = new DB(storage);
  db.tx(() => {
    for (const table of ALL_TABLES_DROP_ORDER) db.run(`DROP TABLE IF EXISTS ${table}`);
    storage.sql.exec(MIGRATIONS[0]!);
    db.run('CREATE TABLE schema_version (version INTEGER NOT NULL)');
    db.run('INSERT INTO schema_version (version) VALUES (1)');
  });
  return db;
}

describe('schema migrations', () => {
  it('upgrades cleanly from v1 to v2, preserves existing data, and is idempotent', async () => {
    await reset();
    await inMain((_, storage) => {
      const db = resetToV1(storage);
      expect(db.get<{ version: number }>('SELECT version FROM schema_version')?.version).toBe(1);
      const before = indexNames(db);
      for (const name of V2_INDEXES) expect(before.has(name), `unexpected v2 index ${name} in v1`).toBe(false);

      const now = Date.now();
      db.run(
        `INSERT INTO users (id, username, email, display_name, is_admin, created_at) VALUES (?, ?, ?, ?, 1, ?)`,
        'u-1', 'ada', 'ada@example.com', 'Ada', now,
      );
      db.run(
        `INSERT INTO audit_logs (id, created_at, event, user_id, username, actor_type, actor_id, actor_name, ip, user_agent, country, city, data)
         VALUES (?, ?, 'SIGN_IN', 'u-1', 'ada', 'user', 'u-1', 'ada', '203.0.113.7', '', '', '', '{}')`,
        'log-1', now,
      );
      db.run(
        `INSERT INTO audit_logs (id, created_at, event, user_id, username, actor_type, actor_id, actor_name, ip, user_agent, country, city, data)
         VALUES (?, ?, 'CLIENT_AUTHORIZATION', 'u-1', 'ada', 'user', 'u-1', 'ada', '203.0.113.7', '', '', '', ?)`,
        'log-2', now + 1, JSON.stringify({ clientID: 'c-2', clientName: 'Beta' }),
      );
      db.run(
        `INSERT INTO audit_logs (id, created_at, event, user_id, username, actor_type, actor_id, actor_name, ip, user_agent, country, city, data)
         VALUES (?, ?, 'NEW_CLIENT_AUTHORIZATION', 'u-1', 'ada', 'user', 'u-1', 'ada', '203.0.113.7', '', '', '', ?)`,
        'log-3', now + 2, JSON.stringify({ clientID: 'c-1', clientName: 'Alpha' }),
      );
      db.run(
        `INSERT INTO audit_logs (id, created_at, event, user_id, username, actor_type, actor_id, actor_name, ip, user_agent, country, city, data)
         VALUES (?, ?, 'CLIENT_AUTHORIZATION', 'u-1', 'ada', 'user', 'u-1', 'ada', '203.0.113.7', '', '', '', ?)`,
        'log-4', now + 3, JSON.stringify({ clientID: 'c-1', clientName: 'Alpha' }),
      );

      // Simulate a partially present index to ensure IF NOT EXISTS handles it cleanly.
      db.run('CREATE INDEX audit_logs_event ON audit_logs(event)');

      db.migrate();
      expect(db.get<{ version: number }>('SELECT version FROM schema_version')?.version).toBe(MIGRATIONS.length);
      expect(MIGRATIONS.length).toBe(2);

      const after = indexNames(db);
      for (const name of V2_INDEXES) expect(after.has(name), `missing v2 index ${name}`).toBe(true);

      // Re-running migrate() is a safe no-op.
      db.migrate();
      expect(db.get<{ version: number }>('SELECT version FROM schema_version')?.version).toBe(2);

      // Existing v1 data remains intact and queryable through the new indexes.
      expect(auditFilterValues(db)).toEqual({ clientNames: ['Alpha', 'Beta'], users: { 'u-1': 'ada' } });
      expect(listAuditLogs(db, {}, { clientName: 'Alpha' }).data.map((r) => r.id)).toEqual(['log-4', 'log-3']);
      expect(listAuditLogs(db, {}, { event: 'SIGN_IN' }).data.map((r) => r.id)).toEqual(['log-1']);
    });
  });

  it('automatically upgrades a v1 Durable Object on cold start', async () => {
    const admin = await setUp();
    await addClient(admin.browser, { name: 'Gamma' });
    await addClient(admin.browser, { name: 'Alpha' });

    // Downgrade to v1 schema state while keeping existing rows intact.
    await inMain((db) => {
      db.tx(() => {
        for (const name of V2_INDEXES) db.run(`DROP INDEX IF EXISTS ${name}`);
        db.run('DELETE FROM schema_version');
        db.run('INSERT INTO schema_version (version) VALUES (1)');
      });
      expect(db.get<{ version: number }>('SELECT version FROM schema_version')?.version).toBe(1);
    });

    await evictDurableObject(mainStub());

    // Next request boots AuthDO, runs migrate(), and serves filtered audit queries cleanly.
    expect(await admin.browser.get('/api/admin/audit-logs/filters/client-names')).toEqual(['Alpha', 'Gamma']);
    const logs = await admin.browser.get('/api/admin/audit-logs?filters[clientName]=Alpha');
    expect(logs.pagination.totalItems).toBe(1);
    expect(logs.data[0].data.clientName).toBe('Alpha');

    const version = await inMain((db) => {
      const present = indexNames(db);
      for (const name of V2_INDEXES) expect(present.has(name), `missing v2 index ${name}`).toBe(true);
      return db.get<{ version: number }>('SELECT version FROM schema_version')?.version;
    });
    expect(version).toBe(2);
  });
});

describe('query plans and index usage', () => {
  it('uses audit_logs_event and partial expression index audit_logs_client_name', async () => {
    const admin = await setUp();
    await addClient(admin.browser, { name: 'Beta' });
    await addClient(admin.browser, { name: 'Alpha' });

    await inMain((db, storage) => {
      // Seed non-client audit entries to verify the partial index skips them.
      const now = Date.now();
      db.tx(() => {
        for (let i = 0; i < 200; i++) {
          db.run(
            `INSERT INTO audit_logs (id, created_at, event, user_id, username, actor_type, actor_id, actor_name, ip, user_agent, country, city, data)
             VALUES (?, ?, 'SIGN_IN', NULL, 'ada', 'user', '', 'ada', '203.0.113.7', '', '', '', '{}')`,
            `bulk-${i}`, now + i,
          );
        }
      });

      const eventCountPlan = explain(db, `SELECT COUNT(*) AS n FROM audit_logs WHERE 1 = 1 AND event = ?`, 'CLIENT_CREATED');
      const eventListPlan = explain(db, `SELECT * FROM audit_logs WHERE 1 = 1 AND event = ? ORDER BY seq DESC LIMIT ? OFFSET ?`, 'CLIENT_CREATED', 20, 0);
      expect(eventCountPlan).toEqual(['SEARCH audit_logs USING COVERING INDEX audit_logs_event (event=?)']);
      expect(eventListPlan).toEqual(['SEARCH audit_logs USING INDEX audit_logs_event (event=?)']);

      const clientCountPlan = explain(db, `SELECT COUNT(*) AS n FROM audit_logs WHERE 1 = 1 AND json_extract(data, '$.clientName') = ?`, 'Alpha');
      const clientListPlan = explain(db, `SELECT * FROM audit_logs WHERE 1 = 1 AND json_extract(data, '$.clientName') = ? ORDER BY seq DESC LIMIT ? OFFSET ?`, 'Alpha', 20, 0);
      expect(clientCountPlan).toEqual(['SEARCH audit_logs USING COVERING INDEX audit_logs_client_name (<expr>=?)']);
      expect(clientListPlan).toEqual(['SEARCH audit_logs USING INDEX audit_logs_client_name (<expr>=?)']);

      const filterValuesSql = `SELECT DISTINCT json_extract(data, '$.clientName') AS name FROM audit_logs WHERE json_extract(data, '$.clientName') IS NOT NULL ORDER BY name`;
      const filterValuesPlan = explain(db, filterValuesSql);
      expect(filterValuesPlan).toEqual(['SCAN audit_logs USING INDEX audit_logs_client_name']);

      const cursor = storage.sql.exec(filterValuesSql);
      expect(cursor.toArray().map((row) => row.name)).toEqual(['Alpha', 'Beta']);
      // Partial index only visits the 2 client-tagged rows, skipping all 200+ non-client entries.
      expect(cursor.rowsRead).toBeLessThan(20);
      expect(auditFilterValues(db).clientNames).toEqual(['Alpha', 'Beta']);
    });
  });

  it('uses expires_at indexes for hourly alarm() cleanup queries', async () => {
    await setUp();
    await inMain((db) => {
      const now = Date.now();
      const alarmTables = [
        'used_challenges',
        'sessions',
        'login_codes',
        'signup_tokens',
        'device_logins',
        'access_tokens',
        'refresh_tokens',
        'grants',
        'device_codes',
      ] as const;

      for (const table of alarmTables) {
        const plan = explain(db, `DELETE FROM ${table} WHERE expires_at < ?`, now);
        expect(plan[0], `plan for ${table}`).toMatch(new RegExp(`^SEARCH ${table} USING (COVERING )?INDEX ${table}_expires \\(expires_at<\\?\\)$`));
      }

      const authCodesPlan = explain(
        db,
        'DELETE FROM auth_codes WHERE expires_at < ? AND (grant_id IS NULL OR grant_id NOT IN (SELECT id FROM grants))',
        now,
      );
      expect(authCodesPlan[0]).toBe('SEARCH auth_codes USING INDEX auth_codes_expires (expires_at<?)');

      const liveDeviceLoginsPlan = explain(db, 'SELECT COUNT(*) AS n FROM device_logins WHERE expires_at > ?', now);
      expect(liveDeviceLoginsPlan).toEqual(['SEARCH device_logins USING COVERING INDEX device_logins_expires (expires_at>?)']);
    });
  });

  it('uses lookup and foreign-key indexes across services and cascades', async () => {
    await setUp();
    await inMain((db) => {
      const now = Date.now();
      const cases: [string, string, (string | number | null)[], string][] = [
        ['api_keys(user_id)', 'SELECT * FROM api_keys WHERE user_id = ? ORDER BY created_at DESC', ['u1'], 'api_keys_user'],
        ['client_groups(group_id) select', 'SELECT c.* FROM clients c JOIN client_groups g ON g.client_id = c.id WHERE g.group_id = ? ORDER BY c.name', ['g1'], 'client_groups_group'],
        ['client_groups(group_id) delete', 'DELETE FROM client_groups WHERE group_id = ?', ['g1'], 'client_groups_group'],
        ['grants(client_id)', 'DELETE FROM grants WHERE client_id = ?', ['c1'], 'grants_client'],
        ['grants(session_id)', `DELETE FROM grants WHERE session_id = ? AND ' ' || scope || ' ' NOT LIKE '% offline_access %'`, ['s1'], 'grants_session'],
        ['auth_codes(session_id)', 'DELETE FROM auth_codes WHERE session_id = ?', ['s1'], 'auth_codes_session'],
        ['auth_codes(user_id)', 'DELETE FROM auth_codes WHERE user_id = ?', ['u1'], 'auth_codes_user'],
        ['auth_codes(user_id, client_id)', 'DELETE FROM auth_codes WHERE user_id = ? AND client_id = ?', ['u1', 'c1'], 'auth_codes_user'],
        ['device_codes(client_id)', 'SELECT COUNT(*) AS n FROM device_codes WHERE client_id = ? AND expires_at > ?', ['c1', now], 'device_codes_client'],
        ['device_codes(session_id)', 'DELETE FROM device_codes WHERE session_id = ?', ['s1'], 'device_codes_session'],
        ['device_codes(user_id)', 'DELETE FROM device_codes WHERE user_id = ?', ['u1'], 'device_codes_user'],
        ['device_codes(user_id, client_id)', 'DELETE FROM device_codes WHERE user_id = ? AND client_id = ?', ['u1', 'c1'], 'device_codes_user'],
        ['login_codes(user_id)', 'DELETE FROM login_codes WHERE user_id = ?', ['u1'], 'login_codes_user'],
        ['device_logins(user_id)', 'DELETE FROM device_logins WHERE user_id = ?', ['u1'], 'device_logins_user'],
      ];

      for (const [label, sql, params, expectedIndex] of cases) {
        const plan = explain(db, sql, ...params);
        expect(plan.join('\n'), `plan for ${label}`).toContain(`INDEX ${expectedIndex} `);
      }

      // Deleting a user or group cascades across every child table using indexes (no full table scans).
      for (const cascadeSql of ['DELETE FROM users WHERE id = ?', 'DELETE FROM groups WHERE id = ?']) {
        const plan = explain(db, cascadeSql, 'id-1');
        expect(plan.some((step) => step.startsWith('SCAN ')), `unexpected SCAN in ${cascadeSql}: ${plan.join('; ')}`).toBe(false);
      }
    });
  });
});
