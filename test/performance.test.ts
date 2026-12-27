import { reset, runInDurableObject } from 'cloudflare:test';
import { env, exports } from 'cloudflare:workers';
import bcrypt from 'bcryptjs';
import { describe, expect, it, vi } from 'vitest';
import type { App } from '../src/server/app.ts';
import { SigningKeys } from '../src/server/keys.ts';
import { listTools } from '../src/server/mcp.ts';
import { DAY, hash } from '../src/server/util.ts';
import type { Scope } from '../src/shared/scopes.ts';
import { addClient, ORIGIN, setUp } from './helpers.ts';

const stub = () => env.AUTH.get(env.AUTH.idFromName('main'));

describe('SigningKeys JWKS and verifier cache', () => {
  it('caches JWKS and verifier across calls, resists mutation, and invalidates on rotate and prune', async () => {
    await reset();
    await runInDurableObject(stub(), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const keys = app.keys;
      const allSpy = vi.spyOn(app.db, 'all');
      const importKeySpy = vi.spyOn(crypto.subtle, 'importKey');
      try {
        const jwksQueries = () =>
          allSpy.mock.calls.filter(([query]) => query.includes('SELECT public_jwk FROM signing_keys')).length;

      const exp = Math.floor(Date.now() / 1000) + 3600;
      const token1 = await keys.sign({ sub: 'user-1', iss: ORIGIN, exp }, 'at+jwt');

      // First jwks() populates the cache with one SQLite read.
      allSpy.mockClear();
      const firstJwks = await keys.jwks();
      expect(firstJwks.keys).toHaveLength(1);
      expect(jwksQueries()).toBe(1);

      // Subsequent jwks() calls hit cache with zero SQLite reads.
      const secondJwks = await keys.jwks();
      expect(secondJwks.keys).toEqual(firstJwks.keys);
      expect(jwksQueries()).toBe(1);

      // Mutating a returned JWKS object or array cannot corrupt cached state.
      const originalKid = firstJwks.keys[0]!.kid;
      const originalN = firstJwks.keys[0]!.n;
      firstJwks.keys[0]!.kid = 'tampered-kid';
      firstJwks.keys[0]!.n = 'tampered-n';
      firstJwks.keys.push({ kty: 'RSA', kid: 'injected-key' });

      const afterMutation = await keys.jwks();
      expect(afterMutation.keys).toHaveLength(1);
      expect(afterMutation.keys[0]!.kid).toBe(originalKid);
      expect(afterMutation.keys[0]!.n).toBe(originalN);
      expect(afterMutation.keys[0]).not.toBe(firstJwks.keys[0]);
      expect(jwksQueries()).toBe(1);

      // First verify() reuses the cached LocalJWKSet (0 SQL queries) and imports the RSA public key once.
      importKeySpy.mockClear();
      const payload1 = await keys.verify(token1, ORIGIN, 'at+jwt');
      expect(payload1.sub).toBe('user-1');
      expect(jwksQueries()).toBe(1);
      expect(importKeySpy.mock.calls.length).toBeGreaterThanOrEqual(1);

      // Repeated verify() calls reuse jose's cached CryptoKey (0 SQL queries, 0 importKey calls).
      importKeySpy.mockClear();
      expect((await keys.verify(token1, ORIGIN, 'at+jwt')).sub).toBe('user-1');
      expect((await keys.verify(token1, ORIGIN, 'at+jwt')).sub).toBe('user-1');
      expect(jwksQueries()).toBe(1);
      expect(importKeySpy).not.toHaveBeenCalled();

      // Untrusted invalid tokens do not flush the cache.
      await expect(keys.verify(`${token1.slice(0, -4)}AAAA`, ORIGIN, 'at+jwt')).rejects.toThrow();
      expect((await keys.verify(token1, ORIGIN, 'at+jwt')).sub).toBe('user-1');
      expect(jwksQueries()).toBe(1);
      expect(importKeySpy).not.toHaveBeenCalled();

      // Failed rotate (beforeWrite throws) leaves cache intact.
      await expect(
        keys.rotate(() => {
          throw new Error('aborted');
        }),
      ).rejects.toThrow('aborted');
      expect((await keys.jwks()).keys).toHaveLength(1);
      expect(jwksQueries()).toBe(1);

      // Successful rotate invalidates cache so both active and retired keys are loaded.
      await keys.rotate(() => {});
      const token2 = await keys.sign({ sub: 'user-2', iss: ORIGIN, exp }, 'at+jwt');
      const rotatedJwks = await keys.jwks();
      expect(rotatedJwks.keys).toHaveLength(2);
      expect(jwksQueries()).toBe(2);

      // Both old and new tokens verify via the newly cached LocalJWKSet without extra DB queries.
      expect((await keys.verify(token1, ORIGIN, 'at+jwt')).sub).toBe('user-1');
      expect((await keys.verify(token2, ORIGIN, 'at+jwt')).sub).toBe('user-2');
      expect(jwksQueries()).toBe(2);

      // Pruning an expired retired key invalidates cache and removes it from jwks() and verify().
      app.db.run('UPDATE signing_keys SET retired_at = ? WHERE active = 0', Date.now() - 31 * DAY);
      keys.prune();
      const prunedJwks = await keys.jwks();
      expect(prunedJwks.keys).toHaveLength(1);
      expect(prunedJwks.keys[0]!.kid).not.toBe(originalKid);
      expect(jwksQueries()).toBe(3);
      expect((await keys.verify(token2, ORIGIN, 'at+jwt')).sub).toBe('user-2');
      await expect(keys.verify(token1, ORIGIN, 'at+jwt')).rejects.toThrow();
      expect(jwksQueries()).toBe(3);
      } finally {
        allSpy.mockRestore();
        importKeySpy.mockRestore();
      }
    });
  });

  it('recovers cleanly if initial key loading fails', async () => {
    await reset();
    await runInDurableObject(stub(), async (instance) => {
      const { app } = instance as unknown as { app: App };
      // Seed an active key first, then attempt to load it with a wrong encryption key.
      await app.keys.jwks();
      const broken = new SigningKeys(app.db, 'wrong-secret-0123456789abcdef0123456789');
      await expect(broken.jwks()).rejects.toThrow('ENCRYPTION_KEY');

      // A subsequent attempt after the underlying problem is resolved is not poisoned.
      const originalRow = app.db.get<{ kid: string; public_jwk: string; private_jwk: string }>(
        'SELECT kid, public_jwk, private_jwk FROM signing_keys WHERE active = 1',
      )!;
      app.db.run('DELETE FROM signing_keys');
      const recovered = await broken.jwks();
      expect(recovered.keys).toHaveLength(1);
      expect(recovered.keys[0]!.kid).not.toBe(originalRow.kid);
    });
  });
});

describe('Lazy bcryptjs client secret verification', () => {
  it('verifies an imported bcrypt secret lazily and upgrades it to SHA-256', async () => {
    const admin = await setUp();
    const client = await addClient(admin.browser);
    const bcryptHash = bcrypt.hashSync(client.secret, 4);

    await runInDurableObject(stub(), (_, state) => {
      state.storage.sql.exec(`UPDATE client_secrets SET algorithm = 'bcrypt', hash = ? WHERE client_id = ?`, bcryptHash, client.id);
    });

    const introspect = (secret: string, ip = '198.51.100.42') =>
      exports.default.fetch(
        new Request(`${ORIGIN}/api/oidc/introspect`, {
          method: 'POST',
          headers: { 'cf-connecting-ip': ip },
          body: new URLSearchParams({ client_id: client.id, client_secret: secret, token: 'not-a-real-token' }),
        }),
      );

    // Wrong secret fails and leaves the bcrypt row untouched.
    expect((await introspect('wrong-secret')).status).toBe(401);
    const before = await runInDurableObject(stub(), (_, state) =>
      state.storage.sql.exec(`SELECT algorithm, hash FROM client_secrets WHERE client_id = ?`, client.id).toArray(),
    );
    expect(before[0]).toEqual({ algorithm: 'bcrypt', hash: bcryptHash });

    // Correct secret verifies via lazy-loaded bcryptjs and upgrades the row to SHA-256.
    const ok = await introspect(client.secret);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ active: false });

    const after = await runInDurableObject(stub(), (_, state) =>
      state.storage.sql.exec(`SELECT algorithm, hash FROM client_secrets WHERE client_id = ?`, client.id).toArray(),
    );
    expect(after[0]).toEqual({ algorithm: 'sha256', hash: await hash(client.secret) });

    // Subsequent requests authenticate via the upgraded SHA-256 hash and still reject wrong secrets.
    expect((await introspect(client.secret)).status).toBe(200);
    expect((await introspect('wrong-secret')).status).toBe(401);
  });
});

describe('MCP tool schema caching', () => {
  it('memoizes tool descriptors and input schemas across calls', () => {
    const scopes = new Set<Scope>(['users:read', 'users:write', 'clients:read']);
    const first = listTools(scopes);
    const second = listTools(scopes);

    expect(first.length).toBeGreaterThan(0);
    expect(second).toHaveLength(first.length);
    for (let i = 0; i < first.length; i++) {
      expect(second[i]).toBe(first[i]);
      expect(second[i]!.inputSchema).toBe(first[i]!.inputSchema);
    }

    // Overlapping scopes reuse the exact same descriptor instances.
    const subset = listTools(new Set<Scope>(['users:read']));
    const searchUsers = first.find((tool) => tool.name === 'search_users');
    const searchUsersSubset = subset.find((tool) => tool.name === 'search_users');
    expect(searchUsers).toBeDefined();
    expect(searchUsersSubset).toBe(searchUsers);
    expect(searchUsers!.annotations).toEqual({ readOnlyHint: true, destructiveHint: false, openWorldHint: false });
    expect(searchUsers!.inputSchema).toMatchObject({
      type: 'object',
      properties: {
        search: { type: 'string' },
        page: { type: 'integer' },
        limit: { type: 'integer' },
      },
    });

    const deleteUser = first.find((tool) => tool.name === 'delete_user');
    expect(deleteUser).toBeDefined();
    expect(deleteUser!.annotations).toEqual({ readOnlyHint: false, destructiveHint: true, openWorldHint: false });
    expect(deleteUser!.inputSchema).toMatchObject({
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
    });
  });

  it('serves expected cached tool schemas from /mcp tools/list', async () => {
    const admin = await setUp();
    const { token: key } = await admin.browser.post('/api/api-keys', {
      name: 'mcp-schema-test',
      scopes: ['users:read', 'config:read'],
      expiresAt: new Date(Date.now() + 1e8).toISOString(),
    });

    const listViaHttp = async () => {
      const response = await exports.default.fetch(
        new Request(`${ORIGIN}/mcp`, {
          method: 'POST',
          headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
        }),
      );
      expect(response.status).toBe(200);
      return ((await response.json()) as { result: { tools: Array<{ name: string; inputSchema: Record<string, unknown>; annotations: Record<string, boolean> }> } }).result.tools;
    };

    const first = await listViaHttp();
    const second = await listViaHttp();
    expect(second).toEqual(first);

    const names = first.map((tool) => tool.name);
    expect(names).toContain('search_users');
    expect(names).toContain('get_user');
    expect(names).toContain('get_application_configuration');
    expect(names).not.toContain('delete_user');
    expect(names).not.toContain('update_application_configuration');

    const getUser = first.find((tool) => tool.name === 'get_user')!;
    expect(getUser.inputSchema).toMatchObject({
      type: 'object',
      properties: { id: { type: 'string' } },
      required: ['id'],
    });
    expect(getUser.annotations).toEqual({ readOnlyHint: true, destructiveHint: false, openWorldHint: false });
  });
});
