import { reset, runInDurableObject } from 'cloudflare:test';
import { env, exports } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { convertExport } from '../scripts/lib/pocket-id-export.mjs';
import type { App } from '../src/server/app.ts';
import { IMAGE_UPLOAD_CONCURRENCY, importData } from '../src/server/importer.ts';
import { base64, utf8 } from '../src/server/util.ts';
import {
  API_KEY, CALENDAR, JONAS, MIRA, NOTES, PHOTOS, PHOTOS_SECRET, pocketIdExport, PRIYA, RADIO, RECIPES, WEATHER, WIKI,
} from './fixtures/pocket-id-export.ts';
import { Browser, exchange, locationOf, ORIGIN, SETUP_TOKEN, signIn } from './helpers.ts';

const post = (data: unknown, token = SETUP_TOKEN) => new Browser().fetch('/api/setup/import', { json: data, headers: { authorization: `Bearer ${token}` } });
const sql = <T = Record<string, unknown>>(query: string) =>
  runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), (_, state) => state.storage.sql.exec(query).toArray() as T[]);

const makeBytes = (header: number[], label: string) => {
  const tag = utf8(label);
  const out = new Uint8Array(header.length + tag.length);
  out.set(header);
  out.set(tag, header.length);
  return out;
};
const pngBytes = (label: string) => makeBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], label);
const jpegBytes = (label: string) => makeBytes([0xff, 0xd8, 0xff, 0xe0], label);
const webpBytes = (label: string) => makeBytes([0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50], label);
const svgBytes = (label: string) => utf8(`<svg xmlns="http://www.w3.org/2000/svg"><title>${label}</title></svg>`);

const META = { ip: '203.0.113.7', userAgent: 'test', country: '', city: '' };

function wrapAppImages(app: App, put: (key: string, value: Uint8Array) => Promise<unknown>): App {
  return Object.assign(Object.create(Object.getPrototypeOf(app)), app, {
    env: { ...app.env, IMAGES: { put } as unknown as R2Bucket },
  }) as App;
}

describe('Pocket ID import', () => {
  it('keeps passkeys, app secrets, API keys and consent working', async () => {
    await reset();
    const { database, passkey } = await pocketIdExport();
    const { data, warnings } = await convertExport(database);
    expect(warnings).toEqual([
      'priya was synced from LDAP and becomes a normal account',
      'Wiki uses features Authflair does not have: back-channel logout',
      'Radio uses features Authflair does not have: federated credentials',
      'Calendar uses features Authflair does not have: ES256 tokens (it will get RS256)',
      'Notes uses features Authflair does not have: pushed authorization requests',
      'Skipped Assistant, which registered itself through a client metadata document',
    ]);
    expect((await post(data, 'wrong')).status).toBe(401);
    const response = await post(data);
    const result = await response.json();
    expect(response.status, JSON.stringify(result)).toBe(200);
    // The expired API key stays behind.
    expect(result).toMatchObject({ users: 3, passkeys: 1, groups: 2, clients: 7, apiKeys: 1 });

    const browser = new Browser();
    expect(await signIn(browser, passkey)).toMatchObject({ id: MIRA, username: 'mira', isAdmin: true });
    expect(await browser.get(`/api/admin/users/${PRIYA}`)).toMatchObject({ displayName: 'Priya Raman', userGroups: [{ name: 'cooks', customClaims: [{ key: 'kitchen', value: 'yes' }] }] });
    expect(await browser.get(`/api/admin/clients/${RECIPES}`)).toMatchObject({ isGroupRestricted: true, allowedUserGroups: [{ name: 'cooks' }] });
    const withKey = await exports.default.fetch(new Request(`${ORIGIN}/api/users/me`, { headers: { 'x-api-key': API_KEY } }));
    expect(await withKey.json()).toMatchObject({ id: MIRA, customClaims: [{ key: 'photo_role', value: 'editor' }] });

    // Mira allowed these scopes in Pocket ID, so there is no consent screen.
    const callback = 'https://photos.example.org/callback';
    const query = new URLSearchParams({ client_id: PHOTOS, redirect_uri: callback, response_type: 'code', scope: 'openid profile email' });
    const location = locationOf(await browser.fetch(`/authorize?${query}`));
    expect(location.origin + location.pathname).toBe(callback);
    const tokens = await exchange(location.searchParams.get('code')!, { id: PHOTOS, secret: PHOTOS_SECRET }, { redirect_uri: callback });
    expect(tokens.status, JSON.stringify(tokens.body)).toBe(200);

    expect((await post(data)).status).toBe(409);
  });

  it('imports user pictures and client light/dark logos in R2, serves them, and warns on unsupported formats', async () => {
    await reset();
    const { data } = await convertExport((await pocketIdExport()).database);

    const pictures: Record<string, Uint8Array> = {
      [MIRA]: pngBytes('mira-avatar'),
      [JONAS]: jpegBytes('jonas-avatar'),
      // SVG is unsupported for user profile pictures.
      [PRIYA]: svgBytes('priya-unsupported'),
    };
    const logos: Record<string, { light?: Uint8Array; dark?: Uint8Array }> = {
      [PHOTOS]: { light: pngBytes('photos-light'), dark: webpBytes('photos-dark') },
      [RECIPES]: { light: svgBytes('recipes-light'), dark: jpegBytes('recipes-dark') },
      [WIKI]: { light: jpegBytes('wiki-light'), dark: svgBytes('wiki-dark') },
      [RADIO]: { light: webpBytes('radio-light'), dark: utf8('not a valid image') },
      [CALENDAR]: { light: pngBytes('calendar-light'), dark: pngBytes('calendar-dark') },
    };

    for (const user of data.users) {
      const pic = pictures[user.id];
      if (pic) user.picture = base64(pic);
    }
    for (const client of data.clients) {
      const entry = logos[client.id];
      if (entry?.light) client.logo = base64(entry.light);
      if (entry?.dark) client.darkLogo = base64(entry.dark);
    }

    const response = await post(data);
    const result = (await response.json()) as { warnings: string[] };
    expect(response.status, JSON.stringify(result)).toBe(200);

    const imageWarnings = result.warnings.filter((w) => w.startsWith('Skipped the image '));
    expect(imageWarnings).toEqual([
      `Skipped the image profile/${PRIYA}, which is not a supported format`,
      `Skipped the image client/${RADIO}/dark, which is not a supported format`,
    ]);

    const userRows = await sql<{ id: string; picture_type: string | null }>('SELECT id, picture_type FROM users');
    expect(Object.fromEntries(userRows.map((r) => [r.id, r.picture_type]))).toEqual({
      [MIRA]: 'image/png',
      [JONAS]: 'image/jpeg',
      [PRIYA]: null,
    });

    const clientRows = await sql<{ id: string; logo_type: string | null; dark_logo_type: string | null }>(
      'SELECT id, logo_type, dark_logo_type FROM clients',
    );
    expect(Object.fromEntries(clientRows.map((r) => [r.id, [r.logo_type, r.dark_logo_type]]))).toEqual({
      [PHOTOS]: ['image/png', 'image/webp'],
      [RECIPES]: ['image/svg+xml', 'image/jpeg'],
      [WIKI]: ['image/jpeg', 'image/svg+xml'],
      [RADIO]: ['image/webp', null],
      [CALENDAR]: ['image/png', 'image/png'],
      [NOTES]: [null, null],
      [WEATHER]: [null, null],
    });

    const expectedR2: [string, Uint8Array][] = [
      [`profile/${MIRA}`, pictures[MIRA]!],
      [`profile/${JONAS}`, pictures[JONAS]!],
      [`client/${PHOTOS}/light`, logos[PHOTOS]!.light!],
      [`client/${PHOTOS}/dark`, logos[PHOTOS]!.dark!],
      [`client/${RECIPES}/light`, logos[RECIPES]!.light!],
      [`client/${RECIPES}/dark`, logos[RECIPES]!.dark!],
      [`client/${WIKI}/light`, logos[WIKI]!.light!],
      [`client/${WIKI}/dark`, logos[WIKI]!.dark!],
      [`client/${RADIO}/light`, logos[RADIO]!.light!],
      [`client/${CALENDAR}/light`, logos[CALENDAR]!.light!],
      [`client/${CALENDAR}/dark`, logos[CALENDAR]!.dark!],
    ];
    for (const [key, expectedBytes] of expectedR2) {
      const object = await env.IMAGES.get(key);
      expect(object, `expected R2 object ${key}`).not.toBeNull();
      expect(new Uint8Array(await object!.arrayBuffer())).toEqual(expectedBytes);
    }
    expect(await env.IMAGES.get(`profile/${PRIYA}`)).toBeNull();
    expect(await env.IMAGES.get(`client/${RADIO}/dark`)).toBeNull();

    const browser = new Browser();
    const checkServed = async (path: string, expectedType: string, expectedBytes: Uint8Array) => {
      const res = await browser.fetch(path);
      expect(res.status, path).toBe(200);
      expect(res.headers.get('content-type'), path).toBe(expectedType);
      expect(new Uint8Array(await res.arrayBuffer())).toEqual(expectedBytes);
    };

    await checkServed(`/api/users/${MIRA}/profile-picture.png`, 'image/png', pictures[MIRA]!);
    await checkServed(`/api/users/${JONAS}/profile-picture.png`, 'image/jpeg', pictures[JONAS]!);
    const priyaPic = await browser.fetch(`/api/users/${PRIYA}/profile-picture.png`);
    expect(priyaPic.status).toBe(200);
    expect(priyaPic.headers.get('content-type')).toBe('image/svg+xml');
    expect(await priyaPic.text()).toContain('>PR<');

    await checkServed(`/api/clients/${PHOTOS}/logo`, 'image/png', logos[PHOTOS]!.light!);
    await checkServed(`/api/clients/${PHOTOS}/logo?light=false`, 'image/webp', logos[PHOTOS]!.dark!);
    await checkServed(`/api/clients/${RECIPES}/logo`, 'image/svg+xml', logos[RECIPES]!.light!);
    await checkServed(`/api/clients/${RECIPES}/logo?light=false`, 'image/jpeg', logos[RECIPES]!.dark!);
    await checkServed(`/api/clients/${WIKI}/logo`, 'image/jpeg', logos[WIKI]!.light!);
    await checkServed(`/api/clients/${WIKI}/logo?light=false`, 'image/svg+xml', logos[WIKI]!.dark!);
    await checkServed(`/api/clients/${RADIO}/logo`, 'image/webp', logos[RADIO]!.light!);
    await checkServed(`/api/clients/${CALENDAR}/logo`, 'image/png', logos[CALENDAR]!.light!);
    await checkServed(`/api/clients/${CALENDAR}/logo?light=false`, 'image/png', logos[CALENDAR]!.dark!);

    const missingDark = await browser.fetch(`/api/clients/${RADIO}/logo?light=false`);
    expect(missingDark.status).toBe(404);
    await missingDark.arrayBuffer();
    const missingLight = await browser.fetch(`/api/clients/${NOTES}/logo`);
    expect(missingLight.status).toBe(404);
    await missingLight.arrayBuffer();
  });

  it('uploads images concurrently up to the concurrency bound while keeping warning order deterministic', async () => {
    await reset();
    const { data } = await convertExport((await pocketIdExport()).database);

    data.users[0]!.picture = base64(pngBytes('u0'));
    data.users[1]!.picture = base64(utf8('bad-user-pic'));
    data.users[2]!.picture = base64(pngBytes('u2'));
    for (let i = 0; i < 5; i++) {
      const client = data.clients[i]!;
      client.logo = base64(i === 3 ? utf8('bad-client-logo') : pngBytes(`c${i}-light`));
      client.darkLogo = base64(pngBytes(`c${i}-dark`));
    }

    const stats = await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const realPut = app.env.IMAGES.put.bind(app.env.IMAGES);
      let inFlight = 0;
      let maxInFlight = 0;
      const putKeys: string[] = [];
      const firstWave: (() => void)[] = [];

      const wrapped = wrapAppImages(app, async (key, bytes) => {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        putKeys.push(key);
        try {
          if (putKeys.length <= IMAGE_UPLOAD_CONCURRENCY) {
            await new Promise<void>((resolve) => {
              firstWave.push(resolve);
              if (firstWave.length === IMAGE_UPLOAD_CONCURRENCY) {
                // Release in reverse order to prove out-of-order completion still yields deterministic warnings.
                for (const release of firstWave.splice(0).reverse()) release();
              }
            });
          }
          await realPut(key, bytes);
        } finally {
          inFlight--;
        }
      });

      const result = await importData(wrapped, META, data);
      return { inFlight, maxInFlight, putKeys, warnings: result.warnings };
    });

    expect(stats.inFlight).toBe(0);
    expect(stats.maxInFlight).toBe(IMAGE_UPLOAD_CONCURRENCY);
    expect(stats.putKeys).toHaveLength(11);
    expect(stats.warnings.filter((w) => w.startsWith('Skipped the image '))).toEqual([
      `Skipped the image profile/${JONAS}, which is not a supported format`,
      `Skipped the image client/${RADIO}/light, which is not a supported format`,
    ]);
  });

  it('keeps a picture or logo that someone changes while other images are still uploading', async () => {
    await reset();
    const { data } = await convertExport((await pocketIdExport()).database);
    data.users.find((user: { id: string }) => user.id === MIRA)!.picture = base64(pngBytes('imported'));
    const photos = data.clients.find((client) => client.id === PHOTOS)!;
    photos.logo = base64(pngBytes('imported'));
    photos.darkLogo = base64(pngBytes('slow'));

    await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const wrapped = wrapAppImages(app, async (key, bytes) => {
        if (key !== `client/${PHOTOS}/dark`) return app.env.IMAGES.put(key, bytes);
        // The other uploads finish first. Then the picture is replaced and the logo is deleted, as the image routes do it.
        await new Promise((resolve) => setTimeout(resolve, 100));
        app.db.run(`UPDATE users SET picture_type = 'image/jpeg', picture_version = picture_version + 1 WHERE id = ?`, MIRA);
        app.db.run('UPDATE clients SET logo_type = NULL, logo_version = logo_version + 1 WHERE id = ?', PHOTOS);
        return app.env.IMAGES.put(key, bytes);
      });
      await importData(wrapped, META, data);
    });

    expect(await sql(`SELECT picture_type FROM users WHERE id = '${MIRA}'`)).toEqual([{ picture_type: 'image/jpeg' }]);
    expect(await sql(`SELECT logo_type, dark_logo_type FROM clients WHERE id = '${PHOTOS}'`)).toEqual([{ logo_type: null, dark_logo_type: 'image/png' }]);
  });

  it('does not set DB image types for failed or unstarted R2 uploads', async () => {
    await reset();
    const { data } = await convertExport((await pocketIdExport()).database);

    for (const user of data.users) user.picture = base64(pngBytes(`u-${user.id}`));
    for (let i = 0; i < 5; i++) {
      data.clients[i]!.logo = base64(pngBytes(`c${i}-light`));
      data.clients[i]!.darkLogo = base64(pngBytes(`c${i}-dark`));
    }

    const failedKey = `profile/${PRIYA}`;
    const outcome = await runInDurableObject(env.AUTH.get(env.AUTH.idFromName('main')), async (instance) => {
      const { app } = instance as unknown as { app: App };
      const realPut = app.env.IMAGES.put.bind(app.env.IMAGES);
      let inFlight = 0;
      const startedKeys: string[] = [];
      const succeededKeys: string[] = [];
      const gates: { key: string; release: () => void }[] = [];

      const wrapped = wrapAppImages(app, async (key, bytes) => {
        inFlight++;
        startedKeys.push(key);
        try {
          await new Promise<void>((resolve) => {
            gates.push({ key, release: resolve });
            if (gates.length === IMAGE_UPLOAD_CONCURRENCY) {
              // Release the failing upload first so `failed` is set before other in-flight puts complete.
              const batch = gates.splice(0);
              batch.find((g) => g.key === failedKey)?.release();
              for (const gate of batch) if (gate.key !== failedKey) gate.release();
            }
          });
          if (key === failedKey) throw new Error('R2 write failed');
          await realPut(key, bytes);
          succeededKeys.push(key);
        } finally {
          inFlight--;
        }
      });

      let errorMessage: string | undefined;
      try {
        await importData(wrapped, META, data);
      } catch (error) {
        errorMessage = error instanceof Error ? error.message : String(error);
      }
      return { errorMessage, inFlight, startedKeys, succeededKeys };
    });

    expect(outcome.errorMessage).toBe('R2 write failed');
    expect(outcome.inFlight).toBe(0);
    expect(outcome.startedKeys).toHaveLength(IMAGE_UPLOAD_CONCURRENCY);
    expect(outcome.succeededKeys).toHaveLength(IMAGE_UPLOAD_CONCURRENCY - 1);
    expect(outcome.succeededKeys).not.toContain(failedKey);

    const succeeded = new Set(outcome.succeededKeys);
    const userRows = await sql<{ id: string; picture_type: string | null }>('SELECT id, picture_type FROM users');
    for (const row of userRows) {
      const key = `profile/${row.id}`;
      expect(row.picture_type, key).toBe(succeeded.has(key) ? 'image/png' : null);
      const object = await env.IMAGES.get(key);
      if (succeeded.has(key)) {
        expect(object, key).not.toBeNull();
        await object!.arrayBuffer();
      } else {
        expect(object, key).toBeNull();
      }
    }

    const clientRows = await sql<{ id: string; logo_type: string | null; dark_logo_type: string | null }>(
      'SELECT id, logo_type, dark_logo_type FROM clients',
    );
    for (const row of clientRows) {
      for (const [variant, column] of [['light', row.logo_type], ['dark', row.dark_logo_type]] as const) {
        const key = `client/${row.id}/${variant}`;
        expect(column, key).toBe(succeeded.has(key) ? 'image/png' : null);
        const object = await env.IMAGES.get(key);
        if (succeeded.has(key)) {
          expect(object, key).not.toBeNull();
          await object!.arrayBuffer();
        } else {
          expect(object, key).toBeNull();
        }
      }
    }
  });
});
