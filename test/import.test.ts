import { reset } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { convertExport } from '../scripts/lib/pocket-id-export.mjs';
import exported from './fixtures/pocket-id-export.json';
import { Browser, exchange, locationOf, Passkey, SETUP_TOKEN, signIn } from './helpers.ts';

const TIM = 'f4b89dc2-62fb-46bf-9f5f-c34f4eafe93e';
const NEXTCLOUD = '3654a746-35d4-4321-ac61-0bdcff2b4055';
// Test credentials published in Pocket ID's repository.
const TIM_KEY = 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3rNKkGApsEA1TpGiphKh6axTq3Vh6wBghLLea/YkIp+hRANCAATBw6jkpXXr0pHrtAQetxiR5cTcILG/YGDCdKrhVhNDHIu12YrF6B7Frwl3AUqEpdrYEwj3Fo3XkGgvrBIJEUmG';

const post = (data: unknown, token = SETUP_TOKEN) => new Browser().fetch('/api/setup/import', { json: data, headers: { authorization: `Bearer ${token}` } });

describe('Pocket ID import', () => {
  it('keeps passkeys, app secrets and consent working', async () => {
    await reset();
    const { data, warnings } = await convertExport(structuredClone(exported) as never);
    expect(warnings.join()).toContain('Federated');
    expect((await post(data, 'wrong')).status).toBe(401);
    const response = await post(data);
    const result = (await response.json()) as { users: number; passkeys: number; clients: number };
    expect(response.status, JSON.stringify(result)).toBe(200);
    expect(result).toMatchObject({ users: 3, passkeys: 2, groups: 2, clients: 7 });

    const browser = new Browser();
    const user = await signIn(browser, await Passkey.fromPkcs8('test-credential-tim', TIM_KEY, TIM));
    expect(user).toMatchObject({ id: TIM, username: 'tim', isAdmin: true });

    // Tim allowed openid, profile and email in Pocket ID, so there is no consent screen.
    const callback = 'http://nextcloud.localhost/auth/callback';
    const query = new URLSearchParams({ client_id: NEXTCLOUD, redirect_uri: callback, response_type: 'code', scope: 'openid profile email' });
    const location = locationOf(await browser.fetch(`/authorize?${query}`));
    expect(location.origin + location.pathname).toBe(callback);
    const secret = 'w2mUeZISmEvIDMEDvpY0PnxQIpj1m3zY';
    const tokens = await exchange(location.searchParams.get('code')!, { id: NEXTCLOUD, secret }, { redirect_uri: callback });
    expect(tokens.status, JSON.stringify(tokens.body)).toBe(200);

    expect((await post(data)).status).toBe(409);
  });
});
