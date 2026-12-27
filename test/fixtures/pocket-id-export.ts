import { base64, utf8 } from '../../src/server/util.ts';
import { b64url, Passkey, sha256 } from '../helpers.ts';

// An invented household in the format of a Pocket ID v3 export, with the columns the converter reads.
// Every account, app and secret is made up, and the passkey is new in every run.

export const MIRA = '7c1d5a0e-3b52-4f7e-9d43-51b0c2f8e6a1';
export const JONAS = 'b20f8e47-96c4-4d1b-8a35-0e7d9c1f4b62';
export const PRIYA = '4e9a63d8-01f7-4c2c-b5e9-c86a2d70f513';

export const PHOTOS = '0d7be1f2-5c38-46a9-a1d4-93e0f7b26c85';
export const RECIPES = '91c4f05b-d2e6-4b83-9f17-6a5d08e3c7b4';
export const WIKI = 'e85a2c96-470d-4e1f-8c6b-1f39d7a0b258';
export const RADIO = '36f0d9b7-8ea1-4527-b04c-d25c61e8f93a';
export const CALENDAR = 'c97e14a3-b56f-4890-a2de-7b08f4c1d56e';
export const NOTES = '582bd06c-f913-47de-9b78-e40a6f25c1d7';
export const WEATHER = 'af6137e4-2d8b-4c05-8e92-b9d3501c7fa6';

export const PHOTOS_SECRET = 'photos-secret-for-tests-only';
export const API_KEY = 'mira-api-key-for-tests-only';

const FAMILY = '2b8fd473-ea90-4b16-9c5d-08f6a7e1d3c2';
const COOKS = 'd05c9e18-7f24-43ab-8be6-a3170d4cf96b';
const CREATED = '2026-03-08T17:20:00Z';

const hex = async (value: string) => [...(await sha256(value))].map((byte) => byte.toString(16).padStart(2, '0')).join('');
/** Pocket ID exports JSON columns as base64. */
const packed = (value: unknown) => base64(utf8(JSON.stringify(value)));

const user = (id: string, username: string, first: string, last: string, extra = {}) => ({
  id, username, first_name: first, last_name: last, display_name: `${first} ${last}`, email: `${username}@example.org`,
  email_verified: true, email_unconfirmed: false, is_admin: false, disabled: false, ldap_id: null, locale: null, created_at: CREATED, ...extra,
});

const group = (id: string, name: string, friendlyName: string) => ({ id, name, friendly_name: friendlyName, notes: '', ldap_id: null, created_at: CREATED });

async function app(id: string, name: string, secret: string, extra = {}, credentials = {}) {
  return {
    id, name, notes: '', client_type: 'standard', created_at: CREATED, launch_url: null, disabled: false,
    callback_urls: packed([`https://${name.toLowerCase()}.example.org/callback`]), logout_callback_urls: packed(null),
    credentials: packed({ secrets: [{ alg: 'sha256', hash: await hex(secret), prefix: secret.slice(0, 4), createdAt: CREATED }], ...credentials }),
    is_public: false, pkce_enabled: false, pkce_supported: false, requires_reauthentication: false, skip_consent: false, device_code_disabled: false,
    is_group_restricted: false, access_token_duration_minutes: 60, refresh_token_duration_minutes: 30 * 24 * 60, image_type: null, dark_image_type: null,
    requires_pushed_authorization_requests: false, backchannel_logout_url: '', token_signing_alg: '', claim_mapping_policy_id: null, ...extra,
  };
}

/** The contents of database.json, and the passkey that Mira, the admin, uses there. */
export async function pocketIdExport() {
  const passkey = await Passkey.create();
  passkey.userHandle = b64url(MIRA);
  const tables = {
    users: [
      user(MIRA, 'mira', 'Mira', 'Halvorsen', { is_admin: true, locale: 'nb' }),
      user(JONAS, 'jonas', 'Jonas', 'Halvorsen', { email_verified: false }),
      user(PRIYA, 'priya', 'Priya', 'Raman', { ldap_id: 'uid=priya' }),
    ],
    user_groups: [group(FAMILY, 'family', 'Family'), group(COOKS, 'cooks', 'Cooks')],
    user_groups_users: [
      { user_id: MIRA, user_group_id: FAMILY },
      { user_id: JONAS, user_group_id: FAMILY },
      { user_id: PRIYA, user_group_id: COOKS },
    ],
    custom_claims: [
      { user_id: MIRA, user_group_id: null, key: 'photo_role', value: 'editor' },
      { user_id: null, user_group_id: COOKS, key: 'kitchen', value: 'yes' },
    ],
    webauthn_credentials: [{
      id: 'f3a80b5d-1c67-4e92-bd04-5978e2c6d1fa', user_id: MIRA, name: 'Laptop', credential_id: base64(passkey.id), public_key: base64(passkey.cose),
      transport: packed(['internal']), aaguid: '00000000-0000-0000-0000-000000000000', backup_eligible: false, backup_state: false, created_at: CREATED,
    }],
    api_keys: [
      { id: '6d92c7f1-a04e-4358-8b1f-e7c3950d2ab8', user_id: MIRA, name: 'Dashboard', description: null, key: await hex(API_KEY), scopes: packed(['account:read']), created_at: CREATED, expires_at: '2099-01-01T00:00:00Z', last_used_at: null },
      { id: '18e4b6a0-59d3-4c7f-a86e-f20b7d1c9345', user_id: MIRA, name: 'Old script', description: null, key: await hex('expired'), scopes: packed(['account:read']), created_at: CREATED, expires_at: '2026-04-01T00:00:00Z', last_used_at: null },
    ],
    clients: [
      await app(PHOTOS, 'Photos', PHOTOS_SECRET, { notes: 'The album on the shelf server', launch_url: 'https://photos.example.org' }),
      await app(RECIPES, 'Recipes', 'recipes-secret', { is_group_restricted: true }),
      await app(WIKI, 'Wiki', 'wiki-secret', { backchannel_logout_url: 'https://wiki.example.org/logged-out', device_code_disabled: true }),
      await app(RADIO, 'Radio', 'radio-secret', {}, { federatedIdentities: [{ issuer: 'https://ci.example.org', subject: 'radio' }] }),
      await app(CALENDAR, 'Calendar', 'calendar-secret', { token_signing_alg: 'ES256' }),
      await app(NOTES, 'Notes', 'notes-secret', { requires_pushed_authorization_requests: true }),
      await app(WEATHER, 'Weather', 'weather-secret', { skip_consent: true }),
      await app('https://assistant.example.org/client.json', 'Assistant', 'unused', { client_type: 'cimd' }),
    ],
    clients_allowed_user_groups: [{ client_id: RECIPES, user_group_id: COOKS }],
    user_authorized_clients: [
      { user_id: MIRA, client_id: PHOTOS, scope: packed(['openid', 'profile', 'email']), last_used_at: '2026-05-02T08:00:00Z' },
      { user_id: JONAS, client_id: WIKI, scope: packed(['openid', 'wiki:edit']), last_used_at: '2026-05-03T08:00:00Z' },
    ],
  };
  return { database: { provider: 'sqlite', tables }, passkey };
}
