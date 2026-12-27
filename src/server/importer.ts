/** Loads the data that scripts/import-pocket-id.mjs extracted from a Pocket ID export into an empty instance. */
import { z } from 'zod';
import type { App } from './app.ts';
import { ACCOUNT_SCOPES, ADMIN_SCOPES } from '../shared/scopes.ts';
import { validateCallbackPattern } from './oidc/redirect.ts';
import { isSetUp } from './services/access.ts';
import { audit } from './services/audit.ts';
import { insertSecret } from './services/clients.ts';
import { updateConfig } from './services/config.ts';
import { isReservedClaim } from './services/groups.ts';
import { sniffImage } from './services/images.ts';
import { insertPasskey } from './services/passkeys.ts';
import { ApiError, fromBase64, type Meta } from './util.ts';

const time = z.number().int();
const claims = z.array(z.object({ key: z.string(), value: z.string() }));

const importSchema = z.object({
  config: z.record(z.string(), z.string()),
  groups: z.array(z.object({ id: z.string(), name: z.string(), friendlyName: z.string(), notes: z.string(), createdAt: time, claims })),
  users: z.array(z.object({
    id: z.uuid(), username: z.string().min(1), email: z.string().nullable(), emailVerified: z.boolean(), firstName: z.string(), lastName: z.string(),
    displayName: z.string(), isAdmin: z.boolean(), disabled: z.boolean(), locale: z.string().nullable(), createdAt: time,
    groupIds: z.array(z.string()), claims, picture: z.string().optional(),
    passkeys: z.array(z.object({
      id: z.string(), credentialId: z.string(), publicKey: z.string(), name: z.string(), transports: z.array(z.string()), aaguid: z.string(),
      backupEligible: z.boolean(), backedUp: z.boolean(), createdAt: time,
    })),
    apiKeys: z.array(z.object({
      id: z.string(), name: z.string(), description: z.string().nullable(), keyHash: z.string().regex(/^[0-9a-f]{64}$/), scopes: z.array(z.string()),
      expiresAt: time, createdAt: time, lastUsedAt: time.nullable(),
    })),
  })),
  clients: z.array(z.object({
    id: z.string().min(1), name: z.string(), notes: z.string(), callbackUrls: z.array(z.string()), logoutCallbackUrls: z.array(z.string()),
    launchUrl: z.string().nullable(), isPublic: z.boolean(), pkceEnabled: z.boolean(), pkceSupported: z.boolean(), requiresReauthentication: z.boolean(),
    skipConsent: z.boolean(), deviceCodeEnabled: z.boolean(), isGroupRestricted: z.boolean(), disabled: z.boolean(),
    accessTokenMinutes: z.number().int().positive(), refreshTokenMinutes: z.number().int().positive(), createdAt: time, groupIds: z.array(z.string()),
    secrets: z.array(z.object({ id: z.string(), algorithm: z.enum(['sha256', 'bcrypt']), hash: z.string(), prefix: z.string(), createdAt: time, expiresAt: time.nullable() })),
    logo: z.string().optional(), darkLogo: z.string().optional(),
  })),
  consents: z.array(z.object({ userId: z.string(), clientId: z.string(), scopes: z.string(), lastUsedAt: time })),
});
export type ImportData = z.input<typeof importSchema>;

/** Matches the Workers/DO simultaneous subrequest limit and bounds decoded image memory. */
export const IMAGE_UPLOAD_CONCURRENCY = 6;

interface ImageUpload {
  key: string;
  encoded: string;
  allowSvg: boolean;
  save: (type: string) => void;
}

async function uploadImages(app: App, uploads: ImageUpload[], warnings: string[]): Promise<void> {
  if (uploads.length === 0) return;

  const completed: { save: (type: string) => void; type: string }[] = [];
  const uploadWarnings: (string | undefined)[] = new Array(uploads.length);
  let next = 0;
  let failed = false;
  let firstError: unknown;

  const worker = async () => {
    while (!failed) {
      const index = next++;
      if (index >= uploads.length) return;
      const upload = uploads[index]!;
      try {
        const bytes = fromBase64(upload.encoded);
        const type = sniffImage(bytes, upload.allowSvg);
        if (!type) {
          uploadWarnings[index] = `Skipped the image ${upload.key}, which is not a supported format`;
          continue;
        }
        await app.env.IMAGES.put(upload.key, bytes);
        completed.push({ save: upload.save, type });
      } catch (error) {
        if (!failed) {
          failed = true;
          firstError = error;
        }
        return;
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(IMAGE_UPLOAD_CONCURRENCY, uploads.length) }, () => worker()));
  if (completed.length > 0) {
    app.db.tx(() => {
      for (const item of completed) item.save(item.type);
    });
  }
  if (failed) throw firstError;
  for (const warning of uploadWarnings) {
    if (warning) warnings.push(warning);
  }
}

export async function importData(app: App, meta: Meta, input: unknown) {
  const data = importSchema.parse(input);
  const { db } = app;
  const warnings: string[] = [];
  const knownScopes = new Set<string>([...ACCOUNT_SCOPES, ...ADMIN_SCOPES]);
  if (!data.users.some((user) => user.isAdmin && !user.disabled)) throw new ApiError(400, 'validation_failed', 'The export has no active admin');

  const bool = (value: boolean) => (value ? 1 : 0);
  db.tx(() => {
    if (isSetUp(db)) throw new ApiError(409, 'setup_already_completed', 'Data can only be imported before the first account exists');
    updateConfig(db, data.config);

    const insertClaims = (type: string, id: string, list: { key: string; value: string }[]) => {
      for (const { key, value } of list) {
        if (isReservedClaim(key)) warnings.push(`Skipped the custom claim "${key}", which Authflair sets itself`);
        else db.run('INSERT INTO custom_claims (owner_type, owner_id, key, value) VALUES (?, ?, ?, ?)', type, id, key, value);
      }
    };

    for (const group of data.groups) {
      db.run('INSERT INTO groups (id, name, friendly_name, notes, created_at) VALUES (?, ?, ?, ?, ?)', group.id, group.name, group.friendlyName, group.notes, group.createdAt);
      insertClaims('group', group.id, group.claims);
    }

    for (const user of data.users) {
      db.run(
        `INSERT INTO users (id, username, email, email_verified, first_name, last_name, display_name, is_admin, disabled, locale, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        user.id, user.username, user.email, bool(user.emailVerified && !!user.email), user.firstName, user.lastName, user.displayName || user.username,
        bool(user.isAdmin), bool(user.disabled), user.locale, user.createdAt,
      );
      insertClaims('user', user.id, user.claims);
      for (const groupId of user.groupIds) db.run('INSERT INTO group_members (group_id, user_id) VALUES (?, ?)', groupId, user.id);
      for (const passkey of user.passkeys) {
        insertPasskey(db, {
          id: passkey.id, user_id: user.id, credential_id: passkey.credentialId, public_key: passkey.publicKey, counter: 0,
          transports: JSON.stringify(passkey.transports), name: passkey.name, aaguid: passkey.aaguid,
          backup_eligible: bool(passkey.backupEligible), backed_up: bool(passkey.backedUp), created_at: passkey.createdAt, last_used_at: null,
        });
      }
      for (const key of user.apiKeys) {
        const scopes = key.scopes.filter((scope) => knownScopes.has(scope));
        db.run(
          'INSERT INTO api_keys (id, user_id, name, description, key_hash, scopes, expires_at, last_used_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
          key.id, user.id, key.name, key.description, key.keyHash, JSON.stringify(scopes), key.expiresAt, key.lastUsedAt, key.createdAt,
        );
      }
      if (user.passkeys.length === 0) warnings.push(`${user.username} has no passkey and needs a login code`);
    }

    for (const client of data.clients) {
      for (const url of [...client.callbackUrls, ...client.logoutCallbackUrls]) {
        const problem = validateCallbackPattern(url);
        if (problem) warnings.push(`${client.name}: the callback URL ${url} ${problem}, so it won’t match until you change it`);
      }
      db.run(
        `INSERT INTO clients (id, name, notes, callback_urls, logout_callback_urls, launch_url, is_public, pkce_enabled, pkce_supported,
           requires_reauthentication, skip_consent, device_code_enabled, is_group_restricted, disabled, access_token_minutes, refresh_token_minutes, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        client.id, client.name, client.notes, JSON.stringify(client.callbackUrls), JSON.stringify(client.logoutCallbackUrls), client.launchUrl,
        bool(client.isPublic), bool(client.pkceEnabled), bool(client.pkceSupported), bool(client.requiresReauthentication), bool(client.skipConsent),
        bool(client.deviceCodeEnabled), bool(client.isGroupRestricted), bool(client.disabled), client.accessTokenMinutes, client.refreshTokenMinutes, client.createdAt,
      );
      for (const groupId of client.groupIds) db.run('INSERT INTO client_groups (client_id, group_id) VALUES (?, ?)', client.id, groupId);
      for (const secret of client.secrets) {
        insertSecret(db, { id: secret.id, client_id: client.id, algorithm: secret.algorithm, hash: secret.hash, prefix: secret.prefix, created_at: secret.createdAt, expires_at: secret.expiresAt });
      }
    }
    for (const consent of data.consents) {
      db.run('INSERT INTO consents (user_id, client_id, scopes, last_used_at) VALUES (?, ?, ?, ?)', consent.userId, consent.clientId, consent.scopes, consent.lastUsedAt);
    }
    audit(db, 'DATA_IMPORTED', meta, null, { users: String(data.users.length), clients: String(data.clients.length), groups: String(data.groups.length) });
  });

  const uploads: ImageUpload[] = [];
  for (const user of data.users) {
    if (user.picture) {
      uploads.push({
        key: `profile/${user.id}`,
        encoded: user.picture,
        allowSvg: false,
        save: (type) => db.run('UPDATE users SET picture_type = ? WHERE id = ?', type, user.id),
      });
    }
  }
  for (const client of data.clients) {
    if (client.logo) {
      uploads.push({
        key: `client/${client.id}/light`,
        encoded: client.logo,
        allowSvg: true,
        save: (type) => db.run('UPDATE clients SET logo_type = ? WHERE id = ?', type, client.id),
      });
    }
    if (client.darkLogo) {
      uploads.push({
        key: `client/${client.id}/dark`,
        encoded: client.darkLogo,
        allowSvg: true,
        save: (type) => db.run('UPDATE clients SET dark_logo_type = ? WHERE id = ?', type, client.id),
      });
    }
  }
  await uploadImages(app, uploads, warnings);
  return {
    users: data.users.length, groups: data.groups.length, clients: data.clients.length,
    passkeys: data.users.reduce((sum, user) => sum + user.passkeys.length, 0),
    apiKeys: data.users.reduce((sum, user) => sum + user.apiKeys.length, 0), warnings,
  };
}
