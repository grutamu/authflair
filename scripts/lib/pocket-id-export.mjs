// Turns the contents of a Pocket ID v3 export into the payload that POST /api/setup/import accepts.
// Has no dependencies on Node, so the tests can run it inside the Workers runtime.

const text = new TextDecoder();

const bytes = (value) => Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

function base64(data) {
  let binary = '';
  for (let i = 0; i < data.length; i += 0x8000) binary += String.fromCharCode(...data.subarray(i, i + 0x8000));
  return btoa(binary);
}

const base64url = (data) => base64(data).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

/** JSON columns are exported as base64-encoded documents. */
function json(value, fallback) {
  if (value === null || value === undefined || value === '') return fallback;
  return JSON.parse(text.decode(bytes(value))) ?? fallback;
}

const time = (value) => (value ? Date.parse(value) : null);

async function sha256Hex(value) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * @param {Record<string, any>} database  Parsed database.json
 * @param {Record<string, Uint8Array>} uploads  Uploaded files by path, without the "uploads/" prefix
 */
export async function convertExport(database, uploads = {}) {
  const tables = database.tables;
  if (!tables?.users || !tables.clients) throw new Error('This is not a Pocket ID v3 export. Update Pocket ID to version 3 and export again.');
  const rows = (table) => tables[table] ?? [];
  const warnings = [];

  const claimsOf = (column, id) => rows('custom_claims').filter((claim) => claim[column] === id).map(({ key, value }) => ({ key, value }));

  const groups = rows('user_groups').map((group) => ({
    id: group.id,
    name: group.name,
    friendlyName: group.friendly_name,
    notes: group.notes ?? '',
    createdAt: time(group.created_at) ?? Date.now(),
    claims: claimsOf('user_group_id', group.id),
  }));

  const users = rows('users').map((user) => {
    if (user.ldap_id) warnings.push(`${user.username} was synced from LDAP and becomes a normal account`);
    const picture = uploads[`profile-pictures/${user.id}.png`];
    return {
      id: user.id,
      username: user.username,
      email: user.email || null,
      emailVerified: user.email_verified && !user.email_unconfirmed,
      firstName: user.first_name ?? '',
      lastName: user.last_name ?? '',
      displayName: user.display_name ?? '',
      isAdmin: user.is_admin,
      disabled: user.disabled,
      locale: user.locale || null,
      createdAt: time(user.created_at) ?? Date.now(),
      groupIds: rows('user_groups_users').filter((member) => member.user_id === user.id).map((member) => member.user_group_id),
      claims: claimsOf('user_id', user.id),
      ...(picture ? { picture: base64(picture) } : {}),
      passkeys: rows('webauthn_credentials').filter((passkey) => passkey.user_id === user.id).map((passkey) => ({
        id: passkey.id,
        credentialId: base64url(bytes(passkey.credential_id)),
        publicKey: base64url(bytes(passkey.public_key)),
        name: passkey.name,
        transports: json(passkey.transport, []),
        aaguid: passkey.aaguid,
        backupEligible: passkey.backup_eligible,
        backedUp: passkey.backup_state,
        createdAt: time(passkey.created_at) ?? Date.now(),
      })),
      apiKeys: rows('api_keys').filter((key) => key.user_id === user.id && time(key.expires_at) > Date.now()).map((key) => ({
        id: key.id,
        name: key.name,
        description: key.description || null,
        keyHash: key.key,
        scopes: json(key.scopes, []),
        expiresAt: time(key.expires_at),
        createdAt: time(key.created_at) ?? Date.now(),
        lastUsedAt: time(key.last_used_at),
      })),
    };
  });

  const clients = [];
  for (const client of rows('clients')) {
    if (client.client_type === 'cimd') {
      warnings.push(`Skipped ${client.name}, which registered itself through a client metadata document`);
      continue;
    }
    const credentials = json(client.credentials, {});
    const unsupported = [
      [credentials.federatedIdentities?.length, 'federated credentials'],
      [client.requires_pushed_authorization_requests, 'pushed authorization requests'],
      [client.backchannel_logout_url, 'back-channel logout'],
      [client.token_signing_alg && client.token_signing_alg !== 'RS256', `${client.token_signing_alg} tokens (it will get RS256)`],
      [client.claim_mapping_policy_id && client.claim_mapping_policy_id !== '00000000-0000-0000-0000-000000000000', 'a claim mapping policy'],
    ].filter(([used]) => used).map(([, feature]) => feature);
    if (unsupported.length) warnings.push(`${client.name} uses features Authflair does not have: ${unsupported.join(', ')}`);

    const fileName = await sha256Hex(client.id);
    const logo = client.image_type ? uploads[`client-images/${fileName}.${client.image_type}`] : undefined;
    const darkLogo = client.dark_image_type ? uploads[`client-images/${fileName}-dark.${client.dark_image_type}`] : undefined;
    clients.push({
      id: client.id,
      name: client.name,
      notes: client.notes ?? '',
      callbackUrls: json(client.callback_urls, []),
      logoutCallbackUrls: json(client.logout_callback_urls, []),
      launchUrl: client.launch_url || null,
      isPublic: client.is_public ?? false,
      pkceEnabled: client.pkce_enabled ?? false,
      pkceSupported: client.pkce_supported ?? false,
      requiresReauthentication: client.requires_reauthentication,
      skipConsent: client.skip_consent,
      deviceCodeEnabled: !client.device_code_disabled,
      isGroupRestricted: client.is_group_restricted,
      disabled: client.disabled ?? false,
      accessTokenMinutes: client.access_token_duration_minutes,
      refreshTokenMinutes: client.refresh_token_duration_minutes,
      createdAt: time(client.created_at) ?? Date.now(),
      groupIds: rows('clients_allowed_user_groups').filter((allowed) => allowed.client_id === client.id).map((allowed) => allowed.user_group_id),
      secrets: (credentials.secrets ?? []).map((secret) => ({
        id: crypto.randomUUID(),
        algorithm: secret.alg,
        hash: secret.hash,
        prefix: secret.prefix ?? '',
        createdAt: time(secret.createdAt) ?? Date.now(),
        expiresAt: time(secret.expiresAt),
      })),
      ...(logo ? { logo: base64(logo) } : {}),
      ...(darkLogo ? { darkLogo: base64(darkLogo) } : {}),
    });
  }

  const clientIds = new Set(clients.map((client) => client.id));
  const scopes = new Set(['openid', 'profile', 'email', 'groups', 'client_groups', 'offline_access']);
  const consents = rows('user_authorized_clients').filter((consent) => clientIds.has(consent.client_id)).map((consent) => ({
    userId: consent.user_id,
    clientId: consent.client_id,
    scopes: json(consent.scope, []).filter((scope) => scopes.has(scope)).join(' '),
    lastUsedAt: time(consent.last_used_at) ?? Date.now(),
  }));

  return { data: { config: {}, groups, users, clients, consents }, warnings };
}
