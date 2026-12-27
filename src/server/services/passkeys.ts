import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse,
  type AuthenticationResponseJSON, type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { confirm, requireSudo, type App, type Principal } from '../app.ts';
import type { DB } from '../db.ts';
import { ApiError, base64url, forbidden, fromBase64, invalid, iso, isoOrNull, MINUTE, notFound, utf8, type Meta } from '../util.ts';
import { audit } from './audit.ts';
import { configFlag, getConfig } from './config.ts';
import { createSession, prepareElevation, type SessionCookie } from './sessions.ts';
import { getUserRow, type UserRow } from './users.ts';

const CEREMONY_TIMEOUT = 5 * MINUTE;
/** After signing in with a login code, a user has this long to add a passkey without proving an existing one. */
const ENROLLMENT_WINDOW = 10 * MINUTE;
const MAX_PASSKEYS = 20;

interface PasskeyRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key: string;
  counter: number;
  transports: string;
  name: string;
  aaguid: string;
  backup_eligible: number;
  backed_up: number;
  created_at: number;
  last_used_at: number | null;
}

const PROVIDERS: Record<string, string> = {
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google Password Manager',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'Apple Passwords',
  'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': 'iCloud Keychain',
  '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
  'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
  'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
  '531126d6-e717-415c-9320-3d9aa6981239': 'Dashlane',
  '53414d53-554e-4700-0000-000000000000': 'Samsung Pass',
  '50726f74-6f6e-5061-7373-50726f746f6e': 'Proton Pass',
};

const toDto = (row: PasskeyRow) => ({
  id: row.id,
  name: row.name,
  credentialID: row.credential_id,
  attestationType: 'none',
  transport: JSON.parse(row.transports) as string[],
  backupEligible: !!row.backup_eligible,
  backupState: !!row.backed_up,
  aaguid: row.aaguid,
  hasIcon: false,
  attestationVerified: false,
  createdAt: iso(row.created_at),
  lastUsedAt: isoOrNull(row.last_used_at),
});
export type PasskeyDto = ReturnType<typeof toDto>;

const rows = (db: DB, userId: string) => db.all<PasskeyRow>('SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at', userId);
export const listPasskeys = (db: DB, userId: string) => rows(db, userId).map(toDto);

type ChallengeKind = 'login' | 'register' | 'reauthenticate';

interface Challenge {
  challenge: string;
  expiresAt: number;
}

const challengeExpired = () => new ApiError(400, 'invalid_webauthn_session', 'This passkey request expired. Try again.');

const issueChallenge = (app: App, kind: ChallengeKind, challenge: string, sessionId = '') =>
  app.sealer.seal({ challenge }, `webauthn:${kind}:${sessionId}`, CEREMONY_TIMEOUT);

/** Opens a challenge made for this ceremony and session. It only counts as used once `useChallenge` ran. */
async function openChallenge(app: App, kind: ChallengeKind, id: string, sessionId = ''): Promise<Challenge> {
  const challenge = await app.sealer.open<Challenge>(id, `webauthn:${kind}:${sessionId}`);
  if (!challenge) throw challengeExpired();
  return challenge;
}

/** Every challenge works once. Call this together with whatever the ceremony unlocks, without an await in between. */
function useChallenge(db: DB, { challenge, expiresAt }: Challenge): void {
  if (!db.get('INSERT INTO used_challenges (challenge, expires_at) VALUES (?, ?) ON CONFLICT DO NOTHING RETURNING challenge', challenge, expiresAt)) {
    throw challengeExpired();
  }
}

function assertMayEnroll(principal: Principal, passkeyCount: number): void {
  if (passkeyCount >= MAX_PASSKEYS) throw invalid(`You can have at most ${MAX_PASSKEYS} passkeys`);
  const session = principal.session!;
  if (session.may_enroll && Date.now() - session.created_at < ENROLLMENT_WINDOW) return;
  if (passkeyCount === 0) throw forbidden('Sign in with a new login code to add your first passkey');
  requireSudo(principal);
}

export async function startRegistration(app: App, principal: Principal) {
  const { user } = principal;
  const existing = rows(app.db, user.id);
  assertMayEnroll(principal, existing.length);
  const options = await generateRegistrationOptions({
    rpName: getConfig(app.db, 'appName'),
    rpID: app.rpId,
    userID: utf8(user.id),
    userName: user.username,
    userDisplayName: user.display_name,
    timeout: CEREMONY_TIMEOUT,
    attestationType: 'none',
    excludeCredentials: existing.map((p) => ({ id: p.credential_id, transports: JSON.parse(p.transports) as string[] })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    supportedAlgorithmIDs: [-7, -8, -257],
  });
  return { sessionId: await issueChallenge(app, 'register', options.challenge, principal.session!.id), options };
}

export async function finishRegistration(app: App, principal: Principal, challengeId: string, response: RegistrationResponseJSON) {
  const { db } = app;
  const { user } = principal;
  const challenge = await openChallenge(app, 'register', challengeId, principal.session!.id);
  const failed = () => new ApiError(400, 'invalid_webauthn_response', 'This passkey could not be added');
  const result = await verifyRegistrationResponse({
    response, expectedChallenge: challenge.challenge, expectedOrigin: app.issuer, expectedRPID: app.rpId, requireUserVerification: true,
    supportedAlgorithmIDs: [-7, -8, -257],
  }).catch((error: unknown) => {
    console.warn('Passkey registration failed', error);
    throw failed();
  });
  if (!result.verified) throw failed();
  const { credential, aaguid, credentialDeviceType, credentialBackedUp } = result.registrationInfo;
  const synced = credentialDeviceType === 'multiDevice';
  if (synced && !configFlag(db, 'webauthnAllowSyncedPasskeys')) {
    throw new ApiError(400, 'synced_passkey_not_allowed', 'Synced passkeys are not allowed. Use a security key or another device-bound passkey.');
  }

  const id = crypto.randomUUID();
  const provider = PROVIDERS[aaguid];
  const elevate = await prepareElevation(db, principal.session!.id);
  const session = db.tx(() => {
    confirm(principal);
    useChallenge(db, challenge);
    assertMayEnroll(principal, rows(db, user.id).length);
    if (db.get('SELECT 1 FROM passkeys WHERE credential_id = ?', credential.id)) throw failed();
    const passkeyName = provider ?? `Passkey ${rows(db, user.id).length + 1}`;
    insertPasskey(db, {
      id, user_id: user.id, credential_id: credential.id, public_key: base64url(credential.publicKey), counter: credential.counter,
      transports: JSON.stringify(credential.transports ?? []), name: passkeyName, aaguid,
      backup_eligible: synced ? 1 : 0, backed_up: credentialBackedUp ? 1 : 0, created_at: Date.now(), last_used_at: null,
    });
    // The new passkey was just used on this device, so it counts as proof for this session.
    const cookie = elevate();
    db.run('UPDATE sessions SET may_enroll = 0 WHERE id = ?', principal.session!.id);
    audit(db, 'PASSKEY_ADDED', principal.meta, user, { passkeyName }, principal);
    return cookie;
  });
  return { passkey: toDto(db.get<PasskeyRow>('SELECT * FROM passkeys WHERE id = ?', id)!), session };
}

export function insertPasskey(db: DB, row: PasskeyRow): void {
  db.run(
    `INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, transports, name, aaguid, backup_eligible, backed_up, created_at, last_used_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    row.id, row.user_id, row.credential_id, row.public_key, row.counter, row.transports, row.name, row.aaguid,
    row.backup_eligible, row.backed_up, row.created_at, row.last_used_at,
  );
}

async function assertionOptions(app: App, kind: 'login' | 'reauthenticate', sessionId?: string, userId?: string) {
  const options = await generateAuthenticationOptions({
    rpID: app.rpId,
    timeout: CEREMONY_TIMEOUT,
    userVerification: 'required',
    allowCredentials: userId ? rows(app.db, userId).map((p) => ({ id: p.credential_id, transports: JSON.parse(p.transports) as never })) : [],
  });
  return { sessionId: await issueChallenge(app, kind, options.challenge, sessionId), options };
}

async function verifyAssertion(app: App, challenge: Challenge, response: AuthenticationResponseJSON): Promise<UserRow> {
  const { db } = app;
  const failed = () => new ApiError(401, 'webauthn_authentication_failed', 'That passkey didn’t work. Try again or use another one.');
  const passkey = typeof response?.id === 'string' ? db.get<PasskeyRow>('SELECT * FROM passkeys WHERE credential_id = ?', response.id) : undefined;
  if (!passkey) throw failed();
  const userHandle = response.response?.userHandle;
  if (userHandle && userHandle !== base64url(utf8(passkey.user_id))) throw failed();
  const result = await verifyAuthenticationResponse({
    response, expectedChallenge: challenge.challenge, expectedOrigin: app.issuer, expectedRPID: app.rpId, requireUserVerification: true,
    credential: { id: passkey.credential_id, publicKey: fromBase64(passkey.public_key), counter: passkey.counter },
  }).catch((error: unknown) => {
    console.warn('Passkey assertion failed', error);
    throw failed();
  });
  if (!result.verified) throw failed();
  useChallenge(db, challenge);
  // Another request could have advanced the counter while the signature was being checked.
  const advanced = db.get(
    'UPDATE passkeys SET counter = ?1, backed_up = ?2, last_used_at = ?3 WHERE id = ?4 AND (counter < ?1 OR (counter = 0 AND ?1 = 0)) RETURNING id',
    result.authenticationInfo.newCounter, result.authenticationInfo.credentialBackedUp ? 1 : 0, Date.now(), passkey.id,
  );
  const user = getUserRow(db, passkey.user_id);
  if (!advanced || !user) throw failed();
  if (user.disabled) throw new ApiError(403, 'user_disabled', 'Your account is disabled');
  return user;
}

export const startLogin = (app: App) => assertionOptions(app, 'login');

export async function finishLogin(app: App, meta: Meta, challengeId: string, response: AuthenticationResponseJSON, remember: boolean) {
  const user = await verifyAssertion(app, await openChallenge(app, 'login', challengeId), response);
  app.accountLimiter.check(`login-user:${user.id}`, 60, 60 * MINUTE);
  const session = await createSession(app, user.id, 'phr', meta, { remember });
  audit(app.db, 'SIGN_IN', meta, user);
  return { user, session };
}

export const startReauthentication = (app: App, principal: Principal) =>
  assertionOptions(app, 'reauthenticate', principal.session!.id, principal.user.id);

export async function finishReauthentication(app: App, principal: Principal, challengeId: string, response: AuthenticationResponseJSON): Promise<SessionCookie> {
  const challenge = await openChallenge(app, 'reauthenticate', challengeId, principal.session!.id);
  const user = await verifyAssertion(app, challenge, response);
  if (user.id !== principal.user.id) throw new ApiError(401, 'webauthn_authentication_failed', 'That passkey belongs to another account');
  const elevate = await prepareElevation(app.db, principal.session!.id);
  confirm(principal);
  return elevate();
}

export function renamePasskey(db: DB, userId: string, id: string, name: unknown): PasskeyDto {
  const trimmed = typeof name === 'string' ? name.trim() : '';
  if (!trimmed || trimmed.length > 50) throw invalid('The name must be 1 to 50 characters');
  const row = db.get<PasskeyRow>('UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ? RETURNING *', trimmed, id, userId);
  if (!row) throw notFound('Passkey');
  return toDto(row);
}

export function deletePasskey(app: App, principal: Principal, id: string): void {
  requireSudo(principal);
  const { db } = app;
  const { user } = principal;
  db.tx(() => {
    const all = rows(db, user.id);
    const passkey = all.find((p) => p.id === id);
    if (!passkey) throw notFound('Passkey');
    if (all.length === 1) throw forbidden('This is your only passkey. Add another one before you remove it.');
    db.run('DELETE FROM passkeys WHERE id = ?', id);
    audit(db, 'PASSKEY_REMOVED', principal.meta, user, { passkeyName: passkey.name }, principal);
  });
}

/** For admins, for example when a user lost a device. Unlike users themselves, they may remove the last one. */
export function deleteUserPasskey(app: App, principal: Principal, user: UserRow, id: string): void {
  app.db.tx(() => {
    const removed = app.db.get<{ name: string }>('DELETE FROM passkeys WHERE id = ? AND user_id = ? RETURNING name', id, user.id);
    if (!removed) throw notFound('Passkey');
    audit(app.db, 'PASSKEY_REMOVED', principal.meta, user, { passkeyName: removed.name }, principal);
  });
}
