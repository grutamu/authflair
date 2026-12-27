import { requireSudo, SUDO_MAX_AGE, type App, type Principal } from '../app.ts';
import type { DB } from '../db.ts';
import { audit } from '../services/audit.ts';
import { callbackUrlsOf, clientMetaDto, getClientRow, mayUseClient, type ClientRow } from '../services/clients.ts';
import type { SessionRow } from '../services/sessions.ts';
import { getUserRow, userSummary, type UserRow } from '../services/users.ts';
import { ApiError, formatCode, fromBase64, fromUtf8, hash, HOUR, MINUTE, normalizeCode, notFound, notSignedIn, OAuthError, randomCode, randomToken, type Meta } from '../util.ts';
import { OIDC_SCOPES } from '../../shared/scopes.ts';
import { authenticateClient, readForm, uniqueParams } from './client-auth.ts';
import { matchCallbackUrl } from './redirect.ts';
import type { DeviceCodeRow } from './tokens.ts';

const CODE_TTL = MINUTE;
const INTERACTION_TTL = HOUR;
const MAX_REQUEST_SIZE = 6 * 1024;
/** How long a proof counts for a request that asked for one, so nobody has to use their passkey twice in a row. */
const PROOF_TTL = 5 * MINUTE;

export interface AuthorizeRequest {
  clientId: string;
  redirectUri: string;
  responseMode: 'query' | 'fragment' | 'form_post';
  scopes: string[];
  state?: string;
  nonce?: string;
  codeChallenge?: string;
  prompt: string[];
  maxAge?: number;
}

/**
 * A sign-in request the user still has to act on. The browser carries it, signed and tied to its cookie.
 * It says what was asked and answered, never that someone is signed in.
 */
interface Interaction {
  request: AuthorizeRequest;
  createdAt: number;
  /** The session the user chose to continue with. */
  accountSession?: string;
  /** The user who gave permission. */
  consentUser?: string;
  /** A passkey used for this very request. Using it for something else in the meantime must not count. */
  proof?: { session: string; at: number };
  denied?: boolean;
}

export interface Browser {
  session?: SessionRow;
  user?: UserRow;
  /** Secret from the cookie that ties an interaction to the browser that started it. */
  secret?: string;
}

export type AuthorizeOutcome =
  /** Hands the result to the app through its callback URL. */
  | { type: 'respond'; redirectUri: string; mode: AuthorizeRequest['responseMode']; params: Record<string, string> }
  /** The user has to do something first. `secret` is set when the browser needs a new cookie. */
  | { type: 'interact'; interactionId: string; secret?: string }
  /** The request can't be trusted enough to send the user back to the app. */
  | { type: 'error'; code: string };

export type InteractionStep = 'login' | 'select_account' | 'reauthenticate' | 'consent' | 'denied' | 'done';

function filterScopes(raw: string | undefined): string[] {
  const requested = new Set((raw ?? '').split(' '));
  return OIDC_SCOPES.filter((scope) => requested.has(scope));
}

type Parsed = { ok: true; request: AuthorizeRequest; client: ClientRow } | { ok: false; outcome: AuthorizeOutcome };

function parseRequest(app: App, search: URLSearchParams): Parsed {
  const fatal = (code: string): Parsed => ({ ok: false, outcome: { type: 'error', code } });
  if (search.toString().length > MAX_REQUEST_SIZE) return fatal('invalid_request');
  let params: Map<string, string>;
  try {
    params = uniqueParams(search);
  } catch {
    return fatal('invalid_request');
  }
  const get = (name: string) => params.get(name) || undefined;

  const client = getClientRow(app.db, get('client_id') ?? '');
  if (!client) return fatal('invalid_client');
  if (client.disabled) return fatal('client_disabled');
  const redirectUri = get('redirect_uri');
  if (!redirectUri || !matchCallbackUrl(callbackUrlsOf(client), redirectUri)) {
    return fatal('invalid_redirect_uri');
  }

  // From here on the callback URL is known to belong to the client, so errors go back to it.
  if (params.has('request')) {
    // Request objects are not supported, but the refusal should still arrive the way the app asked for in it.
    const wanted = readRequestObject(params.get('request')!);
    for (const name of ['response_mode', 'state']) if (!get(name) && typeof wanted[name] === 'string') params.set(name, wanted[name]);
  }
  const mode = get('response_mode');
  const responseMode = mode === 'fragment' || mode === 'form_post' ? mode : 'query';
  const state = get('state');
  const fail = (error: string, description: string): Parsed => ({
    ok: false,
    outcome: respond(app, { redirectUri, responseMode, state }, { error, error_description: description }),
  });

  if (mode && mode !== responseMode) return fail('invalid_request', 'The response_mode is not supported');
  // RFC 6749 only allows printable characters here.
  if (/[^\x20-\x7e]/.test((state ?? '') + (get('nonce') ?? ''))) return fail('invalid_request', 'The state or nonce contains characters that are not allowed');
  if (params.has('request')) return fail('request_not_supported', 'Request objects are not supported');
  if (params.has('request_uri')) return fail('request_uri_not_supported', 'Request URIs are not supported');
  if (get('response_type') !== 'code') return fail('unsupported_response_type', 'Only the code response type is supported');
  if (params.has('resource')) return fail('invalid_target', 'Custom API resources are not supported');

  const codeChallenge = get('code_challenge');
  if (codeChallenge && get('code_challenge_method') !== 'S256') return fail('invalid_request', 'The code_challenge_method must be S256');
  if (codeChallenge && !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return fail('invalid_request', 'The code_challenge is not valid');
  if (!codeChallenge && (client.is_public || client.pkce_enabled)) return fail('invalid_request', 'This app has to use PKCE');

  const prompt = (get('prompt') ?? '').split(' ').filter(Boolean);
  if (prompt.some((value) => !['none', 'login', 'consent', 'select_account'].includes(value))) return fail('invalid_request', 'The prompt value is not supported');
  if (prompt.includes('none') && prompt.length > 1) return fail('invalid_request', 'prompt=none cannot be combined with other values');

  const maxAge = get('max_age');
  if (maxAge !== undefined && !/^\d{1,9}$/.test(maxAge)) return fail('invalid_request', 'max_age must be a non-negative integer');

  return {
    ok: true,
    client,
    request: {
      clientId: client.id, redirectUri, responseMode, scopes: filterScopes(get('scope')), state, nonce: get('nonce'), codeChallenge, prompt,
      maxAge: maxAge === undefined ? undefined : Number(maxAge),
    },
  };
}

/** Only for telling an app where to send the refusal. Nothing in here is ever acted on. */
function readRequestObject(jwt: string): Record<string, unknown> {
  try {
    const payload: unknown = JSON.parse(fromUtf8(fromBase64(jwt.split('.')[1] ?? '')));
    return typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function respond(app: App, request: Pick<AuthorizeRequest, 'redirectUri' | 'responseMode' | 'state'>, params: Record<string, string>): AuthorizeOutcome {
  return {
    type: 'respond', redirectUri: request.redirectUri, mode: request.responseMode,
    params: { ...params, ...(request.state ? { state: request.state } : {}), iss: app.issuer },
  };
}

const hasConsent = (db: DB, userId: string, clientId: string, scopes: string[]) => {
  const row = db.get<{ scopes: string }>('SELECT scopes FROM consents WHERE user_id = ? AND client_id = ?', userId, clientId);
  const granted = row?.scopes.split(' ') ?? [];
  return row !== undefined && scopes.every((scope) => granted.includes(scope));
};

/**
 * The next thing the user has to do. It is always derived from the current session, never remembered as done,
 * so switching accounts halfway can't carry one user's answers over to another.
 */
function nextStep(app: App, request: AuthorizeRequest, client: ClientRow, browser: Browser, interaction?: Interaction): InteractionStep {
  const { session, user } = browser;
  if (interaction?.denied) return 'denied';
  if (!session || !user) return 'login';
  if (request.prompt.includes('select_account') && interaction?.accountSession !== session.id) return 'select_account';
  if (!mayUseClient(app.db, user.id, client.id)) return 'denied';

  const proven = interaction?.proof?.session === session.id && Date.now() - interaction.proof.at < PROOF_TTL;
  const tooOld = request.maxAge !== undefined && Date.now() - session.authenticated_at >= request.maxAge * 1000;
  // A login code or another device doesn't count as proof (compare GHSA-hp74-gm6m-2qm5).
  if ((request.prompt.includes('login') || tooOld || client.requires_reauthentication) && !proven) return 'reauthenticate';
  // Offline access outlives the session, so a stolen session cookie must not be enough to get it, also for apps that were allowed before.
  if (request.scopes.includes('offline_access') && Date.now() - session.sudo_at > SUDO_MAX_AGE) return 'reauthenticate';

  if (interaction?.consentUser === user.id) return 'done';
  const known = hasConsent(app.db, user.id, client.id, request.scopes);
  // Someone with a stolen cookie may not let new apps in, or give an app more than it had. That includes apps nobody is asked about.
  if (!known && Date.now() - session.authenticated_at > SUDO_MAX_AGE) return 'reauthenticate';
  return (known || client.skip_consent) && !request.prompt.includes('consent') ? 'done' : 'consent';
}

async function issueCode(app: App, request: AuthorizeRequest, client: ClientRow, browser: Required<Pick<Browser, 'session' | 'user'>>, meta: Meta): Promise<AuthorizeOutcome> {
  const { db } = app;
  const { session, user } = browser;
  // Every code is stored and logged, so there is a limit to how many one account can ask for.
  // The lower limit per app keeps a broken or malicious one from using up what the others need.
  app.accountLimiter.check(`authorize:${user.id}:${client.id}`, 30, MINUTE);
  app.accountLimiter.check(`authorize-hour:${user.id}:${client.id}`, 200, HOUR);
  app.accountLimiter.check(`authorize:${user.id}`, 90, MINUTE);
  app.accountLimiter.check(`authorize-hour:${user.id}`, 600, HOUR);
  const code = randomToken();
  const codeHash = await hash(code);
  db.tx(() => {
    const known = hasConsent(db, user.id, client.id, request.scopes);
    recordConsent(db, user.id, client.id, request.scopes);
    if (request.codeChallenge && !client.pkce_supported) db.run('UPDATE clients SET pkce_supported = 1 WHERE id = ?', client.id);
    db.run(
      `INSERT INTO auth_codes (code_hash, client_id, user_id, session_id, redirect_uri, scope, nonce, code_challenge, auth_time, amr, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      codeHash, client.id, user.id, session.id, request.redirectUri, request.scopes.join(' '), request.nonce ?? null,
      request.codeChallenge ?? null, session.authenticated_at, session.amr, Date.now() + CODE_TTL,
    );
    audit(db, known ? 'CLIENT_AUTHORIZATION' : 'NEW_CLIENT_AUTHORIZATION', meta, user, { clientID: client.id, clientName: client.name });
  });
  return respond(app, request, { code });
}

function recordConsent(db: DB, userId: string, clientId: string, scopes: string[]): void {
  const existing = db.get<{ scopes: string }>('SELECT scopes FROM consents WHERE user_id = ? AND client_id = ?', userId, clientId);
  const merged = [...new Set([...(existing?.scopes.split(' ').filter(Boolean) ?? []), ...scopes])].join(' ');
  db.run(
    `INSERT INTO consents (user_id, client_id, scopes, last_used_at) VALUES (?, ?, ?, ?)
     ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = excluded.scopes, last_used_at = excluded.last_used_at`,
    userId, clientId, merged, Date.now(),
  );
}

const seal = (app: App, interaction: Interaction, secret: string) =>
  app.sealer.seal(interaction, `interaction:${secret}`, Math.max(1, interaction.createdAt + INTERACTION_TTL - Date.now()));

/** Opens an interaction, and checks again that the app and its callback URL are still registered. */
async function openInteraction(app: App, id: string, secret: string | undefined) {
  const interaction = secret ? await app.sealer.open<Interaction>(id, `interaction:${secret}`) : undefined;
  const client = interaction && getClientRow(app.db, interaction.request.clientId);
  if (!interaction || !client || client.disabled || !matchCallbackUrl(callbackUrlsOf(client), interaction.request.redirectUri)) return undefined;
  return { interaction, client, request: interaction.request };
}

export async function handleAuthorize(app: App, params: URLSearchParams, browser: Browser, meta: Meta): Promise<AuthorizeOutcome> {
  let interaction: Interaction | undefined;
  let request: AuthorizeRequest;
  let client: ClientRow;

  const interactionId = params.get('interaction');
  if (interactionId) {
    const opened = await openInteraction(app, interactionId, browser.secret);
    if (!opened) return { type: 'error', code: 'interaction_expired' };
    ({ interaction, request, client } = opened);
  } else {
    const parsed = parseRequest(app, params);
    if (!parsed.ok) return parsed.outcome;
    ({ request, client } = parsed);
  }

  const step = nextStep(app, request, client, browser, interaction);
  if (step === 'done') return issueCode(app, request, client, { session: browser.session!, user: browser.user! }, meta);
  if (request.prompt.includes('none')) {
    const error = { login: 'login_required', reauthenticate: 'login_required', select_account: 'account_selection_required', consent: 'consent_required', denied: 'access_denied' }[step];
    return respond(app, request, { error, error_description: 'The user has to interact with the sign-in page' });
  }
  if (interaction?.denied) return respond(app, request, { error: 'access_denied', error_description: 'The user denied the request' });
  // A user without access is told so here instead of sent back, so they can switch to an account that has it.
  if (interactionId) return { type: 'interact', interactionId };

  const secret = browser.secret ?? randomToken();
  return { type: 'interact', interactionId: await seal(app, { request, createdAt: Date.now() }, secret), secret: browser.secret ? undefined : secret };
}

async function requireInteraction(app: App, id: string, browser: Browser) {
  const opened = await openInteraction(app, id, browser.secret);
  if (!opened) throw new ApiError(404, 'interaction_expired', 'This sign-in request has expired. Go back to the app and try again.');
  return opened;
}

/** Notes that this session was just proven with a passkey for this request. Returns the ID that replaces the old one. */
export async function recordProof(app: App, id: string, secret: string | undefined, session: string): Promise<string | undefined> {
  const opened = await openInteraction(app, id, secret);
  return opened && seal(app, { ...opened.interaction, proof: { session, at: Date.now() } }, secret!);
}

export async function getInteraction(app: App, id: string, browser: Browser) {
  const { interaction, client, request } = await requireInteraction(app, id, browser);
  return {
    id,
    step: nextStep(app, request, client, browser, interaction),
    client: clientMetaDto(client),
    scopes: request.scopes,
    user: browser.user ? userSummary(browser.user) : null,
  };
}
export type InteractionDto = Awaited<ReturnType<typeof getInteraction>>;

/** Returns the interaction with the answer in it, under a new ID that replaces the old one. */
export async function answerInteraction(app: App, id: string, browser: Browser, principal: Principal | undefined, answer: { action?: unknown; scopes?: unknown }): Promise<InteractionDto> {
  const { interaction, client, request } = await requireInteraction(app, id, browser);
  const step = nextStep(app, request, client, browser, interaction);
  const wrongStep = () => new ApiError(409, 'validation_failed', 'This step is no longer needed. Reload the page.');

  let answered: Interaction;
  if (answer.action === 'deny') {
    answered = { ...interaction, denied: true };
  } else if (!principal?.session) {
    throw notSignedIn();
  } else if (answer.action === 'continue') {
    if (step !== 'select_account') throw wrongStep();
    answered = { ...interaction, accountSession: principal.session.id };
  } else if (answer.action === 'consent') {
    // Took too long to decide, so the page has to ask for the passkey again first.
    if (step === 'reauthenticate') return getInteraction(app, id, browser);
    if (step !== 'consent') throw wrongStep();
    const scopes = narrowScopes(request.scopes, answer.scopes);
    answered = { ...interaction, consentUser: principal.user.id, request: { ...request, scopes } };
  } else {
    throw new ApiError(400, 'validation_failed', 'Unknown action');
  }
  return getInteraction(app, await seal(app, answered, browser.secret!), browser);
}

/** The user may only remove scopes, never add any, and signing in doesn't work without openid. */
function narrowScopes(requested: string[], approved: unknown): string[] {
  if (approved === undefined) return requested;
  if (!Array.isArray(approved)) throw new ApiError(400, 'validation_failed', 'scopes must be a list');
  return requested.filter((scope) => scope === 'openid' || approved.includes(scope));
}

// Device authorization grant (RFC 8628)

const DEVICE_CODE_TTL = 15 * MINUTE;
/** Per app, so one app can't use up what the others need. */
const MAX_DEVICE_CODES = 100;

export async function startDeviceAuthorization(app: App, request: Request, meta: Meta) {
  const form = await readForm(request);
  const client = await authenticateClient(app, request, form, meta.ip);
  if (!client.device_code_enabled) throw new OAuthError('unauthorized_client', 'This app may not use the device code flow');
  const live = app.db.get<{ n: number }>('SELECT COUNT(*) AS n FROM device_codes WHERE client_id = ? AND expires_at > ?', client.id, Date.now())!.n;
  if (live >= MAX_DEVICE_CODES) throw new OAuthError('temporarily_unavailable', 'Too many devices are waiting to sign in', 503);
  const deviceCode = randomToken();
  const userCode = randomCode(8);
  const codeHash = await hash(deviceCode);
  app.db.run(
    'INSERT INTO device_codes (code_hash, user_code, client_id, scope, expires_at) VALUES (?, ?, ?, ?, ?)',
    codeHash, userCode, client.id, filterScopes(form.get('scope')).join(' '), Date.now() + DEVICE_CODE_TTL,
  );
  const shown = formatCode(userCode);
  return {
    device_code: deviceCode,
    user_code: shown,
    verification_uri: `${app.issuer}/device`,
    verification_uri_complete: `${app.issuer}/device?code=${shown}`,
    expires_in: DEVICE_CODE_TTL / 1000,
    interval: 5,
  };
}

function findDeviceCode(app: App, principal: Principal, code: string) {
  const row = app.db.get<DeviceCodeRow>(`SELECT * FROM device_codes WHERE user_code = ? AND status = 'pending' AND expires_at > ?`, normalizeCode(code), Date.now());
  const client = row && getClientRow(app.db, row.client_id);
  if (!row || !client || client.disabled || !client.device_code_enabled) throw new ApiError(400, 'oidc_invalid_device_code', 'This code is invalid or has expired');
  if (!mayUseClient(app.db, principal.user.id, client.id)) throw new ApiError(403, 'oidc_access_denied', `You don’t have access to ${client.name}`);
  return { row, client, scopes: row.scope.split(' ').filter(Boolean) };
}

export function inspectDeviceCode(app: App, principal: Principal, code: string) {
  const { client, scopes } = findDeviceCode(app, principal, code);
  return { client: clientMetaDto(client), scope: scopes, reauthenticationRequired: !!client.requires_reauthentication };
}

export function decideDeviceCode(app: App, principal: Principal, code: string, input: { approve: boolean; scopes?: unknown }): void {
  const { db } = app;
  const { row, client, scopes } = findDeviceCode(app, principal, code);
  if (!input.approve) {
    db.run(`UPDATE device_codes SET status = 'denied' WHERE code_hash = ?`, row.code_hash);
    return;
  }
  requireSudo(principal, client.requires_reauthentication ? MINUTE : undefined);
  // Read again, because proving the passkey just now moved auth_time.
  const session = principal.session!;
  const user = getUserRow(db, principal.user.id);
  if (!user) throw notFound('User');
  const approved = narrowScopes(scopes, input.scopes);
  db.tx(() => {
    const known = hasConsent(db, user.id, client.id, approved);
    recordConsent(db, user.id, client.id, approved);
    db.run(
      `UPDATE device_codes SET status = 'approved', user_id = ?, session_id = ?, scope = ?, auth_time = ?, amr = ? WHERE code_hash = ?`,
      user.id, session.id, approved.join(' '), session.authenticated_at, session.amr, row.code_hash,
    );
    audit(db, known ? 'DEVICE_CODE_AUTHORIZATION' : 'NEW_DEVICE_CODE_AUTHORIZATION', principal.meta, user, { clientID: client.id, clientName: client.name });
  });
}
