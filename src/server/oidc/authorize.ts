import { requireSudo, type App, type Principal } from '../app.ts';
import type { DB } from '../db.ts';
import { audit } from '../services/audit.ts';
import { callbackUrlsOf, clientMetaDto, getClientRow, mayUseClient, type ClientRow } from '../services/clients.ts';
import type { SessionRow } from '../services/sessions.ts';
import { getUserRow, userSummary, type UserRow } from '../services/users.ts';
import { ApiError, formatCode, hash, HOUR, MINUTE, normalizeCode, notFound, notSignedIn, OAuthError, randomCode, randomToken, type Meta } from '../util.ts';
import { OIDC_SCOPES } from '../../shared/scopes.ts';
import { authenticateClient, readForm, uniqueParams } from './client-auth.ts';
import { matchCallbackUrl } from './redirect.ts';
import type { DeviceCodeRow } from './tokens.ts';

const CODE_TTL = MINUTE;
const INTERACTION_TTL = HOUR;
const MAX_REQUEST_SIZE = 8 * 1024;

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

interface InteractionRow {
  id: string;
  browser_hash: string;
  client_id: string;
  request: string;
  account_session: string | null;
  consent_user: string | null;
  denied: number;
  created_at: number;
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
  | { type: 'error'; code: string; message: string };

export type InteractionStep = 'login' | 'select_account' | 'reauthenticate' | 'consent' | 'denied' | 'done';

function filterScopes(raw: string | undefined): string[] {
  const requested = new Set((raw ?? '').split(' '));
  return OIDC_SCOPES.filter((scope) => requested.has(scope));
}

type Parsed = { ok: true; request: AuthorizeRequest; client: ClientRow } | { ok: false; outcome: AuthorizeOutcome };

function parseRequest(app: App, search: URLSearchParams): Parsed {
  const fatal = (code: string, message: string): Parsed => ({ ok: false, outcome: { type: 'error', code, message } });
  if (search.toString().length > MAX_REQUEST_SIZE) return fatal('invalid_request', 'The sign-in request is too large.');
  let params: Map<string, string>;
  try {
    params = uniqueParams(search);
  } catch (error) {
    return fatal('invalid_request', error instanceof OAuthError ? error.description : 'The sign-in request is invalid.');
  }
  const get = (name: string) => params.get(name) || undefined;

  const client = getClientRow(app.db, get('client_id') ?? '');
  if (!client) return fatal('invalid_client', 'The app that sent you here is not registered.');
  if (client.disabled) return fatal('client_disabled', `${client.name} is currently disabled.`);
  const redirectUri = get('redirect_uri');
  if (!redirectUri || !matchCallbackUrl(callbackUrlsOf(client), redirectUri)) {
    return fatal('invalid_redirect_uri', `The callback URL ${client.name} sent is not registered for it.`);
  }

  // From here on the callback URL is known to belong to the client, so errors go back to it.
  const mode = get('response_mode');
  const responseMode = mode === 'fragment' || mode === 'form_post' ? mode : 'query';
  const state = get('state');
  const fail = (error: string, description: string): Parsed => ({
    ok: false,
    outcome: respond(app, { redirectUri, responseMode, state }, { error, error_description: description }),
  });

  if (mode && mode !== responseMode) return fail('invalid_request', 'The response_mode is not supported');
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
function nextStep(app: App, request: AuthorizeRequest, client: ClientRow, browser: Browser, interaction?: InteractionRow): InteractionStep {
  const { session, user } = browser;
  if (interaction?.denied) return 'denied';
  if (!session || !user) return 'login';
  if (request.prompt.includes('select_account') && interaction?.account_session !== session.id) return 'select_account';
  if (!mayUseClient(app.db, user.id, client.id)) return 'denied';

  const provenSinceRequest = interaction !== undefined && session.authenticated_at > interaction.created_at;
  const tooOld = request.maxAge !== undefined && Date.now() - session.authenticated_at >= request.maxAge * 1000;
  if ((request.prompt.includes('login') || client.requires_reauthentication || tooOld) && !provenSinceRequest) return 'reauthenticate';

  if (interaction?.consent_user === user.id) return 'done';
  if (request.prompt.includes('consent')) return 'consent';
  return client.skip_consent || hasConsent(app.db, user.id, client.id, request.scopes) ? 'done' : 'consent';
}

async function issueCode(app: App, request: AuthorizeRequest, client: ClientRow, browser: Required<Pick<Browser, 'session' | 'user'>>, meta: Meta, interactionId?: string): Promise<AuthorizeOutcome> {
  const { db } = app;
  const { session, user } = browser;
  const code = randomToken();
  const codeHash = await hash(code);
  db.tx(() => {
    if (interactionId && !db.get('DELETE FROM interactions WHERE id = ? RETURNING id', interactionId)) {
      throw new ApiError(400, 'not_found', 'This sign-in request was already used');
    }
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

async function loadInteraction(db: DB, id: string, secret: string | undefined): Promise<InteractionRow | undefined> {
  const browserHash = await hash(secret ?? '');
  return db.get<InteractionRow>('SELECT * FROM interactions WHERE id = ? AND browser_hash = ? AND expires_at > ?', id, browserHash, Date.now());
}

export async function handleAuthorize(app: App, params: URLSearchParams, browser: Browser, meta: Meta): Promise<AuthorizeOutcome> {
  const { db } = app;
  let interaction: InteractionRow | undefined;
  let request: AuthorizeRequest;
  let client: ClientRow;

  const interactionId = params.get('interaction');
  if (interactionId) {
    interaction = await loadInteraction(db, interactionId, browser.secret);
    const found = interaction && getClientRow(db, interaction.client_id);
    if (!interaction || !found || found.disabled) {
      return { type: 'error', code: 'interaction_expired', message: 'This sign-in request has expired. Go back to the app and try again.' };
    }
    request = JSON.parse(interaction.request) as AuthorizeRequest;
    client = found;
  } else {
    const parsed = parseRequest(app, params);
    if (!parsed.ok) return parsed.outcome;
    ({ request, client } = parsed);
  }

  const step = nextStep(app, request, client, browser, interaction);
  if (step === 'done') return issueCode(app, request, client, { session: browser.session!, user: browser.user! }, meta, interaction?.id);
  if (request.prompt.includes('none')) {
    const error = { login: 'login_required', reauthenticate: 'login_required', select_account: 'account_selection_required', consent: 'consent_required', denied: 'access_denied' }[step];
    return respond(app, request, { error, error_description: 'The user has to interact with the sign-in page' });
  }
  if (step === 'denied') {
    if (interaction?.denied) {
      db.run('DELETE FROM interactions WHERE id = ?', interaction.id);
      return respond(app, request, { error: 'access_denied', error_description: 'The user denied the request' });
    }
    // Shown here instead of returned to the app, so the user can switch to an account that has access.
  }
  if (interaction) return { type: 'interact', interactionId: interaction.id };

  const secret = browser.secret ?? randomToken();
  const id = randomToken(32);
  const browserHash = await hash(secret);
  const now = Date.now();
  db.run(
    'INSERT INTO interactions (id, browser_hash, client_id, request, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
    id, browserHash, client.id, JSON.stringify(request), now, now + INTERACTION_TTL,
  );
  return { type: 'interact', interactionId: id, secret: browser.secret ? undefined : secret };
}

async function requireInteraction(app: App, id: string, browser: Browser) {
  const interaction = await loadInteraction(app.db, id, browser.secret);
  const client = interaction && getClientRow(app.db, interaction.client_id);
  if (!interaction || !client) throw new ApiError(404, 'interaction_expired', 'This sign-in request has expired. Go back to the app and try again.');
  return { interaction, client, request: JSON.parse(interaction.request) as AuthorizeRequest };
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

export async function answerInteraction(app: App, id: string, browser: Browser, answer: { action?: unknown; scopes?: unknown }): Promise<InteractionDto> {
  const { db } = app;
  const { interaction, client, request } = await requireInteraction(app, id, browser);
  const step = nextStep(app, request, client, browser, interaction);
  const wrongStep = () => new ApiError(409, 'validation_failed', 'This step is no longer needed. Reload the page.');

  if (answer.action === 'deny') {
    db.run('UPDATE interactions SET denied = 1 WHERE id = ?', id);
  } else if (!browser.user) {
    throw notSignedIn();
  } else if (answer.action === 'continue') {
    if (step !== 'select_account') throw wrongStep();
    db.run('UPDATE interactions SET account_session = ? WHERE id = ?', browser.session!.id, id);
  } else if (answer.action === 'consent') {
    if (step !== 'consent') throw wrongStep();
    const scopes = narrowScopes(request.scopes, answer.scopes);
    db.tx(() => {
      db.run('UPDATE interactions SET consent_user = ?, request = ? WHERE id = ?', browser.user!.id, JSON.stringify({ ...request, scopes }), id);
    });
  } else {
    throw new ApiError(400, 'validation_failed', 'Unknown action');
  }
  return getInteraction(app, id, browser);
}

/** The user may only remove scopes, never add any, and signing in doesn't work without openid. */
function narrowScopes(requested: string[], approved: unknown): string[] {
  if (approved === undefined) return requested;
  if (!Array.isArray(approved)) throw new ApiError(400, 'validation_failed', 'scopes must be a list');
  return requested.filter((scope) => scope === 'openid' || approved.includes(scope));
}

// Device authorization grant (RFC 8628)

const DEVICE_CODE_TTL = 15 * MINUTE;

export async function startDeviceAuthorization(app: App, request: Request, meta: Meta) {
  const form = await readForm(request);
  const client = await authenticateClient(app, request, form, meta.ip);
  if (!client.device_code_enabled) throw new OAuthError('unauthorized_client', 'This app may not use the device code flow');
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
  if (!row || !client || client.disabled) throw new ApiError(400, 'oidc_invalid_device_code', 'This code is invalid or has expired');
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
  if (client.requires_reauthentication) requireSudo(principal, MINUTE);
  // Read again, because proving the passkey just now moved auth_time.
  const session = principal.session!;
  const user = getUserRow(db, principal.user.id);
  if (!user) throw notFound('User');
  const approved = narrowScopes(scopes, input.scopes);
  db.tx(() => {
    const known = hasConsent(db, user.id, client.id, approved);
    recordConsent(db, user.id, client.id, approved);
    db.run(
      `UPDATE device_codes SET status = 'approved', user_id = ?, scope = ?, auth_time = ?, amr = ? WHERE code_hash = ?`,
      user.id, approved.join(' '), session.authenticated_at, session.amr, row.code_hash,
    );
    audit(db, known ? 'DEVICE_CODE_AUTHORIZATION' : 'NEW_DEVICE_CODE_AUTHORIZATION', principal.meta, user, { clientID: client.id, clientName: client.name });
  });
}
