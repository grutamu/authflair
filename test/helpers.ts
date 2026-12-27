import { reset } from 'cloudflare:test';
import { exports } from 'cloudflare:workers';

export const ORIGIN = 'https://auth.test';
export const SETUP_TOKEN = 'test-only-setup-token';

const enc = new TextEncoder();
export const b64url = (data: ArrayBuffer | Uint8Array | string) => {
  const bytes = typeof data === 'string' ? enc.encode(data) : new Uint8Array(data as ArrayBuffer);
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
};
export const unb64url = (value: string) => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
export const sha256 = async (data: string | Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data));
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};

export type Json = any;

/** A browser: keeps cookies, sends Origin on writes and never follows redirects. */
export class Browser {
  cookies = new Map<string, string>();
  constructor(public ip = '203.0.113.7') {}

  async fetch(path: string, init: RequestInit & { json?: unknown } = {}): Promise<Response> {
    const { json, ...rest } = init;
    const headers = new Headers(rest.headers);
    if (this.cookies.size) headers.set('cookie', [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '));
    headers.set('cf-connecting-ip', this.ip);
    headers.set('user-agent', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36');
    const method = rest.method ?? (json !== undefined ? 'POST' : 'GET');
    if (method !== 'GET' && !headers.has('origin')) headers.set('origin', ORIGIN);
    if (json !== undefined) headers.set('content-type', 'application/json');
    const response = await exports.default.fetch(new Request(new URL(path, ORIGIN), {
      ...rest, method, headers, redirect: 'manual', ...(json !== undefined ? { body: JSON.stringify(json) } : {}),
    }));
    for (const cookie of response.headers.getSetCookie()) {
      const [pair, ...attributes] = cookie.split('; ');
      const [name, value] = [pair!.slice(0, pair!.indexOf('=')), pair!.slice(pair!.indexOf('=') + 1)];
      if (attributes.includes('Max-Age=0')) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return response;
  }

  async json(path: string, init: RequestInit & { json?: unknown } = {}, expected?: number): Promise<Json> {
    const response = await this.fetch(path, init);
    const body = await response.text();
    if (expected !== undefined ? response.status !== expected : !response.ok) throw new Error(`${init.method ?? ''} ${path} returned ${response.status}: ${body}`);
    return body ? JSON.parse(body) : undefined;
  }

  get(path: string) {
    return this.json(path);
  }
  post(path: string, json: unknown = {}, expected?: number) {
    return this.json(path, { method: 'POST', json }, expected);
  }
}

/** A software passkey, so the tests go through the real WebAuthn verification. */
export class Passkey {
  counter = 0;
  /** Synced passkeys don't count and always report 0. */
  counts = true;
  userHandle = '';
  private constructor(public id: Uint8Array, private key: CryptoKeyPair | { privateKey: CryptoKey }, private cose: Uint8Array) {}

  static async create(): Promise<Passkey> {
    const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const raw = new Uint8Array((await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer);
    const cose = concat(new Uint8Array([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]), raw.slice(1, 33), new Uint8Array([0x22, 0x58, 32]), raw.slice(33));
    return new Passkey(crypto.getRandomValues(new Uint8Array(16)), pair, cose);
  }

  static async fromPkcs8(id: string, privateKey: string, userHandle: string): Promise<Passkey> {
    const key = await crypto.subtle.importKey('pkcs8', unb64url(privateKey), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const passkey = new Passkey(enc.encode(id), { privateKey: key }, new Uint8Array());
    passkey.userHandle = b64url(userHandle);
    return passkey;
  }

  private async authData(flags: number, attested = new Uint8Array(), rpId = new URL(ORIGIN).hostname) {
    if (this.counts) this.counter++;
    const counter = new Uint8Array(4);
    new DataView(counter.buffer).setUint32(0, this.counter);
    return concat(await sha256(rpId), new Uint8Array([flags]), counter, attested);
  }

  async register(options: Json, origin = ORIGIN) {
    this.userHandle = options.user.id;
    const length = new Uint8Array([this.id.length >> 8, this.id.length & 255]);
    const authData = await this.authData(0x45, concat(new Uint8Array(16), length, this.id, this.cose));
    const text = (value: string) => concat(new Uint8Array([0x60 + value.length]), enc.encode(value));
    const attestationObject = concat(
      new Uint8Array([0xa3]), text('fmt'), text('none'), text('attStmt'), new Uint8Array([0xa0]), text('authData'),
      new Uint8Array([0x58, authData.length]), authData,
    );
    const clientDataJSON = b64url(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin, crossOrigin: false }));
    return {
      id: b64url(this.id), rawId: b64url(this.id), type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON, attestationObject: b64url(attestationObject), transports: ['internal'] },
    };
  }

  async authenticate(options: Json, { origin = ORIGIN, flags = 0x05 } = {}) {
    const authData = await this.authData(flags, new Uint8Array(), options.rpId);
    const clientData = enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin, crossOrigin: false }));
    const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.key.privateKey, concat(authData, await sha256(clientData))));
    const integer = (part: Uint8Array) => {
      let start = 0;
      while (start < part.length - 1 && part[start] === 0) start++;
      const trimmed = part.slice(start);
      const body = trimmed[0]! & 0x80 ? concat(new Uint8Array([0]), trimmed) : trimmed;
      return concat(new Uint8Array([2, body.length]), body);
    };
    const sequence = concat(integer(raw.slice(0, 32)), integer(raw.slice(32)));
    return {
      id: b64url(this.id), rawId: b64url(this.id), type: 'public-key', clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(clientData), authenticatorData: b64url(authData),
        signature: b64url(concat(new Uint8Array([0x30, sequence.length]), sequence)), userHandle: this.userHandle,
      },
    };
  }
}

export async function registerPasskey(browser: Browser, counts = true): Promise<Passkey> {
  const passkey = await Passkey.create();
  passkey.counts = counts;
  const { sessionId, options } = await browser.post('/api/webauthn/register/start');
  await browser.post('/api/webauthn/register/finish', { sessionId, response: await passkey.register(options) });
  return passkey;
}

export async function signIn(browser: Browser, passkey: Passkey, query = '', interaction?: string) {
  const { sessionId, options } = await browser.post('/api/webauthn/login/start');
  return browser.post(`/api/webauthn/login/finish${query}`, { sessionId, response: await passkey.authenticate(options), interaction });
}

/** With `interaction`, the passkey is used for that sign-in request, and its new ID is returned. */
export async function reauthenticate(browser: Browser, passkey: Passkey, interaction?: string): Promise<string | undefined> {
  const { sessionId, options } = await browser.post('/api/webauthn/reauthenticate/start');
  return (await browser.post('/api/webauthn/reauthenticate/finish', { sessionId, response: await passkey.authenticate(options), interaction }))?.interaction;
}

export interface Person {
  browser: Browser;
  passkey: Passkey;
  user: Json;
}

/** A fresh instance with one admin who has a passkey. */
export async function setUp(): Promise<Person> {
  await reset();
  const browser = new Browser();
  const user = await browser.post('/api/signup/setup', { setupToken: SETUP_TOKEN, username: 'ada', email: 'ada@example.com', firstName: 'Ada', lastName: 'Lovelace' });
  return { browser, user, passkey: await registerPasskey(browser) };
}

export async function addUser(admin: Browser, username: string, extra: Json = {}): Promise<Person> {
  const user = await admin.post('/api/admin/users', { username, email: `${username}@example.com`, firstName: username, lastName: 'Test', ...extra });
  const { token } = await admin.post(`/api/admin/users/${user.id}/one-time-access-token`, { ttl: '15m' });
  const browser = new Browser('203.0.113.8');
  await browser.post('/api/one-time-access-token', { token });
  return { browser, user, passkey: await registerPasskey(browser) };
}

export const CALLBACK = 'https://app.example.com/callback';

export async function addClient(admin: Browser, extra: Json = {}): Promise<{ id: string; secret: string }> {
  const client = await admin.post('/api/admin/clients', { name: 'Test app', callbackURLs: [CALLBACK], ...extra });
  return { id: client.id, secret: client.createdSecret?.secret };
}

export const authorizeUrl = (clientId: string, params: Record<string, string> = {}) =>
  `/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: CALLBACK, response_type: 'code', scope: 'openid profile email groups', state: 'st', nonce: 'no', ...params })}`;

export const locationOf = (response: Response) => new URL(response.headers.get('location') ?? 'about:blank', ORIGIN);

/** Walks through consent if needed and returns the parameters the app receives. */
export async function authorize(browser: Browser, clientId: string, params: Record<string, string> = {}): Promise<URLSearchParams> {
  let location = locationOf(await browser.fetch(authorizeUrl(clientId, params)));
  if (location.pathname.startsWith('/interaction/')) {
    const id = location.pathname.split('/')[2]!;
    const { step } = await browser.get(`/api/oidc/interactions/${id}`);
    if (step !== 'consent') throw new Error(`Unexpected step ${step}`);
    const answered = await browser.post(`/api/oidc/interactions/${id}`, { action: 'consent' });
    location = locationOf(await browser.fetch(`/authorize?interaction=${answered.id}`));
  }
  return location.searchParams;
}

export async function token(form: Record<string, string>, client: { id: string; secret?: string }, basic = false) {
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '198.51.100.1' };
  const body = new URLSearchParams(form);
  if (basic) headers.authorization = `Basic ${btoa(`${client.id}:${client.secret}`)}`;
  else {
    body.set('client_id', client.id);
    if (client.secret) body.set('client_secret', client.secret);
  }
  const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/token`, { method: 'POST', headers, body }));
  return { status: response.status, body: (await response.json()) as Json };
}

export const exchange = (code: string, client: { id: string; secret?: string }, extra: Record<string, string> = {}, basic = false) =>
  token({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, ...extra }, client, basic);
export const refreshWith = (refreshToken: string, client: { id: string; secret?: string }, extra: Record<string, string> = {}) =>
  token({ grant_type: 'refresh_token', refresh_token: refreshToken, ...extra }, client);

export async function userinfo(accessToken: string) {
  const response = await exports.default.fetch(new Request(`${ORIGIN}/api/oidc/userinfo`, { headers: { authorization: `Bearer ${accessToken}` } }));
  return { status: response.status, body: (await response.json()) as Json, headers: response.headers };
}

export const decode = (jwt: string): Json => JSON.parse(new TextDecoder().decode(unb64url(jwt.split('.')[1]!)));
