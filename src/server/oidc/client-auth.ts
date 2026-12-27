import bcrypt from 'bcryptjs';
import type { App } from '../app.ts';
import { getClientRow, secretRows, type ClientRow } from '../services/clients.ts';
import { fromBase64, fromUtf8, hash, OAuthError, rateLimitKey, safeEqual } from '../util.ts';

/** Reads a form-encoded protocol request. RFC 6749 forbids repeating a parameter. */
export async function readForm(request: Request): Promise<Map<string, string>> {
  if (!/^application\/x-www-form-urlencoded\b/i.test(request.headers.get('content-type') ?? '')) {
    throw new OAuthError('invalid_request', 'The request body must be application/x-www-form-urlencoded');
  }
  const body = await request.text();
  if (body.length > 64 * 1024) throw new OAuthError('invalid_request', 'The request is too large', 413);
  return uniqueParams(new URLSearchParams(body));
}

export function uniqueParams(params: URLSearchParams): Map<string, string> {
  const out = new Map<string, string>();
  for (const [key, value] of params) {
    if (out.has(key)) throw new OAuthError('invalid_request', `The parameter "${key.slice(0, 50)}" is repeated`);
    out.set(key, value);
  }
  return out;
}

const unauthorized = () => new OAuthError('invalid_client', 'Client authentication failed', 401);

function credentials(request: Request, form: Map<string, string>): { id: string; secret?: string } {
  const header = request.headers.get('authorization');
  if (header && /^basic /i.test(header)) {
    if (form.has('client_secret')) throw new OAuthError('invalid_request', 'Use only one client authentication method');
    let pair: string;
    try {
      pair = fromUtf8(fromBase64(header.slice(6).trim()));
    } catch {
      throw unauthorized();
    }
    const colon = pair.indexOf(':');
    if (colon < 0) throw unauthorized();
    // RFC 6749 section 2.3.1 form-encodes both parts first.
    const decode = (value: string) => {
      try {
        return decodeURIComponent(value.replaceAll('+', ' '));
      } catch {
        return value;
      }
    };
    const id = decode(pair.slice(0, colon));
    if (form.has('client_id') && form.get('client_id') !== id) throw new OAuthError('invalid_request', 'The client IDs do not match');
    return { id, secret: decode(pair.slice(colon + 1)) };
  }
  const id = form.get('client_id');
  if (!id) throw unauthorized();
  return { id, secret: form.get('client_secret') || undefined };
}

/** bcrypt is slow on purpose, so a secret that matched once is remembered by its SHA-256 for as long as this instance lives. */
const verifiedBcrypt = new Map<string, string>();

async function secretMatches(app: App, client: ClientRow, secret: string, ip: string): Promise<boolean> {
  const digest = await hash(secret);
  const active = secretRows(app.db, client.id).filter((row) => row.expires_at === null || row.expires_at > Date.now());
  if (active.some((row) => row.algorithm === 'sha256' && safeEqual(row.hash, digest))) return true;
  for (const row of active.filter((row) => row.algorithm === 'bcrypt')) {
    const known = verifiedBcrypt.get(row.hash);
    if (known) {
      if (safeEqual(known, digest)) return true;
      continue;
    }
    // Comparing is expensive, so guesses are limited per network and per app.
    app.limiter.check(`bcrypt:${rateLimitKey(ip)}`, 10, 60_000);
    app.limiter.check(`bcrypt-client:${client.id}`, 30, 60_000);
    if (await bcrypt.compare(secret, row.hash)) {
      verifiedBcrypt.set(row.hash, digest);
      return true;
    }
  }
  return false;
}

/** Authenticates a confidential client by its secret. A public client is only identified, PKCE protects its codes. */
export async function authenticateClient(app: App, request: Request, form: Map<string, string>, ip: string): Promise<ClientRow> {
  const { id, secret } = credentials(request, form);
  const client = getClientRow(app.db, id);
  if (!client || client.disabled) throw unauthorized();
  if (client.is_public) {
    if (secret) throw unauthorized();
    return client;
  }
  if (!secret || !(await secretMatches(app, client, secret, ip))) throw unauthorized();
  return client;
}
