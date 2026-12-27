export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

/** An error whose message is safe to show to the caller. */
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public fields?: { field: string; code: string; message: string }[],
    public retryAfter?: number,
  ) {
    super(message);
  }
}

/** An RFC 6749 error from a protocol endpoint. */
export class OAuthError extends Error {
  constructor(
    public error: string,
    public description: string,
    public status = 400,
  ) {
    super(`${error}: ${description}`);
  }
}

export const notFound = (what: string) => new ApiError(404, 'not_found', `${what} not found`);
export const invalid = (message: string) => new ApiError(400, 'validation_failed', message);
export const inUse = (what: string) => new ApiError(409, 'already_in_use', `${what} is already in use`);
export const notSignedIn = () => new ApiError(401, 'not_signed_in', 'You are not signed in');
export const forbidden = (message = 'You are not allowed to do this') => new ApiError(403, 'forbidden', message);

const encoder = new TextEncoder();
const decoder = new TextDecoder();
export const utf8 = (value: string): Uint8Array<ArrayBuffer> => encoder.encode(value) as Uint8Array<ArrayBuffer>;
export const fromUtf8 = (value: Uint8Array) => decoder.decode(value);

export function base64url(bytes: ArrayBuffer | Uint8Array): string {
  return base64(bytes).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

export function base64(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < view.length; i += 0x8000) binary += String.fromCharCode(...view.subarray(i, i + 0x8000));
  return btoa(binary);
}

export function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/'));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export async function sha256(value: string | Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', typeof value === 'string' ? utf8(value) : value));
}

/** Hex SHA-256. Every secret Authflair stores has enough entropy that a plain hash is sufficient. */
export async function hash(value: string): Promise<string> {
  return Array.from(await sha256(value), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function safeEqual(a: string, b: string): boolean {
  const left = utf8(a);
  const right = utf8(b);
  let diff = left.length ^ right.length;
  for (let i = 0; i < left.length; i++) diff |= left[i]! ^ (right[i % (right.length || 1)] ?? 0);
  return diff === 0;
}

const ALPHANUMERIC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
/** No characters that are easily confused when a person reads or types them. */
const UNAMBIGUOUS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

function randomFrom(alphabet: string, length: number): string {
  const limit = 256 - (256 % alphabet.length);
  let out = '';
  while (out.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length * 2))) {
      if (byte < limit && out.length < length) out += alphabet[byte % alphabet.length];
    }
  }
  return out;
}

export const randomToken = (length = 43) => randomFrom(ALPHANUMERIC, length);
export const randomCode = (length: number) => randomFrom(UNAMBIGUOUS, length);
export const normalizeCode = (code: string) => code.toUpperCase().replace(/[^A-Z0-9]/g, '');
export const formatCode = (code: string) => code.replace(/(.{4})(?=.)/g, '$1-');

export const iso = (ms: number) => new Date(ms).toISOString();
export const isoOrNull = (ms: number | null | undefined) => (ms == null ? null : iso(ms));

export const isUuid = (value: string) =>
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);

/**
 * Fixed-window limiter. A single Durable Object serves every request, so memory is enough.
 * Someone with a large IPv6 range can make up any number of networks, so neither the memory nor the time spent on cleaning up may grow with them.
 */
export class RateLimiter {
  static readonly MAX_WINDOWS = 50_000;
  private windows = new Map<string, { count: number; resetsAt: number }>();
  private nextSweep = 0;

  get size(): number {
    return this.windows.size;
  }

  check(key: string, limit: number, windowMs: number): void {
    const now = Date.now();
    if (now >= this.nextSweep) {
      for (const [k, w] of this.windows) if (w.resetsAt <= now) this.windows.delete(k);
      this.nextSweep = now + MINUTE;
    }
    let window = this.windows.get(key);
    if (!window || window.resetsAt <= now) {
      this.windows.delete(key);
      // Makes room by forgetting the oldest ones. Codes and secrets are too long to guess even without a limit.
      // Many at a time, because finding the first entry of a map gets slow after every single deletion.
      if (this.windows.size >= RateLimiter.MAX_WINDOWS) {
        let excess = RateLimiter.MAX_WINDOWS / 10;
        for (const oldest of this.windows.keys()) {
          if (excess-- <= 0) break;
          this.windows.delete(oldest);
        }
      }
      window = { count: 0, resetsAt: now + windowMs };
      this.windows.set(key, window);
    }
    if (++window.count > limit) {
      const seconds = Math.ceil((window.resetsAt - now) / 1000);
      throw new ApiError(429, 'rate_limited', 'Too many attempts. Wait a moment and try again.', undefined, seconds);
    }
  }
}

/** Groups IPv6 addresses by /64, since one subscriber controls the whole range. */
export function rateLimitKey(ip: string): string {
  if (!ip.includes(':')) return ip;
  const [head = '', tail] = ip.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const full = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return full.slice(0, 4).join(':');
}

export interface Meta {
  ip: string;
  userAgent: string;
  country: string;
  city: string;
}

export function describeUserAgent(ua: string): { browser: string; os: string; deviceType: string } {
  const browser =
    /Edg(?:e|A|iOS)?\//.test(ua) ? 'Edge'
    : /OPR\//.test(ua) ? 'Opera'
    : /SamsungBrowser\//.test(ua) ? 'Samsung Internet'
    : /(?:Firefox|FxiOS)\//.test(ua) ? 'Firefox'
    : /(?:Chrome|CriOS|Chromium)\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) && /Version\//.test(ua) ? 'Safari'
    : ua.split(/[/\s]/)[0] || 'Unknown';
  const os =
    /iPhone|iPod/.test(ua) ? 'iOS'
    : /iPad/.test(ua) ? 'iPadOS'
    : /Android/.test(ua) ? 'Android'
    : /Windows/.test(ua) ? 'Windows'
    : /CrOS/.test(ua) ? 'ChromeOS'
    : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
    : /Linux/.test(ua) ? 'Linux'
    : '';
  const deviceType = /iPad|Tablet/.test(ua) ? 'tablet' : /Mobi|iPhone|iPod/.test(ua) ? 'mobile' : 'desktop';
  return { browser, os, deviceType };
}

export function deviceName(ua: string): string {
  const { browser, os } = describeUserAgent(ua);
  return os ? `${browser} on ${os}` : browser;
}
