import { base64url, fromBase64, fromUtf8, utf8 } from './util.ts';

/**
 * Signs small pieces of state so a browser can carry them. Nothing is stored for people who haven't signed in,
 * which keeps strangers from filling the database.
 */
export class Sealer {
  private key?: Promise<CryptoKey>;

  constructor(private secret: string) {}

  private signingKey(): Promise<CryptoKey> {
    this.key ??= (async () => {
      const material = await crypto.subtle.importKey('raw', utf8(this.secret), 'HKDF', false, ['deriveKey']);
      const derivation = { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8('authflair/sealed-state/v1') };
      return crypto.subtle.deriveKey(derivation, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']);
    })();
    return this.key;
  }

  /** `context` is not part of the result. It has to be the same again to open it. */
  async seal(value: object, context: string, ttl: number): Promise<string> {
    const payload = base64url(utf8(JSON.stringify({ ...value, expiresAt: Date.now() + ttl })));
    const signature = await crypto.subtle.sign('HMAC', await this.signingKey(), utf8(`${context}\n${payload}`));
    return `${payload}.${base64url(signature)}`;
  }

  async open<T>(sealed: string, context: string): Promise<(T & { expiresAt: number }) | undefined> {
    const [payload, signature, rest] = sealed.split('.');
    if (!payload || !signature || rest !== undefined || !/^[\w-]+$/.test(payload + signature)) return undefined;
    try {
      if (!(await crypto.subtle.verify('HMAC', await this.signingKey(), fromBase64(signature), utf8(`${context}\n${payload}`)))) return undefined;
    } catch {
      return undefined;
    }
    const value = JSON.parse(fromUtf8(fromBase64(payload))) as T & { expiresAt: number };
    return value.expiresAt > Date.now() ? value : undefined;
  }
}
