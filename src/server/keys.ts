import { createLocalJWKSet, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload, type LocalJWKSet } from 'jose';
import type { DB } from './db.ts';
import { base64, DAY, fromBase64, fromUtf8, randomToken, utf8 } from './util.ts';

const ALG = 'RS256';
/** Retired keys stay published this long, so tokens they signed keep verifying. */
const RETIRED_KEY_LIFETIME = 30 * DAY;

interface KeyRow {
  kid: string;
  public_jwk: string;
  private_jwk: string;
  active: number;
}

interface KeySetCache {
  keys: JWK[];
  verifier: LocalJWKSet;
}

export class SigningKeys {
  private active?: Promise<{ kid: string; key: CryptoKey }>;
  private kek?: Promise<CryptoKey>;
  private keySet?: KeySetCache;

  constructor(
    private db: DB,
    private secret: string,
  ) {}

  private invalidateKeySet(): void {
    this.keySet = undefined;
  }

  private encryptionKey(): Promise<CryptoKey> {
    if (!this.kek) {
      const pending = (async () => {
        const material = await crypto.subtle.importKey('raw', utf8(this.secret), 'HKDF', false, ['deriveKey']);
        return crypto.subtle.deriveKey(
          { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8('authflair/signing-keys/v1') },
          material,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt'],
        );
      })().catch((error) => {
        if (this.kek === pending) this.kek = undefined;
        throw error;
      });
      this.kek = pending;
    }
    return this.kek;
  }

  private async encrypt(plain: string, kid: string): Promise<string> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const params = { name: 'AES-GCM', iv, additionalData: utf8(kid) };
    const sealed = new Uint8Array(await crypto.subtle.encrypt(params, await this.encryptionKey(), utf8(plain)));
    const out = new Uint8Array(iv.length + sealed.length);
    out.set(iv);
    out.set(sealed, iv.length);
    return base64(out);
  }

  private async decrypt(value: string, kid: string): Promise<string> {
    const bytes = fromBase64(value);
    const params = { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: utf8(kid) };
    try {
      return fromUtf8(new Uint8Array(await crypto.subtle.decrypt(params, await this.encryptionKey(), bytes.slice(12))));
    } catch {
      throw new Error('The signing key cannot be decrypted. ENCRYPTION_KEY differs from the one it was stored with.');
    }
  }

  private async generate(): Promise<{ kid: string; publicJwk: string; sealed: string }> {
    const pair = await generateKeyPair(ALG, { modulusLength: 2048, extractable: true });
    const kid = randomToken(16);
    const publicJwk = JSON.stringify({ ...(await exportJWK(pair.publicKey)), kid, alg: ALG, use: 'sig' });
    return { kid, publicJwk, sealed: await this.encrypt(JSON.stringify(await exportJWK(pair.privateKey)), kid) };
  }

  private insert(key: { kid: string; publicJwk: string; sealed: string }): void {
    this.db.run(
      'INSERT INTO signing_keys (kid, public_jwk, private_jwk, active, created_at) VALUES (?, ?, ?, 1, ?)',
      key.kid, key.publicJwk, key.sealed, Date.now(),
    );
    this.invalidateKeySet();
  }

  private activeRow = () => this.db.get<KeyRow>('SELECT * FROM signing_keys WHERE active = 1');

  private signingKey(): Promise<{ kid: string; key: CryptoKey }> {
    if (!this.active) {
      const pending = (async () => {
        if (!this.activeRow()) {
          const generated = await this.generate();
          // Another request may have stored a key while this one was being generated.
          this.db.tx(() => {
            if (!this.activeRow()) this.insert(generated);
          });
        }
        const row = this.activeRow()!;
        const jwk = JSON.parse(await this.decrypt(row.private_jwk, row.kid)) as JWK;
        return { kid: row.kid, key: (await importJWK(jwk, ALG)) as CryptoKey };
      })().catch((error) => {
        if (this.active === pending) this.active = undefined;
        throw error;
      });
      this.active = pending;
    }
    return this.active;
  }

  private async loadKeySet(): Promise<KeySetCache> {
    if (!this.keySet) {
      await this.signingKey();
      if (!this.keySet) {
        const rows = this.db.all<KeyRow>('SELECT public_jwk FROM signing_keys ORDER BY active DESC, created_at DESC');
        const keys = rows.map((row) => JSON.parse(row.public_jwk) as JWK);
        this.keySet = { keys, verifier: createLocalJWKSet({ keys }) };
      }
    }
    return this.keySet;
  }

  async rotate(beforeWrite: () => void): Promise<void> {
    const generated = await this.generate();
    this.db.tx(() => {
      beforeWrite();
      this.db.run('UPDATE signing_keys SET active = 0, retired_at = ? WHERE active = 1', Date.now());
      this.insert(generated);
    });
    this.active = undefined;
    this.invalidateKeySet();
  }

  prune(): void {
    this.db.run('DELETE FROM signing_keys WHERE active = 0 AND retired_at < ?', Date.now() - RETIRED_KEY_LIFETIME);
    this.invalidateKeySet();
  }

  async jwks(): Promise<{ keys: JWK[] }> {
    const { keys } = await this.loadKeySet();
    return { keys: keys.map((key) => ({ ...key })) };
  }

  async sign(payload: JWTPayload, typ: string): Promise<string> {
    const { kid, key } = await this.signingKey();
    return new SignJWT(payload).setProtectedHeader({ alg: ALG, kid, typ }).sign(key);
  }

  /** `allowExpired` is for ID token hints, which stay meaningful after they expire. */
  async verify(token: string, issuer: string, typ: string, allowExpired = false): Promise<JWTPayload> {
    const { verifier } = await this.loadKeySet();
    const { payload } = await jwtVerify(token, verifier, {
      issuer,
      typ,
      algorithms: [ALG],
      ...(allowExpired ? { currentDate: new Date(0) } : {}),
    });
    return payload;
  }
}
