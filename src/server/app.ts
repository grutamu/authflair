import { DB } from './db.ts';
import type { Env } from './env.ts';
import { SigningKeys } from './keys.ts';
import { inNetworks, parseNetworks, type Network } from './network.ts';
import { Sealer } from './seal.ts';
import type { Meta } from './util.ts';
import { ApiError, RateLimiter } from './util.ts';
import type { Scope } from '../shared/scopes.ts';
import type { SessionRow } from './services/sessions.ts';
import type { UserRow } from './services/users.ts';

/** Everything a request handler needs. One instance lives as long as the Durable Object. */
export class App {
  readonly db: DB;
  readonly keys: SigningKeys;
  readonly sealer: Sealer;
  /** Limits per network, which anyone can use up. */
  readonly limiter = new RateLimiter();
  /** Limits per account. Kept apart, so that strangers can't make it forget any. */
  readonly accountLimiter = new RateLimiter();
  readonly issuer: string;
  readonly rpId: string;
  readonly secure: boolean;
  private readonly adminNetworks: Network[] | undefined;

  constructor(
    readonly env: Env,
    storage: DurableObjectStorage,
  ) {
    const url = new URL(env.APP_URL);
    if (url.origin !== env.APP_URL) throw new Error('APP_URL must be an origin without a path or trailing slash');
    if (!env.ENCRYPTION_KEY || env.ENCRYPTION_KEY.length < 32) throw new Error('ENCRYPTION_KEY must be at least 32 characters');
    this.adminNetworks = env.ADMIN_NETWORKS ? parseNetworks(env.ADMIN_NETWORKS) : undefined;
    this.issuer = url.origin;
    this.rpId = url.hostname;
    this.secure = url.protocol === 'https:';
    this.db = new DB(storage);
    this.db.migrate();
    this.keys = new SigningKeys(this.db, env.ENCRYPTION_KEY);
    this.sealer = new Sealer(env.ENCRYPTION_KEY);
  }

  /** Whether admin permissions work from where a request comes from. */
  allowsAdminFrom(meta: Meta): boolean {
    return this.adminNetworks === undefined || inNetworks(this.adminNetworks, meta.ip);
  }

  cookieName(name: string): string {
    return this.secure ? `__Host-${name}` : name;
  }
}

/** The authenticated caller together with the scopes it holds. */
export interface Principal {
  kind: 'session' | 'api_key';
  user: UserRow;
  scopes: ReadonlySet<Scope>;
  session?: SessionRow;
  /** An admin whose admin permissions are off because of where they are. */
  adminElsewhere?: boolean;
  meta: Meta;
  /** The scopes this request relied on so far. */
  used: Set<Scope>;
  /** Looks the caller up again, see `confirm`. */
  reload: () => Pick<Principal, 'scopes'> | undefined;
}

/**
 * Checks that the caller is still signed in and still holds the scopes this request relied on.
 * Anything that waits between its first check and its write calls this right before writing, without an await in between.
 * Otherwise someone who is disabled, demoted or signed out in the meantime could still finish what they started.
 */
export function confirm(principal: Principal): void {
  const current = principal.reload();
  if (!current) throw new ApiError(401, 'not_signed_in', 'You are not signed in');
  for (const scope of principal.used) if (!current.scopes.has(scope)) throw new ApiError(403, 'forbidden', `This action needs the ${scope} permission`);
}

export function requireScope(principal: Principal, scope: Scope): void {
  principal.used.add(scope);
  if (!principal.scopes.has(scope)) {
    if (principal.adminElsewhere) throw new ApiError(403, 'admin_network_required', 'Administration only works from the networks this server allows it from');
    throw new ApiError(403, 'forbidden', `This action needs the ${scope} permission`);
  }
}

export const SUDO_MAX_AGE = 15 * 60_000;

/**
 * Makes a browser session prove its passkey again, so a stolen cookie alone can't be turned into lasting access.
 * API keys pass: they can't prove a passkey and only hold the scopes they were deliberately given.
 */
export function requireSudo(principal: Principal, maxAge = SUDO_MAX_AGE): void {
  if (principal.kind === 'session' && Date.now() - principal.session!.sudo_at > maxAge) {
    throw new ApiError(403, 'sudo_required', 'Confirm it’s you with your passkey to continue');
  }
}

/** Keeps one account from using up the database's daily writes. */
export function countWrite(app: App, { user }: Principal): void {
  app.accountLimiter.check(`write:${user.id}`, user.is_admin ? 3000 : 300, 60 * 60_000);
}

export function requireAdminAccess(principal: Principal): void {
  requireScope(principal, 'admin-access:write');
  requireSudo(principal);
}
