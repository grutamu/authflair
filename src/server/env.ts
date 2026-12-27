import type { AuthDO } from './index.ts';

export interface Env {
  AUTH: DurableObjectNamespace<AuthDO>;
  ASSETS: Fetcher;
  IMAGES: R2Bucket;
  /** Public origin without a trailing slash. OIDC issuer and passkey domain. */
  APP_URL: string;
  /** Encrypts the token signing keys at rest. */
  ENCRYPTION_KEY: string;
  /** Unlocks first-time setup, import and admin recovery. Unset it once setup is done. */
  SETUP_TOKEN?: string;
  /** Addresses and CIDR ranges, separated by commas, that may use admin permissions. Everyone may when it is not set. */
  ADMIN_NETWORKS?: string;
  /** Limits how often one network may reach the Durable Object. */
  REQUESTS?: RateLimit;
  /** Commit this version was built from. */
  VERSION_ID?: string;
  /** Shown above every page, to tell a test instance from the real one. */
  NOTICE?: string;
}
