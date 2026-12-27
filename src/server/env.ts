export interface Env {
  AUTH: DurableObjectNamespace;
  ASSETS: Fetcher;
  IMAGES: R2Bucket;
  /** Public origin without a trailing slash. OIDC issuer and passkey domain. */
  APP_URL: string;
  /** Encrypts the token signing keys at rest. */
  ENCRYPTION_KEY: string;
  /** Unlocks first-time setup, import and admin recovery. Unset it once setup is done. */
  SETUP_TOKEN?: string;
}
