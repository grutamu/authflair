export const ACCOUNT_SCOPES = [
  'account:read',
  'account:write',
  'account:passkeys',
  'account:api-keys',
  'account:apps',
  'account:audit-logs',
] as const;

/** Never available to an API key: they would let a leaked key mint lasting access. */
export const SESSION_SCOPES = ['account:session'] as const;

export const ADMIN_SCOPES = [
  'users:read',
  'users:write',
  'users:login-codes',
  'users:invite',
  'groups:read',
  'groups:write',
  'clients:read',
  'clients:write',
  'config:read',
  'config:write',
  'audit-logs:read',
  'admin-access:write',
] as const;

export type Scope = (typeof ACCOUNT_SCOPES)[number] | (typeof SESSION_SCOPES)[number] | (typeof ADMIN_SCOPES)[number];

export const OIDC_SCOPES = ['openid', 'profile', 'email', 'groups', 'client_groups', 'offline_access'] as const;
