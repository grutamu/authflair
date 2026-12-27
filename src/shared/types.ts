/** What the API returns, as far as the interface uses it. src/server/contract.ts checks that the server agrees. */
export interface Claim {
  key: string;
  value: string;
}
export interface Group {
  id: string;
  name: string;
  friendlyName: string;
  userCount: number;
  customClaims: Claim[];
}
export interface UserSummary {
  id: string;
  username: string;
  email: string | null;
  emailVerified: boolean;
  emailUnconfirmed?: boolean;
  firstName: string;
  lastName: string;
  displayName: string;
  isAdmin: boolean;
  disabled: boolean;
}
export interface User extends UserSummary {
  pictureVersion: number;
  createdAt: string;
  customClaims: Claim[];
  userGroups: Group[];
}
export interface ClientMeta {
  id: string;
  name: string;
  hasLogo: boolean;
  hasDarkLogo: boolean;
  logoVersion: number;
  launchURL: string | null;
}
export interface GroupDetail extends Group {
  notes: string;
  users: UserSummary[];
  allowedClients: ClientMeta[];
}
export interface ClientSecret {
  id: string;
  prefix: string;
  createdAt: string;
  expiresAt: string | null;
  isActive: boolean;
}
export interface Client extends ClientMeta {
  notes: string;
  callbackURLs: string[];
  logoutCallbackURLs: string[];
  isPublic: boolean;
  pkceEnabled: boolean;
  pkceSupported: boolean;
  requiresReauthentication: boolean;
  skipConsent: boolean;
  deviceCodeEnabled: boolean;
  isGroupRestricted: boolean;
  disabled: boolean;
  accessTokenDurationMinutes: number;
  refreshTokenDurationMinutes: number;
  credentials: { secrets: ClientSecret[] };
  allowedUserGroups: Group[];
}
export interface Passkey {
  id: string;
  name: string;
  backupEligible: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}
export interface Session {
  id: string;
  browser: string;
  os: string;
  ipAddress: string;
  country: string;
  city: string;
  current: boolean;
  lastActiveAt: string;
  expiresAt: string;
}
export interface ApiKey {
  id: string;
  name: string;
  scopes: string[];
  expiresAt: string;
  lastUsedAt: string | null;
}
export interface AuditLog {
  id: string;
  createdAt: string;
  event: string;
  ipAddress: string;
  country: string;
  city: string;
  device: string;
  username: string;
  actorName: string;
  data: Record<string, string>;
}
export interface SignupLink {
  id: string;
  prefix: string;
  expiresAt: string;
  usageLimit: number;
  usageCount: number;
  userGroups: Group[];
}
export interface Setting {
  key: string;
  value: string;
}
export interface Paginated<T> {
  data: T[];
  pagination: { totalPages: number; totalItems: number; currentPage: number; itemsPerPage: number };
}
export interface Interaction {
  id: string;
  step: 'login' | 'select_account' | 'reauthenticate' | 'consent' | 'denied' | 'done';
  client: ClientMeta;
  scopes: string[];
  user: UserSummary | null;
}
