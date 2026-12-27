/** Compile-time check that the API returns what the interface expects. Nothing here runs. */
import type * as shared from '../shared/types.ts';
import type { InteractionDto } from './oidc/authorize.ts';
import type { ApiKeyDto, SignupTokenDto } from './services/access.ts';
import type { AuditLogDto } from './services/audit.ts';
import type { ClientDto } from './services/clients.ts';
import type { GroupDto } from './services/groups.ts';
import type { PasskeyDto } from './services/passkeys.ts';
import type { SessionDto } from './services/sessions.ts';
import type { UserDto } from './services/users.ts';

type Satisfies<Expected, Actual extends Expected> = Actual;
export type Contract = [
  Satisfies<shared.User, UserDto>,
  Satisfies<shared.GroupDetail, GroupDto>,
  Satisfies<shared.Client, ClientDto>,
  Satisfies<shared.Passkey, PasskeyDto>,
  Satisfies<shared.Session, SessionDto>,
  Satisfies<shared.ApiKey, ApiKeyDto>,
  Satisfies<shared.AuditLog, AuditLogDto>,
  Satisfies<shared.SignupLink, SignupTokenDto>,
  Satisfies<shared.Interaction, InteractionDto>,
];
