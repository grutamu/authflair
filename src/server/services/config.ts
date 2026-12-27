import { z } from 'zod';
import type { DB } from '../db.ts';
import { invalid } from '../util.ts';

const bool = z.enum(['true', 'false']);

/** Keys and string values match Pocket ID's configuration API, so tools written for it keep working. */
const definitions = {
  appName: { schema: z.string().trim().min(1).max(50), default: 'Authflair', public: true },
  accentColor: { schema: z.string().regex(/^#[0-9a-f]{6}$/i), default: '#f2b01e', public: true },
  sessionDuration: { schema: z.string().regex(/^\d+$/).refine((v) => +v >= 1 && +v <= 43200, 'must be 1 to 43200 minutes'), default: '60', public: false },
  allowOwnAccountEdit: { schema: bool, default: 'true', public: true },
  allowUserSignups: { schema: z.enum(['disabled', 'withToken', 'open']), default: 'disabled', public: true },
  requireUserEmail: { schema: bool, default: 'true', public: true },
  emailsVerified: { schema: bool, default: 'false', public: false },
  webauthnAllowSyncedPasskeys: { schema: bool, default: 'true', public: false },
  deviceLoginEnabled: { schema: bool, default: 'true', public: true },
  auditLogRetentionDays: { schema: z.string().regex(/^\d+$/).refine((v) => +v >= 1 && +v <= 3650, 'must be 1 to 3650 days'), default: '90', public: false },
} as const;

export type ConfigKey = keyof typeof definitions;
export const CONFIG_KEYS = Object.keys(definitions) as ConfigKey[];

export function getConfig(db: DB, key: ConfigKey): string {
  return db.get<{ value: string }>('SELECT value FROM config WHERE key = ?', key)?.value ?? definitions[key].default;
}

export const configFlag = (db: DB, key: ConfigKey) => getConfig(db, key) === 'true';

export function listConfig(db: DB, includePrivate: boolean) {
  const stored = new Map(db.all<{ key: string; value: string }>('SELECT key, value FROM config').map((row) => [row.key, row.value]));
  return CONFIG_KEYS.filter((key) => includePrivate || definitions[key].public).map((key) => ({
    key,
    type: 'string',
    value: stored.get(key) ?? definitions[key].default,
    ...(includePrivate ? { isPublic: definitions[key].public } : {}),
  }));
}

/** Changes only the given keys. Unknown keys are ignored, so a full Pocket ID configuration can be sent as it is. */
export function updateConfig(db: DB, input: unknown): void {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) throw invalid('Expected an object of settings');
  const changes = CONFIG_KEYS.filter((key) => Object.hasOwn(input, key)).map((key) => {
    const parsed = definitions[key].schema.safeParse((input as Record<string, unknown>)[key]);
    if (!parsed.success) throw invalid(`${key}: ${parsed.error.issues[0]?.message}`);
    return [key, parsed.data] as const;
  });
  db.tx(() => {
    for (const [key, value] of changes) {
      db.run('INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', key, value);
    }
  });
}
