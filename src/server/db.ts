export type SqlValue = string | number | null | ArrayBuffer;

const MIGRATIONS: string[] = [
  `
  CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);

  CREATE TABLE users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    email TEXT COLLATE NOCASE UNIQUE,
    email_verified INTEGER NOT NULL DEFAULT 0,
    -- The user typed this address in when they signed up, and no admin has confirmed it yet.
    email_unconfirmed INTEGER NOT NULL DEFAULT 0,
    first_name TEXT NOT NULL DEFAULT '',
    last_name TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    is_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    locale TEXT,
    picture_type TEXT,
    picture_version INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  -- Usernames and emails that belonged to someone else before. Apps may still link them to that person.
  CREATE TABLE retired_names (
    name TEXT NOT NULL COLLATE NOCASE PRIMARY KEY,
    user_id TEXT NOT NULL
  );

  CREATE TABLE groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    friendly_name TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
  );

  CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
  );
  CREATE INDEX group_members_user ON group_members(user_id);

  CREATE TABLE custom_claims (
    owner_type TEXT NOT NULL CHECK (owner_type IN ('user', 'group')),
    owner_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (owner_type, owner_id, key)
  );

  CREATE TABLE passkeys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key TEXT NOT NULL,
    counter INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '[]',
    name TEXT NOT NULL,
    aaguid TEXT NOT NULL DEFAULT '',
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backed_up INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
  );
  CREATE INDEX passkeys_user ON passkeys(user_id);

  -- Challenges are signed instead of stored, so strangers can't write here. A used one is kept until it expires.
  CREATE TABLE used_challenges (
    challenge TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    amr TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_active_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    idle_timeout INTEGER,
    authenticated_at INTEGER NOT NULL,
    sudo_at INTEGER NOT NULL DEFAULT 0,
    may_enroll INTEGER NOT NULL DEFAULT 0,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    country TEXT NOT NULL,
    city TEXT NOT NULL
  );
  CREATE INDEX sessions_user ON sessions(user_id);

  CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT,
    key_hash TEXT NOT NULL UNIQUE,
    previous_hash TEXT UNIQUE,
    previous_expires_at INTEGER,
    scopes TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE login_codes (
    code_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    forbid_admin INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE signup_tokens (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    usage_limit INTEGER NOT NULL,
    usage_count INTEGER NOT NULL DEFAULT 0,
    group_ids TEXT NOT NULL DEFAULT '[]',
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE device_logins (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    user_code TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending',
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT,
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    country TEXT NOT NULL,
    city TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    callback_urls TEXT NOT NULL DEFAULT '[]',
    logout_callback_urls TEXT NOT NULL DEFAULT '[]',
    launch_url TEXT,
    is_public INTEGER NOT NULL DEFAULT 0,
    pkce_enabled INTEGER NOT NULL DEFAULT 0,
    pkce_supported INTEGER NOT NULL DEFAULT 0,
    requires_reauthentication INTEGER NOT NULL DEFAULT 0,
    skip_consent INTEGER NOT NULL DEFAULT 0,
    device_code_enabled INTEGER NOT NULL DEFAULT 1,
    is_group_restricted INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    access_token_minutes INTEGER NOT NULL DEFAULT 60,
    refresh_token_minutes INTEGER NOT NULL DEFAULT 43200,
    logo_type TEXT,
    dark_logo_type TEXT,
    logo_version INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE client_groups (
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, group_id)
  );

  CREATE TABLE client_secrets (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL,
    hash TEXT NOT NULL,
    prefix TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER
  );
  CREATE INDEX client_secrets_client ON client_secrets(client_id);

  CREATE TABLE consents (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    last_used_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id)
  );

  CREATE TABLE grants (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT,
    scope TEXT NOT NULL,
    auth_time INTEGER NOT NULL,
    amr TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX grants_user ON grants(user_id, client_id);
  CREATE INDEX grants_session ON grants(session_id);

  CREATE TABLE auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT,
    code_challenge TEXT,
    auth_time INTEGER NOT NULL,
    amr TEXT NOT NULL,
    grant_id TEXT,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    parent_hash TEXT,
    rotated_at INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX refresh_tokens_grant ON refresh_tokens(grant_id);
  CREATE INDEX refresh_tokens_parent ON refresh_tokens(parent_hash);

  CREATE TABLE access_tokens (
    jti TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX access_tokens_grant ON access_tokens(grant_id);

  CREATE TABLE device_codes (
    code_hash TEXT PRIMARY KEY,
    user_code TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT,
    auth_time INTEGER,
    amr TEXT,
    poll_interval INTEGER NOT NULL DEFAULT 5,
    last_poll_at INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE signing_keys (
    kid TEXT PRIMARY KEY,
    public_jwk TEXT NOT NULL,
    private_jwk TEXT NOT NULL,
    active INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    retired_at INTEGER
  );

  CREATE TABLE audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    event TEXT NOT NULL,
    user_id TEXT,
    username TEXT NOT NULL DEFAULT '',
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT '',
    actor_name TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    country TEXT NOT NULL,
    city TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}'
  );
  CREATE INDEX audit_logs_created ON audit_logs(created_at);
  CREATE INDEX audit_logs_user ON audit_logs(user_id);
  `,
];

/** Thin synchronous wrapper around Durable Object SQLite. */
export class DB {
  constructor(private storage: DurableObjectStorage) {}

  all<T = Record<string, SqlValue>>(query: string, ...params: SqlValue[]): T[] {
    return this.storage.sql.exec(query, ...params).toArray() as T[];
  }

  get<T = Record<string, SqlValue>>(query: string, ...params: SqlValue[]): T | undefined {
    const cursor = this.storage.sql.exec(query, ...params);
    try {
      const first = cursor.next();
      return first.done ? undefined : (first.value as T);
    } finally {
      cursor.close?.();
    }
  }

  run(query: string, ...params: SqlValue[]): void {
    this.storage.sql.exec(query, ...params).toArray();
  }

  /**
   * Runs `fn` atomically. It must be synchronous: other requests can interleave at an `await`,
   * so anything single-use is checked and consumed inside one of these.
   */
  tx<T>(fn: () => T): T {
    return this.storage.transactionSync(fn);
  }

  migrate(): void {
    this.run('CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)');
    const current = this.get<{ version: number }>('SELECT version FROM schema_version')?.version ?? 0;
    for (let version = current; version < MIGRATIONS.length; version++) {
      this.tx(() => {
        this.storage.sql.exec(MIGRATIONS[version]!);
        this.run('DELETE FROM schema_version');
        this.run('INSERT INTO schema_version (version) VALUES (?)', version + 1);
      });
    }
  }
}

export interface ListQuery {
  page?: number;
  limit?: number;
  search?: string;
  sortColumn?: string;
  sortDirection?: string;
}

export interface Page<T> {
  data: T[];
  pagination: { totalPages: number; totalItems: number; currentPage: number; itemsPerPage: number };
}

/** Cloudflare Durable Object SQLite allows at most 100 bound parameters per query. */
export const SQL_CHUNK_SIZE = 90;

/** Runs a query with an `IN (...)` clause in chunks, skipping SQL altogether when `values` is empty. */
export function queryIn<T>(
  db: DB,
  values: Iterable<SqlValue>,
  build: (placeholders: string) => string,
  prefixParams: SqlValue[] = [],
  suffixParams: SqlValue[] = [],
): T[] {
  const unique = [...new Set(values)];
  if (unique.length === 0) return [];
  const maxChunk = Math.max(1, SQL_CHUNK_SIZE - prefixParams.length - suffixParams.length);
  const rows: T[] = [];
  for (let i = 0; i < unique.length; i += maxChunk) {
    const chunk = unique.slice(i, i + maxChunk);
    const placeholders = chunk.map(() => '?').join(', ');
    rows.push(...db.all<T>(build(placeholders), ...prefixParams, ...chunk, ...suffixParams));
  }
  return rows;
}

/** `sortable` maps API column names to SQL, so no caller-supplied text ever reaches the query. */
export function paginateBatch<R, T>(
  db: DB,
  from: string,
  params: SqlValue[],
  query: ListQuery,
  sortable: Record<string, string>,
  defaultSort: string,
  mapAll: (rows: R[]) => T[],
  select = '*',
): Page<T> {
  const limit = Math.min(Math.max(Math.trunc(query.limit || 20), 1), 100);
  const totalItems = db.get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${from}`, ...params)!.n;
  const totalPages = Math.max(1, Math.ceil(totalItems / limit));
  const page = Math.min(Math.max(Math.trunc(query.page || 1), 1), totalPages);
  const column = query.sortColumn && Object.hasOwn(sortable, query.sortColumn) ? sortable[query.sortColumn] : undefined;
  const order = column ? `${column} ${query.sortDirection === 'desc' ? 'DESC' : 'ASC'}` : defaultSort;
  const rows = totalItems === 0
    ? []
    : db.all<R>(`SELECT ${select} FROM ${from} ORDER BY ${order} LIMIT ? OFFSET ?`, ...params, limit, (page - 1) * limit);
  return { data: mapAll(rows), pagination: { totalPages, totalItems, currentPage: page, itemsPerPage: limit } };
}

export function paginate<R, T>(
  db: DB,
  from: string,
  params: SqlValue[],
  query: ListQuery,
  sortable: Record<string, string>,
  defaultSort: string,
  map: (row: R) => T,
  select = '*',
): Page<T> {
  return paginateBatch<R, T>(db, from, params, query, sortable, defaultSort, (rows) => rows.map(map), select);
}

export const likePattern = (search: string) => `%${search.replace(/[\\%_]/g, '\\$&')}%`;
