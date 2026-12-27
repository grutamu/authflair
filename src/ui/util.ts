// Hoisted Intl formatters, avoiding repeated construction inside list/table renders.

const dateTimeFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const relativeFormat = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

export function dateTime(value: string): string {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? 'Invalid Date' : dateTimeFormat.format(ms);
}

export function date(value: string): string {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? 'Invalid Date' : dateFormat.format(ms);
}

export function relative(value: string | null): string {
  if (!value) return 'Never';
  const minutes = Math.round((Date.parse(value) - Date.now()) / 60_000);
  const size = Math.abs(minutes);
  if (size < 1) return 'Just now';
  if (size < 60) return relativeFormat.format(minutes, 'minute');
  if (size < 48 * 60) return relativeFormat.format(Math.round(minutes / 60), 'hour');
  return size < 60 * 24 * 60 ? relativeFormat.format(Math.round(minutes / 1440), 'day') : date(value);
}

// Initial boot prefetching

export const PREFETCH_TTL_MS = 10_000;

export type PrefetchResult<T> = { ok: true; data: T } | { ok: false };

interface PrefetchEntry {
  promise: Promise<PrefetchResult<unknown>>;
  settled?: { data: unknown };
  timer: ReturnType<typeof setTimeout>;
}

export interface PrefetchCache {
  prefetch: (path: string) => void;
  takeReady: <T>(path: string) => { data: T } | undefined;
  consume: <T>(path: string) => Promise<PrefetchResult<T>> | undefined;
  clear: () => void;
  readonly size: number;
}

/**
 * Maps deterministic browser routes to the primary GET API URL that the page requests on initial mount,
 * so `main.tsx` can start fetching page data in parallel with `/api/session`.
 */
export function initialPrefetchPath(pathname: string): string | null {
  if (pathname === '/') return '/api/users/me/clients?pagination[limit]=60&pagination[page]=1';
  const segments = pathname.split('/');
  const [, page = '', second = ''] = segments;
  if (page === 'interaction') return second ? `/api/oidc/interactions/${encodeURIComponent(second)}` : null;
  if (page === 'activity') return '/api/audit-logs?pagination[limit]=25&pagination[page]=1';
  if (page !== 'admin') return null;

  const [section = 'users', rawId] = segments.slice(2);
  let id: string | undefined;
  if (rawId) {
    try {
      id = decodeURIComponent(rawId);
    } catch {
      return null;
    }
  }
  switch (section) {
    case 'users':
      return id ? `/api/admin/users/${encodeURIComponent(id)}` : '/api/admin/users?pagination[limit]=25&pagination[page]=1&search=';
    case 'groups':
      return id ? `/api/admin/user-groups/${encodeURIComponent(id)}` : '/api/admin/user-groups?pagination[limit]=25&pagination[page]=1&search=';
    case 'apps':
      return id ? `/api/admin/clients/${encodeURIComponent(id)}` : '/api/admin/clients?pagination[limit]=25&pagination[page]=1&search=';
    case 'invites':
      return '/api/admin/signup-tokens';
    case 'audit':
      return '/api/admin/audit-logs?search=&pagination[limit]=25&pagination[page]=1';
    case 'settings':
      return '/api/admin/application-configuration';
    default:
      return null;
  }
}

/**
 * One-shot cache for speculative boot prefetches.
 * Failures (e.g. 401 when signed out, 403 outside ADMIN_NETWORKS, network errors) are swallowed silently
 * and dropped from the cache, and unconsumed entries expire automatically.
 */
export function createPrefetchCache(
  load: (path: string) => Promise<unknown>,
  ttlMs = PREFETCH_TTL_MS,
): PrefetchCache {
  const entries = new Map<string, PrefetchEntry>();

  const remove = (path: string, entry: PrefetchEntry) => {
    clearTimeout(entry.timer);
    if (entries.get(path) === entry) entries.delete(path);
  };

  const prefetch = (path: string) => {
    if (entries.has(path)) return;
    let request: Promise<unknown>;
    try {
      request = load(path);
    } catch {
      return;
    }
    const entry: PrefetchEntry = {
      promise: Promise.resolve({ ok: false }),
      timer: setTimeout(() => remove(path, entry), ttlMs),
    };
    entries.set(path, entry);
    entry.promise = request.then(
      (data) => {
        if (entries.get(path) === entry) entry.settled = { data };
        return { ok: true as const, data };
      },
      () => {
        remove(path, entry);
        return { ok: false as const };
      },
    );
  };

  const takeReady = <T>(path: string): { data: T } | undefined => {
    const entry = entries.get(path);
    if (!entry?.settled) return undefined;
    remove(path, entry);
    return entry.settled as { data: T };
  };

  const consume = <T>(path: string): Promise<PrefetchResult<T>> | undefined => {
    const entry = entries.get(path);
    if (!entry) return undefined;
    remove(path, entry);
    return entry.promise as Promise<PrefetchResult<T>>;
  };

  const clear = () => {
    for (const entry of entries.values()) clearTimeout(entry.timer);
    entries.clear();
  };

  return {
    prefetch,
    takeReady,
    consume,
    clear,
    get size() {
      return entries.size;
    },
  };
}

// Search debouncing

export const SEARCH_DEBOUNCE_MS = 200;

export interface Debouncer<T> {
  schedule: (value: T) => void;
  cancel: () => void;
}

/** Delays emitting values by `delayMs`, except values matching `immediate` (empty string by default). */
export function createDebouncer<T>(
  onEmit: (value: T) => void,
  delayMs = SEARCH_DEBOUNCE_MS,
  immediate: (value: T) => boolean = (value) => value === '',
): Debouncer<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const cancel = () => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  };
  const schedule = (value: T) => {
    cancel();
    if (immediate(value)) {
      onEmit(value);
      return;
    }
    timer = setTimeout(() => {
      timer = undefined;
      onEmit(value);
    }, delayMs);
  };
  return { schedule, cancel };
}
