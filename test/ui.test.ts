import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createDebouncer,
  createPrefetchCache,
  date,
  dateTime,
  initialPrefetchPath,
  PREFETCH_TTL_MS,
  relative,
  SEARCH_DEBOUNCE_MS,
} from '../src/ui/util.ts';

afterEach(() => {
  vi.useRealTimers();
});

describe('UI date and relative time formatters', () => {
  it('formats dates and timestamps identically to Intl locale formatting', () => {
    const iso = '2026-06-15T14:30:00.000Z';
    expect(dateTime(iso)).toBe(new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }));
    expect(date(iso)).toBe(new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' }));
    expect(dateTime('not-a-date')).toBe('Invalid Date');
    expect(date('not-a-date')).toBe('Invalid Date');
  });

  it('formats relative times across all ranges', () => {
    vi.useFakeTimers();
    const now = Date.parse('2026-06-15T12:00:00.000Z');
    vi.setSystemTime(now);
    const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

    expect(relative(null)).toBe('Never');
    expect(relative(new Date(now - 20_000).toISOString())).toBe('Just now');
    expect(relative(new Date(now - 5 * 60_000).toISOString())).toBe(rtf.format(-5, 'minute'));
    expect(relative(new Date(now + 12 * 60_000).toISOString())).toBe(rtf.format(12, 'minute'));
    expect(relative(new Date(now - 3 * 3600_000).toISOString())).toBe(rtf.format(-3, 'hour'));
    expect(relative(new Date(now - 3 * 86400_000).toISOString())).toBe(rtf.format(-3, 'day'));

    const old = new Date(now - 90 * 86400_000).toISOString();
    expect(relative(old)).toBe(date(old));
  });
});

describe('initialPrefetchPath', () => {
  it.each([
    ['/', '/api/users/me/clients?pagination[limit]=60&pagination[page]=1'],
    ['/interaction/abc_123-XYZ', '/api/oidc/interactions/abc_123-XYZ'],
    ['/activity', '/api/audit-logs?pagination[limit]=25&pagination[page]=1'],
    ['/admin', '/api/admin/users?pagination[limit]=25&pagination[page]=1&search='],
    ['/admin/users', '/api/admin/users?pagination[limit]=25&pagination[page]=1&search='],
    ['/admin/users/', '/api/admin/users?pagination[limit]=25&pagination[page]=1&search='],
    ['/admin/users/user-123', '/api/admin/users/user-123'],
    ['/admin/groups', '/api/admin/user-groups?pagination[limit]=25&pagination[page]=1&search='],
    ['/admin/groups/group-456', '/api/admin/user-groups/group-456'],
    ['/admin/apps', '/api/admin/clients?pagination[limit]=25&pagination[page]=1&search='],
    ['/admin/apps/my%20app', '/api/admin/clients/my%20app'],
    ['/admin/invites', '/api/admin/signup-tokens'],
    ['/admin/audit', '/api/admin/audit-logs?search=&pagination[limit]=25&pagination[page]=1'],
    ['/admin/settings', '/api/admin/application-configuration'],
  ])('maps %s to %s', (pathname, expected) => {
    expect(initialPrefetchPath(pathname)).toBe(expected);
  });

  it.each([
    '/login',
    '/setup',
    '/logout',
    '/error',
    '/signup',
    '/signup/tok123',
    '/lc/code123',
    '/account',
    '/add-passkey',
    '/device',
    '/link',
    '/interaction',
    '/interaction/',
    '/admin/',
    '/admin/unknown',
    '/admin/users/%E0%A4%A',
    '/nonexistent',
  ])('returns null for %s', (pathname) => {
    expect(initialPrefetchPath(pathname)).toBeNull();
  });
});

describe('createPrefetchCache', () => {
  it('supports synchronous one-shot hits via takeReady once settled', async () => {
    const load = vi.fn(async () => ({ items: [1, 2, 3] }));
    const cache = createPrefetchCache(load);

    cache.prefetch('/api/test');
    expect(load).toHaveBeenCalledTimes(1);
    expect(cache.size).toBe(1);
    // Still in-flight synchronously: takeReady leaves entry intact.
    expect(cache.takeReady('/api/test')).toBeUndefined();
    expect(cache.size).toBe(1);

    await Promise.resolve();
    expect(cache.takeReady('/api/test')).toEqual({ data: { items: [1, 2, 3] } });
    expect(cache.size).toBe(0);
    // One-shot: second read misses.
    expect(cache.takeReady('/api/test')).toBeUndefined();
    expect(cache.consume('/api/test')).toBeUndefined();
  });

  it('preserves falsy resolved values in takeReady', async () => {
    const cache = createPrefetchCache(async (path) => (path === '/zero' ? 0 : null));
    cache.prefetch('/zero');
    cache.prefetch('/null');
    await Promise.resolve();

    expect(cache.takeReady('/zero')).toEqual({ data: 0 });
    expect(cache.takeReady('/null')).toEqual({ data: null });
    expect(cache.size).toBe(0);
  });

  it('deduplicates concurrent prefetches and shares an in-flight request via one-shot consume', async () => {
    let resolveFetch!: (value: unknown) => void;
    const load = vi.fn(() => new Promise((resolve) => (resolveFetch = resolve)));
    const cache = createPrefetchCache(load);

    cache.prefetch('/api/admin/users');
    cache.prefetch('/api/admin/users');
    expect(load).toHaveBeenCalledTimes(1);

    const first = cache.consume<{ ok: number }>('/api/admin/users');
    expect(first).toBeDefined();
    expect(cache.size).toBe(0);
    expect(cache.consume('/api/admin/users')).toBeUndefined();

    resolveFetch({ ok: 42 });
    expect(await first).toEqual({ ok: true, data: { ok: 42 } });
  });

  it('swallows 401/403/network/sync failures silently and removes failed entries', async () => {
    const cache = createPrefetchCache((path) => {
      if (path === '/sync-throw') throw new Error('sync boom');
      return Promise.reject(new Error(`failed ${path}`));
    });

    cache.prefetch('/sync-throw');
    expect(cache.size).toBe(0);

    cache.prefetch('/401');
    cache.prefetch('/403');
    cache.prefetch('/network');
    expect(cache.size).toBe(3);

    await Promise.resolve();
    await Promise.resolve();
    expect(cache.size).toBe(0);
    expect(cache.takeReady('/401')).toBeUndefined();
    expect(cache.consume('/401')).toBeUndefined();
  });

  it('resolves consumed in-flight failures to { ok: false } without rejecting', async () => {
    let rejectFetch!: (error: Error) => void;
    const cache = createPrefetchCache(() => new Promise((_, reject) => (rejectFetch = reject)));

    cache.prefetch('/api/oidc/interactions/x');
    const pending = cache.consume('/api/oidc/interactions/x');
    expect(pending).toBeDefined();

    rejectFetch(new Error('403 forbidden'));
    expect(await pending).toEqual({ ok: false });
    expect(cache.size).toBe(0);
  });

  it('expires unconsumed entries after TTL', async () => {
    vi.useFakeTimers();
    const cache = createPrefetchCache(async () => ({ ok: true }), PREFETCH_TTL_MS);

    cache.prefetch('/api/admin/signup-tokens');
    await Promise.resolve();
    expect(cache.size).toBe(1);

    vi.advanceTimersByTime(PREFETCH_TTL_MS - 1);
    expect(cache.size).toBe(1);

    vi.advanceTimersByTime(1);
    expect(cache.size).toBe(0);
    expect(cache.takeReady('/api/admin/signup-tokens')).toBeUndefined();
    expect(cache.consume('/api/admin/signup-tokens')).toBeUndefined();
  });

  it('clears entries cleanly without letting stale requests overwrite newer ones', async () => {
    const resolvers: Array<{ resolve: (v: unknown) => void; reject: (e: Error) => void }> = [];
    const cache = createPrefetchCache(
      () => new Promise((resolve, reject) => resolvers.push({ resolve, reject })),
    );

    cache.prefetch('/api/data');
    expect(cache.size).toBe(1);
    cache.clear();
    expect(cache.size).toBe(0);

    cache.prefetch('/api/data');
    expect(cache.size).toBe(1);

    // Rejecting or resolving the cleared first request must not disturb the second entry.
    resolvers[0]!.reject(new Error('stale failure'));
    await Promise.resolve();
    expect(cache.size).toBe(1);

    resolvers[1]!.resolve('fresh');
    await Promise.resolve();
    expect(cache.takeReady('/api/data')).toEqual({ data: 'fresh' });
  });
});

describe('createDebouncer', () => {
  it('coalesces rapid updates and emits once after the delay', () => {
    vi.useFakeTimers();
    const emitted: string[] = [];
    const debouncer = createDebouncer<string>((value) => emitted.push(value));

    debouncer.schedule('a');
    vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS - 50);
    debouncer.schedule('ad');
    vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS - 50);
    debouncer.schedule('ada');
    expect(emitted).toEqual([]);

    vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS - 1);
    expect(emitted).toEqual([]);

    vi.advanceTimersByTime(1);
    expect(emitted).toEqual(['ada']);
  });

  it('emits immediately when cleared to empty string and cancels pending timers', () => {
    vi.useFakeTimers();
    const emitted: string[] = [];
    const debouncer = createDebouncer<string>((value) => emitted.push(value));

    debouncer.schedule('grace');
    vi.advanceTimersByTime(50);
    debouncer.schedule('');
    expect(emitted).toEqual(['']);

    // Old timer must not fire later.
    vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS * 2);
    expect(emitted).toEqual(['']);

    // Typing again after clear still debounces normally.
    debouncer.schedule('ada');
    expect(emitted).toEqual(['']);
    vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS);
    expect(emitted).toEqual(['', 'ada']);
  });

  it('cancels pending work cleanly on unmount', () => {
    vi.useFakeTimers();
    const emitted: string[] = [];
    const debouncer = createDebouncer<string>((value) => emitted.push(value));

    debouncer.schedule('pending');
    debouncer.cancel();
    vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS * 2);
    expect(emitted).toEqual([]);
  });
});
