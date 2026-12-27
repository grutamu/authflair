import { useEffect, useRef, useState } from 'preact/hooks';
import type { User } from '../shared/types.ts';
import { api, rawGet } from './api.ts';
import { createPrefetchCache, initialPrefetchPath, type PrefetchResult } from './util.ts';

export { date, dateTime, initialPrefetchPath, relative } from './util.ts';

// Routing

const listeners = new Set<() => void>();
const changed = () => listeners.forEach((listener) => listener());
addEventListener('popstate', () => {
  clearPrefetch();
  changed();
});

export function navigate(to: string, replace = false): void {
  clearPrefetch();
  history[replace ? 'replaceState' : 'pushState'](null, '', to);
  scrollTo(0, 0);
  changed();
}

export function useLocation(): URL {
  const [href, setHref] = useState(location.href);
  useEffect(() => {
    const listener = () => setHref(location.href);
    listeners.add(listener);
    // A child's effect may already have navigated, because those run first.
    listener();
    return () => void listeners.delete(listener);
  }, []);
  return new URL(href);
}

/** Only paths on this site, so a crafted link can't send someone elsewhere after they sign in. */
export function safePath(path: string | null): string {
  if (!path) return '/';
  const url = new URL(path, location.origin);
  const result = url.pathname + url.search;
  return path.startsWith('/') && url.origin === location.origin && !result.startsWith('//') ? result : '/';
}

// Session

export interface AppState {
  user: User | null;
  hasPasskey: boolean;
  setUp: boolean;
  /** Admin permissions can be limited to certain networks. */
  canAdminister: boolean;
  notice: string;
  config: Record<string, string>;
}

let state: AppState | undefined;
const stateListeners = new Set<() => void>();

export async function refreshState(): Promise<AppState> {
  if (state !== undefined) clearPrefetch();
  state = await api<AppState>('GET', '/api/session');
  applyTheme(state.config);
  stateListeners.forEach((listener) => listener());
  return state;
}

export function useAppState(): AppState {
  const [, rerender] = useState(0);
  useEffect(() => {
    const listener = () => rerender((n) => n + 1);
    stateListeners.add(listener);
    return () => void stateListeners.delete(listener);
  }, []);
  return state!;
}

function applyTheme(config: Record<string, string>): void {
  const accent = config.accentColor ?? '#f2b01e';
  const channel = (at: number) => {
    const value = parseInt(accent.slice(at, at + 2), 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  };
  const luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  const root = document.documentElement.style;
  root.setProperty('--accent', accent);
  root.setProperty('--on-accent', luminance > 0.2 ? '#16202c' : '#ffffff');
  document.title = config.appName ?? 'Authflair';
}

// Data & speculative boot prefetch

const prefetchCache = createPrefetchCache(rawGet);

/** Starts fetching the primary GET resource for `pathname` in parallel with `/api/session`. */
export function prefetchRoute(pathname: string): void {
  const path = initialPrefetchPath(pathname);
  if (path) prefetchCache.prefetch(path);
}

/** Consumes a one-shot prefetched GET request if one was started for `path`. */
export const consumePrefetch = <T,>(path: string): Promise<PrefetchResult<T>> | undefined => prefetchCache.consume<T>(path);

export const clearPrefetch = (): void => prefetchCache.clear();

export interface Loaded<T> {
  data?: T;
  error?: Error;
  reload: () => Promise<void>;
}

export function useApi<T>(path: string | null): Loaded<T> {
  const initial = useRef<string | null>(null);
  const [result, setResult] = useState<{ path: string | null; data?: T; error?: Error }>(() => {
    if (path) {
      const ready = prefetchCache.takeReady<T>(path);
      if (ready) {
        initial.current = path;
        return { path, data: ready.data };
      }
    }
    return { path };
  });
  const load = async () => {
    if (!path) return;
    try {
      const data = await api<T>('GET', path);
      setResult({ path, data });
    } catch (error) {
      setResult({ path, error: error as Error });
    }
  };
  useEffect(() => {
    if (initial.current !== null && initial.current === path) {
      initial.current = null;
      return;
    }
    initial.current = null;
    let current = true;
    if (path) {
      const cached = prefetchCache.consume<T>(path);
      const run = async () => {
        if (cached) {
          const hit = await cached;
          if (!current) return;
          if (hit.ok) {
            setResult({ path, data: hit.data });
            return;
          }
        }
        const data = await api<T>('GET', path);
        if (current) setResult({ path, data });
      };
      run().catch((error: Error) => current && setResult({ path, error }));
    }
    return () => void (current = false);
  }, [path]);
  // While another path loads, the previous list stays visible instead of flashing empty.
  return { data: result.data, error: result.path === path ? result.error : undefined, reload: load };
}
