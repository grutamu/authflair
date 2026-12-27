/**
 * Callback URL matching.
 *
 * A registered URL matches itself exactly. It may also contain wildcards:
 *   - `*` in the hostname stands for one label (`https://*.example.com` matches `a.example.com`, not `a.b.example.com`)
 *   - `*` in the path or query stands for characters other than `/`
 *   - `**` in the path stands for anything, including `/`
 * Loopback `http` URLs match on any port (RFC 8252 section 7.3).
 */

const ACTIVE_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'blob:', 'file:', 'about:']);
const MAX_LENGTH = 2048;

const escape = (literal: string) => literal.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');

interface Parts {
  scheme: string;
  authority: string;
  path: string;
  query: string;
}

function split(url: string): Parts | undefined {
  const match = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?$/i.exec(url);
  return match ? { scheme: match[1]!.toLowerCase(), authority: match[2]!, path: match[3]!, query: match[4] ?? '' } : undefined;
}

export function validateCallbackPattern(pattern: string): string | undefined {
  if (pattern.length > MAX_LENGTH) return 'is too long';
  if (/[\s\\\u0000-\u001f\u007f]/.test(pattern)) return 'contains characters that are not allowed';
  if (pattern.includes('#')) return 'must not contain a fragment';
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(pattern)?.[0].toLowerCase();
  if (!scheme) return 'must start with a scheme such as https://';
  if (ACTIVE_SCHEMES.has(scheme)) return 'uses a scheme that is not allowed';
  if (!pattern.includes('*')) return URL.canParse(pattern) ? undefined : 'is not a valid URL';

  const parts = split(pattern);
  if (!parts || (parts.scheme !== 'https' && parts.scheme !== 'http')) return 'can only use wildcards with https:// or http://';
  if (parts.authority.includes('@')) return 'must not contain credentials';
  const host = parts.authority.replace(/:\d+$/, '');
  if (host.includes('*')) {
    const labels = host.split('.');
    // A wildcard in the last two labels would hand codes to domains other people can register.
    if (labels.length < 3 || labels.slice(-2).some((label) => label.includes('*'))) return 'needs a fixed domain after the wildcard';
  }
  return undefined;
}

function isLoopback(url: URL): boolean {
  return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(url.hostname));
}

function matchesPattern(pattern: string, input: string): boolean {
  const p = split(pattern);
  const i = split(input);
  if (!p || !i || p.scheme !== i.scheme) return false;
  const host = new RegExp(`^${p.authority.split('*').map(escape).join('[a-z0-9_-]+')}$`, 'i');
  const path = new RegExp(`^${p.path.split('**').map((part) => part.split('*').map(escape).join('[^/]*')).join('.*')}$`);
  const query = new RegExp(`^${p.query.split('*').map(escape).join('[^/&]*')}$`);
  return host.test(i.authority) && path.test(i.path || '/') === true && query.test(i.query);
}

export function matchCallbackUrl(registered: string[], input: string): boolean {
  if (!input || input.length > MAX_LENGTH || /[\s\\#\u0000-\u001f\u007f]/.test(input) || !URL.canParse(input)) return false;
  const url = new URL(input);
  if (ACTIVE_SCHEMES.has(url.protocol) || url.username || url.password) return false;
  if (registered.includes(input)) return true;

  if (isLoopback(url)) {
    const withoutPort = (value: string) => value.replace(/^(http:\/\/(?:\[[^\]]*\]|[^/:?]*)):\d+/i, '$1');
    if (registered.some((entry) => !entry.includes('*') && withoutPort(entry) === withoutPort(input))) return true;
  }

  // Browsers resolve dot segments, so the URL they would open can differ from the text that was matched.
  if (/^https?:$/.test(url.protocol)) {
    const parts = split(input);
    if (!parts || (parts.path || '/') !== url.pathname || /%2e|%2f|%5c/i.test(parts.path)) return false;
  }
  // Imported apps can have patterns that nobody could save here, because they would match domains of strangers.
  return registered.some((entry) => entry.includes('*') && !validateCallbackPattern(entry) && matchesPattern(entry, input));
}
