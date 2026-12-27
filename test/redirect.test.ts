import { describe, expect, it } from 'vitest';
import { matchCallbackUrl, validateCallbackPattern } from '../src/server/oidc/redirect.ts';

const match = (pattern: string, input: string) => matchCallbackUrl([pattern], input);

describe('callback URLs', () => {
  it.each([
    ['https://a.example.com/cb', 'https://a.example.com/cb'],
    ['https://a.example.com/cb?x=1', 'https://a.example.com/cb?x=1'],
    ['app.immich:///oauth-callback', 'app.immich:///oauth-callback'],
    ['grimmory://oauth2-callback', 'grimmory://oauth2-callback'],
    ['https://*.example.com/oauth2/callback', 'https://sonarr.example.com/oauth2/callback'],
    ['https://a.example.com/*/cb', 'https://a.example.com/tenant/cb'],
    ['https://a.example.com/**', 'https://a.example.com/x/y'],
    ['http://localhost/cb', 'http://localhost:49152/cb'],
    ['http://127.0.0.1:8080/cb', 'http://127.0.0.1:9999/cb'],
    ['http://[::1]/cb', 'http://[::1]:5000/cb'],
  ])('%s accepts %s', (pattern, input) => expect(match(pattern, input)).toBe(true));

  it.each([
    ['https://a.example.com/cb', 'https://a.example.com/cb/'],
    ['https://a.example.com/cb', 'https://a.example.com/cb?x=1'],
    ['https://a.example.com/cb', 'http://a.example.com/cb'],
    ['https://a.example.com/cb', 'https://a.example.com:8443/cb'],
    ['https://a.example.com/cb', 'https://a.example.com/cb#x'],
    // Only an import can bring in these two.
    ['https://*.com/cb', 'https://evil.com/cb'],
    ['https://*.*/*', 'https://evil.com/cb'],
    ['https://*.example.com/cb', 'https://example.com/cb'],
    ['https://*.example.com/cb', 'https://a.b.example.com/cb'],
    ['https://*.example.com/cb', 'https://evil.com/.example.com/cb'],
    ['https://*.example.com/cb', 'https://evil.com#.example.com/cb'],
    ['https://*.example.com/cb', 'https://evil.com?.example.com/cb'],
    ['https://*.example.com/cb', 'https://evil.com\\.example.com/cb'],
    ['https://*.example.com/cb', 'https://user@a.example.com/cb'],
    ['https://*.example.com/cb', 'https://evil.com%2f.example.com/cb'],
    ['https://*.example.com/cb', 'https://a.example.com:444/cb'],
    ['https://*.example.com/cb', 'https://aXexample.com/cb'],
    ['https://a.example.com/x/*', 'https://a.example.com/x/../admin'],
    ['https://a.example.com/x/*', 'https://a.example.com/x/%2e%2e'],
    ['https://a.example.com/x/*', 'https://a.example.com/x/y/z'],
    ['https://a.example.com/**', 'https://a.example.com/x/../../y'],
    ['http://localhost/cb', 'http://localhost.evil.com/cb'],
    ['http://localhost/cb', 'http://localhost:80@evil.com/cb'],
    ['https://a.example.com/cb', 'javascript:alert(1)'],
    ['https://a.example.com/cb', ''],
  ])('%s rejects %s', (pattern, input) => expect(match(pattern, input)).toBe(false));

  it.each(['https://*/cb', 'https://*.com/cb', 'https://a.*.com/cb', 'https://example.*/cb', 'javascript:alert(1)', 'data:text/html,x', '/cb', 'https://a.example.com/#x', 'myapp://*', '*'])(
    'refuses to register %s', (pattern) => expect(validateCallbackPattern(pattern)).toBeTypeOf('string'));

  it.each(['https://a.example.com/cb', 'https://*.example.com/cb', 'app.immich:///oauth-callback', 'http://192.168.1.5:3000/cb'])(
    'registers %s', (pattern) => expect(validateCallbackPattern(pattern)).toBeUndefined());
});
