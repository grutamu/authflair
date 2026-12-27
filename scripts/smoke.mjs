#!/usr/bin/env node
// Checks from outside that a deployed instance works. Exits with 1 if it is broken, which means the deployment should be rolled back.
//
//   node scripts/smoke.mjs https://auth.example.com [--restricted]
//
// --restricted is for an instance whose sign-in page a firewall rule only opens to certain addresses. The public key has to be readable, and
// the sign-in page must not be. If it is, the exit code is 2: the deployment is fine, but the firewall rule isn't.
const [base, flag] = process.argv.slice(2);
const restricted = flag === '--restricted';
if (!base) {
  console.error('Usage: node scripts/smoke.mjs <url> [--restricted]');
  process.exit(2);
}

const get = async (path, init) => {
  const response = await fetch(new URL(path, base), { redirect: 'manual', signal: AbortSignal.timeout(15_000), ...init });
  return { status: response.status, headers: response.headers, text: await response.text(), challenged: response.headers.get('cf-mitigated') === 'challenge' };
};
const expect = (condition, message) => {
  if (!condition) throw new Error(message);
};

const checks = {
  'publishes only a public signing key': async () => {
    const { status, text } = await get('/.well-known/jwks.json');
    expect(status === 200, `status ${status}`);
    const { keys } = JSON.parse(text);
    expect(keys.length > 0 && keys.every((key) => key.kid && key.n && !key.d), 'unexpected keys');
  },
  ...(restricted ? {} : {
    'answers with accounts loaded': async () => {
      const { status, text } = await get('/api/session');
      expect(status === 200 && JSON.parse(text).setUp === true, `status ${status}: ${text.slice(0, 200)}`);
    },
    'has the right issuer': async () => {
      const { text } = await get('/.well-known/openid-configuration');
      expect(JSON.parse(text).issuer === new URL(base).origin, text.slice(0, 200));
    },
    'serves the sign-in page and its script': async () => {
      const page = await get('/login');
      expect(page.status === 200 && page.headers.get('content-security-policy')?.includes("default-src 'none'"), `status ${page.status}`);
      const script = /src="(\/assets\/[^"]+\.js)"/.exec(page.text)?.[1];
      expect(script, 'no script in the page');
      const loaded = await get(script);
      expect(loaded.status === 200 && /javascript/.test(loaded.headers.get('content-type')), `script: ${loaded.status}`);
    },
    'refuses anonymous admin requests': async () => {
      const { status } = await get('/api/admin/users');
      expect(status === 401, `status ${status}`);
    },
    'refuses unknown apps': async () => {
      const { headers } = await get('/authorize?client_id=smoke-test&redirect_uri=https://example.com&response_type=code');
      expect(headers.get('location')?.startsWith('/error'), `went to ${headers.get('location')}`);
    },
    'starts a passkey sign-in': async () => {
      const { status, text, challenged } = await get('/api/webauthn/login/start', { method: 'POST', headers: { origin: new URL(base).origin } });
      // Cloudflare may stop automated POST requests before they reach the server. That says nothing about the deployment.
      if (challenged) return 'skipped, Cloudflare asked for a browser check';
      expect(status === 200 && JSON.parse(text).options.rpId === new URL(base).hostname, `status ${status}: ${text.slice(0, 200)}`);
    },
  }),
};

let broken = false;
for (const [name, check] of Object.entries(checks)) {
  let failure;
  // A new version takes a few seconds to reach every location.
  for (let attempt = 0; attempt < 5; attempt++) {
    if (attempt) await new Promise((resolve) => setTimeout(resolve, 4000));
    try {
      const note = await check();
      console.log(`ok   ${name}${note ? ` (${note})` : ''}`);
      failure = undefined;
      break;
    } catch (error) {
      failure = error;
    }
  }
  if (failure) {
    broken = true;
    console.error(`FAIL ${name}: ${failure.message}`);
  }
}
if (broken) process.exit(1);

if (restricted) {
  for (const path of ['/login', '/api/session', '/api/admin/users']) {
    const { status } = await get(path);
    if (status !== 403) {
      console.error(`FAIL ${path} is reachable from here (${status}). The firewall rule that limits sign-in is not working.`);
      process.exit(2);
    }
  }
  console.log('ok   sign-in is closed to this address');
}
