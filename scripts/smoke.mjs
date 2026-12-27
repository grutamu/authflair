#!/usr/bin/env node
// Checks from outside that a deployed instance works. Exits with 1 if it is broken, which means the deployment should be rolled back.
//
//   node scripts/smoke.mjs https://auth.example.com [version] [--admin-limited] [--restricted]
//
// With a version, it also waits until exactly that one is running.
//
// --admin-limited also expects that administration only works from the networks in ADMIN_NETWORKS.
// --restricted is for an instance whose sign-in page a firewall rule only opens to certain addresses. The public key has to be readable, and
// the sign-in page must not be. If it is, the exit code is 2: the deployment is fine, but the firewall rule isn't.
const args = process.argv.slice(2);
const restricted = args.includes('--restricted');
const adminLimited = args.includes('--admin-limited');
const [base, version] = args.filter((arg) => !arg.startsWith('--'));
if (!base) {
  console.error('Usage: node scripts/smoke.mjs <url> [version] [--admin-limited] [--restricted]');
  process.exit(2);
}

const get = async (path, init) => {
  const response = await fetch(new URL(path, base), { redirect: 'manual', signal: AbortSignal.timeout(15_000), ...init });
  return { status: response.status, headers: response.headers, text: await response.text() };
};
const expect = (condition, message) => {
  if (!condition) throw new Error(message);
};

const checks = {
  'publishes only a public signing key': async () => {
    const { status, text, headers } = await get('/.well-known/jwks.json');
    expect(status === 200, `status ${status}`);
    const { keys } = JSON.parse(text);
    expect(keys.length > 0 && keys.every((key) => key.kid && key.n && !key.d), 'unexpected keys');
    if (version) expect(headers.get('x-authflair-version') === version, `still running ${headers.get('x-authflair-version')} instead of ${version}`);
  },
  // Cloudflare lets automated requests through to these addresses only, so the server has to test the rest of itself.
  ...(restricted ? {} : {
    'has the right issuer': async () => {
      const { text } = await get('/.well-known/openid-configuration');
      expect(JSON.parse(text).issuer === new URL(base).origin, text.slice(0, 200));
    },
    'passes its own health check': async () => {
      const { text } = await get('/.well-known/authflair-health');
      const health = JSON.parse(text);
      expect(health.healthy === true, text.slice(0, 300));
      if (version) expect(health.version === version, `still running ${health.version} instead of ${version}`);
      if (adminLimited) expect(health.adminLimited === true, 'administration is not limited to certain networks');
    },
  }),
};

let broken = false;
for (const [name, check] of Object.entries(checks)) {
  let failure;
  // A new version takes a few seconds to reach every location.
  for (let attempt = 0; attempt < 8; attempt++) {
    if (attempt) await new Promise((resolve) => setTimeout(resolve, 4000));
    try {
      await check();
      console.log(`ok   ${name}`);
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
