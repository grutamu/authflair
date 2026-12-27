#!/usr/bin/env node
// Builds and deploys Authflair to a hostname on one of your Cloudflare zones.
//
//   npm run deploy -- auth.example.com [--name authflair] [--route "/*"] [--dry-run]
//
// --route puts the Worker in front of a hostname that already goes through Cloudflare, and leaves its DNS record alone. Deleting the route
// undoes it. With a narrower path, such as "/api/setup/*", only that path goes to the Worker, to import data before switching over.
//
// --update only replaces the code of an instance that is already set up. It leaves routes, domains and secrets alone, so automation can use a
// token that may do nothing but edit Workers.
//
// Set the environment variable ADMIN_NETWORKS to addresses or ranges, such as 203.0.113.7,2001:db8::/56, to allow administration only from there.
//
// The first deployment creates the storage bucket and the secrets. A copy of the secrets is kept in .secrets/<name>.json
// (git-ignored). Store that file somewhere safe: without ENCRYPTION_KEY the signing key can't be read.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { parseArgs } from 'node:util';

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { name: { type: 'string', default: 'authflair' }, 'dry-run': { type: 'boolean', default: false }, route: { type: 'string' }, update: { type: 'boolean', default: false }, prebuilt: { type: 'boolean', default: false } },
});
const [hostname] = positionals;
if (!hostname || !/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(hostname) || !/^[a-z0-9-]+$/.test(values.name)) {
  console.error('Usage: npm run deploy -- auth.example.com [--name authflair] [--route "/*"] [--dry-run]');
  process.exit(2);
}
const { name, route, update } = values;
if (route !== undefined && !route.startsWith('/')) {
  console.error('--route needs a path, such as --route "/*"');
  process.exit(2);
}
// The server refuses to start with a list it can't read, so a typo must not get that far.
for (const entry of (process.env.ADMIN_NETWORKS ?? '').split(',').map((part) => part.trim()).filter(Boolean)) {
  const [address, length, rest] = entry.split('/');
  const version = isIP(address);
  if (!version || rest !== undefined || (length !== undefined && !(/^\d+$/.test(length) && Number(length) <= (version === 4 ? 32 : 128)))) {
    console.error(`ADMIN_NETWORKS contains "${entry}", which is not an address or a range such as 203.0.113.7 or 2001:db8::/56`);
    process.exit(2);
  }
}
const dryRun = values['dry-run'];
const bucket = `${name}-images`;
const version = spawnSync('git', ['rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }).stdout.trim() || 'unknown';
const notice = 'This is the test site. Nothing here affects your real accounts.';

function run([tool, ...args], { capture = false, allowFailure = false } = {}) {
  // By path, so that no other package can put its own program under the same name.
  const result = spawnSync(process.execPath, [`node_modules/${tool}/bin/${tool}.js`, ...args], { stdio: capture ? ['inherit', 'pipe', 'pipe'] : 'inherit', encoding: 'utf8' });
  if (result.status !== 0 && !allowFailure) {
    if (capture) console.error(result.stdout, result.stderr);
    process.exit(result.status ?? 1);
  }
  return { ok: result.status === 0, output: `${result.stdout ?? ''}${result.stderr ?? ''}` };
}

// CI builds in another job, which doesn't get the Cloudflare token.
if (!values.prebuilt) run(['vite', 'build']);

// Wrangler reads bucket names only from the config file.
const config = readFileSync('wrangler.jsonc', 'utf8').replace('"authflair-images"', JSON.stringify(bucket));
writeFileSync('wrangler.production.jsonc', config);
const base = ['--config', 'wrangler.production.jsonc', '--name', name];

const secretsFile = `.secrets/${name}.json`;
let secretArgs = [];
if (!dryRun && !update) {
  const existing = run(['wrangler', 'secret', 'list', ...base], { capture: true, allowFailure: true });
  if (!existing.output.includes('ENCRYPTION_KEY')) {
    if (!existing.ok && !/not found|does not exist|10007/i.test(existing.output)) {
      console.error(existing.output);
      process.exit(1);
    }
    if (!existsSync(secretsFile)) {
      mkdirSync('.secrets', { recursive: true, mode: 0o700 });
      const secret = () => randomBytes(32).toString('base64url');
      writeFileSync(secretsFile, `${JSON.stringify({ ENCRYPTION_KEY: secret(), SETUP_TOKEN: secret() }, null, 2)}\n`, { mode: 0o600 });
    }
    secretArgs = ['--secrets-file', secretsFile];
    const created = run(['wrangler', 'r2', 'bucket', 'create', bucket], { capture: true, allowFailure: true });
    if (!created.ok && !/already (exists|own)|10004/i.test(created.output)) {
      console.error(created.output);
      process.exit(1);
    }
  }
}

run(['wrangler', 'deploy', ...base, ...(update ? [] : route ? ['--route', `${hostname}${route}`] : ['--domain', hostname]), '--var', `APP_URL:https://${hostname}`, '--var', `VERSION_ID:${version}`, ...(process.env.ADMIN_NETWORKS ? ['--var', `ADMIN_NETWORKS:${process.env.ADMIN_NETWORKS}`] : []), ...(name.endsWith('-test') ? ['--var', `NOTICE:${notice}`] : []), ...secretArgs, ...(dryRun ? ['--dry-run'] : [])]);

if (secretArgs.length) {
  console.log(`\nDeployed to https://${hostname}. The new certificate can take a few minutes.`);
  console.log(`Open the site and enter the SETUP_TOKEN from ${secretsFile}. Afterwards, remove it from the server:`);
  console.log(`  npx wrangler secret delete SETUP_TOKEN --name ${name}`);
}
