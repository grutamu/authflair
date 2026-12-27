#!/usr/bin/env node
// Copies the data of a Pocket ID v3 instance into an empty Authflair instance.
//
//   1. On the Pocket ID host:  pocket-id export --path export.zip
//   2. SETUP_TOKEN=... node scripts/import-pocket-id.mjs export.zip https://auth.example.com
//
// Add --dry-run to only see what would be imported.
import { readFile } from 'node:fs/promises';
import { unzipSync } from 'fflate';
import { convertExport } from './lib/pocket-id-export.mjs';

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const [file, url] = args.filter((arg) => !arg.startsWith('--'));
if (!file || (!url && !dryRun)) {
  console.error('Usage: SETUP_TOKEN=... node scripts/import-pocket-id.mjs <export.zip> <url> [--dry-run]');
  process.exit(2);
}

const files = unzipSync(new Uint8Array(await readFile(file)));
if (!files['database.json']) throw new Error('The archive has no database.json, so it is not a Pocket ID export');
const uploads = Object.fromEntries(
  Object.entries(files).filter(([name]) => name.startsWith('uploads/')).map(([name, data]) => [name.slice('uploads/'.length), data]),
);
const { data, warnings } = await convertExport(JSON.parse(new TextDecoder().decode(files['database.json'])), uploads);

console.log(`Found ${data.users.length} users, ${data.groups.length} groups and ${data.clients.length} apps.`);
for (const user of data.users) console.log(`  ${user.username}: ${user.passkeys.length} passkeys, ${user.apiKeys.length} API keys`);
for (const client of data.clients) console.log(`  ${client.name}: ${client.callbackUrls.length} callback URLs, ${client.secrets.length} secrets`);
for (const warning of warnings) console.warn(`Warning: ${warning}`);
console.log('Not included: sessions and refresh tokens (everyone signs in once more), signing keys, settings, and the audit log.');
if (dryRun) process.exit(0);

const token = process.env.SETUP_TOKEN;
if (!token) throw new Error('Set the SETUP_TOKEN environment variable to the value of the Worker secret');
const response = await fetch(new URL('/api/setup/import', url), {
  method: 'POST',
  headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
  body: JSON.stringify(data),
});
const result = await response.json();
if (!response.ok) {
  console.error(`Import failed: ${result.detail}`);
  process.exit(1);
}
for (const warning of result.warnings) console.warn(`Warning: ${warning}`);
console.log(`Imported ${result.users} users, ${result.passkeys} passkeys, ${result.groups} groups, ${result.clients} apps and ${result.apiKeys} API keys.`);
