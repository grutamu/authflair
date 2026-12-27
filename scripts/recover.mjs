#!/usr/bin/env node
// Prints a login link for an admin who lost every passkey.
//
//   SETUP_TOKEN=... node scripts/recover.mjs https://auth.example.com [username]
//
// If the SETUP_TOKEN secret was removed after setup, set it again first with: npx wrangler secret put SETUP_TOKEN
const [url, username] = process.argv.slice(2);
if (!url || !process.env.SETUP_TOKEN) {
  console.error('Usage: SETUP_TOKEN=... node scripts/recover.mjs <url> [username]');
  process.exit(2);
}
const response = await fetch(new URL('/api/setup/recover', url), {
  method: 'POST',
  headers: { authorization: `Bearer ${process.env.SETUP_TOKEN}`, 'content-type': 'application/json' },
  body: JSON.stringify({ username }),
});
const result = await response.json();
if (!response.ok) {
  console.error(result.detail);
  process.exit(1);
}
console.log(`Open this link within 15 minutes to sign in as ${result.username}, then add a passkey:\n${result.url}`);
