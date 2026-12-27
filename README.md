# Authflair

A passkey-only OpenID Connect provider that runs on one Cloudflare Worker. It is a native port of the parts of
[Pocket ID](https://github.com/pocket-id/pocket-id) a small household or homelab uses. There is no server to run, and it stays up when your home connection doesn't.

> **Status:** new and not independently audited. Read [Security](#security) before you put it in front of anything important.

## What it does

- **Sign-in:** passkeys only, plus one-time login codes from an admin, signup links, and approving a new device from one that is already signed in
- **OpenID Connect:** authorization code flow with PKCE (S256), refresh token rotation, device codes, userinfo, introspection, revocation and RP-initiated logout
- **Access control:** groups, apps limited to groups, custom claims on users and groups, a permission screen
- **Administration:** web interface, REST API with scoped API keys, an MCP endpoint at `/mcp`, audit log
- **Migration:** imports users, passkeys, groups, apps, secrets and API keys from a Pocket ID v3 export

It leaves out LDAP, SCIM, email, custom APIs, claim mapping policies, federated credentials, pushed authorization requests, back-channel logout,
the client credentials grant and signing algorithms other than RS256.

## How it is built

```
Browser / app ──► Worker ──► AuthDO (one Durable Object, SQLite)
                    │              └─► R2: profile pictures and logos
                    └─► static assets: the web interface
```

All state lives in one SQLite-backed Durable Object. A login has to check and consume codes, challenges and refresh tokens atomically,
and D1 has no interactive transactions. A Durable Object runs them synchronously next to the data.

## Deploy

You need a Cloudflare account with R2 enabled and a domain on it. Choose the hostname carefully: passkeys are tied to it and stop working if it changes.

```sh
npm ci
npx wrangler login
npm run deploy -- auth.example.com
```

This creates the bucket, the secrets and the Worker, and points the hostname at it. Then open the site, enter the `SETUP_TOKEN` from
`.secrets/authflair.json`, and add your passkey. Afterwards, remove the token from the server:

```sh
npx wrangler secret delete SETUP_TOKEN --name authflair
```

Run the same deploy command again to update. Add `--name` to run a second instance next to it.

Keep a copy of `ENCRYPTION_KEY`. Without it the stored signing key can't be read.

## Move from Pocket ID

Import into an instance that has no accounts yet. See [docs/migrate-from-pocket-id.md](docs/migrate-from-pocket-id.md).

## Connect an app

Add it under **Admin → Apps**. Most apps only need the issuer (your `APP_URL`), the client ID and the secret. The endpoint paths are the same as Pocket ID's.

## Lost every admin passkey?

Set `SETUP_TOKEN` again with `npx wrangler secret put SETUP_TOKEN --name authflair`, then:

```sh
SETUP_TOKEN=... npm run recover -- https://auth.example.com
```

It prints a login link that works once for 15 minutes. Delete the secret again afterwards.

## Updates

- **Dependencies:** Renovate merges minor, patch and security updates once CI passes. Major ones wait for a review.
- **Deployment:** CI sends every change on `main` to the test instance, checks it, then updates the live one and rolls it back if its check fails. It needs the
  repository variables `TEST_HOST` and `LIVE_HOST`, and the secrets `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit) and `CLOUDFLARE_ACCOUNT_ID`.
- **Authflair itself:** `npm run watch` lists new Pocket ID advisories that Authflair hasn't been checked against, open vulnerabilities, failed deployments and
  stuck updates. Run it daily. Record checked advisories in `security/pocket-id-advisories.json`.

`npx wrangler rollback --name authflair` returns to the previous version by hand.

## Backups

Durable Objects with SQLite keep point-in-time recovery for 30 days. Authflair has no export of its own yet.

## Development

```sh
cp .dev.vars.example .dev.vars
npm run dev                                   # http://localhost:8787
npm run check && npm test                     # types, and tests inside the Workers runtime
npm run build && npm run test:e2e             # real browser, set CHROMIUM to its path
```

## Security

- Sessions, codes, tokens, API keys and client secrets are stored only as hashes. Signing keys are encrypted with `ENCRYPTION_KEY`.
- Authorization codes, passkey challenges and login codes work once. Using a code or an old refresh token twice revokes the grant.
- Changes to users, groups, apps and settings, and granting an app offline access, need a passkey proof from the last 15 minutes. A stolen session cookie
  can sign in to apps the user already allowed until the session ends.
- Only admins can change usernames and email addresses, because apps recognize people by them. An address someone enters while signing up isn't sent to apps
  until an admin confirms it, and former names can't be claimed through signup. Usernames people pick at signup do reach apps, so only hand signup links to people you trust.
- Requests from people who aren't signed in store nothing, except short-lived device codes, which are capped.
- Groups, disabled accounts and disabled apps are checked again on every token refresh and userinfo request.
- Whoever controls the Cloudflare account controls this service. Protect that account with a hardware key.

## License

BSD 2-Clause. Pocket ID's notice is included in [LICENSE](LICENSE).
