# Authflair

Sign in to your self-hosted apps with a passkey, from a server you don't have to run.

Authflair is an OpenID Connect provider for households and small groups. It runs on one Cloudflare Worker, so signing in still works when your home
server is down. The code is written from scratch for Workers. The API follows the one of [Pocket ID](https://github.com/pocket-id/pocket-id), which
Authflair is modeled on, so you can move over from there.

![The sign-in page, the permission screen, and the account page in dark mode, on a phone](docs/images/sign-in.png)

> [!WARNING]
> **This is young software that guards your logins.** An AI model wrote it, other AI models reviewed it, and no security professional has audited it.
> Read [SECURITY.md](SECURITY.md) before you rely on it, and keep another way into your apps. If you want something proven, use Pocket ID.

## What it does

- **Passkeys only.** No passwords. New people get in with a one-time link, new devices by approving them on one that is already signed in.
- **Works with apps that support OpenID Connect,** such as Immich, Grafana, Proxmox, or a Traefik plugin in front of apps that don't.
- **Groups** decide who can use which app. Custom claims pass on roles.
- **A web interface** for people and admins, a REST API with limited keys, an audit log, and an MCP endpoint for AI assistants.
- **Administration can be limited to your home network** while signing in works everywhere.

It leaves out LDAP, SCIM, email, custom APIs, claim mapping policies, federated credentials, pushed authorization requests, back-channel logout,
the client credentials grant, and signing algorithms other than RS256.

## Set it up

You need a domain on Cloudflare, [R2 turned on](https://dash.cloudflare.com/?to=/:account/r2) for pictures and logos, and Node.js 22.12 or newer.

**1. Choose a hostname,** such as `auth.example.com`. Passkeys are tied to it and stop working if you change it later. Nothing else may use it yet.

**2. Deploy.**

```sh
git clone https://github.com/grutamu/authflair && cd authflair
npm ci
npx wrangler login
npm run deploy -- auth.example.com
```

**3. Create your account.** Open the hostname, enter the `SETUP_TOKEN` from `.secrets/authflair.json`, and add your passkey.

**4. Clean up.** Save `.secrets/authflair.json` in your password manager, since the server's signing key can't be read without the `ENCRYPTION_KEY` in it.
Then remove the setup token from the server:

```sh
npx wrangler secret delete SETUP_TOKEN --name authflair
```

**5. Add a second passkey** on another device, under **Account**. Losing the only one locks you out until you [recover](#locked-out).

To update later, run `git pull && npm ci && npm run deploy -- auth.example.com`.

### Allow administration only from home

Set `ADMIN_NETWORKS` whenever you deploy. Signing in keeps working everywhere, but nobody can administer anything from another address, not even with your
session or API key.

```sh
ADMIN_NETWORKS=203.0.113.7,2001:db8:1::/48 npm run deploy -- auth.example.com
```

If your address changes, deploy again with the new one.

## Connect an app

Under **Admin → Apps**, add the app with the callback URL from its documentation. Then give the app:

| Setting | Value |
|---|---|
| Issuer, or discovery URL | `https://auth.example.com`, or `https://auth.example.com/.well-known/openid-configuration` |
| Client ID and secret | Shown when you add the app. The secret is only shown once |
| Scopes | `openid profile email`, and `groups` if the app uses them |

![An account in the admin area](docs/images/admin.png)

## Move from Pocket ID

Users, passkeys, groups, apps and their secrets can be imported from Pocket ID v3, so apps need no changes.
See [docs/migrate-from-pocket-id.md](docs/migrate-from-pocket-id.md).

## Locked out?

If every admin lost their passkey, set a new setup token and ask for a login link:

```sh
npx wrangler secret put SETUP_TOKEN --name authflair          # at least 16 characters
SETUP_TOKEN=... npm run recover -- https://auth.example.com
```

Open the link within 15 minutes, add a passkey, and delete the secret again. With `ADMIN_NETWORKS` set, this only works from there.

## How it works

```
Browser or app ──► Worker ──► one Durable Object with SQLite: all accounts, apps and sessions
                     │              └──► R2: pictures and logos
                     └──► the web interface, as static files
```

A sign-in has to check and use up codes and tokens in one step. A Durable Object does that next to its data. D1 can't, because it has no interactive
transactions. Durable Objects keep [30 days of point-in-time recovery](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api).
There is no export yet.

## Keep it up to date

Run it by hand as above, or let GitHub do it from your own copy of this repository. CI then sends every change on `main` to a test instance, checks it,
updates the live one, and rolls that back if its check fails.

1. Deploy both instances once by hand: the live one as above, and `npm run deploy -- auth-test.example.com --name authflair-test`.
2. Add the secrets `LIVE_HOST`, `TEST_HOST`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN` (**Workers Scripts: Edit** is enough), and
   `ADMIN_NETWORKS`. Use `0.0.0.0/0,::/0` for no limit.
3. Add the repository variable `DEPLOY` with the value `true`.
4. Install [Renovate](https://github.com/apps/renovate) for the repository. It merges small updates once they are three days old
   and all tests pass, and security updates after one day.

`npm run watch -- https://auth.example.com` lists what still needs a person, including new Pocket ID advisories that Authflair hasn't been checked
against. Run it daily from a network that allows administration. `npx wrangler rollback --name authflair` goes back one version by hand.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems [privately](SECURITY.md).

## License

[BSD 2-Clause](LICENSE). Authflair is not affiliated with Pocket ID.
