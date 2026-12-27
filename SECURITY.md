# Security

## Report a vulnerability

Please report it privately through **Security → Report a vulnerability** on GitHub, not in a public issue. Say what an attacker needs, what they get, and
how to reproduce it. This is a spare-time project, so expect an answer within a week, not within hours.

Only test against an instance you run yourself.

## What has been checked, and what hasn't

- An AI model wrote this code, and other AI models reviewed it. **No security professional has audited it.**
- Every problem those reviews confirmed in the server has a regression test in `test/`.
- It is checked against every advisory published for Pocket ID, see `security/pocket-id-advisories.json`.
- It passes the OpenID Foundation's conformance suite for the basic, form post, config and RP-initiated logout profiles, run locally with
  `npm run test:conformance`. It is not officially certified.

## What it protects against

| Someone with | Can | Can't |
|---|---|---|
| Nothing | See the sign-in page and the public keys | Store data on the server, apart from short-lived, capped device codes |
| A normal account | Sign in to apps they have access to, edit their name and picture | Change their username or email, or see other accounts |
| A stolen session cookie | Sign in to apps that user already allowed until the session ends (an hour by default) | Allow new apps, add passkeys, create API keys, get offline access or change anything as an admin, all of which need a passkey used in the last 15 minutes. For apps set to always ask for the passkey, it has to be used for that very sign-in, or within the last minute when approving a device code. As soon as the owner proves their passkey for anything, the copy stops working |
| An API key | Use the permissions it was given | Create or remove keys, remove passkeys, or act on admins without the extra permission |
| An admin's session, outside `ADMIN_NETWORKS` | Sign in to apps as that admin | Administer anything |

## Known limits

- Whoever controls the Cloudflare account, or can push to the branch that deploys, controls the server.
- With automatic updates on, a malicious release of a dependency that nobody notices in time gets deployed. The wait is three days for
  the packages Authflair uses directly, and one day for what those depend on and for fixes of known vulnerabilities. Ten packages and what they depend on
  end up in the server and the interface. The job with the Cloudflare token runs none of them.
- Someone with a signup link can pick a username that exists in one of your apps but not here. Only give signup links to people you trust.
- Many networks together can temporarily use up the slots for "approve on another device" and device codes. Signing in with a passkey still works.
- Cloudflare's free Workers plan stops serving after 100,000 requests a day. Someone who wants to can use those up and block sign-in until midnight UTC.
  A [rate limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) for the hostname slows a single attacker down. The paid plan has no such
  daily limit.
- All requests go through one Durable Object. It is made for households and small groups, not for thousands of users.
