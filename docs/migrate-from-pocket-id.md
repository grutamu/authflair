# Move from Pocket ID

This moves a Pocket ID v3 instance to Authflair on the **same hostname**, so passkeys keep working and apps need no changes.

## What moves

| Moves | Doesn't move |
|---|---|
| Users, profile pictures, groups, custom claims | Sessions and refresh tokens. Everyone signs in once more |
| Passkeys | Signing keys. Apps fetch the new one on their own |
| Apps, logos, callback URLs, client secrets, group limits | Settings, signup links and the audit log |
| Permissions users gave to apps | Features Authflair doesn't have. The import lists them |
| API keys that haven't expired, except permissions that don't exist here | |

## Differences to know about

- `*` in a callback hostname matches one label. `https://*.example.com` covers `a.example.com` but not `a.b.example.com`.
- PKCE only accepts `S256`, not `plain`.
- Only admins can change usernames and email addresses. Apps recognize people by them, and there is no email delivery to verify a new address.
- `client_groups` and all standard claims have the same names and values as in Pocket ID's built-in policy.

## Try it first

Passkeys can't be tested on another hostname. Everything else can:

1. On the Pocket ID host, create an export: `pocket-id export --path export.zip`. It contains secrets, so keep it off shared storage.
2. See what would move, without sending anything: `npm run import -- export.zip --dry-run`
3. Deploy to a test hostname under its own name, import the export, and get in with `npm run recover`:
   `npm run deploy -- auth-test.example.com --name authflair-test`
4. Point one unimportant app at the test hostname and sign in.

## Switch over

Plan for a few minutes without sign-ins. Apps where you're already signed in keep working until their own session ends.

1. Make sure you can reach your servers without single sign-on, in case something goes wrong.
2. Create a fresh export and stop Pocket ID, so nothing changes after the export.
3. If your home DNS server (AdGuard, Pi-hole, a router) sends the hostname to a local address, remove that entry too, or devices at home keep reaching
   Pocket ID. From then on, signing in at home needs a working internet connection.
4. Write down the hostname's public DNS record, then delete it. Deploying fails while another record is in the way.
5. Deploy with the live hostname, under a name you haven't used yet, so it starts empty: `npm run deploy -- auth.example.com`.
   If the hostname already goes through Cloudflare's proxy, you can skip step 4 and add `--route "/*"` instead. The DNS record then stays, and deleting
   the route undoes the switch.
6. Import the export: `SETUP_TOKEN=... npm run import -- export.zip https://auth.example.com`
7. Sign in with your existing passkey, then check each app.
8. Delete the `SETUP_TOKEN` secret and the export.

**To go back**, restore the old DNS records, remove the hostname from the Worker, and start Pocket ID again. Its data is untouched.
