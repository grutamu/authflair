# Contributing

Bug reports and small, focused pull requests are welcome. For a new feature, open an issue first. Authflair leaves things out on purpose, because every
feature of a sign-in server is something to secure.

## Run it

```sh
npm ci
cp .dev.vars.example .dev.vars
npm run dev                  # http://localhost:8787, the setup token is in .dev.vars
```

## Before a pull request

```sh
npm run check                # types
npm test                     # the server, inside the Workers runtime
npm run build
npm run test:e2e             # the interface, in a real browser
npm run test:conformance     # the official OpenID suite, needs Docker. For changes in src/server/oidc
```

If Playwright's own browser doesn't run on your system, set `CHROMIUM` to the path of another one.

## Things to know

- **Requests interleave at every `await`.** Check and consume anything single-use inside one `db.tx()`, or in a single SQL statement.
- **Permissions are looked up after the request body arrived**, and again wherever a user or grant is used. If anything is awaited after that,
  call `confirm(principal)` right before writing.
- **Strangers must not be able to write to the database.** State for people who aren't signed in goes into a sealed token, see `src/server/seal.ts`.
- **A security fix needs a test that fails without it.**
- API paths and field names follow Pocket ID, so its tools keep working. Don't rename them.
- Write interface text for people who don't know what OpenID Connect is.
