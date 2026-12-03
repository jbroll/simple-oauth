# Architecture

One Node process, one SQLite file, no build step. Each module in `src/` is a set of functions over a `DatabaseSync` handle; only `server.ts` knows about HTTP.

## Modules

- `config.ts`: loads and validates the JSON config.
- `db.ts`: opens SQLite (WAL, `secure_delete` on), migrates and creates the schema.
- `schema.ts`: the table definitions.
- `migrate.ts`: the one-time move of an old database to sealed addresses.
- `cleanup.ts`: deletes expired rows, at startup and hourly.
- `seal.ts`: seals and opens addresses, and computes the keyed hashes.
- `crypto.ts`: random tokens, SHA-256, constant-time compare, PKCE.
- `keys.ts`: Ed25519 signing keys, JWKS, JWT signing.
- `clients.ts`: redirect URI rules, dynamic registration, client ID metadata document fetch.
- `usercheck.ts`: asks an app whether an email may use it (signs the check JWT and fetches the check URL).
- `emaillogin.ts`: email sign-in requests in `email_logins`: issues the link token and 6-digit code, checks the code, approves the link, completes the sign-in.
- `loginwait.ts`: in-memory long-poll waiters for `GET /login/wait`, one per session.
- `login.js`: the waiting page's script, served as `/login.js`.
- `mail.ts`: SMTP or file mailer.
- `ratelimit.ts`: fixed-window in-memory counters.
- `grants.ts`: authorization codes, consents, grants, refresh rotation.
- `session.ts`: the `sid` cookie and the `sessions` table.
- `pages.ts`: HTML for the email, waiting, link confirm, consent and error pages. Every value is HTML-escaped.
- `server.ts`: routing, body limits, CSRF, rate limits, the authorize flow, and the request log.
- `main.ts`: wires config, database, first signing key, mailer and user check, then listens.
- `kit/resource-server.js`: separate, dependency-free module imported by resource servers to verify access tokens and answer user checks.
- `kit/email-sign-in.js`: the better-auth provider config, client metadata document and combined handler for apps that sign people in through this server.
- `kit/better-auth.js`: the better-auth plugin, account-linking options and account-create hooks built on `email-sign-in.js`. Apps import it by git URL instead of keeping their own copies.

`createServer` takes the mailer and the user check as arguments so tests can stub both, and an optional `{ waitMs }` that shortens the `/login/wait` hold in tests.

## Data flow

1. `GET /authorize` validates the client and `redirect_uri` before anything that could redirect, then PKCE, resource and scope. The original query string travels through the sign-in forms as the hidden `authz` field. The server re-encodes it and only ever appends it to `/authorize?`, so it cannot point the browser elsewhere.
2. The email form posts to `/login/email`. `emaillogin.ts` writes an `email_logins` row keyed by the session's ID hash, holding the hashed link token and code, the client name, resource, IP and user agent. In the background it asks the app named by `authz`'s resource whether it allows the address and, only if it does, mails the link and code. For any other address it blanks the code hash of that request (matched by its link hash, since a newer request may have replaced the row) and sends nothing; the row stays pending until it expires. Over the send limit the server writes the same kind of dead row without asking the app, so the limit does not show either. The response is sent without waiting for either, and `/login/wait` reports the same status for both, so allowed and unknown addresses answer alike, in the same time.
3. The waiting page's script long-polls `/login/wait`. A request that is still pending is parked in `loginwait.ts` for up to 25 seconds. Approving the link (`POST /login/link`, from any browser) sets `approved_at` and wakes the parked request, and the script then posts `/login/complete`. Either `/login/complete` on an approved row or a correct code on `/login/code` deletes the row, replaces the anonymous session with a signed-in one (session fixation guard), and returns to `/authorize`. Signing in answers the old session's parked wait with `signed_in`, so another tab moves on. Approval also blocks the code, so whichever is used first uses up both.
4. With a signed-in session, `/authorize` asks the app again before showing consent or issuing a code. The session lasts 24 hours and may come from signing in for a different app. `prompt=login` ends that session and starts over at the email form; the redirect back to `/authorize` after sign-in, and the waiting page's `signed_in` navigation, drop `prompt` so the new session survives.
5. `/consent` re-runs the authorize checks on `authz` before recording consent.
6. `/authorize` then issues a 60-second code. `/token` exchanges it with the PKCE verifier for a JWT access token and an opaque refresh token, and rotates refresh tokens.
7. A refresh runs reuse detection and the token checks first, then asks the app. The refresh token is spent only after an `allowed` answer, so a check that fails to answer leaves it usable for a retry. The final update requires the token to still be unspent; a refresh that lost a race with another one counts as reuse.

Codes, link tokens, refresh tokens and session IDs are stored and looked up by an indexed SHA-256 hash, so raw secrets are never compared or stored. The 6-digit code is hashed together with the session's ID hash, so it only works in the browser that asked.

## Why addresses are sealed

A copy of the SQLite database, from a backup or a misdirected file, should name no one. The guarantee covers the database file only: a disk also holds `/etc/simple-auth.env`, and old pages can survive in filesystem blocks. Each stored address is encrypted with AES-256-GCM under a key derived (HKDF) from a secret only the person or their client holds: the session cookie, the emailed link token, the auth code or the refresh token. The server holds only SHA-256 hashes of those secrets, so it opens an address only while serving a request that presents one. A session's address is sealed under its cookie, a sign-in request's under both the session and the link token, a code's under the code, and a refresh token's under the token itself, sealed again under each new token on rotation.

Two lookups must work without the person present: an admin revoking a user's grants, and the consent check, which must find a consent given in an earlier session. These use HMAC-SHA256 under `STORE_SECRET` (`user_hash` on grants, `consent_hash` on consents). A copy of the database without `STORE_SECRET` is pseudonymous, not anonymous. It names no address, but it shows each address's length, since a sealed address is 28 bytes longer than the address. Grants that share a `user_hash` belong to one person, so it shows which apps that person uses and when. For 10 minutes after a sign-in request, `email_logins` holds the requester's IP and user agent. With `STORE_SECRET` as well, someone can test a guessed address against the hashes, but cannot list addresses.

Root on the running host can still read addresses as requests arrive, from memory or by changing the code. Access tokens and user-check JWTs carry the address as `sub` by protocol, and the `file` mail transport writes it to its output for local development. Rows that serve no purpose are deleted, and `secure_delete` overwrites them, so a copy holds only live state.

`STORE_SECRET` is separate from `RESOURCE_KEY_SECRET` so either can change without the other. Changing it costs only remembered consents and revoke-by-user for older grants, because sessions and tokens do not depend on it.

## Why our apps skip consent

The consent page protects a person from a client they did not choose. Our own apps sign people in to themselves, so asking whether the app may access the app adds a click and tells nothing. A client counts as ours only when its `client_id` is a metadata document URL on a listed origin and the `redirect_uri` is on a listed origin too, so a registered client or a document hosted elsewhere cannot claim the skip by naming one of our redirect URIs.

## Why origins are an exact list

`origins` replaced a single `resourceDomain` suffix rule, which let a resource name any port or path on any rkroll.com host. Listing each origin makes the list the one place that decides where tokens may point, where the user check request may go, which `https` redirects register and which clients count as ours. `http` passes only because the origin itself is listed. The cost is one config edit and a restart per new app.

## Why email sign-in links to unverified accounts

An app's email-and-password sign-up can leave an account whose address was never verified. If email sign-in refused to link to it, the owner of the address could not sign in. If it linked and left the password, whoever registered the address first would keep access. So linking to an unverified account marks the email verified, deletes the password and ends the user's other sessions; the owner sets a new password by reset. A verified account keeps its password. This is why apps with password sign-in also require verification.

The server proves control of the address only when the person follows the link or types the code, and apps match on the token's `sub`, which is lowercased. They match only the user's primary email.

## Why apps drop the tokens

Apps use auth.rkroll.com to learn an email address, then run their own sessions. They send no `scope`, read `sub` from the access token and discard both tokens. That is why there is no `id_token` or userinfo endpoint, and why app sessions and sync tokens do not depend on this server being up after sign-in. Apps send `prompt=login` so the button always shows the email form, even when a 24-hour session exists here.

## Why the link only approves

`GET /login/link` changes nothing, because mail scanners fetch links before the person sees them. The link page's form posts the token, and the approval signs in the session that asked, not the browser that opened the link. That browser may be a phone with no session at all, so the confirm form needs no session or CSRF token; the link token is the secret. The confirm page shows the requesting IP and user agent so the person can tell whether they started it. Waiters live in memory, which suits the single-node scope; a restart drops them and the script simply polls again.

## User lists live in each app

Each app knows who its users are, so the authorization server asks it instead of keeping a list of its own. The check URL is derived from the resource the same way RFC 9728 metadata is. The resource's origin must be listed in `origins`, which is the only guard on where the check request goes, so a resource cannot name an arbitrary port or path on another host.

The check JWT is signed with the same key as access tokens, so the app verifies it with the JWKS it already caches. Its header `typ` is `user-check+jwt` rather than `at+jwt`, and `verifyAccessToken` requires `at+jwt`, so a check JWT, which names a user and an audience, can never be replayed as an access token. Both kinds go through one verification function in the kit, parameterized by `typ`.

Any failure to get a clear answer (status, timeout, redirect, bad or oversized body) is `error`, which never grants access. On refresh, `denied` revokes the grant but `error` does not, so an app outage does not log everyone out.

`src/usercheck.ts` derives the check URL itself rather than importing the kit, because deploys copy only `src/` and `deploy/`.

## Why the kit is plain JavaScript

Node does not strip types from files under `node_modules`, so a resource server that installs the kit as a dependency could not run a `.ts` file. The kit is `.js` with a hand-written `.d.ts`, and uses only `node:crypto` and `fetch` so it adds no dependencies. `kit/better-auth.js` takes better-auth's `genericOAuth` as an argument rather than importing it, so the app's own better-auth is the only copy; better-auth and better-sqlite3 are dev dependencies for its tests. `examples/stub-mcp.ts` imports it the same way a real resource server would.

## Why resource keys

A resource server that stores per-user secrets needs a key for each user that it does not store itself. The server derives that key from a master secret, the resource URL and the email, so nothing per user is stored. A user's key reaches the resource only inside their access token, and the resource can open that user's data only while handling a request with their token.

The key travels as a JWE addressed to the resource's public key because the token's signature protects integrity but not confidentiality. Anything that sees the token, such as a proxy or a log, would otherwise see the key. JWE is a standard format, so a resource server in any language can unwrap it.

A copy of the resource's database, even with its private key, holds no per-user key and decrypts nothing. Someone who can read both this server's `RESOURCE_KEY_SECRET` and the resource's data can derive every key. The master secret is one value, so rotating it orphans everything stored under the old keys.

## Why loopback redirect ports are ignored

Native clients such as Claude Code listen on a random free port for the redirect, so they cannot register the port ahead of time. RFC 8252 says the authorization server must accept any port for loopback `http` redirects, so for `localhost`, `127.0.0.1` and `[::1]` the port is left out of the comparison. Every other URI must match exactly.

Rate limits live in memory, which suits the single-node scope; they reset on restart.
