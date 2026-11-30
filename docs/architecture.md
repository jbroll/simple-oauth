# Architecture

One Node process, one SQLite file, no build step. Each module in `src/` is a set of functions over a `DatabaseSync` handle; only `server.ts` knows about HTTP.

## Modules

- `config.ts`: loads and validates the JSON config.
- `db.ts`: opens SQLite (WAL) and creates the schema.
- `crypto.ts`: random tokens, SHA-256, constant-time compare, PKCE.
- `keys.ts`: Ed25519 signing keys, JWKS, access-token signing.
- `clients.ts`: redirect URI rules, dynamic registration, client ID metadata document fetch.
- `emailcodes.ts`: issues and checks the 6-digit sign-in codes.
- `mail.ts`: SMTP or file mailer.
- `ratelimit.ts`: fixed-window in-memory counters.
- `grants.ts`: authorization codes, consents, grants, refresh rotation.
- `session.ts`: the `sid` cookie and the `sessions` table.
- `pages.ts`: HTML for the email, code, consent and error pages. Every value is HTML-escaped.
- `server.ts`: routing, body limits, CSRF, rate limits, the authorize flow, and the request log.
- `main.ts`: wires config, database, first signing key and mailer, then listens.
- `kit/resource-server.js`: separate, dependency-free module imported by resource servers to verify access tokens.

## Data flow

1. `GET /authorize` validates the client and `redirect_uri` before anything that could redirect, then PKCE, resource and scope. The original query string travels through the sign-in forms as the hidden `authz` field. The server re-encodes it and only ever appends it to `/authorize?`, so it cannot point the browser elsewhere.
2. The email form posts to `/login/email`. `emailcodes.ts` stores a hashed code keyed by the session's ID hash and mails the code without awaiting the send, so allowlisted and unknown addresses answer alike.
3. `/login/code` checks the code, replaces the anonymous session with a signed-in one (session fixation guard), and returns to `/authorize`.
4. `/consent` re-runs the authorize checks on `authz` before recording consent.
5. `/authorize` then issues a 60-second code. `/token` exchanges it with the PKCE verifier for a JWT access token and an opaque refresh token, and rotates refresh tokens.

Codes, refresh tokens and session IDs are stored and looked up by an indexed SHA-256 hash, so raw secrets are never compared or stored.

## Why the kit is plain JavaScript

Node does not strip types from files under `node_modules`, so a resource server that installs the kit as a dependency could not run a `.ts` file. The kit is `.js` with a hand-written `.d.ts`, and uses only `node:crypto` and `fetch` so it adds no dependencies. `examples/stub-mcp.ts` imports it the same way a real resource server would.

## Why loopback redirect ports are ignored

Native clients such as Claude Code listen on a random free port for the redirect, so they cannot register the port ahead of time. RFC 8252 says the authorization server must accept any port for loopback `http` redirects, so for `localhost`, `127.0.0.1` and `[::1]` the port is left out of the comparison. Every other URI must match exactly.

Rate limits live in memory, which suits the single-node scope; they reset on restart.
