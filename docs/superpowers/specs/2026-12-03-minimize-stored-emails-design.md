# Minimize stored emails: design

## Goal

A copy of simple-oauth's database names no one. Every email address it
stores is encrypted under a key derived from a secret that only the person
(or their client) holds: the session cookie, the emailed link, the auth
code or the refresh token. The server reads an address only while serving
a request that presents that secret. Lookups that must work without the
person present use a keyed hash, never the address. Rows that no longer
serve a purpose are deleted.

This is encryption at rest, like the per-user mailbox keys in imap-tool. A
database copy taken together with `STORE_SECRET` lets someone confirm a
guessed address against the keyed hashes, but it never lists addresses.
Root on the running host can still read addresses as requests arrive.

## Scope / Non-goals

In scope: the `sessions`, `email_logins`, `auth_codes`, `grants`,
`refresh_tokens` and `consents` tables, a cleanup pass, the admin CLI's
grant commands, and a one-time migration of existing databases.

Non-goals:
- Access tokens and user-check JWTs. They carry `sub` by protocol.
- Rate limiter state, which is already in memory only.
- Clients and keys tables, which hold no addresses.
- Rotating `STORE_SECRET`. Losing or changing it makes consents and
  admin revoke-by-user miss, nothing worse. The docs say so.

Anti-goals: no flow that works today stops working, apart from the one-time
re-authorization in the migration. No plaintext address is written to
disk, including in logs.

## Data model

### Secrets

`STORE_SECRET`: env (`secrets.env`), 32 random bytes, base64url, required.
It keys the hashes below. It is separate from `RESOURCE_KEY_SECRET`, so
one can rotate without the other.

### Sealing

`seal(secret, label, email)`: AES-256-GCM with key
`HKDF-SHA256(ikm = secret, salt = "simple-oauth seal v1", info = label, L = 32)`,
a random 12-byte nonce, and AAD = label. Stored as one BLOB,
`nonce || ciphertext || tag`. `secret` is the raw string the person holds
(the cookie value, link token, code or refresh token). `open` reverses it
and returns `null` on any failure.

### Keyed hashes

- `user_hash = HMAC-SHA256(STORE_SECRET, "user\n" + email)`, hex
- `consent_hash = HMAC-SHA256(STORE_SECRET, "consent\n" + email + "\n" + client_id + "\n" + resource)`, hex

### Tables after the change

| Table | Address columns before | After |
|---|---|---|
| `sessions` | `email` | `email_sealed BLOB` = seal(sid, "session", email), NULL before sign-in |
| `email_logins` | `email` | `email_by_session BLOB` = seal(sid, "login-session", email), `email_by_link BLOB` = seal(link token, "login-link", email) |
| `auth_codes` | `email` | `email_sealed BLOB` = seal(code, "code", email) |
| `grants` | `email` | `user_hash TEXT NOT NULL` |
| `refresh_tokens` | none | adds `email_sealed BLOB NOT NULL` = seal(refresh token, "refresh", email) |
| `consents` | `email, client_id, resource` | `consent_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, created_at` |

`consents` keeps `client_id` in the clear so revoking a client still
deletes its consents.

## Behavior contract

**Sign-in.** Unchanged for the person. `startEmailLogin` seals the address
twice. `verifyEmailCode` and `completeLogin` open `email_by_session` with
the caller's sid. The link page opens `email_by_link` with the token from
the URL. `newSession` and `signIn` seal the session's address with the new
sid. `getSession` opens it with the cookie's sid. The mailer still receives
the plaintext address in memory.

**Authorization and exchange.** `issueAuthCode` seals the address under the
code. `exchangeAuthCode` opens it with the presented code, writes the
grant with `user_hash`, and seals the address under the new refresh token.

**Refresh.** The refresh token row is found by its hash, as now.
`email_sealed` is opened with the presented token. That address feeds the
user check, `sub`, and (from the per-user key work) `rk`. The new refresh
token row seals the address again under the new token. Reuse detection and
revocation are unchanged, since they key on hashes and grant ids.

**Consent.** `hasConsent` and `recordConsent` use `consent_hash`.

**Cleanup.** `cleanup(db, at)` runs at startup and then every 3600 seconds
on an unref'd timer. It deletes:
- `sessions` with `expires_at <= at` (already done on each new session)
- `email_logins` with `expires_at <= at`
- `auth_codes` with `expires_at <= at`
- `refresh_tokens` with `expires_at <= at`
- `grants` with no remaining `refresh_tokens` rows

A used refresh token stays until it expires, so reuse detection still
works for its whole lifetime.

**Admin.**
- `grants list` prints `id, user_hash (first 12 hex), client_id, resource, scope, created, revoked`.
- New `grants revoke-user EMAIL` revokes every grant whose `user_hash`
  matches and prints the count. It needs `STORE_SECRET`, as the server does.
- `clients revoke` is unchanged.
- `clients list` finds client metadata document clients through
  `consents.client_id` as well as `grants.client_id`, so a client whose
  grants are gone still shows up and can still be revoked.

**Scrubbing.** `openDb` sets `PRAGMA secure_delete = ON` on every open, so
deleted rows are overwritten rather than left in free pages.

**Migration.** It runs inside `openDb` when the old columns exist, in one
transaction:
- `sessions`, `email_logins`, `auth_codes`, `refresh_tokens` and `grants`
  rows are deleted. None of them can be sealed, because the server holds
  only hashes of their secrets. Signed-in browsers sign in again, and each
  MCP client re-authorizes once.
- `consents` rows are rewritten to `consent_hash`.
- The tables are rebuilt with the new columns.
- The leftover `users` table, if present, is dropped. Commit f2266ad removed
  it from the schema without a `DROP`, so older deployments still have it.

After the commit, the migration runs `VACUUM` and then
`PRAGMA wal_checkpoint(TRUNCATE)`, which clear old addresses from free pages
and the WAL file. Neither can run inside the transaction. If either fails,
startup logs `migration scrub failed: <error>` and continues, because the
migrated database is valid. (Design call.)

The server makes no copy of the old database. Rollback means restoring the
operator's own backup taken before the deploy. install.md says to take one,
and to delete it and every older backup once the new version runs, because
those copies hold plaintext addresses. (Design call.)

## Failure contract

| Condition | Result |
|---|---|
| `STORE_SECRET` missing or not 32 bytes | startup and admin exit non-zero naming the variable |
| session cookie whose seal won't open | treated as no session (sign-in page) |
| link or code whose seal won't open | the existing "gone" / "wrong or expired" responses |
| auth code whose seal won't open | `invalid_grant` |
| refresh token whose seal won't open | `invalid_grant`, and the grant is revoked as on reuse |
| `grants revoke-user` with no matches | prints `0`, exit 1 |
| migration fails | transaction rolls back, startup fails, old database untouched |

## Binding constraints

- Node 24, `node:sqlite`, `node:crypto` only. `nodemailer` stays the only
  runtime dependency. Gate: `npm test` (177 passing at 1c7660c) and
  `npm run typecheck`.
- Sizes at 1c7660c, a record and not a cap: `src/grants.ts` 149 lines,
  `src/emaillogin.ts` 115, `src/session.ts` 30, `src/db.ts` 23,
  `src/admin.ts` 56, `src/server.ts` 336. New code goes in new modules:
  `src/seal.ts` (seal, open, keyed hashes), `src/cleanup.ts`,
  `src/migrate.ts`. (Design call.)
- The per-user key work is on main (1c7660c). Refresh must still emit `rk`
  from the opened address, and imap-tool's end-to-end test
  (`SIMPLE_OAUTH_DIR=/home/john/src/simple-oauth venv/bin/pytest -m e2e` in
  /home/john/src/imap-tool) must still pass against this branch.
- The `file` mail transport writes `To: <address>` to its output file. It is
  for local development only, so it is exempt from the no-plaintext rule.
- Deploy waits for the owner's go-ahead. The deployed `secrets.env` gains
  `STORE_SECRET` before the new code starts.
- Docs change with the code: docs/user-manual.md (admin commands),
  docs/install.md (`STORE_SECRET`, migration, backups),
  docs/architecture.md (a "Why addresses are sealed" section). The backlog
  cleanup item is deleted.

## Testing

- seal/open round trip; wrong secret, wrong label, tampered blob → `null`
- after code sign-in, link sign-in, consent, exchange and two refreshes, a
  dump of every table contains no `@`
- sign-in by code and by link still works, including the link page showing the address
- a session cookie from another browser can't open the session's address
- exchange and refresh still issue tokens with the right `sub`
- refresh reuse still revokes the grant
- consent is remembered, and is cleared by `clients revoke`
- cleanup removes each expired kind and keeps unexpired used refresh tokens
- cleanup removes grants with no refresh tokens
- `grants list` shows no address; `grants revoke-user` revokes the right grants
- migration from a fixture database with the old schema, including a `users` table: consents survive, other rows and `users` are gone, a fresh sign-in works, and the database file and its `-wal` contain no `@` afterwards
- `clients list` shows a metadata-document client that has consents but no grants
- `secure_delete` is on after `openDb`
- each Failure contract row
