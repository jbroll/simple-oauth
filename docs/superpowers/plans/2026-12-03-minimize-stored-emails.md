# Minimize stored emails Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A copy of simple-oauth's database names no one: every stored address is sealed under a secret the person or client holds, and lookups that run without them use keyed hashes.

**Architecture:** A new `src/seal.ts` holds AES-256-GCM sealing keyed by HKDF of the presented secret (cookie, link token, auth code, refresh token) and HMAC keyed hashes under `STORE_SECRET`. Each table that held `email` switches to sealed blobs or hashes. `src/migrate.ts` converts old databases once; `src/cleanup.ts` deletes rows that no longer serve a purpose.

**Tech Stack:** Node 24, `node:sqlite`, `node:crypto`, node's test runner.

**Spec:** `/home/john/src/simple-oauth/docs/superpowers/specs/2026-12-03-minimize-stored-emails-design.md`. Read it before any task. Its Data model, Behavior contract and Failure contract are the acceptance criteria; labels, salts and hash prefixes must match it byte for byte.

## Global Constraints

- Repo `/home/john/src/simple-oauth`, branch `minimize-stored-emails` (checked out). Stage files by name, never `git add -A`.
- Never read, print, source or stage any `secrets.env`.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Gate: `npm test` (177 passing at start) and `npm run typecheck`.
- `node:crypto` and `node:sqlite` only; `nodemailer` stays the only runtime dependency.
- No plaintext address written to the database or logs (the `file` mail transport is exempt).
- Refresh still emits `rk` (from `src/resourcekey.ts`) using the opened address.
- Docs change in the same commit as the code they describe. Plain words, no filler, no em-dash asides.
- No deploy, no landing. The controller lands.

## Review Focus

1. Two browsers share nothing: a session cookie from browser A can't open browser B's address, and a link token opens only its own login row. Test in Task 2.
2. A refresh token presented after its grant was revoked still returns `invalid_grant` and never opens the address. Test in Task 3.
3. Concurrent refreshes with the same token: the second still revokes the grant (existing reuse behavior) after sealing changes. Test in Task 3.
4. `STORE_SECRET` changes between runs: consents and `grants revoke-user` simply miss; nothing crashes and sign-in still works. Test in Task 3.
5. Migration runs twice (second start on an already migrated file): no-op, no data loss. Test in Task 4.

---

### Task 1: sealing primitives and `STORE_SECRET`

**Files:**
- Create: `src/seal.ts`, `test/seal.test.ts`
- Modify: `src/config.ts`, `src/db.ts`, `test/config.test.ts`, `test/db.test.ts`

**Model:** `sonnet` — small crypto module with exact formulas from the spec.

**Interfaces:**
- Produces (`src/seal.ts`):
  - `seal(secret: string, label: string, email: string): Buffer` (`nonce || ciphertext || tag`)
  - `openSeal(secret: string, label: string, blob: Uint8Array | null | undefined): string | null`
  - `userHash(storeSecret: Buffer, email: string): string` (hex)
  - `consentHash(storeSecret: Buffer, email: string, clientId: string, resource: string): string` (hex)
- Produces: `Config.storeSecret: Buffer`, loaded from env `STORE_SECRET` (base64url, exactly 32 bytes, else throw naming `STORE_SECRET`).
- Produces: `openDb` sets `PRAGMA secure_delete = ON`.

- [ ] **Step 1: Failing tests:** round trip; wrong secret, wrong label, tampered byte, `null` blob → `null`; two seals of the same input differ (random nonce); `userHash` and `consentHash` deterministic and differ by input; config throws naming `STORE_SECRET` when unset or 31 bytes; `PRAGMA secure_delete` reads back 1 after `openDb`.
- [ ] **Step 2:** `npm test`, expect FAIL.
- [ ] **Step 3:** Implement per spec "Sealing" and "Keyed hashes". Existing tests that call `loadConfig` need `STORE_SECRET` set; add it in their setup.
- [ ] **Step 4:** Gate PASS.
- [ ] **Step 5:** Commit `Add address sealing primitives and STORE_SECRET`.

### Task 2: sessions, sign-in requests and auth codes

**Files:**
- Modify: `src/db.ts` (schema for `sessions`, `email_logins`, `auth_codes`), `src/session.ts`, `src/emaillogin.ts`, `src/grants.ts` (`issueAuthCode`, `exchangeAuthCode` reading only), `src/server.ts` (call sites)
- Test: `test/session.test.ts` (create if missing), `test/emaillogin.test.ts`, `test/grants.test.ts`, `test/server.test.ts`

**Model:** `opus` — threads a per-request secret through every sign-in path.

**Interfaces:**
- Consumes: Task 1's `seal`, `openSeal`.
- Produces: `sessions.email_sealed BLOB`; `email_logins.email_by_session BLOB`, `email_by_link BLOB` (no `email`); `auth_codes.email_sealed BLOB NOT NULL` (no `email`). Labels `"session"`, `"login-session"`, `"login-link"`, `"code"`. `Session` keeps its `email: string | null` field, filled by opening the seal with the cookie's sid. Functions that need the raw sid or link token take it as a parameter, since the server holds only hashes.

- [ ] **Step 1: Failing tests:**
  - after code sign-in and link sign-in through the server, `SELECT * FROM sessions`, `email_logins` and `auth_codes` rows contain no `@` in any column
  - code and link sign-in still complete, and the link page still shows the address
  - Review Focus 1: a session row opened with another sid → no session; a link token opens only its own row
  - exchange still issues a token with the right `sub` and `rk`
  - a sealed `auth_codes` row whose blob is corrupted → `invalid_grant`
- [ ] **Step 2:** Run, expect FAIL.
- [ ] **Step 3:** Implement. `CREATE TABLE IF NOT EXISTS` statements change for fresh databases; converting old ones is Task 4. The mailer still gets the plaintext address in memory.
- [ ] **Step 4:** Gate PASS.
- [ ] **Step 5:** Commit `Seal addresses in sessions, sign-in requests and auth codes`.

### Task 3: grants, refresh tokens, consents and admin

**Files:**
- Modify: `src/db.ts` (schema for `grants`, `refresh_tokens`, `consents`), `src/grants.ts`, `src/admin.ts`, `src/server.ts`, `docs/user-manual.md`
- Test: `test/grants.test.ts`, `test/admin.test.ts`, `test/server.test.ts`

**Model:** `opus` — refresh rotation, reuse detection and revocation must keep working with sealed data.

**Interfaces:**
- Consumes: Task 1; Task 2's sealed auth code (exchange opens it with the presented code).
- Produces: `grants.user_hash TEXT NOT NULL` (no `email`); `refresh_tokens.email_sealed BLOB NOT NULL` (label `"refresh"`); `consents(consent_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, created_at INTEGER NOT NULL)`. `hasConsent`/`recordConsent` take `storeSecret`. `Grant` drops `email` and gains `user_hash`. `listGrants` returns no address. Admin: `grants list` columns per spec; new `grants revoke-user EMAIL` (exit 0 with count, or prints `0` and exits 1); `clients list` also reads `consents.client_id`.

- [ ] **Step 1: Failing tests:**
  - after exchange, consent and two refreshes, every row of `grants`, `refresh_tokens`, `consents` has no `@`
  - refresh issues `sub` and `rk` from the opened address; the new refresh row seals under the new token
  - reuse still revokes (Review Focus 3: two refreshes with one token → second revokes)
  - Review Focus 2: refresh after `grants revoke` → `invalid_grant`
  - refresh token whose seal won't open → `invalid_grant` and grant revoked
  - consent remembered; `clients revoke` clears it; `clients list` shows a metadata-document client with consents and no grants
  - `grants list` output has no `@`; `grants revoke-user` revokes the right grants, `0`/exit 1 when none
  - Review Focus 4: a second `STORE_SECRET` makes `hasConsent` false and `revoke-user` match nothing, without errors
- [ ] **Step 2:** Run, expect FAIL.
- [ ] **Step 3:** Implement. Update `docs/user-manual.md` for the admin commands.
- [ ] **Step 4:** Gate PASS.
- [ ] **Step 5:** Commit `Seal addresses in refresh tokens; hash grants and consents`.

### Task 4: migration and scrub

**Files:**
- Create: `src/migrate.ts`, `test/migrate.test.ts`, a fixture builder in the test (old schema created by SQL in the test, not a binary file)
- Modify: `src/db.ts`

**Model:** `opus` — data conversion on the production database.

**Interfaces:**
- Consumes: Task 1 `consentHash`, the final schema from Tasks 2-3.
- Produces: `migrate(db: DatabaseSync, storeSecret: Buffer, log: (s: string) => void): void`, called by `openDb` before `SCHEMA`. `openDb` gains the `storeSecret` it needs (thread it from callers).

- [ ] **Step 1: Failing tests:**
  - old-schema database with rows in every table plus a `users` table → consents rewritten to `consent_hash` (and `hasConsent` true for the same email/client/resource), every other row gone, `users` dropped, fresh sign-in works, and after close the main file and `-wal` contain no `@`
  - Review Focus 5: second `openDb` on the migrated file changes nothing
  - a migration step that throws (inject) → rolled back, original rows intact, error raised
  - a scrub failure (inject) → logged `migration scrub failed: ...`, `openDb` returns normally
- [ ] **Step 2:** Run, expect FAIL.
- [ ] **Step 3:** Implement per spec "Migration". Detect the old schema by the presence of an `email` column in `grants`.
- [ ] **Step 4:** Gate PASS.
- [ ] **Step 5:** Commit `Migrate old databases to sealed addresses`.

### Task 5: cleanup, docs and cross-repo check

**Files:**
- Create: `src/cleanup.ts`, `test/cleanup.test.ts`
- Modify: `src/main.ts` (startup and timer), `docs/install.md`, `docs/architecture.md`, `docs/backlog.md`

**Model:** `sonnet` — small module plus docs.

**Interfaces:**
- Produces: `cleanup(db: DatabaseSync, at: number): void`, run at startup and every 3600 s on an unref'd timer.

- [ ] **Step 1: Failing tests:** each expired kind deleted; an unexpired used refresh token kept; a grant with no refresh tokens deleted; a grant with a live token kept.
- [ ] **Step 2:** Run, expect FAIL.
- [ ] **Step 3:** Implement. Docs: install.md gets `STORE_SECRET` (generate as for `RESOURCE_KEY_SECRET`), the migration (one-time re-authorization, take a backup before deploy, delete it and older backups after), and what changing `STORE_SECRET` costs. architecture.md gets "Why addresses are sealed" (what a copy exposes, what root on the host still sees). Delete the backlog's cleanup item.
- [ ] **Step 4:** Gate PASS. Then from `/home/john/src/imap-tool` run `SIMPLE_OAUTH_DIR=/home/john/src/simple-oauth venv/bin/pytest -m e2e -v` and confirm it passes against this branch. If it doesn't, the cause is in simple-oauth; fix it here.
- [ ] **Step 5:** Commit `Delete expired rows; document sealed addresses`.

### Task 6: remove the spec and plan

**Model:** `haiku` — file deletion.

- [ ] **Step 1:** `git rm` this plan and the spec. Commit `Remove storage reduction spec and plan`.
