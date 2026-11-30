# simple-oauth Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An OAuth 2.1 authorization server with emailed 6-digit sign-in codes, plus a resource-server kit, usable as a Claude custom connector's auth.

**Architecture:** One Node process on `node:http` with routes in one router, state in one `node:sqlite` file, Ed25519 JWT access tokens, opaque hashed refresh tokens. The resource-server kit is a separate plain-JS module with no dependencies so services can import it from `node_modules`.

**Tech Stack:** Node 24 (runs `.ts` directly by type stripping), `node:sqlite`, `node:crypto`, `node:test`, `nodemailer` (only runtime dependency), `typescript` + `@types/node` for `tsc --noEmit`.

**Spec:** `SPEC.md`. Claude connector requirements were checked against https://claude.com/docs/connectors/building/authentication; deviations are in Global Constraints.

## Global Constraints

- Repo `/home/john/src/simple-oauth`, branch `build`. Land by fast-forwarding `main` at the end. No PRs, no remote push.
- Node >= 24. ESM (`"type": "module"`). Source is `.ts` with erasable syntax only (no enums, namespaces, parameter properties). Imports use the `.ts` extension.
- tsconfig: `strict`, `noEmit`, `module`/`moduleResolution` `nodenext`, `allowImportingTsExtensions`, `erasableSyntaxOnly`, `verbatimModuleSyntax`, `target` `es2023`.
- Runtime dependencies: `nodemailer` only. Everything else from the Node standard library.
- Kit files under `kit/` are plain `.js` with a hand-written `.d.ts`, because Node will not strip types under `node_modules`. Kit uses only `node:crypto` and global `fetch`.
- Scripts: `npm test` = `node --test`, `npm run typecheck` = `tsc --noEmit`. Both must pass at every commit.
- Lifetimes: email code 10 min, auth code 60 s, access token 15 min (`expires_in: 900`), refresh token 30 days, browser session 24 h.
- Email code: 6 digits, single use, max 5 attempts, stored as SHA-256 hash.
- Signing: EdDSA (Ed25519), header `{alg:"EdDSA", typ:"at+jwt", kid}`. Claims `iss, sub (email), aud (resource URL), client_id, scope, iat, exp`.
- Cookie `sid`: `HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=86400`.
- Redirect URIs match exactly, except for `http` on `localhost`, `127.0.0.1`, `[::1]`, where the port is ignored (RFC 8252, required by Claude Code's `http://localhost/callback` metadata).
- Allowed redirect URIs, for both registered and CIMD clients: exactly `https://claude.ai/api/mcp/auth_callback`; any `http://localhost` or `http://127.0.0.1` URI on any port; any `https` URI whose host is `rkroll.com` or ends in `.rkroll.com`.
- Token endpoint: `application/x-www-form-urlencoded` only, response `Cache-Control: no-store`, errors `{error}` with status 400. Bad/expired/reused code or refresh token is always `invalid_grant`.
- Never log codes, tokens, query strings or request bodies. The request log line is `method path status ms`, path without query.
- Secrets compared with `crypto.timingSafeEqual` on equal-length buffers (compare hashes, not raw strings).
- Config: JSON file at `$SIMPLE_OAUTH_CONFIG` (default `./config.json`), shape in Task 1. `config.example.json` committed, `config.json` and `data/` gitignored.
- Docs per the user's layout: `README.md`, `docs/quickstart.md`, `docs/user-manual.md`, `docs/install.md`, `docs/architecture.md`, `docs/development.md`, `docs/backlog.md`. Each task updates the doc covering what it adds.
- Commit messages end with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01BVUq1EmuHE63mYdHcyGceR
  ```

## Review Focus

1. CIMD fetch pointed at an internal address (`https://localhost/...`, a hostname resolving to 10.x/127.x/169.254.x, a redirect to one): refused before or without connecting. Test in Task 3.
2. A second `POST /token` with the same authorization code: `invalid_grant`, and the grant issued by the first exchange is revoked (OAuth 2.1 §4.1.3). Test in Task 5.
3. `/authorize` with an unknown client or unregistered `redirect_uri`: an error page, never a redirect. Errors after the redirect URI is validated go back as `error=` with `state`. Test in Task 6.
4. A login POST without the session's CSRF token, or with another session's: 403. Test in Task 6.
5. Codes and tokens in logs: a full flow run with the log captured contains none of the issued code, access token, refresh token or email code. Test in Task 6.

---

### Task 1: Scaffold, config, database, crypto helpers

**Files:**
- Create: `package.json`, `tsconfig.json`, `.gitignore`, `config.example.json`, `src/config.ts`, `src/db.ts`, `src/crypto.ts`, `README.md`, `docs/development.md`
- Test: `test/crypto.test.ts`, `test/db.test.ts`

**Model:** `sonnet` — scaffolding plus schema from prose.

**Interfaces:**
- Produces:
  - `type Config = { issuer: string; host: string; port: number; dbPath: string; resources: string[]; scopes: string[]; trustProxy: boolean; mail: { transport: "smtp"; from: string; host: string; port: number; secure: boolean; user?: string; pass?: string } | { transport: "file"; from: string; path: string } }`
  - `loadConfig(path?: string): Config` — strips a trailing `/` from `issuer`, throws on missing fields.
  - `openDb(path: string): DatabaseSync` — creates parent dir, enables WAL and foreign keys, runs the schema below idempotently.
  - `randomToken(bytes = 32): string` (base64url), `sha256(s: string): string` (hex), `safeEqual(a: string, b: string): boolean` (hashes both then `timingSafeEqual`), `pkceS256(verifier: string): string` (base64url SHA-256), `verifyPkce(verifier: string, challenge: string): boolean` (also rejects verifiers outside RFC 7636: 43–128 chars of `[A-Za-z0-9-._~]`), `now(): number` (unix seconds; tests stub time by passing explicit `at` arguments in later tasks).

Schema (all times unix seconds, all hashes `sha256` hex):

```sql
users(email TEXT PRIMARY KEY, created_at INTEGER NOT NULL)
clients(client_id TEXT PRIMARY KEY, client_name TEXT, redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL)
keys(kid TEXT PRIMARY KEY, private_jwk TEXT NOT NULL, public_jwk TEXT NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER)
sessions(id_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, email TEXT, expires_at INTEGER NOT NULL)
email_codes(session_hash TEXT PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)
consents(email TEXT, client_id TEXT, resource TEXT, created_at INTEGER NOT NULL, PRIMARY KEY(email, client_id, resource))
auth_codes(code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, email TEXT NOT NULL, redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires_at INTEGER NOT NULL, used_grant_id TEXT)
grants(id TEXT PRIMARY KEY, email TEXT NOT NULL, client_id TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER)
refresh_tokens(token_hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants(id), expires_at INTEGER NOT NULL, used_at INTEGER)
```

- [ ] **Step 1: Write `package.json`, `tsconfig.json`, `.gitignore`; `npm install nodemailer` and `npm install -D typescript @types/node @types/nodemailer`.**
- [ ] **Step 2: Write failing tests.** `test/crypto.test.ts`: `pkceS256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") === "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"` (RFC 7636 Appendix B); `verifyPkce` true for that pair, false for a wrong verifier and for a 42-char verifier; `safeEqual("a","a")` true, `safeEqual("a","ab")` false; `randomToken()` is 43 chars and two calls differ. `test/db.test.ts`: `openDb` on a temp path twice succeeds and `sqlite_master` lists all nine tables.
- [ ] **Step 3: Run `npm test`, expect failures for missing modules.**
- [ ] **Step 4: Implement `src/config.ts`, `src/db.ts`, `src/crypto.ts`, `config.example.json` (issuer `https://auth.rkroll.com`, resources `["https://code.rkroll.com/mcp"]`, scopes `["mcp"]`, file mail transport to `./data/outbox.txt`).**
- [ ] **Step 5: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 6: Write `README.md` (what it is, one-line install, links) and `docs/development.md` (layout, test, typecheck). Commit `feat: scaffold, config, schema, crypto helpers`.**

### Task 2: Signing keys, access tokens, resource-server kit

**Files:**
- Create: `src/keys.ts`, `kit/resource-server.js`, `kit/resource-server.d.ts`
- Modify: `package.json` (add `"exports": { "./kit": { "types": "./kit/resource-server.d.ts", "default": "./kit/resource-server.js" } }`)
- Test: `test/keys.test.ts`, `test/kit.test.ts`

**Model:** `opus` — JWT signing and verification must be exactly right.

**Interfaces:**
- Consumes: `openDb`, `randomToken`, `now` (Task 1).
- Produces (`src/keys.ts`):
  - `activeKey(db): { kid: string; privateKey: KeyObject }` — generates and stores an Ed25519 key on first call (JWK form via `KeyObject.export({format:"jwk"})`, `kid = randomToken(8)`).
  - `rotateKey(db, at = now()): string` — sets `retired_at` on the active key, creates a new one, returns new kid.
  - `jwks(db, at = now()): { keys: JsonWebKey[] }` — active key plus keys retired less than 900 s ago, each with `kid`, `alg:"EdDSA"`, `use:"sig"`.
  - `signAccessToken(db, claims: { iss: string; sub: string; aud: string; client_id: string; scope: string }, at = now()): string` — adds `iat`, `exp = at + 900`.
- Produces (`kit/resource-server.js`):
  - `verifyAccessToken(token: string, resource: string, issuer: string): Promise<AccessClaims>` — fetches `${issuer}/jwks.json`, caches 10 min, refetches on unknown `kid` at most once per 30 s. Checks `alg === "EdDSA"`, `typ === "at+jwt"`, signature, `iss === issuer`, `aud === resource`, `exp > now - 30`. Throws `Error` on any failure.
  - `protectedResourceMetadataUrl(resource: string): string` — RFC 9728 path insertion: `https://code.rkroll.com/mcp` → `https://code.rkroll.com/.well-known/oauth-protected-resource/mcp`.
  - `protectedResourceHandler({ resource, issuer, scopes? }): (req, res) => boolean` — serves `{ resource, authorization_servers: [issuer], scopes_supported, bearer_methods_supported: ["header"] }` at the path of `protectedResourceMetadataUrl(resource)` and at `/.well-known/oauth-protected-resource`; returns false for other paths.
  - `requireBearer(req, res, { resource, issuer }): Promise<AccessClaims | null>` — on missing/invalid `Authorization: Bearer`, writes 401 with `WWW-Authenticate: Bearer resource_metadata="<protectedResourceMetadataUrl(resource)>"` and returns null. Never reads tokens from the query string.
  - `type AccessClaims = { iss: string; sub: string; aud: string; client_id: string; scope: string; iat: number; exp: number }`

- [ ] **Step 1: Write failing tests.** keys: first `activeKey` creates one row, second returns same kid; `jwks` has 1 key without `d`; after `rotateKey` at t, `jwks(db, t+899)` has 2 keys and `jwks(db, t+901)` has 1. kit (serve `jwks(db)` from a `node:http` server on port 0 as issuer): a token from `signAccessToken` verifies and returns its claims; rejects wrong `aud`, wrong `iss`, expired (`at = now()-1000`), tampered payload, `alg:"none"`; a token signed after `rotateKey` verifies (unknown kid refetch); `protectedResourceMetadataUrl` example above; `requireBearer` without header writes 401 with the exact `WWW-Authenticate` value.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement `src/keys.ts` and the kit (`crypto.sign(null, data, key)` / `crypto.verify(null, …)` with `createPublicKey({key: jwk, format: "jwk"})`).**
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 5: Add a "Resource-server kit" section to `docs/user-manual.md` with a usage example. Commit `feat: signing keys, access tokens, resource-server kit`.**

### Task 3: Clients, registration, CIMD resolution

**Files:**
- Create: `src/clients.ts`
- Test: `test/clients.test.ts`

**Model:** `opus` — SSRF and redirect validation.

**Interfaces:**
- Consumes: `randomToken`, `now` (Task 1).
- Produces:
  - `type Client = { client_id: string; client_name?: string; redirect_uris: string[]; metadataHost?: string }` — `metadataHost` set for CIMD clients (shown on consent).
  - `redirectAllowed(uri: string): boolean` — the Global Constraints allowlist. Rejects URIs with fragments, userinfo, or non-http(s) schemes.
  - `redirectMatches(registered: string[], requested: string): boolean` — exact string match, or loopback match ignoring port.
  - `registerClient(db, body: unknown): { status: number; json: object }` — RFC 7591. 400 `invalid_redirect_uri` if `redirect_uris` is missing, empty, or has a URI failing `redirectAllowed`; 400 `invalid_client_metadata` if `token_endpoint_auth_method` present and not `"none"`, or `grant_types` contains anything outside `authorization_code`/`refresh_token`. 201 with `client_id` (`randomToken(16)`), `client_id_issued_at`, `client_name`, `redirect_uris`, `token_endpoint_auth_method:"none"`, `grant_types:["authorization_code","refresh_token"]`, `response_types:["code"]`.
  - `resolveClient(db, clientId: string, fetchImpl = fetch, lookup = dns.lookup): Promise<Client | null>` — `https://` IDs go through CIMD, everything else from the `clients` table.

CIMD fetch rules: URL must be `https`, no port other than 443, have a path, no fragment, host not an IP literal and not `localhost`. Resolve the host with `lookup(host, {all:true})` and refuse if any address is loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16, fe80::/10), CGNAT (100.64/10) or unspecified. Fetch with `redirect: "error"`, `AbortSignal.timeout(5000)`, read at most 10 240 bytes (stream and abort past the limit). Body must be JSON with `client_id === url`, `redirect_uris` a non-empty array all passing `redirectAllowed`, `token_endpoint_auth_method` absent or `"none"`. Any failure returns null.

- [ ] **Step 1: Write failing tests.** `redirectAllowed`: true for `https://claude.ai/api/mcp/auth_callback`, `http://localhost:3118/callback`, `http://127.0.0.1/cb`, `https://code.rkroll.com/x`, `https://rkroll.com/`; false for `https://claude.ai/other`, `http://code.rkroll.com/x`, `https://evilrkroll.com/`, `https://rkroll.com.evil.com/`, `https://localhost/x`, `https://code.rkroll.com/x#f`. `redirectMatches(["http://localhost/callback"], "http://localhost:3118/callback")` true; `(["https://code.rkroll.com/cb"], "https://code.rkroll.com/cb/")` false. `registerClient` happy path returns 201 and the row exists; each 400 case above. `resolveClient` with stub fetch/lookup: valid document → client with `metadataHost`; `client_id` mismatch → null; 20 KB body → null; lookup returning `127.0.0.1` → null and fetch never called; `https://10.0.0.1/x` → null; fetch that never resolves → null within the timeout (use a short timeout override parameter if needed); unknown non-URL ID → null; registered ID → client.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement `src/clients.ts`.**
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 5: Commit `feat: client registration and CIMD resolution`.**

### Task 4: Email codes, mailer, rate limiter

**Files:**
- Create: `src/emailcodes.ts`, `src/mail.ts`, `src/ratelimit.ts`
- Test: `test/emailcodes.test.ts`, `test/ratelimit.test.ts`

**Model:** `sonnet` — straightforward from the interfaces.

**Interfaces:**
- Consumes: `Config`, `sha256`, `safeEqual`, `now` (Task 1).
- Produces:
  - `class RateLimiter { constructor(limit: number, windowSeconds: number); hit(key: string, at = now()): boolean }` — fixed window in memory, true when allowed. Prunes expired keys on each hit. (Single node per spec.)
  - `type Mailer = (to: string, subject: string, text: string) => Promise<void>`; `createMailer(cfg: Config["mail"]): Mailer` — `smtp` via nodemailer; `file` appends `To/Subject/body` blocks to `cfg.path`.
  - `startEmailLogin(db, mailer, sessionHash: string, email: string, at = now()): Promise<void>` — lowercases and trims email. If the address is in `users`, stores `sha256(sessionHash + ":" + code)` in `email_codes` (replacing any row for that session, `expires_at = at + 600`) and mails the 6-digit code (`crypto.randomInt(0, 1e6)` zero-padded). Otherwise does nothing. Same return either way; mail failures are logged without the code and swallowed so timing and response stay the same.
  - `verifyEmailCode(db, sessionHash: string, code: string, at = now()): string | null` — returns the email on success and deletes the row. Expired → delete, null. Wrong → `attempts += 1`, delete row at 5 attempts, null. Non-6-digit input counts as a wrong attempt.

Rate limits (constructed in Task 6, values fixed here): email send 5 per address per hour and 20 per IP per hour; code verify 30 per IP per hour; register 20 per IP per hour.

- [ ] **Step 1: Write failing tests.** RateLimiter(2, 60): hits 1–2 true, 3 false, at t+61 true again. emailcodes with a capturing mailer: allowlisted email gets exactly one mail with a 6-digit code; non-allowlisted gets none and no row; correct code returns the email once, second use null; code at `at + 601` null; 5 wrong codes then the right one returns null; the DB row never contains the code in plain text.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 5: Commit `feat: email sign-in codes, mailer, rate limiter`.**

### Task 5: Authorization codes, grants, refresh rotation

**Files:**
- Create: `src/grants.ts`
- Test: `test/grants.test.ts`

**Model:** `opus` — token lifecycle and reuse detection are security-critical.

**Interfaces:**
- Consumes: `randomToken`, `sha256`, `verifyPkce`, `now` (Task 1); `signAccessToken` (Task 2).
- Produces:
  - `type TokenResponse = { access_token: string; token_type: "Bearer"; expires_in: 900; refresh_token: string; scope: string }`
  - `type TokenResult = { ok: true; body: TokenResponse } | { ok: false; error: "invalid_grant" | "invalid_request" }`
  - `hasConsent(db, email, clientId, resource): boolean`, `recordConsent(db, email, clientId, resource, at = now()): void`
  - `issueAuthCode(db, p: { client_id; email; redirect_uri; code_challenge; resource; scope }, at = now()): string` — stores hash, `expires_at = at + 60`.
  - `exchangeAuthCode(db, issuer: string, p: { code; client_id; redirect_uri; code_verifier }, at = now()): TokenResult` — `invalid_grant` if the code is unknown, expired, already used, or `client_id`/`redirect_uri` differ, or PKCE fails. If already used, also revoke the grant in `used_grant_id`. On success: create grant, set `used_grant_id`, issue tokens. All in one transaction (`BEGIN IMMEDIATE`).
  - `refresh(db, issuer: string, p: { refresh_token; client_id }, at = now()): TokenResult` — `invalid_grant` if unknown, expired, grant revoked, or `client_id` differs. If `used_at` is set: revoke the whole grant, `invalid_grant`. Otherwise mark used, issue a new refresh token (`expires_at = at + 30*86400`) and access token for the same grant. One transaction.
  - `listGrants(db): Array<{ id; email; client_id; resource; scope; created_at; revoked_at }>`, `revokeGrant(db, id, at = now()): boolean`, `revokeClientGrants(db, clientId, at = now()): number` (also deletes that client's consents).
  - Access token claims: `iss = issuer`, `sub = email`, `aud = resource`, `client_id`, `scope`.

- [ ] **Step 1: Write failing tests** (the spec's required unit tests). PKCE: exchange with wrong verifier → `invalid_grant`. Expiry: code exchanged at `at + 61` → `invalid_grant`; at `at + 59` → ok. Single use: second exchange → `invalid_grant`, and refreshing the token from the first exchange → `invalid_grant` (grant revoked). Mismatched `redirect_uri` or `client_id` → `invalid_grant`. Rotation: refresh returns a different refresh token; the old one used again → `invalid_grant`, and the newest one then also → `invalid_grant`. Refresh at `issue + 30*86400 + 1` → `invalid_grant`. Access token payload (base64url-decode the middle segment) has `aud` = resource and `exp - iat = 900`. Refresh tokens are not stored in plain text.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement `src/grants.ts`.**
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 5: Commit `feat: authorization codes, grants, refresh rotation`.**

### Task 6: HTTP server, sessions, pages, all endpoints

**Files:**
- Create: `src/server.ts`, `src/session.ts`, `src/pages.ts`, `src/main.ts`
- Test: `test/server.test.ts`

**Model:** `opus` — the authorize flow ties every piece together and owns the open-redirect and CSRF rules.

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `createServer(cfg: Config, db: DatabaseSync, mailer: Mailer, log: (line: string) => void = console.log): http.Server`
  - `src/main.ts`: `loadConfig()`, `openDb(cfg.dbPath)`, `activeKey(db)` (generates the first key on first run), listen on `cfg.host:cfg.port`.
  - `src/session.ts`: `getSession(db, req, at = now()): { idHash; csrf; email: string | null } | null`, `newSession(db, res, email: string | null, at = now())` (sets cookie, 24 h), `endSession(db, idHash)`.

Routes:
- `GET /.well-known/oauth-authorization-server` and `GET /.well-known/openid-configuration`: identical JSON with `issuer`, `authorization_endpoint` `${issuer}/authorize`, `token_endpoint` `${issuer}/token`, `registration_endpoint` `${issuer}/register`, `jwks_uri` `${issuer}/jwks.json`, `response_types_supported ["code"]`, `grant_types_supported ["authorization_code","refresh_token"]`, `code_challenge_methods_supported ["S256"]`, `token_endpoint_auth_methods_supported ["none"]`, `client_id_metadata_document_supported true`, `scopes_supported cfg.scopes`.
- `GET /jwks.json`: `jwks(db)`.
- `POST /register`: `application/json` only, register rate limit, `registerClient`.
- `POST /token`: form-encoded only (else 400 `invalid_request`), dispatch on `grant_type` to `exchangeAuthCode` / `refresh`, else 400 `unsupported_grant_type`. `Cache-Control: no-store`.
- `GET /authorize`, in this order. Steps a–b failing → HTML error page (400), never a redirect. Steps c–e failing → 302 to `redirect_uri` with `error` (`invalid_request` / `invalid_target` / `invalid_scope`) and `state`.
  a. `resolveClient(client_id)`. b. `redirectMatches`. c. `response_type=code`, `code_challenge` present, `code_challenge_method=S256`. d. `resource` in `cfg.resources`. e. `scope`: space-separated subset of `cfg.scopes`; default `cfg.scopes.join(" ")`.
  f. No session with `email` → email form. g. No consent for `(email, client_id, resource)` → consent page. h. `issueAuthCode`, 302 to `redirect_uri` with `code`, `state`, and `iss`.
- `POST /login/email` (fields `csrf`, `email`, `authz`): CSRF check, email send rate limits (on limit, still render the code form). `startEmailLogin`, render code form. Creates an anonymous session first if none exists (the email form page does this on GET).
- `POST /login/code` (`csrf`, `code`, `authz`): CSRF check, verify rate limit, `verifyEmailCode`. On success: `endSession` the old session, `newSession` with the email (session-fixation guard), 303 to `/authorize?${authz}`. On failure: code form with an error.
- `POST /consent` (`csrf`, `authz`, `decision`): CSRF check; re-run `/authorize` validation a–e on `authz`; `approve` → `recordConsent`, 303 to `/authorize?${authz}`; `deny` → 302 to `redirect_uri` with `error=access_denied` and `state`.
- `authz` is the original `/authorize` query string, only ever appended to `/authorize?`, so it cannot redirect elsewhere.
- CSRF check: `safeEqual(form.csrf, session.csrf)`; failure → 403.
- Pages: plain HTML, inline CSS, all values HTML-escaped. Consent names the client (`client_name`, plus `metadataHost` or "registered client"), the redirect host, and the resource URL.
- Client IP: `X-Forwarded-For` last entry if `cfg.trustProxy`, else socket address.
- Form and JSON bodies capped at 16 KB (413 above).
- Security headers on HTML: `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`, `Referrer-Policy: no-referrer`.

- [ ] **Step 1: Write failing tests** with the server on port 0, `issuer` = its own `http://127.0.0.1:<port>`, file-less capturing mailer, a cookie-carrying `fetch` helper with `redirect: "manual"`. Cases: discovery JSON at both paths deep-equal and containing every field above; full flow register → authorize → email form → email → code form → code → consent → approve → 302 with `code` and `state` and `iss` → token exchange → `verifyAccessToken` from the kit accepts the access token for the resource → refresh works; a second authorize in the same session skips login and consent; unknown `client_id` → 400 HTML, no `Location`; registered client with unregistered `redirect_uri` → 400, no `Location`; missing `resource` → 302 with `error=invalid_target`; `code_challenge_method=plain` → 302 `error=invalid_request`; `/login/email` without CSRF → 403; with another session's CSRF → 403; non-allowlisted email gets the same status and code-form HTML (minus the CSRF value) as an allowlisted one, and no mail; `/token` with JSON body → 400 `invalid_request`; deny on consent → `error=access_denied`; captured log lines contain none of the issued email code, auth code, access token or refresh token, and no `?`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 5: Add endpoints and flow to `docs/user-manual.md`, modules and data flow to `docs/architecture.md`. Commit `feat: HTTP server and authorization flow`.**

### Task 7: Admin CLI

**Files:**
- Create: `src/admin.ts`
- Modify: `package.json` (`"bin": { "simple-oauth-admin": "src/admin.ts" }`, `"scripts": { "admin": "node src/admin.ts", "start": "node src/main.ts" }`)
- Test: `test/admin.test.ts`

**Model:** `sonnet` — thin wrapper over existing functions.

**Interfaces:**
- Consumes: `loadConfig`, `openDb`, `rotateKey`, `listGrants`, `revokeGrant`, `revokeClientGrants`.
- Produces: `runAdmin(db, argv: string[], out: (s: string) => void): number` (exit code), plus a `main` guard that loads config and calls it.

Commands: `users add EMAIL`, `users remove EMAIL` (also ends that user's sessions and revokes their grants), `users list`, `clients list` (registered clients plus distinct CIMD client IDs seen in grants), `clients revoke CLIENT_ID` (deletes registration, revokes grants and consents), `grants list`, `grants revoke GRANT_ID`, `keys rotate`. Unknown command → usage text, exit 2. Output is plain tab-separated lines.

- [ ] **Step 1: Write failing tests** calling `runAdmin` on a temp DB: add/list/remove a user (email lowercased); revoke a client revokes its grant; `keys rotate` changes the active kid; unknown command exits 2.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS.**
- [ ] **Step 5: Add the CLI to `docs/user-manual.md`. Commit `feat: admin CLI`.**

### Task 8: Stub MCP server, local end-to-end, remaining docs

**Files:**
- Create: `examples/stub-mcp.ts`, `docs/quickstart.md`, `docs/install.md`, `docs/backlog.md`
- Modify: `README.md`, `docs/architecture.md`

**Model:** `sonnet` — small server plus docs.

**Interfaces:**
- Consumes: the kit (Task 2).
- Produces: `examples/stub-mcp.ts` — `node:http` server, env `ISSUER`, `RESOURCE` (e.g. `http://127.0.0.1:9100/mcp`), `PORT`. Serves the kit's protected-resource handler; `POST /mcp` runs `requireBearer`, then answers JSON-RPC: `initialize` (protocol version echoed from the request, `capabilities: { tools: {} }`, `serverInfo: { name: "stub", version: "0" }`), `notifications/initialized` → 202 empty, `tools/list` → one tool `whoami`, `tools/call whoami` → text content with the token's `sub` and `client_id`. `GET /mcp` → 405.

- [ ] **Step 1: Start the auth server locally** with a config whose issuer is `http://127.0.0.1:9000`, resources `["http://127.0.0.1:9100/mcp"]`, file mailer; add an allowlisted user with the admin CLI; start the stub.
- [ ] **Step 2: Check the unauthenticated path:** `curl -si -X POST http://127.0.0.1:9100/mcp` returns 401 with the `WWW-Authenticate` header, and the metadata URL in it returns the RFC 9728 document.
- [ ] **Step 3: Write the docs.** `docs/quickstart.md`: the local run above end to end, including `claude mcp add --transport http stub http://127.0.0.1:9100/mcp`. `docs/install.md`: requirements, config fields, reverse proxy notes (`trustProxy`, TLS), data file backup. `docs/backlog.md`: SMTP relay choice, deployment to the code.rkroll.com VPS, wiring the real code.rkroll.com MCP server to the kit, the claude.ai custom-connector test, whether claude.ai sends `resource`. `docs/architecture.md`: why the kit is plain JS, why loopback ports are ignored.
- [ ] **Step 4: Run `npm test` and `npm run typecheck`, expect PASS. Commit `feat: stub MCP server and docs`.**

The interactive Claude Code sign-in (`claude mcp add` then `/mcp` authenticate in a browser) and the claude.ai connector test need John and a public deployment. They are not part of this plan's execution.
