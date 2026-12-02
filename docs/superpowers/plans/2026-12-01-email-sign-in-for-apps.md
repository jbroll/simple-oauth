# Email Sign-in for Our Apps Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add "Sign in with email" through auth.rkroll.com to checklist, rosa-house, jscad, the rowboat console, wicketmap and rkr-blog, and require email verification for password sign-in.

**Architecture:** auth.rkroll.com gains an exact `origins` list, a consent skip for our own metadata-document clients, and `prompt=login`. The simple-oauth kit gains a dependency-free `email-sign-in` export (better-auth provider config, client metadata document, user check). rowboat's auth package wraps it once for better-auth (plugin, linking, unverified-account hook); jbr-jazz's hierarchy backend and every better-auth app reuse that wrapper. rkr-blog uses the kit directly in its own Fastify routes.

**Tech Stack:** Node 24, TypeScript, better-auth 1.6.35 (`better-auth/plugins/generic-oauth`), Express 5, Fastify, React, vitest, node:test.

**Spec:** `/home/john/src/simple-oauth/docs/superpowers/specs/2026-12-01-email-sign-in-for-apps-design.md`

## Global Constraints

- better-auth is exactly `1.6.35` in every package.json that names it, after the change.
- providerId `auth-rkroll`; env var `EMAIL_SIGNIN_ISSUER`; client_id `<origin>/.well-known/oauth-client.json`; resource `<origin>/`; better-auth redirect `<origin>/api/auth/oauth2/callback/auth-rkroll`; rkr-blog redirect `<adminBaseUrl>/admin/auth/email/callback`.
- Labels: "Sign in with email" (new), "Sign in with password" (existing email-and-password entry), dialog titles "Sign In with Password".
- Button shown only when `GET /.well-known/oauth-client.json` answers 200 and never when `Capacitor.isNativePlatform()` is true.
- Lefthook repos (rowboat, jbr-jazz, checklist, rosa-house, wicketmap, rkr-blog): 500-line cap on production `src/`/`bin/`/`lib/` files, biome, type-check, knip, dpdm; merge commits on `main` are rejected, so commit on `main` directly or fast-forward.
- jscadui: no direct commits on `main`; work on branch `email-sign-in`, land with `git merge --ff-only` from `main` after the hook-gated commits, push `main`.
- simple-oauth: work on branch `email-sign-in`; `npm test` and `npm run typecheck` pass; kit imports Node built-ins only.
- rkr-blog `npm run check`: per-file coverage 90% lines, 75% branches, 90% functions.
- Never open a PR. Push only to `jbroll/` repos.
- Each app consumes `simple-oauth/kit` with a `file:` dependency resolved the same way as its existing `@jbroll/rowboat-auth-betterauth` or `@jbr-jazz/hierarchy-backend` dependency, and its deploy must ship it the same way. Check the deploy's bundling (for example rowboat's `.bundled-deps`) when adding it.

## Review Focus

1. An existing user stored as `A@Example.com` signs in by email as `a@example.com` (auth.rkroll.com lowercases `sub`): lands in the same account. Test in Task 4 and Task 9.
2. `EMAIL_SIGNIN_ISSUER` set with a trailing slash: works, because the kit strips it (tokens carry `iss` without one). Test in Task 2.
3. JWKS fetch fails or auth.rkroll.com is down during the callback: better-auth redirects to the error callback, no 500. Test in Task 4.
4. A rosa-house invite or rkr-blog `allowed_emails` row stored with uppercase letters: the user check still answers true. Tests in Task 7 and Task 9.
5. A second email sign-in by the same user (account already linked): signs in, adds no second `account` row, does not touch the password. Test in Task 4.

---

### Task 1: auth.rkroll.com origins, consent skip and prompt=login

**Files:**
- Modify: `src/config.ts`, `src/clients.ts`, `src/server.ts`, `src/login.js`, `config.example.json`, `deploy/config.json`
- Modify docs: `docs/install.md`, `docs/user-manual.md`, `docs/quickstart.md`, `docs/architecture.md`, `docs/backlog.md`
- Test: `test/config.test.ts`, `test/clients.test.ts`, `test/server.test.ts`

Repo `/home/john/src/simple-oauth`, branch `email-sign-in`.

**Model:** `opus` — authorization-server security behavior.

**Interfaces:**
- Produces: `Config.origins: string[]` (replaces `resourceDomain`); `resourceAllowed(resource: string, origins: string[]): boolean`; `redirectAllowed(uri: string, origins: string[]): boolean`; `firstParty(client: Client, redirectUri: string, origins: string[]): boolean` in `clients.ts`.

- [ ] **Step 1: Write failing tests**
  - config: `origins: ["https://a.rkroll.com","http://localhost:3000"]` loads; `origins: "x"`, `["https://a.rkroll.com/"]`, `["https://a.rkroll.com/path"]`, `["http://a.rkroll.com"]` each throw matching `/config: "origins"/`; `resourceDomain` alone no longer satisfies the loader.
  - clients: `resourceAllowed("https://a.rkroll.com/", ["https://a.rkroll.com"])` true; `"https://a.rkroll.com:8443/"`, `"https://b.rkroll.com/"`, `"https://a.rkroll.com"` (non-canonical) false; `redirectAllowed("https://app.wicketmap.com/cb", ["https://app.wicketmap.com"])` true; `redirectAllowed("https://x.rkroll.com/cb", ["https://app.wicketmap.com"])` false; claude.ai callback and `http://localhost:9/cb` still true.
  - server (setup's cfg uses `origins: ["https://code.rkroll.com", "http://localhost:9999"]`): a metadata-document client whose `client_id` origin and redirect origin are listed gets a code with no consent page and no `consents` row (stub `fetch`/`lookup` through the existing CIMD test pattern in `test/clients.test.ts`, or inject them into `createServer` if the server has no hook — add an optional `{ resolve }` override to `createServer`'s options if needed); a registered client with the same redirect still sees "Allow access?"; `/authorize?...&prompt=login` with a signed-in browser returns the email page and the old session cookie no longer signs in; completing sign-in from that page redirects to `/authorize?<authz without prompt>` and issues a code; a signed-in browser without `prompt` goes straight through.
- [ ] **Step 2: Run `npm test`; the new tests fail.**
- [ ] **Step 3: Implement.** Config check per spec Data model. `onDomain` goes away. In `authorize()`: honor `prompt=login` (end session, new anonymous session, email page); skip consent when `firstParty(...)`. In `signIn()` and in `login.js`'s `signed_in` branch, delete `prompt` from the authz params before building `/authorize?`. `deploy/config.json` gets the eleven origins from the spec. Docs: replace `resourceDomain` everywhere with `origins`, describe the consent skip and `prompt=login` in `user-manual.md`, delete the backlog line beginning "Resources on rkroll.com may name any port".
- [ ] **Step 4: Run `npm test` and `npm run typecheck`; all pass.**
- [ ] **Step 5: Commit** `Replace resourceDomain with an origins list, skip consent for our apps, honor prompt=login`.

### Task 2: simple-oauth kit email-sign-in export

**Files:**
- Create: `kit/email-sign-in.js`, `kit/email-sign-in.d.ts`
- Modify: `package.json` (`exports["./kit/email-sign-in"]` with `types` and `default`), `docs/user-manual.md` (kit section)
- Test: `test/kit-email-sign-in.test.ts`

**Model:** `sonnet` — new module from a fixed interface.

**Interfaces:**
- Consumes: `verifyAccessToken`, `userCheckHandler` from `kit/resource-server.js`.
- Produces:
  ```ts
  export const PROVIDER_ID = "auth-rkroll";
  export type Handler = (req: IncomingMessage, res: ServerResponse) => boolean;
  export type EmailSignInOptions = { issuer: string; origin: string; clientName: string; redirectUri: string;
    isAllowed: (email: string) => boolean | Promise<boolean> };
  export function emailSignInProvider(o: { issuer: string; origin: string; redirectUri: string }): {
    providerId: "auth-rkroll"; clientId: string; authorizationUrl: string; tokenUrl: string; redirectURI: string;
    pkce: true; issuer: string; requireIssuerValidation: true; scopes: string[];
    authorizationUrlParams: { resource: string; prompt: "login" };
    getUserInfo(tokens: { accessToken?: string }): Promise<{ id: string; email: string; name: string; emailVerified: true } | null> };
  export function clientMetadataHandler(o: { origin: string; clientName: string; redirectUri: string }): Handler;
  export function emailSignIn(o: EmailSignInOptions): { provider: ReturnType<typeof emailSignInProvider>; handle: Handler; resource: string; clientId: string };
  ```
  `issuer` and `origin` have any trailing `/` removed.

- [ ] **Step 1: Write failing tests** (stub JWKS with a local EdDSA key served by a throwaway `http` server, as `test/kit.test.ts` does): provider fields equal the spec values for `issuer: "https://auth.example.com/"` (trailing slash stripped); `getUserInfo` with a valid `at+jwt` for `aud = origin + "/"` returns `{ id: sub, email: sub, name: sub, emailVerified: true }`; wrong `aud` → null; bad signature → null; JWKS server down → null; metadata GET → 200 JSON equal to the spec document; POST → 405; `/other` → handler returns false; `emailSignIn().handle` serves both `.well-known` paths.
- [ ] **Step 2: Run `npm test`; fail.**
- [ ] **Step 3: Implement** in `kit/email-sign-in.js` (no imports beyond `./resource-server.js` and `node:` modules).
- [ ] **Step 4: `npm test` and `npm run typecheck` pass.**
- [ ] **Step 5: Commit** `Add the kit's email-sign-in export`.

### Task 3: Land and deploy auth.rkroll.com

**Model:** `sonnet` — deploy and verification.

- [ ] **Step 1:** In `/home/john/src/simple-oauth`: `git switch main`, `git merge --ff-only email-sign-in`, `npm test`, `git push origin main`.
- [ ] **Step 2:** `~/src/deploy.sh/deploy.sh update .` (see `docs/install.md` Deploy). If a permission rule blocks it, stop and report the exact command for the user to run.
- [ ] **Step 3: Verify:** `curl -s https://auth.rkroll.com/.well-known/oauth-authorization-server` → 200 JSON; `ssh john@rkr-blog.rkroll.com sudo -n journalctl -u simple-auth -n 20 --no-pager` shows a clean start, no config error; `/authorize` with `resource=https://evil.rkroll.com/` and a registered client redirects with `error=invalid_target`.

### Task 4: rowboat auth package: email sign-in and better-auth 1.6.35

**Files:**
- Create: `packages/auth-betterauth/src/email-sign-in.ts`
- Modify: `packages/auth-betterauth/src/auth-instance.ts`, `src/types.ts`, `src/mount.ts`, `src/index.ts`, `package.json`; `packages/auth-betterauth-react/src/client.ts`, its `index.ts`, `package.json`; root and every rowboat `package.json` naming better-auth → `1.6.35`; `package-lock.json`
- Test: `packages/auth-betterauth/src/__tests__/email-sign-in.test.ts`

Repo `/home/john/src/rowboat`, on `main`.

**Model:** `opus` — account linking and credential removal.

**Interfaces:**
- Consumes: `emailSignIn`, `PROVIDER_ID` from `simple-oauth/kit/email-sign-in` (add `"simple-oauth": "file:../../../simple-oauth"` to `packages/auth-betterauth/package.json`).
- Produces:
  ```ts
  // types.ts
  export interface EmailSignInConfig { issuer: string; clientName: string; isAllowed: (email: string) => boolean | Promise<boolean> }
  // BuildAuthOptions gains: emailSignIn?: EmailSignInConfig
  // email-sign-in.ts
  export function emailSignInAuthOptions(cfg: EmailSignInConfig & { baseURL: string }): {
    plugin: BetterAuthPlugin;                 // genericOAuth({ config: [provider] })
    account: { accountLinking: { enabled: true; trustedProviders: string[]; requireLocalEmailVerified: false } };
    onAccountCreated: (account: { userId: string; providerId: string }, ctx: GenericEndpointContext | null) => Promise<void>;
    handle: (req: IncomingMessage, res: ServerResponse) => boolean;
  };
  // react client
  export function signInWithEmailLink(callbackURL: string, errorCallbackURL?: string): Promise<unknown>;
  export function emailSignInAvailable(): Promise<boolean>; // GET /.well-known/oauth-client.json → res.ok
  ```
  `onAccountCreated` acts only when `providerId === "auth-rkroll"` and the user's `emailVerified` was false: set it true, delete the user's `providerId = "credential"` account rows, delete the user's sessions except the one being created. `buildAuth` merges `trustedProviders` with any existing list, chains `onAccountCreated` into `databaseHooks.account.create.after`, and sets `emailVerification.sendOnSignIn: true` whenever `sendVerificationEmail` is given. `mountAuthRoutes` runs `handle` before `/api/auth/*splat` when `emailSignIn` is set.

- [ ] **Step 1: Write failing tests** (better-auth on an in-memory SQLite db; stub auth.rkroll.com's `/token` and `/jwks.json` with a local http server that issues `at+jwt` for `aud = origin + "/"`):
  - `POST /api/auth/sign-in/oauth2 {providerId:"auth-rkroll"}` → `url` has `client_id=<origin>/.well-known/oauth-client.json`, `resource=<origin>/`, `prompt=login`, `code_challenge_method=S256`.
  - callback for a new email → user created with `emailVerified` true, session cookie set.
  - callback for an existing verified password user → same user id, one `auth-rkroll` account row, `credential` row kept.
  - callback for an existing unverified password user → same id, `emailVerified` true, no `credential` row, earlier sessions gone.
  - existing user `A@Example.com` + token `sub` `a@example.com` → same id (Review Focus 1).
  - second sign-in of a linked user → still one `auth-rkroll` row, password untouched (Review Focus 5).
  - JWKS server stopped → redirect to the error callback, not 500 (Review Focus 3).
  - without `emailSignIn`: `GET /.well-known/oauth-client.json` → 404 and `/sign-in/oauth2` with `auth-rkroll` fails.
- [ ] **Step 2: Run `npx vitest run packages/auth-betterauth`; fail.**
- [ ] **Step 3: Implement**, bump better-auth to `1.6.35`, `npm install`.
- [ ] **Step 4: `npm test`, `npm run type-check`, `npm run knip` pass.**
- [ ] **Step 5: Commit** `Add email sign-in through auth.rkroll.com to the auth package` (lefthook gates run).

### Task 5: rowboat console: email sign-in and required verification

**Files:**
- Modify: `packages/server/src/main.ts`, `packages/server/src/assembly.ts`, `packages/console-web/src/pages/LoginPage.tsx`, rowboat server deploy env docs (`packages/server/docs/` or `deploy/` env template that lists `SMTP_*`/`GOOGLE_*`)
- Test: `packages/server/src/__tests__/` (existing env-parsing and assembly test files), console-web LoginPage test if one exists

**Model:** `sonnet`.

**Interfaces:** Consumes Task 4's `emailSignIn` option, `signInWithEmailLink`, `emailSignInAvailable`.

- [ ] **Step 1: Write failing tests:** `EMAIL_SIGNIN_ISSUER` set → `createIdentity` gets `emailSignIn: { issuer, clientName: "Rowboat", isAllowed: () => true }`; unset → none; `requireEmailVerification` is `true`; SMTP env (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_FROM`, the names checklist's backend uses) wires `sendEmail`/`sendVerificationEmail`; production without `SMTP_HOST` fails at boot with a message naming it.
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement.** LoginPage: sign-in submit label "Sign in with password"; "Sign in with email" button beside Google/Apple when `emailSignInAvailable()`; `EMAIL_NOT_VERIFIED` shows "Check your email to verify your address".
- [ ] **Step 4: `npm test`, type-check pass.**
- [ ] **Step 5: Commit** `Add email sign-in and require verified email in the console`.

### Task 6: jbr-jazz hierarchy backend

**Files:**
- Modify: `packages/hierarchy/backend/src/auth.ts`, `packages/hierarchy/shared/src/types.ts` (`BackendConfig.emailSignIn?`), `packages/hierarchy/backend/src/index.ts` (mount `handle` before better-auth routes), every jbr-jazz `package.json` naming better-auth → `1.6.35`, add `@jbroll/rowboat-auth-betterauth` `file:` dependency to `packages/hierarchy/backend/package.json`
- Test: `packages/hierarchy/backend/src/__tests__/` email sign-in test

Repo `/home/john/src/jbr-jazz`, on `main`.

**Model:** `sonnet` — reuse of Task 4.

**Interfaces:** Consumes `emailSignInAuthOptions`, `EmailSignInConfig` from `@jbroll/rowboat-auth-betterauth`. Produces `BackendConfig.emailSignIn?: EmailSignInConfig`.

- [ ] **Step 1: Write failing tests:** with `emailSignIn`, the plugin list contains `generic-oauth` besides `jazz` and `bearer`; `accountLinking` config ends up at `account.accountLinking` (the top-level key is gone) and includes `auth-rkroll`; new-user and unverified-existing-user callback cases as in Task 4.
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement** with `emailSignInAuthOptions`; keep `auth.ts` under 500 lines.
- [ ] **Step 4: Workspace tests and type-check pass.**
- [ ] **Step 5: Commit** `Add email sign-in to the hierarchy backend and fix account linking placement`.

### Task 7: checklist and rosa-house

**Files (checklist `/home/john/src/checklist`):** `backend/src/index.ts`, `src/components/auth/SignInDialog.tsx`, `src/components/auth/EmailAuthDialog.tsx`, `src/components/AuthGate.tsx`, `src/components/InviteAcceptPage.tsx` (find exact path), `MergeAccountFlow.tsx`, `deploy.conf:36`, `deploy-test.conf:40`, deploy env templates, tests beside each.
**Files (rosa-house `/home/john/src/rosa-house`):** `backend/src/index.ts`, `src/components/SignInForm.tsx`, `deploy.conf:36`, `deploy-test.conf:36`, both `package.json` better-auth → `1.6.35`, tests.

**Model:** `sonnet`.

**Interfaces:** Consumes Task 4's `emailSignIn`, `signInWithEmailLink`, `emailSignInAvailable`.

- [ ] **Step 1: Write failing tests:**
  - checklist backend: `EMAIL_SIGNIN_ISSUER` → `emailSignIn` with `clientName: "Checklist"`, `isAllowed` always true.
  - rosa backend: `isAllowed` true for an existing user, true for a pending invite stored as `Invitee@Example.com` when asked `invitee@example.com` (Review Focus 4), false otherwise.
  - UI: labels per spec table; email button absent when `emailSignInAvailable()` is false or `Capacitor.isNativePlatform()` is true; clicking it calls `signInWithEmailLink`; `EMAIL_NOT_VERIFIED` shows the verify message.
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement.** Each `APACHE_PROXY_RULES` gains a second rule proxying `/.well-known/oauth-` to the backend port, ahead of the SPA fallback; check deploy.sh's rule syntax for multiple rules (`~/src/deploy.sh`).
- [ ] **Step 4: Each repo's `npm run check` passes.**
- [ ] **Step 5: Commit in each repo** `Add Sign in with email through auth.rkroll.com`.

### Task 8: jscad and wicketmap

**Files (jscad `/home/john/src/jscadui`, branch `email-sign-in`):** `apps/jscad-web/server/src/index.ts`, `config.ts`, `apps/jscad-web/src/syncEntry.js`, `apps/jscad-web/deploy.conf:25`, tests.
**Files (wicketmap `/home/john/src/wicketmap`):** `backend/src/server.ts`, `backend/src/require-email-verification.ts`, `src/components/auth/AuthDialog.tsx`, `src/lib/auth-client.ts`, `packages/quick-contact/src/components/QCLoginScreen.tsx`, `packages/quick-contact/src/lib/auth-client.ts`, `deploy.conf:32`, all `package.json` better-auth → `1.6.35`, tests.

**Model:** `sonnet`.

**Interfaces:** jscad consumes Task 4's `emailSignIn`; wicketmap consumes Task 6's `BackendConfig.emailSignIn` and calls `authClient.signIn.oauth2({ providerId: "auth-rkroll", callbackURL })` with `genericOAuthClient()` added to both clients.

- [ ] **Step 1: Write failing tests:** jscad backend `emailSignIn` with `clientName: "JSCAD"`, `isAllowed` true; "Sign in to Sync" opens a choice of "Continue with Google" and "Sign in with email" (email only when available). wicketmap: `emailSignIn` with `clientName: "WicketMap"`, `isAllowed` true; `requireEmailVerification({ NODE_ENV: "production" })` throws instead of returning false; AuthDialog and QC labels per spec; email button and `EMAIL_NOT_VERIFIED` message behavior as in Task 7.
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement**, including the `/.well-known/oauth-` proxy rule in both `deploy.conf` files.
- [ ] **Step 4: jscad pre-commit gate and wicketmap `npm run check` + `test:run` pass.**
- [ ] **Step 5: Commit** in each; jscad: `git switch main && git merge --ff-only email-sign-in`.

### Task 9: rkr-blog

**Files:**
- Create: `src/routes/auth-email.ts`
- Modify: `src/lib/users.ts` (add `signInByEmail`), `src/routes/auth.ts` (`renderLoginPage` link only), `src/server.ts` (register routes; `.well-known` handler), `deploy/sites/*.env` (`EMAIL_SIGNIN_ISSUER=https://auth.rkroll.com`), `package.json` (`simple-oauth` `file:` dependency), `docs/RUNBOOK.md` (sign-in section)
- Test: `test/routes/auth-email.test.ts`, `test/lib/users.test.ts`

Repo `/home/john/src/rkr-blog`, on `main`.

**Model:** `sonnet`.

**Interfaces:**
- Consumes: kit `emailSignIn`, `verifyAccessToken`.
- Produces: `signInByEmail(db: Db, email: string): User` in `users.ts` — existing user by normalized email → ensure `oauth_accounts('email', email)` → return; else `allowed_emails` (case-insensitive) → create user with that role and the account row; else throw `NotInvitedError`.

- [ ] **Step 1: Write failing tests:** `/admin/auth/email/start` → 302 to `<issuer>/authorize` with `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `resource=<adminBaseUrl>/`, `prompt=login`, `state` and a state cookie; callback with wrong state → 400; with `iss` ≠ issuer → 400; token endpoint stub + valid token for an existing user → session cookie and redirect, `oauth_accounts('email', ...)` present; listed new email (stored `New@Example.com`) → user created (Review Focus 4); unlisted → 403; failing token verification → 400; `.well-known/oauth-user-check` answers for user / invite / unknown; `/login` shows "Sign in with email" only when `EMAIL_SIGNIN_ISSUER` is set.
- [ ] **Step 2: Run; fail.**
- [ ] **Step 3: Implement** following `/admin/auth/google/start` and `/callback` (state cookie, server-side verifier map); the `.well-known` routes call the kit `handle(req.raw, reply.raw)` then `reply.hijack()`.
- [ ] **Step 4: `npm run check` passes, coverage thresholds included.**
- [ ] **Step 5: Commit** `Add Sign in with email through auth.rkroll.com`.

### Task 10: Deploy the apps, verify, close out

**Model:** `sonnet`.

- [ ] **Step 1:** Push `main` of rowboat, jbr-jazz, checklist, rosa-house, jscadui, wicketmap, rkr-blog.
- [ ] **Step 2:** Add `EMAIL_SIGNIN_ISSUER=https://auth.rkroll.com` to each app's production and test env the way that repo provisions env (deploy env files or `/etc/<app>.env` on the host; do not read secret values). Deploy each by its documented path: rowboat `packages/server/deploy-safe.sh deploy`; checklist and wicketmap `deploy-full.sh` (prod and test for checklist); rosa-house prod and test; jscad its deploy script; rkr-blog each site. If a permission rule blocks a deploy, stop and report the exact command.
- [ ] **Step 3: Verify per origin:** `GET <O>/.well-known/oauth-client.json` → 200 JSON with the spec's fields; `GET <O>/.well-known/oauth-user-check` → 401, not HTML; the app's main page 200; unit active; journal clean.
- [ ] **Step 4:** In simple-oauth `main`: delete this plan and the spec, after confirming `docs/user-manual.md` and `docs/architecture.md` describe origins, the consent skip, `prompt=login` and the kit export; update `/home/john/Install/services.md` with auth.rkroll.com's client apps. Commit both repos and push.
