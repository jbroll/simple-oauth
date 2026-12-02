# Email sign-in for our apps through auth.rkroll.com

## Goal

Every user-facing app we run gets a "Sign in with email" button. It sends the browser to auth.rkroll.com, the person signs in with the emailed link or code, and they come back signed in to the app. One email address works in every app with no password. The existing password and Google, Apple and GitHub sign-ins stay. The existing email-and-password entry is renamed "Sign in with password".

The user decided:

- Which apps: checklist (checklist-app, checklist-test), rosa-house (rosa-app, rosa-test), jscad, the rowboat console, wicketmap (app.wicketmap.com, including its quick-contact screen), and rkr-blog's three sites (roll-along / rkr-blog admin host, code.rkroll.com, stockademade.com). tpwater is out.
- An exact list of our app origins in auth.rkroll.com's config, covering `*.rkroll.com` hosts, app.wicketmap.com and stockademade.com.
- Code is consolidated: one implementation, reused by every app.
- Each app serves `/.well-known/oauth-user-check`. Open-signup apps answer yes to every address.
- An email sign-in for an address that already has an account lands in that account.
- Our own apps skip auth.rkroll.com's consent page. Other clients (claude.ai, dynamically registered clients) still see it.
- All apps use one better-auth version.
- Button labels: "Sign in with email" for the new option, "Sign in with password" for the existing email-and-password entry.
- Password sign-in requires a verified email in every app (see "Password sign-in verification").

Defaults applied without an answer from the user (recommended, open to change):

- An email sign-in to an existing account whose email was never verified links to it, marks the email verified, and removes that account's password and its other sessions. Whoever registered the address with a password loses access; the owner can set a new password by reset.
- Our apps send `prompt=login`, so every "Sign in with email" shows auth.rkroll.com's email page, even within its 24-hour session.

Calls made by the designer (open to change):

- rkr-blog work lands on `main`; code.rkroll.com serves `main` (its `/.well-known/oauth-protected-resource/mcp` answers 404). The `security-2026-12` branch is left alone.
- `origins` lists only the eleven live apps below. `mailbox.rkroll.com` is added when the imap connector ships.
- The checklist and rosa-house native shells (Capacitor, `Capacitor.isNativePlatform()`) hide the email button; the browser redirect cannot return into them.
- Only the user's primary email (`user.email`) is matched. A secondary verified address signs in to its own account; the existing merge flow joins them.
- checklist's `InviteAcceptPage.tsx` and `MergeAccountFlow.tsx` get the email button beside Google and Apple.

## Scope / Non-goals

In scope: simple-oauth (server and kit), rowboat (`packages/auth-betterauth`, `packages/auth-betterauth-react`, `packages/server`, `packages/console-web`), jbr-jazz (`packages/hierarchy/backend`), checklist, rosa-house, jscadui (`apps/jscad-web`), wicketmap, rkr-blog; the Apache proxy rule each SPA vhost needs; deploying all of them.

Non-goals:

- tpwater.
- OIDC on auth.rkroll.com (id_token, userinfo endpoint). Apps read the email from the access token.
- Using auth.rkroll.com tokens after sign-in. Apps discard the access and refresh tokens and run their own sessions as now. Rowboat sync keeps using each app's own better-auth JWTs.
- The `code.rkroll.com/mcp` connector on rkr-blog's `security-2026-12` branch and its `/.well-known/oauth-user-check/mcp` endpoint.
- Email sign-in in local development. The provider is off unless its env var is set (see Data model).

## Data model

### auth.rkroll.com config

`resourceDomain` (string) is replaced by `origins` (array of strings). Each entry must equal `new URL(entry).origin`, use `https:`, or `http:` with a host of `localhost`, `127.0.0.1` or `[::1]`. Config load fails with `config: "origins" ...` otherwise. Production `deploy/config.json`:

```
https://checklist-app.rkroll.com
https://checklist-test.rkroll.com
https://rosa-app.rkroll.com
https://rosa-test.rkroll.com
https://jscad.rkroll.com
https://rowboat.rkroll.com
https://app.wicketmap.com
https://roll-along.rkroll.com
https://rkr-blog.rkroll.com
https://code.rkroll.com
https://stockademade.com
```

`scopes` stays `["mcp"]`. Apps send no `scope`, so their tokens carry the default; they never use them.

### Per-app values

For an app at origin `O` (its public base URL, the value its backend already knows as `FRONTEND_URL`, `AUTH_BASE_URL`'s origin, or rkr-blog's `adminBaseUrl()`):

| Value | Form |
|---|---|
| resource | `O + "/"`, for example `https://checklist-app.rkroll.com/` |
| user-check path | `/.well-known/oauth-user-check` (kit `userCheckUrl(resource)`) |
| client_id | `O + "/.well-known/oauth-client.json"`, a client ID metadata document served by the app |
| better-auth redirect URI | `O + "/api/auth/oauth2/callback/auth-rkroll"` (better-auth computes `${baseURL}/oauth2/callback/${providerId}`; rowboat's `baseURL` is `O + "/api/auth"`) |
| rkr-blog redirect URI | `adminBaseUrl() + "/admin/auth/email/callback"` |
| better-auth providerId | `auth-rkroll` |

The metadata document is `{"client_id", "client_name", "redirect_uris": [<redirect URI>], "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"], "response_types": ["code"]}` with `Content-Type: application/json`.

Env var, all apps: `EMAIL_SIGNIN_ISSUER` (e.g. `https://auth.rkroll.com`). Unset means no email sign-in, no button, no `/.well-known/oauth-client.json` and no user check; the app behaves as today. Set it in each app's production and test deploy env.

No database schema changes. better-auth stores the link as an `account` row with `providerId = "auth-rkroll"`, `accountId = <email>`. rkr-blog stores it as `oauth_accounts(provider = 'email', provider_sub = <email>)`.

## Behavior contract

### auth.rkroll.com

- **Resource check.** A `resource` is allowed when it is canonical (`new URL(r).href === r`, no userinfo, query or fragment) and `new URL(r).origin` is in `origins`. `http:` passes only because the origin itself is listed. This replaces the domain rule and closes the backlog item about naming any port on an rkroll.com host.
- **Redirect check** (registration, metadata documents). A redirect URI is allowed when it is exactly the claude.ai callback, `http://localhost` or `http://127.0.0.1` on any port (unchanged), or `https:` with its origin in `origins`. No fragment or userinfo (unchanged).
- **`prompt=login`.** When `/authorize` has `prompt=login` and the session is signed in, the server ends that session and shows the email page on a new anonymous one. The redirect back to `/authorize` after a successful sign-in (server `signIn`) and the waiting page's `signed_in` navigation (`login.js`) drop `prompt` from the query, so the fresh session is not ended again. Other `prompt` values are ignored.
- **First-party clients skip consent.** On `/authorize` with a signed-in session and an `allowed` user check, the consent page is skipped, and no consent row is written, when the client came from a metadata document (`client_id` is an `https` URL), `new URL(client_id).origin` is in `origins`, and the redirect URI's origin is in `origins`. Every other client keeps the current consent behavior.
- Docs: `install.md`, `user-manual.md`, `quickstart.md`, `architecture.md`, `config.example.json` and `deploy/config.json` describe `origins` instead of `resourceDomain`, and the user manual describes the consent skip. The backlog item "Resources on rkroll.com may name any port…" is deleted.

### simple-oauth kit (the one shared implementation)

The kit stays dependency-free (Node built-ins only) and gains a second export, `simple-oauth/kit/email-sign-in`, with types:

- `emailSignInProvider({ issuer, origin })` returns a better-auth `genericOAuth` config entry (a plain object; the kit does not import better-auth): `providerId: "auth-rkroll"`, `clientId` = the client_id above, no `clientSecret`, `authorizationUrl: issuer + "/authorize"`, `tokenUrl: issuer + "/token"`, `pkce: true`, `issuer`, `requireIssuerValidation: true`, `scopes: []`, `authorizationUrlParams: { resource, prompt: "login" }`, and a `getUserInfo(tokens)` that verifies `tokens.accessToken` with `verifyAccessToken(token, resource, issuer)` and returns `{ id: sub, email: sub, name: sub, emailVerified: true }`, or `null` if verification fails.
- `clientMetadataHandler({ origin, clientName, redirectUri })` returns a `(req, res) => boolean` handler, like `userCheckHandler`, serving the metadata document at `/.well-known/oauth-client.json` for GET and 405 for other methods.
- `emailSignIn({ issuer, origin, clientName, redirectUri, isAllowed })` returns `{ provider, handle }`, where `handle(req, res)` tries the metadata handler and then `userCheckHandler({ resource, issuer, isAllowed })`. Apps mount `handle` once.

### rowboat-auth-betterauth (checklist, rosa-house, jscad, rowboat console)

- `BuildAuthOptions` gains `emailSignIn?: { issuer: string; clientName: string; isAllowed: (email: string) => boolean | Promise<boolean> }`. The origin is taken from `baseUrl`.
- When set, `buildAuth` adds `genericOAuth({ config: [emailSignInProvider(...)] })` to its plugins (so `migrate()` covers it), and sets `account.accountLinking.trustedProviders` to include `auth-rkroll` and `requireLocalEmailVerified: false`, so an email sign-in links to an existing user with that email, verified or not. When an `auth-rkroll` account is linked to a user whose `emailVerified` was false, a `databaseHooks.account.create.after` hook sets `emailVerified` true, deletes the user's `credential` account row (the password), and deletes the user's other sessions.
- `mountAuthRoutes` mounts the kit `handle` before the `/api/auth/*splat` route when `emailSignIn` is set.
- `auth-betterauth-react`'s client adds `genericOAuthClient()` and exposes a `signInWithEmailLink(callbackURL, errorCallbackURL?)` helper that calls `signIn.oauth2({ providerId: "auth-rkroll", ... })`.

### jbr-jazz hierarchy backend (wicketmap)

- `BackendConfig` gains the same `emailSignIn` option, built on the same kit export: `genericOAuth` joins `[jazzPlugin(), bearer()]`, the kit `handle` is mounted ahead of the better-auth routes.
- The existing top-level `accountLinking` is moved to `account.accountLinking`, where better-auth reads it. When `emailSignIn` is set, `auth-rkroll` is added to its trusted providers with the same `requireLocalEmailVerified: false` and the same unverified-account hook as rowboat.

### Per-app user check (`isAllowed`)

| App | Answer |
|---|---|
| checklist, jscad, rowboat console, wicketmap | always `true` (open signup) |
| rosa-house | `true` if a user with that email exists or `requirePendingInvite`'s check finds a pending invite for it |
| rkr-blog (each site) | `true` if a user with that email exists or the email is in `allowed_emails` |

### Sign-in UI

| App | Change |
|---|---|
| checklist `SignInDialog.tsx` | "Continue with Email" → "Sign in with password"; add "Sign in with email". `EmailAuthDialog` title "Sign In with Email" → "Sign In with Password". `InviteAcceptPage.tsx` and `MergeAccountFlow.tsx` also get "Sign in with email". |
| rosa-house `SignInForm.tsx` | Password form submit "Sign in" → "Sign in with password"; add a "Sign in with email" button beside "Continue with Google". |
| jscad `syncEntry.js` | "Sign in to Sync" opens a choice of "Continue with Google" and "Sign in with email" instead of going straight to Google. |
| rowboat `LoginPage.tsx` | Submit "Sign in" (sign-in mode) → "Sign in with password"; add "Sign in with email" beside Google and Apple. |
| wicketmap `AuthDialog.tsx` | "Sign in with Email" → "Sign in with password"; title "Sign In with Email" → "Sign In with Password"; add "Sign in with email". |
| wicketmap `QCLoginScreen.tsx` | "Sign in with Email" → "Sign in with password"; add "Sign in with email". |
| rkr-blog `/login` | Add "Sign in with email" link to `/admin/auth/email/start`. |

The email button is shown only when the backend has `EMAIL_SIGNIN_ISSUER` set, and never in a native Capacitor shell. Each app exposes that the way it already exposes which providers are on, or by a field on an existing config endpoint.

### rkr-blog (own Fastify routes, new file `src/routes/auth-email.ts`)

- `GET /admin/auth/email/start`: same shape as `/admin/auth/google/start` (state cookie, PKCE verifier held server-side), redirecting to `issuer/authorize` with `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `resource`, `state`.
- `GET /admin/auth/email/callback`: checks state and `iss === issuer`, POSTs the code to `issuer/token` (form body: `grant_type`, `code`, `client_id`, `redirect_uri`, `code_verifier`), verifies the access token with the kit, then signs in the user for `sub`: an existing user with that email is signed in and gets an `oauth_accounts` row for `('email', sub)` if missing; a new email goes through `allowed_emails` as `findOrCreateOAuthUser` does. Session and redirect as in the Google callback.
- The site's Fastify server answers `/.well-known/oauth-client.json` and `/.well-known/oauth-user-check` with the kit `handle` (raw `req`/`res`, then `reply.hijack()`).

### Password sign-in verification

Every app with email-and-password sign-in sets better-auth `requireEmailVerification: true` in production, with a working verification mail:

| App | Now | Change |
|---|---|---|
| rowboat console | `requireEmailVerification: false` (`packages/server/src/main.ts:254`), no mailer wired | wire `sendEmail` / `sendVerificationEmail` from `SMTP_*` env the way checklist does, and require verification |
| checklist, rosa-house | `!isTestAuth` | unchanged: production requires it; the test-auth mode used by automated tests stays exempt |
| wicketmap | `requireEmailVerification(env)`: true only when `NODE_ENV=production` and `SMTP_HOST` is set | production without `SMTP_HOST` fails at startup instead of silently turning verification off |
| jscad | no password sign-in | none |

A password sign-in by an unverified user is refused with better-auth's `EMAIL_NOT_VERIFIED` and a new verification mail is sent (`emailVerification.sendOnSignIn: true`). Each UI shows "Check your email to verify your address" for that error.

### Apache

Each SPA vhost (checklist-app, checklist-test, rosa-app, rosa-test, jscad, app.wicketmap.com) proxies the prefix `/.well-known/oauth-` to the backend, ahead of the SPA fallback, so both `/.well-known/oauth-user-check` and `/.well-known/oauth-client.json` reach it. `/.well-known/acme-challenge` is untouched. rowboat.rkroll.com and the rkr-blog sites already proxy `/`.

## Failure contract

| Case | Result |
|---|---|
| `origins` missing, not an array of strings, or an entry not a bare origin / not https or loopback http | config load throws `config: "origins" ...`; the server does not start |
| `resource` origin not in `origins` | `/authorize` redirects with `error=invalid_target` (unchanged code) |
| metadata document unreachable, bad, or its redirect URI not allowed | `/authorize` shows "Unknown client." (unchanged) |
| user check: app says no, errors, or vhost serves HTML | no mail is sent; the waiting page looks the same (unchanged) |
| `iss` in the callback differs from the issuer | better-auth redirects to the error callback with `issuer_mismatch`; rkr-blog answers 400 |
| access token fails verification | `getUserInfo` returns null; better-auth redirects with its user-info error; rkr-blog answers 400 |
| new email on rosa-house without an invite | refused by `requirePendingInvite` (unchanged); the user check already answered false, so no mail was sent |
| new email on rkr-blog not in `allowed_emails` | 403, as `NotInvitedError` does for Google |
| existing better-auth user whose local email is unverified | linked; email marked verified; password and other sessions removed |
| `EMAIL_SIGNIN_ISSUER` unset | no button, no `.well-known` routes; behavior unchanged |

## Binding constraints

- simple-oauth: `npm test` (node --test, 139 tests now) and `npm run typecheck` pass. No commit hooks. The kit uses Node built-ins only. `server.ts` is 325 lines, `clients.ts` 183, `config.ts` 43.
- Lefthook repos (rowboat, jbr-jazz, checklist, rosa-house, wicketmap, rkr-blog) run org-hooks: biome, type-check, knip, dpdm circular, a 500-line cap on production `src/`/`bin/`/`lib/` files (tests 800; rowboat and jbr-jazz 1200; rkr-blog 100000) honoring `.size-cap-allow`, and a pre-merge-commit hook that rejects merge commits on `main`. Land work on `main` by fast-forward or rebase, not a merge commit.
- jscadui blocks direct commits to `main` (`.git-hooks/pre-commit`); work on a branch and land with `scripts/ship.sh` or `merge --ff-only`.
- File sizes that limit additions: jbr-jazz `hierarchy/backend/src/auth.ts` 460, rkr-blog `src/routes/auth.ts` 467 (new routes go in a new file), rowboat `auth-instance.ts` 218, checklist backend `index.ts` 332, rosa-house backend `index.ts` 411, rowboat `server/src/main.ts` 334. wicketmap `AuthDialog.tsx` (642) is in `.size-cap-allow`.
- rkr-blog `npm run check` enforces per-file coverage of 90% lines, 75% branches, 90% functions.
- better-auth 1.6.35 everywhere: checklist and jscad pin 1.6.35; wicketmap backend `~1.6.35` (root installs 1.6.11); rosa-house pins 1.6.23; rowboat root installs 1.6.23 and its packages declare `^1.5.6`; jbr-jazz installs 1.5.6 and declares `^1.5.6`. All move to exactly `1.6.35`. `genericOAuth` is `better-auth/plugins/generic-oauth`; its callback requires `email`, `id` and `name` from `getUserInfo`, and `pkce` defaults to false.
- Apps consume `simple-oauth/kit` the same way each already consumes its `file:` dependency on `@jbroll/rowboat-auth-betterauth` or `@jbr-jazz/hierarchy-backend`; the deploy must ship it the same way.
- Deploy order: auth.rkroll.com first (apps depend on `origins` and the consent skip), then rowboat and jbr-jazz package consumers. Each deploy follows its repo's documented deploy path and is verified (URL, unit, journal) after.

## Testing

simple-oauth:
- config: `origins` accepted; non-array, non-origin entry, path-bearing entry, non-loopback `http` → error.
- resource on a listed origin → allowed; other origin, other port of a listed host, non-canonical → `invalid_target`.
- redirect on listed origin → registers; unlisted https host → `invalid_redirect_uri`; claude.ai callback and loopback http unchanged.
- metadata-document client on a listed origin with a listed redirect → code issued without consent page, no consent row.
- registered client with a listed redirect → consent page shown.
- metadata-document client on an unlisted origin → consent page shown (or rejected by redirect check).
- `prompt=login` with a signed-in session → email page on a new session; after sign-in, the redirect to `/authorize` has no `prompt` and issues a code; without `prompt`, a signed-in session goes straight through.
- kit `emailSignInProvider`: config fields; `getUserInfo` with a valid token → `{id, email, name, emailVerified: true}`; wrong aud / bad signature → null.
- kit `clientMetadataHandler`: GET → document; POST → 405; other path → false.
- kit `emailSignIn().handle`: routes both paths, ignores others.

rowboat-auth-betterauth:
- `emailSignIn` set → `/sign-in/oauth2` returns an authorize URL with `client_id`, `resource`, `code_challenge`, `code_challenge_method=S256`.
- callback with a stubbed token endpoint and valid access token → new user created, session cookie set.
- callback for an email with an existing verified user → same user id, `account` row for `auth-rkroll` added, password kept.
- callback for an email with an existing unverified user → same user id, `emailVerified` true, `credential` row and other sessions gone.
- `emailSignIn` unset → no `.well-known` routes, `/sign-in/oauth2` 404.

jbr-jazz hierarchy backend: same three callback cases; `accountLinking` config read from `account.accountLinking`.

Password verification: rowboat console sign-up sends a verification mail and an unverified password sign-in is refused with `EMAIL_NOT_VERIFIED`; wicketmap production config without `SMTP_HOST` fails startup; each UI shows the verify message for that error.

Per app: user-check `isAllowed` cases from the table above; the email button renders only when enabled; renamed labels.

rkr-blog: start redirects with PKCE and resource; callback with bad state → 400; `iss` mismatch → 400; existing user → signed in, `oauth_accounts` row added; listed new email → user created; unlisted → 403; user check answers for user, invite, and unknown.

After deploy, per app: `GET <O>/.well-known/oauth-client.json` → 200 JSON; `GET <O>/.well-known/oauth-user-check` without a token → 401 (not HTML); a real sign-in through the button by the user.
