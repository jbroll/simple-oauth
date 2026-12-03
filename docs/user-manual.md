# User manual

## Running

```
npm start
```

Reads the config (the first argument to `src/main.ts`, else `$SIMPLE_OAUTH_CONFIG`, else `./config.json`), opens the database, creates the first signing key if there is none, and listens on `host:port`. Run it behind a reverse proxy that terminates TLS; set `trustProxy` to `true` there so rate limits use the last `X-Forwarded-For` entry instead of the proxy's address.

Each request logs one line, `method path status ms`. The path never includes the query string, and bodies, codes and tokens are never logged. An unexpected error returns `500` with a generic body and logs the method, path and error class only.

## Endpoints

All paths are relative to `issuer`.

| Method and path | Purpose |
| --- | --- |
| `GET /.well-known/oauth-authorization-server` | Server metadata (RFC 8414) |
| `GET /.well-known/openid-configuration` | Same document |
| `GET /jwks.json` | Public signing keys |
| `POST /register` | Dynamic client registration (RFC 7591), `application/json` only |
| `GET /authorize` | Start of the browser sign-in flow |
| `POST /login/email`, `POST /login/code`, `POST /login/complete`, `POST /consent` | Forms posted by the sign-in pages |
| `GET /login/link?t=`, `POST /login/link` | The emailed sign-in link and its confirm form |
| `GET /login/wait` | Long poll used by the waiting page |
| `GET /login.js` | The waiting page's script |
| `POST /token` | Code exchange and refresh, `application/x-www-form-urlencoded` only |

The metadata document holds `issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `jwks_uri`, `response_types_supported` `["code"]`, `grant_types_supported` `["authorization_code","refresh_token"]`, `code_challenge_methods_supported` `["S256"]`, `authorization_response_iss_parameter_supported` `true`, `token_endpoint_auth_methods_supported` `["none"]`, `client_id_metadata_document_supported` `true`, and `scopes_supported` from the config.

Request bodies over 16 KB get `413`.

`/token` answers with `Cache-Control: no-store`. A body that is not form-encoded is `400` `invalid_request`; a `grant_type` other than `authorization_code` or `refresh_token` is `400` `unsupported_grant_type`. `/register` with a body that is not JSON is `400` `invalid_client_metadata`.

## Sign-in flow

`GET /authorize` takes `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `resource`, and optionally `scope` and `state`. It checks, in order:

1. `client_id` resolves to a registered client or a client ID metadata document.
2. `redirect_uri` matches one of the client's URIs.
3. `response_type` is `code`, `code_challenge` is present, and the method is `S256`.
4. `resource` is a canonical URL (lowercase host, no default port, userinfo, query or fragment) whose origin is in `origins`.
5. `scope` is a space-separated subset of the configured `scopes`. Without it, all configured scopes are granted.

If check 1 or 2 fails, the browser gets a `400` error page and is never redirected. If check 3, 4 or 5 fails, it is redirected to `redirect_uri` with `error` set to `invalid_request`, `invalid_target` or `invalid_scope`, plus `state` and `iss`.

Then:

1. Without a signed-in session, the browser gets an email form. With `prompt=login` and a signed-in session, the server ends that session first and shows the email form on a new anonymous one, so the person signs in again even within the 24 hours. Other `prompt` values are ignored. Submitting it shows the waiting page ("Check your email"). The page is the same whether or not the app allows the address, and is sent before the app is asked. Only addresses the app allows receive an email (see [User check](#user-check)). See [Email sign-in](#email-sign-in).
2. Approving the link or entering the correct code ends the anonymous session and starts a new signed-in one, then returns to `/authorize` with `prompt` removed from the query, so the new session is not ended again.
3. With a signed-in session, the app is asked whether the email may use it. If it says no or does not answer, the browser is redirected to `redirect_uri` with `error=access_denied`, `state` and `iss`. This covers a session started for a different app.
4. The first time an email approves a client for a resource, a consent page names the client (its `client_name`, and the metadata document's host or "registered client"), the resource, the email, and the host it will return to. Deny redirects with `error=access_denied`. Our own apps skip this page and no consent is recorded: a client whose `client_id` is an `https` metadata document URL with its origin in `origins`, asking to return to a `redirect_uri` whose origin is also in `origins`. Registered clients and every other client keep the consent page.
5. With a session and consent, the browser is redirected to `redirect_uri` with `code`, `state` and `iss` (RFC 9207, equal to `issuer`).

The session cookie `sid` is `HttpOnly; Secure; SameSite=Lax`, lasts 24 hours, and holds a random ID whose SHA-256 hash is the database key. Every form carries a CSRF token tied to the session; a missing or wrong token is `403`. The link confirm form is the exception: it carries the link token instead, because it may be opened in a browser with no session. Pages are sent with `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'`. No page has inline script. The waiting and consent pages also list the validated `redirect_uri` origin in `form-action`, because browsers apply it to the redirects that follow a form post, and those end at the client.

## Email sign-in

One email per attempt, with the subject "Sign in to <resource host>", holds a sign-in link and a 6-digit code. Either one signs in the browser that asked. The link works from any device.

- The request belongs to the browser session that submitted the email. Submitting again from the same session replaces it, and the old link and code stop working.
- The link is `<issuer>/login/link?t=<token>` with a 32-byte random token. The link and code are stored only as SHA-256 hashes, last 10 minutes, and are single use. Using either one uses up both.
- `GET /login/link` changes nothing, so mail scanners that prefetch links cannot approve a sign-in. It shows a confirm page naming the email and resource, how long ago the request was made and from which IP address, and, as reported by the browser that asked, the client (name cut to 100 characters) and browser. Its Sign in button posts the token to `POST /login/link`, which approves the request and says "Signed in. Go back to the window where you started." Pressing Sign in again gets the same answer until the waiting window finishes signing in. An expired, used or unknown link shows a page saying the link is no longer valid.
- The waiting page shows the code form and a Continue button. `/login.js` long-polls `GET /login/wait`, which answers `{"status":"approved"|"pending"|"gone"|"signed_in"}` with `Cache-Control: no-store`. It answers at once unless the request is pending, and otherwise holds for up to 25 seconds, answering as soon as the link is approved. A newer wait from the same session answers the older one with `pending`. Without a session the answer is `gone`. A session that has already signed in, for example from another tab, answers `signed_in`. On `approved` the script submits the Continue form; on `signed_in` it goes to `/authorize` without `prompt`; on `gone` it tells the person to start again.
- `POST /login/complete` (the Continue button) signs in when the session's request is approved. Otherwise it shows the waiting page again with "The sign-in link has not been approved yet."
- `POST /login/code` takes the code. After 5 wrong codes the request is dropped.

## User check

Each app keeps its own list of who may use it. The server asks the app at its check URL, which inserts `/.well-known/oauth-user-check` between the resource's origin and path: `https://code.rkroll.com/mcp` is checked at `https://code.rkroll.com/.well-known/oauth-user-check/mcp`, and a resource with path `/` at `https://code.rkroll.com/.well-known/oauth-user-check`.

The request is `GET` with `Authorization: Bearer <check JWT>` and no body. The JWT is signed with the server's current key (so it verifies against `jwks.json`), has header `alg` `EdDSA`, `typ` `user-check+jwt` and `kid`, and claims `iss` (the issuer), `aud` (the resource), `sub` (the email), `iat` and `exp` (`iat` + 60). The app answers `200` with `{"allowed": true}` or `{"allowed": false}`, or `401` if the JWT does not verify.

The server does not follow redirects, gives up after 5 seconds, and reads at most 1 KB. Any other status, a timeout, a redirect, a body that is not JSON, an `allowed` that is not a boolean, or an oversized body counts as no answer, and is logged as `user check failed host=<host> reason=<reason>` with reason `http-status`, `timeout`, `fetch-error`, `bad-json`, `bad-answer` or `too-large`. The email, code and JWT are never logged.

The app is asked:

- after the email form, before the sign-in email is sent. Only `allowed` sends one.
- on `/authorize` with a signed-in session, before consent or a code. Anything but `allowed` redirects with `access_denied`.
- on each refresh, after the refresh token itself checks out. `denied` revokes the grant; no answer fails the refresh with `invalid_grant` but leaves the grant and refresh token usable.

## Rate limits

Counted in memory, per hour, reset on restart:

| Action | Limit |
| --- | --- |
| Sending a sign-in email | 5 per email address, 20 per IP |
| Checking a sign-in code or approving a link, together | 30 per IP |
| `POST /register` | 20 per IP |

Over the send limit the waiting page is shown as usual and `/login/wait` answers `pending`, but no mail is sent. Over the check limit the waiting page or the link page shows an error with status `429`. Over the register limit the response is `429` `too_many_requests`.

## Clients

All clients are public: no client secret, `token_endpoint_auth_method` `none`.

Redirect URIs must be one of:

- exactly `https://claude.ai/api/mcp/auth_callback`
- any `http://localhost` or `http://127.0.0.1` URI, on any port
- any `https` URI whose origin is in `origins`

URIs with a fragment or userinfo are refused. A requested redirect URI must equal a registered one exactly, except that for `http` on `localhost`, `127.0.0.1` or `[::1]` the port is ignored (RFC 8252).

A client gets an ID in one of two ways:

- Dynamic registration (RFC 7591). `redirect_uris` is required. `client_name` is kept to its first 100 characters, as it is from a metadata document. `token_endpoint_auth_method`, if sent, must be `none`, and `grant_types` may contain only `authorization_code` and `refresh_token`. Errors are `400` `invalid_redirect_uri` or `invalid_client_metadata`; success is `201` with the new `client_id`.
- Client ID metadata document. A `client_id` that is an `https` URL is fetched as the client's metadata. The URL must use port 443, have a path, and have no fragment; its host must not be an IP address or `localhost` and must not resolve to a loopback, private, link-local, CGNAT or unspecified address. The fetch does not follow redirects, times out after 5 seconds, and reads at most 10 240 bytes. The document must be JSON with `client_id` equal to the URL and allowed `redirect_uris`. The consent screen shows the URL's host, since `client_name` is self-asserted.

## Tokens

An authorization code is single use and expires after 60 seconds. Exchanging it requires the same `client_id` and `redirect_uri` it was issued for and a PKCE (S256) `code_verifier`. Exchanging a code a second time fails and revokes the grant the first exchange created, along with every token from it.

A successful exchange or refresh returns `access_token`, `token_type` `Bearer`, `expires_in` `900`, `refresh_token` and `scope`. Access token claims are `iss`, `sub` (the email), `aud` (the resource URL), `client_id`, `scope`, `iat` and `exp`.

When the token's resource has an entry in `resourceKeys` (see [Install](install.md#configuration)), the access token also carries `rk`, at exchange and at refresh. `rk` is a JWE (ECDH-ES, A256GCM, addressed to that entry's public key) holding a 32-byte key derived from `RESOURCE_KEY_SECRET`, the resource URL and the email: `HKDF-SHA256(ikm = secret, salt = "simple-oauth resource key v1", info = aud + "\n" + sub)`. The same user and resource always get the same key, and different resources get unrelated keys. Tokens for other resources have no `rk`, and the user-check token never has one.

Refresh tokens are opaque, valid for 30 days, and rotated on every use: each refresh returns a new one and spends the old one. Presenting a spent refresh token revokes the whole grant. A refresh token works only for the client it was issued to. Each refresh also asks the app whether the grant's email may still use it.

A bad, unknown, expired, reused or revoked code or refresh token is `invalid_grant`, as is a refresh the app denies or does not answer. A missing parameter is `invalid_request`. Codes and refresh tokens are stored only as SHA-256 hashes.

Consent is remembered per email, client and resource. Revoking a client's grants also forgets its consents.

## Resource-server kit

`simple-oauth/kit` is a dependency-free module for services that accept access tokens from this server. It uses only `node:crypto` and the global `fetch`.

```js
import { createServer } from "node:http";
import { protectedResourceHandler, requireBearer, userCheckHandler } from "simple-oauth/kit";

const resource = "https://code.rkroll.com/mcp";
const issuer = "https://auth.rkroll.com";
const users = new Set(["you@example.com"]);
const metadata = protectedResourceHandler({ resource, issuer, scopes: ["mcp"] });
const userCheck = userCheckHandler({ resource, issuer, isAllowed: (email) => users.has(email) });

createServer(async (req, res) => {
  if (metadata(req, res) || userCheck(req, res)) return;
  const claims = await requireBearer(req, res, { resource, issuer });
  if (!claims) return;
  res.end(`hello ${claims.sub}`);
}).listen(8080);
```

- `verifyAccessToken(token, resource, issuer)` resolves to the token's claims (`iss`, `sub`, `aud`, `client_id`, `scope`, `iat`, `exp`, and `rk` when the resource has an entry in `resourceKeys`) or throws. It requires header `alg` `EdDSA` and `typ` `at+jwt`, a valid signature, `iss` equal to `issuer`, `aud` equal to `resource`, and `exp` no more than 30 seconds in the past. Keys come from `${issuer}/jwks.json`, cached for 10 minutes. A token with an unknown `kid` triggers a refetch, at most once every 30 seconds per issuer.
- `protectedResourceMetadataUrl(resource)` returns the RFC 9728 metadata URL: `https://code.rkroll.com/mcp` gives `https://code.rkroll.com/.well-known/oauth-protected-resource/mcp`.
- `protectedResourceHandler({ resource, issuer, scopes })` returns `(req, res) => boolean`. It answers requests for that metadata path and for `/.well-known/oauth-protected-resource` with `{ resource, authorization_servers: [issuer], scopes_supported, bearer_methods_supported: ["header"] }`, and returns `false` for any other path.
- `userCheckUrl(resource)` returns the [user check](#user-check) URL: `https://code.rkroll.com/mcp` gives `https://code.rkroll.com/.well-known/oauth-user-check/mcp`.
- `userCheckHandler({ resource, issuer, isAllowed })` returns `(req, res) => boolean`. It returns `false` for any path but the check URL's. For that path it returns `true`. A method other than `GET` gets `405` with `Allow: GET`. A `GET` is answered asynchronously, with `Cache-Control: no-store`: it verifies the bearer check JWT (`alg` `EdDSA`, `typ` `user-check+jwt`, signature against the cached JWKS, `iss`, `aud` equal to `resource`, `exp` with the same 30-second skew), sends `401` if that fails, and otherwise calls `isAllowed(email)` (which may return a boolean or a promise of one) and sends `200` `{"allowed": <boolean>}`. If `isAllowed` throws, it sends `500`. Emails arrive lowercased.
- `requireBearer(req, res, { resource, issuer })` resolves to the claims of a valid `Authorization: Bearer` token. Otherwise it sends `401` with `WWW-Authenticate: Bearer resource_metadata="<metadata URL>"` and resolves to `null`. Tokens in the query string are ignored.

Access tokens are EdDSA (Ed25519) JWTs valid for 900 seconds. A rotated signing key stays in the JWKS for 900 seconds so tokens it signed still verify.

### Resource key

`unwrapResourceKey(rk, privateJwk)` returns the 32-byte key from an access token's `rk` claim. `privateJwk` is the X25519 private JWK matching the public one in `resourceKeys`. It throws if the header's `alg` or `enc` is wrong, if the header `kid` and the JWK's `kid` are not equal non-empty strings, if the authentication tag fails, or if the plaintext is not 32 bytes. Call it on claims returned by `requireBearer`.

### Email sign-in export

`simple-oauth/kit/email-sign-in` lets an app offer "Sign in with email" through this server. It imports only `simple-oauth/kit` code and Node built-ins. The app is a public client identified by a metadata document at `<origin>/.well-known/oauth-client.json`, so it needs no registration. The server must list the app's origin in `origins`. For such a client the server skips the consent page.

```js
import { emailSignIn } from "simple-oauth/kit/email-sign-in";

const email = emailSignIn({
  issuer: "https://auth.rkroll.com",
  origin: "https://app.rkroll.com",
  clientName: "My app",
  redirectUri: "https://app.rkroll.com/api/auth/callback/auth-rkroll",
  isAllowed: (address) => users.has(address),
});
// In the request handler: if (email.handle(req, res)) return;
// Pass email.provider to better-auth's genericOAuth plugin.
```

`issuer` and `origin` have any trailing `/` removed. The client ID is `origin + "/.well-known/oauth-client.json"` and the resource is `origin + "/"`.

- `emailSignInProvider({ issuer, origin, redirectUri })` returns a plain config object for better-auth's `genericOAuth`: `providerId` `auth-rkroll`, `clientId`, `authorizationUrl` (`issuer/authorize`), `tokenUrl` (`issuer/token`), `redirectURI`, `pkce: true`, `issuer`, `requireIssuerValidation: true`, `discoveryUrl`, `requireIdTokenVerification: true`, `scopes: []`, and `authorizationUrlParams` `{ resource, prompt: "login" }`. `prompt=login` makes the server ask for the email again even when a session exists. Its `getUserInfo({ accessToken })` verifies the token with `verifyAccessToken(accessToken, resource, issuer)` and returns `{ id, email, name, emailVerified: true }`, all three of the first set to the token's `sub`. It returns `null` if the token is missing or fails verification, or the JWKS cannot be fetched.
- `clientMetadataHandler({ origin, clientName, redirectUri })` returns `(req, res) => boolean`. It serves the metadata document (`client_id`, `client_name`, `redirect_uris: [redirectUri]`, `token_endpoint_auth_method: "none"`, `grant_types: ["authorization_code"]`, `response_types: ["code"]`) as `application/json` on `GET`, answers other methods with `405` and `Allow: GET`, and returns `false` for any other path.
- `emailSignIn({ issuer, origin, clientName, redirectUri, isAllowed })` returns `{ provider, handle, resource, clientId }`. `handle` serves the metadata document and the [user check](#user-check) for `resource`, and returns `false` for other paths.

### better-auth export

`simple-oauth/kit/better-auth` wires email sign-in into a better-auth app. It does not import better-auth; the app passes in its `genericOAuth` plugin function. It is tested against better-auth 1.7.29. From 1.7 a generic provider signs in through `POST /sign-in/social` with `{ provider: "auth-rkroll" }` (not `/sign-in/oauth2`) and returns to `/callback/auth-rkroll`. better-auth 1.7 learns the issuer only from discovery, so the provider sets `discoveryUrl` to `<issuer>/.well-known/oauth-authorization-server` and `requireIdTokenVerification: true`. The document is fetched once when the auth instance starts; the explicit `authorizationUrl` and `tokenUrl` win over its endpoints, and its `issuer` is what the callback's `iss` is checked against. If the fetch fails or the document has no `issuer` and `jwks_uri`, better-auth skips the provider and retries on each request for it (10 s limit), so sign-in fails instead of running without the `iss` check.

```js
import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { emailSignInAuthOptions } from "simple-oauth/kit/better-auth";

const email = emailSignInAuthOptions({
  genericOAuth,
  issuer: "https://auth.rkroll.com",
  clientName: "My app",
  isAllowed: (address) => users.has(address),
  baseURL: "https://app.rkroll.com/api/auth",
});
const auth = betterAuth({
  baseURL: "https://app.rkroll.com/api/auth",
  plugins: [email.plugin],
  account: email.account,
  databaseHooks: { account: { create: { before: email.onAccountCreating, after: email.onAccountCreated } } },
  // database, secret, other providers...
});
// In the request handler, ahead of better-auth's routes: if (email.handle(req, res)) return;
```

`emailSignInAuthOptions({ genericOAuth, issuer, clientName, isAllowed, baseURL })` calls `emailSignIn` with the origin of `baseURL` and the redirect URI `<origin>/api/auth/callback/auth-rkroll`, so better-auth must be mounted at `/api/auth`. It returns:

- `plugin`: `genericOAuth({ config: [provider] })`.
- `account`: `accountLinking` with `enabled: true`, `trustedProviders: ["auth-rkroll"]` and `requireLocalEmailVerified: false`, so an email sign-in lands in the existing user with that email (matched case-insensitively by better-auth), verified or not.
- `onAccountCreating` and `onAccountCreated`, the `databaseHooks.account.create` `before` and `after` hooks. When an `auth-rkroll` account is linked to a user whose email was not verified, they mark the email verified, delete the user's password (`credential` account) and delete every session of that user except the one the sign-in creates. Whoever registered the address with a password loses it; the owner can set a new one by reset. A user whose email was already verified keeps the password. Because `requireLocalEmailVerified: false` applies to every provider, the before hook refuses a link from any other provider (Google, Apple and so on) to an unverified user who already has an account, as better-auth would by default.
- `handle`: the `emailSignIn` handler for the metadata document and the user check.

The hooks pass state from before to after through a `WeakMap` keyed on better-auth's hook context, which is one object per request. A link whose insert fails leaves nothing behind, so a later link to the same user, once verified, does not remove its password.

If the issuer's keys cannot be fetched or the token fails verification, better-auth redirects to the sign-in's `errorCallbackURL` with an `error` parameter, and no user is created.

### Enabling email sign-in in an app

1. Add the app's public origin to `origins` in the server config and restart it. Without it the server refuses the app's `resource` and redirect URI.
2. Serve `/.well-known/oauth-client.json` and `/.well-known/oauth-user-check` from the app's backend, which `email.handle` does. When the backend sits behind a single-page-app vhost, proxy the prefix `/.well-known/oauth-` to the backend ahead of the page fallback. Leave `/.well-known/acme-challenge` alone.
3. Give `isAllowed` the app's own rule: `true` for an open-signup app, or a check against its users and pending invites. The server lowercases the address before asking.
4. Pass the issuer in an environment variable (`EMAIL_SIGNIN_ISSUER` in our apps). When it is unset the app builds no provider, serves neither `.well-known` path and shows no button, so the app behaves as it did before.
5. Show a "Sign in with email" button only when that variable is set, and not inside a native shell (Capacitor), where the browser redirect cannot return into the app. Label the existing email-and-password entry "Sign in with password".

The redirect URI is `<origin>/api/auth/callback/auth-rkroll` with the better-auth export, or whatever route the app mounts for the callback otherwise. An app that does not use better-auth calls `/authorize` itself with `response_type=code`, its `client_id`, `redirect_uri`, an S256 `code_challenge`, `resource` and `state`, checks `state` and `iss` on return, posts the code to `/token`, and verifies the access token with `verifyAccessToken`. Apps read the email from that token's `sub` and then discard the access and refresh tokens, because they run their own sessions. The server issues no `id_token` and has no userinfo endpoint.

An app that offers password sign-in should require a verified email, so an address nobody has proved they own cannot hold an account that email sign-in later lands in.

## Admin CLI

`npm run admin -- <command>` (or `simple-oauth-admin <command>` when installed) reads the same config file and `STORE_SECRET` as the server and works on its database. Output is tab-separated lines. Exit code 0 on success, 1 when a grant ID does not exist or `grants revoke-user` matches nothing, 2 for an unknown command or missing argument (usage is printed).

There are no user commands: each app keeps its own user list (see [User check](#user-check)). Removing someone from an app's list stops their next sign-in, authorize and refresh for that app.

- `clients list`: registered clients (`client_id`, `registered`, name), then client IDs that appear in grants or consents but are not registered, such as CIMD URLs (`client_id`, `cimd`).
- `clients revoke CLIENT_ID`: delete the registration, delete its consents and revoke its grants. Prints the number of grants revoked.
- `grants list`: `id`, `user_hash` (first 12 hex digits), `client_id`, `resource`, `scope`, `created_at`, `revoked_at`. The database holds no address for a grant, only a keyed hash of it.
- `grants revoke GRANT_ID`: revoke one grant. Its refresh tokens stop working. Access tokens already issued last until they expire.

Cleanup deletes a grant, revoked or not, once its last refresh token expires. After that the grant no longer appears in `grants list`, and `grants revoke` with its ID exits 1.
- `grants revoke-user EMAIL`: revoke every grant for that address, trimmed and lowercased as at sign-in. Prints the number revoked. It finds grants by the address's keyed hash under `STORE_SECRET`, so after `STORE_SECRET` changes it matches nothing older.
- `keys rotate`: retire the active signing key and create a new one. Prints the new `kid`.
