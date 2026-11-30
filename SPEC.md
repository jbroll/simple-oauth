# simple-oauth spec

One OAuth 2.1 authorization server for RKRoll services. Sign-in is a 6-digit code emailed to an address the app being signed in to allows. The first client is a Claude custom connector for the code.rkroll.com draft tools.

## Scope
- Single operator. Each app keeps its own list of allowed email addresses; the authorization server keeps none.
- Authorization server only. Each service validates tokens itself.
- Out of scope: passwords, social login, SCIM, LDAP, multiple nodes.

## Stack
- TypeScript on Node, plain ESM, minimal dependencies.
- One SQLite file for clients, codes, grants and keys.
- Mail through an existing SMTP relay.
- Runs behind the existing reverse proxy, which terminates TLS.
- Assumed host: auth.rkroll.com. Confirm before deploying.

## Endpoints
Discovery. GET /.well-known/oauth-authorization-server and /.well-known/openid-configuration return the same metadata: issuer, authorization, token, registration and JWKS endpoints; response_types_supported ["code"]; grant_types_supported ["authorization_code","refresh_token"]; code_challenge_methods_supported ["S256"]; token_endpoint_auth_methods_supported ["none"]; client_id_metadata_document_supported true; scopes_supported.

Authorize. GET /authorize:
1. Resolve the client. An https client_id is a client ID metadata document: fetch it, with a size limit and a short timeout. Any other client_id must be registered.
2. Match redirect_uri exactly against the client's list.
3. Require PKCE with S256.
4. Require a resource parameter (RFC 8707) that is an https URL on rkroll.com or a subdomain, so new services need no change here.
5. Without a browser session, show the email form. Send the code if the app allows the address (see User check), then show the code form.
6. With a session, ask the app whether the signed-in email may use it. If not, or if the app does not answer, redirect back with error=access_denied and state.
7. The first time a client asks for a resource, show a consent page that names both.
8. Redirect back with code and state.

Token. POST /token, form-encoded only:
- authorization_code with code_verifier. Codes are single use and expire after 60 seconds.
- refresh_token with rotation. Reusing a rotated refresh token revokes the whole grant. After the token checks pass, ask the app about the grant's email: denied revokes the grant, no answer fails the refresh and leaves the grant.
- Return invalid_grant for any bad, expired or reused code or token.

Register. POST /register (RFC 7591), open, public clients only (auth method none). Allowed redirect URIs:
- https://claude.ai/api/mcp/auth_callback
- http://localhost and http://127.0.0.1, any port
- https on rkroll.com hosts
Rate limited per IP.

Keys. GET /jwks.json.

Admin. A CLI only, no web admin. It lists and revokes clients and grants, and rotates the signing key.

## User check
Each app (resource) decides who may use it. The check URL inserts /.well-known/oauth-user-check between the resource's origin and path, as RFC 9728 does: https://code.rkroll.com/mcp checks at https://code.rkroll.com/.well-known/oauth-user-check/mcp.
- The authorization server sends GET with Authorization: Bearer <check JWT>. The JWT has header typ user-check+jwt, claims iss, aud (the resource), sub (the email), iat and exp (iat + 60), and is signed with the current signing key.
- The app answers 200 {"allowed": true|false}, or 401 for a bad check JWT.
- No redirects, 5-second timeout, 1 KB body cap. Anything other than a 200 with a boolean allowed counts as no answer, which never grants access.

## Tokens
- Access tokens: JWTs signed with EdDSA or ES256, valid for 15 minutes. Claims: iss, sub, aud set to the resource URL, client_id, scope, exp.
- Refresh tokens: opaque, valid for 30 days, stored hashed, rotated on every use.

## Email codes
- Six digits, valid for 10 minutes, single use, at most 5 attempts, stored hashed.
- Rate limited per address and per IP.
- The response, and its timing, is the same whether or not the app allows an address. Codes go only to allowed addresses.

## Browser session
The session cookie is HttpOnly, Secure and SameSite=Lax, and lasts 24 hours. Forms carry CSRF tokens.

## Resource-server kit
A small module that each service imports:
- verifyAccessToken(token, resource) checks the signature against the JWKS, iss, aud and exp.
- A handler serves /.well-known/oauth-protected-resource (RFC 9728), with resource equal to the exact MCP URL and authorization_servers set to the issuer.
- Unauthenticated requests get a 401 with WWW-Authenticate: Bearer resource_metadata="<url>".
- A handler answers the user check from the app's own list.

## Security
- No open redirects.
- Secrets are compared in constant time.
- Codes and tokens never appear in logs.
- Signing keys are generated on first run and stored in SQLite.

## Testing
1. Unit tests for PKCE, code expiry and refresh rotation.
2. An end-to-end run against a stub MCP endpoint with Claude Code, via claude mcp add --transport http.
3. Then add it as a custom connector in claude.ai.

## Open questions
- The hostname.
- Which SMTP relay to use.
- Where it is hosted.
- Which services move to it after code.rkroll.com.

Reference for Claude connector auth requirements: https://claude.com/docs/connectors/building/authentication
