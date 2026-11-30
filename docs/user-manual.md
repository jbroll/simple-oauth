# User manual

## Clients

All clients are public: no client secret, `token_endpoint_auth_method` `none`.

Redirect URIs must be one of:

- exactly `https://claude.ai/api/mcp/auth_callback`
- any `http://localhost` or `http://127.0.0.1` URI, on any port
- any `https` URI whose host is `rkroll.com` or ends in `.rkroll.com`

URIs with a fragment or userinfo are refused. A requested redirect URI must equal a registered one exactly, except that for `http` on `localhost`, `127.0.0.1` or `[::1]` the port is ignored (RFC 8252).

A client gets an ID in one of two ways:

- Dynamic registration (RFC 7591). `redirect_uris` is required. `token_endpoint_auth_method`, if sent, must be `none`, and `grant_types` may contain only `authorization_code` and `refresh_token`. Errors are `400` `invalid_redirect_uri` or `invalid_client_metadata`; success is `201` with the new `client_id`.
- Client ID metadata document. A `client_id` that is an `https` URL is fetched as the client's metadata. The URL must use port 443, have a path, and have no fragment; its host must not be an IP address or `localhost` and must not resolve to a loopback, private, link-local, CGNAT or unspecified address. The fetch does not follow redirects, times out after 5 seconds, and reads at most 10 240 bytes. The document must be JSON with `client_id` equal to the URL and allowed `redirect_uris`. The consent screen shows the URL's host, since `client_name` is self-asserted.

## Tokens

An authorization code is single use and expires after 60 seconds. Exchanging it requires the same `client_id` and `redirect_uri` it was issued for and a PKCE (S256) `code_verifier`. Exchanging a code a second time fails and revokes the grant the first exchange created, along with every token from it.

A successful exchange or refresh returns `access_token`, `token_type` `Bearer`, `expires_in` `900`, `refresh_token` and `scope`. Access token claims are `iss`, `sub` (the email), `aud` (the resource URL), `client_id`, `scope`, `iat` and `exp`.

Refresh tokens are opaque, valid for 30 days, and rotated on every use: each refresh returns a new one and spends the old one. Presenting a spent refresh token revokes the whole grant. A refresh token works only for the client it was issued to.

A bad, unknown, expired, reused or revoked code or refresh token is `invalid_grant`. A missing parameter is `invalid_request`. Codes and refresh tokens are stored only as SHA-256 hashes.

Consent is remembered per email, client and resource. Revoking a client's grants also forgets its consents.

## Resource-server kit

`simple-oauth/kit` is a dependency-free module for services that accept access tokens from this server. It uses only `node:crypto` and the global `fetch`.

```js
import { createServer } from "node:http";
import { protectedResourceHandler, requireBearer } from "simple-oauth/kit";

const resource = "https://code.rkroll.com/mcp";
const issuer = "https://auth.rkroll.com";
const metadata = protectedResourceHandler({ resource, issuer, scopes: ["mcp"] });

createServer(async (req, res) => {
  if (metadata(req, res)) return;
  const claims = await requireBearer(req, res, { resource, issuer });
  if (!claims) return;
  res.end(`hello ${claims.sub}`);
}).listen(8080);
```

- `verifyAccessToken(token, resource, issuer)` resolves to the token's claims (`iss`, `sub`, `aud`, `client_id`, `scope`, `iat`, `exp`) or throws. It requires header `alg` `EdDSA` and `typ` `at+jwt`, a valid signature, `iss` equal to `issuer`, `aud` equal to `resource`, and `exp` no more than 30 seconds in the past. Keys come from `${issuer}/jwks.json`, cached for 10 minutes. A token with an unknown `kid` triggers a refetch, at most once every 30 seconds per issuer.
- `protectedResourceMetadataUrl(resource)` returns the RFC 9728 metadata URL: `https://code.rkroll.com/mcp` gives `https://code.rkroll.com/.well-known/oauth-protected-resource/mcp`.
- `protectedResourceHandler({ resource, issuer, scopes })` returns `(req, res) => boolean`. It answers requests for that metadata path and for `/.well-known/oauth-protected-resource` with `{ resource, authorization_servers: [issuer], scopes_supported, bearer_methods_supported: ["header"] }`, and returns `false` for any other path.
- `requireBearer(req, res, { resource, issuer })` resolves to the claims of a valid `Authorization: Bearer` token. Otherwise it sends `401` with `WWW-Authenticate: Bearer resource_metadata="<metadata URL>"` and resolves to `null`. Tokens in the query string are ignored.

Access tokens are EdDSA (Ed25519) JWTs valid for 900 seconds. A rotated signing key stays in the JWKS for 900 seconds so tokens it signed still verify.
