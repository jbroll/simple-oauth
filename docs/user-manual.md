# User manual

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
