# Backlog

## Deployment

- Wire the real `https://code.rkroll.com/mcp` server to the kit (`simple-oauth/kit`), including `userCheckHandler`. Until code.rkroll.com serves `/.well-known/oauth-user-check/mcp`, nobody can sign in to it.
- Test the claude.ai custom connector against the deployment.
- Find out whether claude.ai sends the `resource` parameter in the interactive flow. The spec requires it, and `/authorize` rejects requests without it.

## Hardening

- DNS-rebinding hardening for the client ID metadata document fetch: pin the address that passed the check and connect to it.
- Cache client ID metadata documents.
- Kit: JWKS fetch has no timeout, so an issuer outage surfaces as 401. The in-flight refetch promise is not shared. A trailing-slash issuer yields `//jwks.json`. Refetch throttle and TTL are untested.
- The client ID metadata address blocklist misses NAT64 (`64:ff9b::/96`), 6to4, multicast, reserved (`240.0.0.0/4`) and `198.18.0.0/15`.
- Registration accepts `grant_types: []` and does not cap the `redirect_uris` count.
- `[::1]` is honored by `redirectMatches` but refused by `redirectAllowed`. Make them agree.
- Oversized request bodies are drained, not destroyed.
- emaillogin logs through `console.error`, not the server's injected log.
- Revoking an unknown client exits 0 silently.
- The stub MCP server answers unknown notifications with 200 and an error instead of 202.
- `STORE_SECRET` and `RESOURCE_KEY_SECRET` decode with Node's lenient base64url, which skips invalid characters. A malformed value that still decodes to 32 bytes is accepted.
- Each imap-tool `/setup` sign-in leaves a grant whose refresh token was thrown away. Cleanup deletes it after 30 days. Revoking it at once, or skipping refresh tokens for that client, would be tidier.
- A manual `VACUUM` doesn't set `user_version` 2, so the next start runs the scrub once more.
- `grants revoke` exits 1 on a grant that is already revoked. The user manual doesn't say so.

## Tests

- Redirect allowlist edge cases: trailing dot, uppercase, backslash.
- Client ID metadata fetch: non-2xx and non-JSON responses.
- 5 wrong code attempts through the server (the unit test covers `verifyEmailCode`).
- `/login.js` runs only in a browser; nothing tests the script itself.
- The +60 s auth code boundary.
- 413 on form POST.
- `trustProxy` client IP.
- 429 on verify and register.
- Admin extra arguments.
