# Backlog

## Deployment

- Wire the real `https://code.rkroll.com/mcp` server to the kit (`simple-oauth/kit`), including `userCheckHandler`. Until code.rkroll.com serves `/.well-known/oauth-user-check/mcp`, nobody can sign in to it.
- Test the claude.ai custom connector against the deployment.
- Find out whether claude.ai sends the `resource` parameter in the interactive flow. The spec requires it, and `/authorize` rejects requests without it.

## Hardening

- DNS-rebinding hardening for the client ID metadata document fetch: pin the address that passed the check and connect to it.
- Delete expired and used rows from `auth_codes`, `refresh_tokens`, `sessions` and `email_logins`. A cookieless `GET /authorize` creates a session row, so include sessions.
- Cache client ID metadata documents.
- Kit: JWKS fetch has no timeout, so an issuer outage surfaces as 401. The in-flight refetch promise is not shared. A trailing-slash issuer yields `//jwks.json`. Refetch throttle and TTL are untested.
- The client ID metadata address blocklist misses NAT64 (`64:ff9b::/96`), 6to4, multicast, reserved (`240.0.0.0/4`) and `198.18.0.0/15`.
- Registration accepts `grant_types: []` and does not cap the `redirect_uris` count or `client_name` length.
- `[::1]` is honored by `redirectMatches` but refused by `redirectAllowed`. Make them agree.
- Oversized request bodies are drained, not destroyed.
- emaillogin logs through `console.error`, not the server's injected log.
- Revoking an unknown client exits 0 silently.
- Resources on rkroll.com may name any port, so a signed-in user can make the auth server send a user-check GET to any port and path on an rkroll.com host and time the response. symon.rkroll.com:3344 is a real app on a non-default port, so a port rule needs an explicit allowlist.
- The stub MCP server answers unknown notifications with 200 and an error instead of 202.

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
