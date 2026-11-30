# Backlog

## Deployment

- Choose the SMTP relay and fill in `mail` in the production config.
- Deploy to the code.rkroll.com VPS: the server at `https://auth.rkroll.com` behind the existing reverse proxy, with `trustProxy` on.
- Wire the real `https://code.rkroll.com/mcp` server to the kit (`simple-oauth/kit`) and add it to `resources`.
- Test the claude.ai custom connector against the deployment.
- Find out whether claude.ai sends the `resource` parameter in the interactive flow. The spec requires it, and `/authorize` rejects requests without it.

## Hardening

- DNS-rebinding hardening for the client ID metadata document fetch: pin the address that passed the check and connect to it.
- Delete expired and used rows from `auth_codes`, `refresh_tokens`, `sessions` and `email_codes`.
- Cache client ID metadata documents.
