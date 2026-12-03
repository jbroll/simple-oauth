# Install

## Requirements

- Node 24 or later. The server runs TypeScript directly and uses `node:sqlite`.
- A reverse proxy that terminates TLS in front of it. The server listens on plain HTTP.
- An SMTP account to send sign-in emails in production (Purelymail). For local use the file mailer is enough.

```
npm install
```

## Configuration

JSON file at `$SIMPLE_OAUTH_CONFIG`, default `./config.json`. [config.example.json](../config.example.json) is a starting point.

| Field | Meaning |
| --- | --- |
| `issuer` | Public base URL, for example `https://auth.rkroll.com`. A trailing slash is removed. |
| `host`, `port` | Address to listen on. Use `127.0.0.1` behind a proxy. |
| `dbPath` | SQLite file. The directory is created if missing. |
| `origins` | Our app origins, for example `["https://code.rkroll.com", "https://app.wicketmap.com"]`. Each entry is a bare origin (scheme, host and port only, as `new URL(entry).origin` spells it) using `https`, or `http` on `localhost`, `127.0.0.1` or `[::1]` for local development. Tokens are issued only for resource URLs on a listed origin, `https` redirect URIs must be on a listed origin (besides the claude.ai callback), and metadata-document clients on a listed origin skip the consent page. A new app needs its origin added here. |
| `scopes` | Scopes the server grants. |
| `trustProxy` | `true` behind a reverse proxy, so rate limits use the last `X-Forwarded-For` entry. `false` otherwise. |
| `resourceKeys` | Optional. Maps a resource URL to the X25519 public JWK (`kty`, `crv`, an `x` that parses as a key, non-empty `kid`) its server uses to receive the `rk` claim. Each URL must be on an origin in `origins`. When non-empty, `RESOURCE_KEY_SECRET` must be set. |
| `mail` | `{"transport":"file","from","path"}` or `{"transport":"smtp","from","host","port","secure","user"?,"pass"?}`. For SMTP, `user` and `pass` default to the `AUTH_EMAIL` and `AUTH_PASS` environment variables. |

Production uses Purelymail:

```json
"mail": {
  "transport": "smtp",
  "from": "auth@rkroll.com",
  "host": "smtp.purelymail.com",
  "port": 465,
  "secure": true
}
```

Put the credentials in `secrets.env` next to `config.json`. `npm start` loads it with `--env-file-if-exists`.

```
AUTH_EMAIL=auth@rkroll.com
AUTH_PASS=...
```

`STORE_SECRET` is required. It keys the hashes that let the server find a person's grants and consents without storing the address. Generate it with `openssl rand -base64 32 | tr '+/' '-_' | tr -d =` and add it to `secrets.env`:

```
STORE_SECRET=...
```

The server and the admin CLI exit at startup if it is missing or is not 32 bytes. Changing it signs no one out and breaks no token, but every consent is forgotten, so each client asks for consent once more, and `grants revoke-user` no longer finds grants made before the change. Revoke those by client or grant ID.

Generate `RESOURCE_KEY_SECRET` with `openssl rand -base64 32 | tr '+/' '-_' | tr -d =` and add it to `secrets.env` when `resourceKeys` is set:

```
RESOURCE_KEY_SECRET=...
```

Changing the secret changes every user's resource key, so credentials a resource server stored under the old keys can no longer be opened and users must enter them again.

`from` must be an address the Purelymail account may send as. Keep `secrets.env` and `config.json` out of version control and readable only by the service user.

## Reverse proxy

- Proxy `issuer`'s host to `host:port`, for example `https://auth.rkroll.com` to `127.0.0.1:8080`.
- Terminate TLS at the proxy. The session cookie is `Secure`, so sign-in does not work over plain HTTP except on localhost browsers that treat it as secure.
- Keep the proxy's response timeout above 25 seconds, the longest `/login/wait` holds a request. Apache's default of 60 is fine.
- Set `trustProxy` to `true` and make the proxy set `X-Forwarded-For`. The server uses the last entry. With `trustProxy` on and no proxy in front, clients can fake their address and dodge rate limits.
- Pass the `Host`, path and body through unchanged.

## Deploy

Production is `https://auth.rkroll.com` on the code.rkroll.com VPS (`rkr-blog.rkroll.com`, 72.62.80.9), deployed with [deploy.sh](https://github.com/jbroll/deploy.sh) from `deploy.conf`:

```
~/src/deploy.sh/deploy.sh init .     # first time: certificate, Apache vhost, systemd unit
~/src/deploy.sh/deploy.sh update .   # code changes
```

- The app is in `/opt/simple-auth`, owned by root, and runs as the `simple-auth` system user under the `simple-auth` systemd unit on `127.0.0.1:3020`. Apache proxies `auth.rkroll.com` to it. The user is not `www-data`, so code execution in the app cannot reach Apache's token store. Create it once with `sudo useradd --system --no-create-home --shell /usr/sbin/nologin simple-auth`.
- `/var/lib/simple-auth` and `/etc/simple-auth.env` belong to `simple-auth`.
- Config is `deploy/config.json`, passed to `src/main.ts` as its argument. The database is `/var/lib/simple-auth/data/oauth.db`.
- The local `secrets.env` is copied to `/etc/simple-auth.env` and loaded by the unit.
- `APACHE_SECURITY_HEADERS` is off because Apache's headers would replace the server's stricter `X-Frame-Options` and `Referrer-Policy`. The server sends HSTS itself.

Admin on the server reads `STORE_SECRET` from the same env file as the unit:

```
ssh john@rkr-blog.rkroll.com
cd /opt/simple-auth
sudo -u simple-auth env SIMPLE_OAUTH_CONFIG=deploy/config.json node --env-file=/etc/simple-auth.env src/admin.ts grants list
```

Locally, `npm run admin -- grants list` loads `secrets.env` the way `npm start` does.

Who may sign in is up to each app, through its [user check](user-manual.md#user-check) endpoint, not the admin CLI.

Logs: `sudo journalctl -u simple-auth`.

## Data

All state is the SQLite file at `dbPath`, which runs in WAL mode: copy the `-wal` and `-shm` files with it, or take a consistent copy with `sqlite3 oauth.db ".backup copy.db"`. It holds clients, consents, grants, hashed refresh tokens and the signing keys. Email addresses are stored only encrypted or as keyed hashes. See [Why addresses are sealed](architecture.md#why-addresses-are-sealed). Expired sessions, sign-in requests, codes and refresh tokens, and grants left with no refresh token, are deleted at startup and every hour. Losing the file signs everyone out and invalidates issued tokens. Protect backups like the config.

## Upgrade

Pull the new code, run `npm install`, restart. The schema is created on start if it is missing. Databases from before per-app user lists keep an unused `users` table until the sealed-addresses release drops it. The sign-in link release drops the `email_codes` table and creates `email_logins`, so sign-ins in progress during the upgrade must start again.

### Upgrading to sealed addresses

The release that seals addresses migrates the database the first time it opens it. Before deploying it:

1. Add `STORE_SECRET` to `secrets.env`. The new code does not start without it.
2. Take a backup of the database into root's home directory, which only root can read, because it holds plaintext addresses. The server makes no copy of its own, and restoring this backup together with the old code is the only rollback.

```
sudo sqlite3 /var/lib/simple-auth/data/oauth.db ".backup /root/oauth-before-sealing.db"
```

To roll back, deploy the old code, which restarts `simple-auth`. Then stop the unit, copy the backup over `/var/lib/simple-auth/data/oauth.db`, delete the `-wal` and `-shm` files beside it, `chown simple-auth:` the copy, and start the unit.

The migration keeps clients, signing keys and consents, rewriting each consent as a keyed hash. It deletes every session, sign-in request, auth code, grant and refresh token, because the server holds only hashes of their secrets and so cannot encrypt their addresses. Everyone signed in through a browser signs in again, and each MCP client re-authorizes once. It also drops the unused `users` table. It runs in one transaction: if it fails, startup fails and the database is unchanged. Afterwards it runs `VACUUM` and a WAL checkpoint to clear the old addresses from free pages and the `-wal` file. If those fail, the log shows `migration scrub failed: <error>`, the server keeps running, and the next start tries the scrub again. `PRAGMA user_version` records the state: 1 while the scrub is pending, 2 once it has succeeded. A database created fresh stays at 0 and is never scrubbed. To run the scrub by hand:

```
sudo systemctl stop simple-auth
sudo -u simple-auth sqlite3 /var/lib/simple-auth/data/oauth.db VACUUM
sudo systemctl start simple-auth
```

Once the new version runs, delete `/root/oauth-before-sealing.db` and every older backup and copy of the database. They hold plaintext addresses.
