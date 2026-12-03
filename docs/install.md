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

Admin on the server:

```
ssh john@rkr-blog.rkroll.com
cd /opt/simple-auth
sudo -u simple-auth env SIMPLE_OAUTH_CONFIG=deploy/config.json node src/admin.ts grants list
```

Who may sign in is up to each app, through its [user check](user-manual.md#user-check) endpoint, not the admin CLI.

Logs: `sudo journalctl -u simple-auth`.

## Data

All state is the SQLite file at `dbPath`, which runs in WAL mode: copy the `-wal` and `-shm` files with it, or take a consistent copy with `sqlite3 oauth.db ".backup copy.db"`. It holds clients, consents, grants, hashed refresh tokens and the signing keys. Losing it signs everyone out and invalidates issued tokens. Protect backups like the config.

## Upgrade

Pull the new code, run `npm install`, restart. The schema is created on start if it is missing. Databases from before per-app user lists keep an unused `users` table. The sign-in link release drops the `email_codes` table and creates `email_logins`, so sign-ins in progress during the upgrade must start again.
