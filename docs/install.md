# Install

## Requirements

- Node 24 or later. The server runs TypeScript directly and uses `node:sqlite`.
- A reverse proxy that terminates TLS in front of it. The server listens on plain HTTP.
- An SMTP account to send sign-in codes in production (Purelymail). For local use the file mailer is enough.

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
| `resources` | Resource URLs tokens may be issued for, for example `https://code.rkroll.com/mcp`. A token's `aud` is one of these. Entries are compared as exact strings with the `resource` parameter clients send, so configure the exact MCP URL, with no trailing slash. |
| `scopes` | Scopes the server grants. |
| `trustProxy` | `true` behind a reverse proxy, so rate limits use the last `X-Forwarded-For` entry. `false` otherwise. |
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

`from` must be an address the Purelymail account may send as. Keep `secrets.env` and `config.json` out of version control and readable only by the service user.

## Reverse proxy

- Proxy `issuer`'s host to `host:port`, for example `https://auth.rkroll.com` to `127.0.0.1:8080`.
- Terminate TLS at the proxy. The session cookie is `Secure`, so sign-in does not work over plain HTTP except on localhost browsers that treat it as secure.
- Set `trustProxy` to `true` and make the proxy set `X-Forwarded-For`. The server uses the last entry. With `trustProxy` on and no proxy in front, clients can fake their address and dodge rate limits.
- Pass the `Host`, path and body through unchanged.

## Data

All state is the SQLite file at `dbPath`, which runs in WAL mode: copy the `-wal` and `-shm` files with it, or take a consistent copy with `sqlite3 oauth.db ".backup copy.db"`. It holds the allowlist, clients, grants, hashed refresh tokens and the signing keys. Losing it signs everyone out and invalidates issued tokens. Protect backups like the config.

## Upgrade

Pull the new code, run `npm install`, restart. The schema is created on start if it is missing.
