# Quickstart

Run the server and the stub MCP server locally and connect Claude Code to it. Needs Node 24.

## 1. Install and configure

```
npm install
cp config.example.json config.json
```

Edit `config.json` for local use:

```json
{
  "issuer": "http://127.0.0.1:9000",
  "host": "127.0.0.1",
  "port": 9000,
  "dbPath": "./data/oauth.db",
  "origins": ["http://127.0.0.1:9100"],
  "scopes": ["mcp"],
  "trustProxy": false,
  "mail": { "transport": "file", "from": "auth@example.com", "path": "./data/outbox.txt" }
}
```

The file mailer appends each sign-in email, with its link and code, to `data/outbox.txt` instead of sending mail.

Create `secrets.env` with the key that encrypts stored addresses. `npm start` loads it.

```
echo "STORE_SECRET=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d =)" > secrets.env
```

## 2. Start the server

```
npm start
```

## 3. Start the stub MCP server

In another terminal:

```
ALLOWED_USERS=you@example.com ISSUER=http://127.0.0.1:9000 RESOURCE=http://127.0.0.1:9100/mcp PORT=9100 node examples/stub-mcp.ts
```

Each app keeps its own user list. `ALLOWED_USERS` (comma separated) is the stub's: the auth server asks the stub at `http://127.0.0.1:9100/.well-known/oauth-user-check/mcp` before it sends a sign-in email.

Without a token it answers `401` with a `WWW-Authenticate: Bearer resource_metadata="..."` header pointing at its metadata:

```
curl -si -X POST http://127.0.0.1:9100/mcp
curl -s http://127.0.0.1:9100/.well-known/oauth-protected-resource/mcp
```

## 4. Connect Claude Code

```
claude mcp add --transport http stub http://127.0.0.1:9100/mcp
```

In Claude Code, run `/mcp` and authenticate `stub`. The browser opens the sign-in page. Enter `you@example.com`, open the sign-in link from `data/outbox.txt` in any browser and press Sign in. The first window moves on by itself; approve the consent page there. Entering the 6-digit code from the same email works too. The stub's `whoami` tool then returns your email and the client ID.

The `Secure` session cookie is accepted on `http://127.0.0.1` by Chromium and Firefox but not by Safari, where the first form POST fails with "This form has expired".
