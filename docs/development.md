# Development

## Layout

- `src/config.ts`: loads and validates the JSON config (`$SIMPLE_OAUTH_CONFIG`, default `./config.json`). Copy `config.example.json` to start.
- `src/db.ts`: opens the SQLite database and creates the schema.
- `src/crypto.ts`: random tokens, SHA-256, constant-time compare, PKCE.
- `test/`: `node:test` files, `*.test.ts`.

Source is TypeScript run directly by Node 24 (erasable syntax only, imports use `.ts`).

## Commands

```
npm test         # node --test
npm run typecheck
```
