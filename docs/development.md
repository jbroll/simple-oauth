# Development

## Layout

- `src/`: server modules, entry point `src/main.ts`. [architecture.md](architecture.md) lists each module.
- `kit/`: the resource-server kit, plain `.js` with a hand-written `.d.ts`.
- `examples/stub-mcp.ts`: stub MCP server that uses the kit, for local end-to-end runs. See [quickstart.md](quickstart.md).
- `test/`: `node:test` files, `*.test.ts`. `test/server.test.ts` runs the whole flow against a server on port 0.
- `config.example.json`: copy to `config.json` to run locally.
- `deploy.conf`, `deploy/config.json`: production deploy settings and config. See [install.md](install.md#deploy).

Source is TypeScript run directly by Node 24 (erasable syntax only, imports use `.ts`).

## Commands

```
npm test         # node --test
npm run typecheck
```
