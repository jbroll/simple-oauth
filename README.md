# simple-oauth

A small OAuth 2.1 authorization server for MCP servers and other APIs. Users sign in with an emailed code. Access tokens are EdDSA-signed JWTs. Node 24, `node:sqlite`, no build step; `nodemailer` is the only runtime dependency.

Install:

```
npm install
```

- [User manual](docs/user-manual.md)
- [Architecture](docs/architecture.md)
- [Development](docs/development.md)
- Design and requirements: [SPEC.md](SPEC.md)
