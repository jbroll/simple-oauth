# simple-oauth

A small OAuth 2.1 authorization server for MCP servers and other APIs. Users sign in with an emailed link, which works from any device, or the 6-digit code in the same email. Access tokens are EdDSA-signed JWTs. Node 24, `node:sqlite`, no build step; `nodemailer` is the only runtime dependency.

Install:

```
git clone git@github.com:jbroll/simple-auth.git && cd simple-auth && npm install
```

Production runs at `https://auth.rkroll.com`. See [Deploy](docs/install.md#deploy).

Connect Claude Code to an MCP server that uses it:

```
claude mcp add --transport http code https://code.rkroll.com/mcp
```

- [Quickstart](docs/quickstart.md)
- [Install and configuration](docs/install.md)
- [User manual](docs/user-manual.md)
- [Architecture](docs/architecture.md)
- [Development](docs/development.md)
- [Backlog](docs/backlog.md)
- Design and requirements: [SPEC.md](SPEC.md)
