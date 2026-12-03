import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { openDb } from "../src/db.ts";
import { jwks, rotateKey, signAccessToken } from "../src/keys.ts";
import { now } from "../src/crypto.ts";
import {
  protectedResourceHandler,
  protectedResourceMetadataUrl,
  requireBearer,
  userCheckHandler,
  userCheckUrl,
  verifyAccessToken,
} from "../kit/resource-server.js";
import { signUserCheck } from "../src/usercheck.ts";

const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), Buffer.alloc(32, 7));
let server: Server;
let issuer: string;
let resource: string;

before(async () => {
  server = createServer(async (req, res) => {
    if (req.url === "/jwks.json") {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(jwks(db)));
      return;
    }
    if (protectedResourceHandler({ resource, issuer, scopes: ["mcp"] })(req, res)) return;
    if (userCheckHandler({ resource, issuer, isAllowed: async (email) => email === "a@rkroll.com" })(req, res)) return;
    const claims = await requireBearer(req, res, { resource, issuer });
    if (claims) res.end(JSON.stringify(claims));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  issuer = `http://127.0.0.1:${addr.port}`;
  resource = `${issuer}/mcp`;
});

after(() => server.close());

const claims = () => ({ iss: issuer, sub: "a@rkroll.com", aud: resource, client_id: "c1", scope: "mcp" });

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");

test("a signed token verifies and returns its claims", async () => {
  const t = now();
  const got = await verifyAccessToken(signAccessToken(db, claims(), t), resource, issuer);
  assert.deepEqual(got, { ...claims(), iat: t, exp: t + 900 });
});

test("rejects wrong aud, wrong iss, expired", async () => {
  await assert.rejects(verifyAccessToken(signAccessToken(db, { ...claims(), aud: "https://x.rkroll.com/mcp" }), resource, issuer), /bad aud/);
  await assert.rejects(verifyAccessToken(signAccessToken(db, { ...claims(), iss: "https://evil.example" }), resource, issuer), /bad iss/);
  await assert.rejects(verifyAccessToken(signAccessToken(db, claims(), now() - 1000), resource, issuer), /expired/);
});

test("rejects a tampered payload and alg none", async () => {
  const [h, , s] = signAccessToken(db, claims()).split(".");
  const evil = b64({ ...claims(), sub: "evil@rkroll.com", iat: now(), exp: now() + 900 });
  await assert.rejects(verifyAccessToken(`${h}.${evil}.${s}`, resource, issuer), /bad signature/);
  const kid = JSON.parse(Buffer.from(h, "base64url").toString()).kid;
  await assert.rejects(verifyAccessToken(`${b64({ alg: "none", typ: "at+jwt", kid })}.${evil}.`, resource, issuer), /bad header/);
  await assert.rejects(verifyAccessToken("not-a-jwt", resource, issuer), /malformed/);
});

test("protectedResourceMetadataUrl inserts the well-known path", () => {
  assert.equal(
    protectedResourceMetadataUrl("https://code.rkroll.com/mcp"),
    "https://code.rkroll.com/.well-known/oauth-protected-resource/mcp",
  );
});

test("protectedResourceHandler serves metadata at both paths", async () => {
  for (const path of ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"]) {
    const res = await fetch(issuer + path);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {
      resource,
      authorization_servers: [issuer],
      scopes_supported: ["mcp"],
      bearer_methods_supported: ["header"],
    });
  }
});

test("requireBearer answers 401 with resource_metadata, ignores query tokens", async () => {
  const want = `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource/mcp"`;
  const token = signAccessToken(db, claims());
  for (const [url, headers] of [
    [resource, {}],
    [`${resource}?access_token=${token}`, {}],
    [resource, { Authorization: "Bearer garbage" }],
  ] as const) {
    const res = await fetch(url, { headers });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get("www-authenticate"), want);
  }
  const ok = await fetch(resource, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).sub, "a@rkroll.com");
});

test("userCheckUrl inserts the well-known path, and none for a root resource", () => {
  assert.equal(userCheckUrl("https://code.rkroll.com/mcp"), "https://code.rkroll.com/.well-known/oauth-user-check/mcp");
  assert.equal(userCheckUrl("https://code.rkroll.com/"), "https://code.rkroll.com/.well-known/oauth-user-check");
});

const ask = (authorization?: string) =>
  fetch(userCheckUrl(resource), { headers: authorization ? { Authorization: authorization } : {} });

test("userCheckHandler answers allowed for a listed email and false for others", async () => {
  for (const [sub, allowed] of [["a@rkroll.com", true], ["z@rkroll.com", false]] as const) {
    const res = await ask(`Bearer ${signUserCheck(db, issuer, resource, sub)}`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.deepEqual(await res.json(), { allowed });
  }
});

test("userCheckHandler answers 405 to methods other than GET", async () => {
  const auth = `Bearer ${signUserCheck(db, issuer, resource, "a@rkroll.com")}`;
  const res = await fetch(userCheckUrl(resource), { method: "POST", headers: { Authorization: auth } });
  assert.equal(res.status, 405);
  assert.equal(res.headers.get("allow"), "GET");
});

test("userCheckHandler rejects an access token, wrong aud, wrong iss, expired and a missing header", async () => {
  for (const auth of [
    `Bearer ${signAccessToken(db, claims())}`,
    `Bearer ${signUserCheck(db, issuer, "https://x.rkroll.com/mcp", "a@rkroll.com")}`,
    `Bearer ${signUserCheck(db, "https://evil.example", resource, "a@rkroll.com")}`,
    `Bearer ${signUserCheck(db, issuer, resource, "a@rkroll.com", now() - 1000)}`,
    undefined,
  ]) {
    assert.equal((await ask(auth)).status, 401, auth);
  }
});

test("userCheckHandler ignores other paths", () => {
  const handler = userCheckHandler({ resource, issuer, isAllowed: () => true });
  assert.equal(handler({ url: "/mcp", headers: {} } as never, {} as never), false);
  assert.equal(handler({ url: "/.well-known/oauth-user-check", headers: {} } as never, {} as never), false);
});

test("verifyAccessToken rejects a user-check JWT", async () => {
  await assert.rejects(verifyAccessToken(signUserCheck(db, issuer, resource, "a@rkroll.com"), resource, issuer), /bad header/);
});

test("a token signed after rotation verifies via JWKS refetch", async () => {
  await verifyAccessToken(signAccessToken(db, claims()), resource, issuer);
  rotateKey(db);
  const got = await verifyAccessToken(signAccessToken(db, claims()), resource, issuer);
  assert.equal(got.sub, "a@rkroll.com");
});
