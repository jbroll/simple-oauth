import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { openDb } from "../src/db.ts";
import { jwks } from "../src/keys.ts";
import { createUserCheck, signUserCheck, userCheckUrl } from "../src/usercheck.ts";
import { userCheckHandler, userCheckUrl as kitUserCheckUrl, verifyAccessToken } from "../kit/resource-server.js";

const RESOURCE = "https://code.rkroll.com/mcp";
const ISS = "https://auth.rkroll.com";
const EMAIL = "a@rkroll.com";

const newDb = () => openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), Buffer.alloc(32, 7));

const captureErrors = (t: TestContext) => {
  const lines: string[] = [];
  const orig = console.error;
  console.error = (...a: unknown[]) => { lines.push(a.join(" ")); };
  t.after(() => { console.error = orig; });
  return lines;
};

test("the check URL matches the kit's", () => {
  for (const r of [RESOURCE, "https://code.rkroll.com/", "https://code.rkroll.com/a/b"]) assert.equal(userCheckUrl(r), kitUserCheckUrl(r));
});

test("the check JWT is accepted by the kit's handler and rejected as an access token", async (t) => {
  const db = newDb();
  let issuer = "";
  const server = createServer((req, res) => {
    if (req.url === "/jwks.json") return void res.end(JSON.stringify(jwks(db)));
    if (!userCheckHandler({ resource: `${issuer}/mcp`, issuer, isAllowed: (e) => e === EMAIL })(req, res)) res.writeHead(404).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const check = createUserCheck(db, issuer);
  assert.equal(await check(EMAIL, `${issuer}/mcp`), "allowed");
  assert.equal(await check("z@rkroll.com", `${issuer}/mcp`), "denied");
  await assert.rejects(verifyAccessToken(signUserCheck(db, issuer, `${issuer}/mcp`, EMAIL), `${issuer}/mcp`, issuer), /bad header/);
});

test("sends GET to the check URL with a bearer JWT and refuses redirects", async () => {
  const db = newDb();
  let seen: { url: string; init: RequestInit } | undefined;
  const fake = (async (url: string, init: RequestInit) => {
    seen = { url, init };
    return new Response('{"allowed":true}');
  }) as typeof fetch;
  assert.equal(await createUserCheck(db, ISS, fake)(EMAIL, RESOURCE), "allowed");
  assert.equal(seen!.url, "https://code.rkroll.com/.well-known/oauth-user-check/mcp");
  assert.equal(seen!.init.redirect, "error");
  assert.equal(seen!.init.method, undefined);
  const jwt = (seen!.init.headers as Record<string, string>).Authorization!.replace(/^Bearer /, "");
  const [h, p] = jwt.split(".").slice(0, 2).map((s) => JSON.parse(Buffer.from(s!, "base64url").toString()));
  assert.equal(h.typ, "user-check+jwt");
  assert.equal(h.alg, "EdDSA");
  assert.deepEqual({ iss: p.iss, aud: p.aud, sub: p.sub, ttl: p.exp - p.iat }, { iss: ISS, aud: RESOURCE, sub: EMAIL, ttl: 60 });
});

test("a signing failure is an error result, and the timeout never rejects unhandled", async (t) => {
  const logs = captureErrors(t);
  const unhandled: unknown[] = [];
  const onUnhandled = (e: unknown) => unhandled.push(e);
  process.on("unhandledRejection", onUnhandled);
  t.after(() => process.off("unhandledRejection", onUnhandled));
  const db = newDb();
  db.close();
  const fake = (async () => new Response('{"allowed":true}')) as typeof fetch;
  assert.equal(await createUserCheck(db, ISS, fake, 20)(EMAIL, RESOURCE), "error");
  await new Promise((r) => setTimeout(r, 60));
  assert.deepEqual(unhandled, []);
  assert.deepEqual(logs, ["user check failed host=code.rkroll.com reason=fetch-error"]);
});

test("a non-200 answer has its body cancelled", async () => {
  let cancelled = false;
  const body = new ReadableStream({ cancel: () => { cancelled = true; } });
  const fake = (async () => new Response(body, { status: 500 })) as typeof fetch;
  const orig = console.error;
  console.error = () => {};
  try {
    assert.equal(await createUserCheck(newDb(), ISS, fake)(EMAIL, RESOURCE), "error");
  } finally {
    console.error = orig;
  }
  assert.equal(cancelled, true);
});

test("maps each app response to allowed, denied or error and logs no email", async (t) => {
  const logs = captureErrors(t);
  const db = newDb();
  const cases: [string, () => Promise<Response>, string, string?][] = [
    ["true", async () => new Response('{"allowed":true}'), "allowed"],
    ["false", async () => new Response('{"allowed":false}'), "denied"],
    ["500", async () => new Response('{"allowed":true}', { status: 500 }), "error", "http-status"],
    ["bad json", async () => new Response("nope"), "error", "bad-json"],
    ["non-boolean", async () => new Response('{"allowed":"yes"}'), "error", "bad-answer"],
    ["oversize", async () => new Response(JSON.stringify({ allowed: true, pad: "x".repeat(2000) })), "error", "too-large"],
    ["redirect", async () => { throw new TypeError("fetch failed"); }, "error", "fetch-error"],
    ["timeout", () => new Promise<Response>(() => {}), "error", "timeout"],
  ];
  for (const [name, respond, want, reason] of cases) {
    logs.length = 0;
    const got = await createUserCheck(db, ISS, respond as unknown as typeof fetch, 50)(EMAIL, RESOURCE);
    assert.equal(got, want, name);
    assert.deepEqual(logs, reason ? [`user check failed host=code.rkroll.com reason=${reason}`] : [], name);
  }
});
