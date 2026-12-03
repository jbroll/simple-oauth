import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { openDb } from "../src/db.ts";
import { pkceS256 } from "../src/crypto.ts";
import {
  exchangeAuthCode, hasConsent, issueAuthCode, listGrants, recordConsent, refresh, revokeClientGrants, revokeGrant,
  type TokenResult,
} from "../src/grants.ts";
import { openSeal, userHash } from "../src/seal.ts";
import { signUserCheck, type CheckResult } from "../src/usercheck.ts";
import { deriveResourceKey } from "../src/resourcekey.ts";
import { unwrapResourceKey } from "../kit/resource-server.js";
import { generateKeyPairSync } from "node:crypto";

const ISS = "https://auth.example.com";
const VERIFIER = "v".repeat(43);
const STORE = Buffer.alloc(32, 7);
const KEYS = { resourceKeys: {}, resourceKeySecret: null, storeSecret: STORE };
const params = {
  client_id: "c1", email: "a@example.com", redirect_uri: "http://localhost/cb",
  code_challenge: pkceS256(VERIFIER), resource: "https://code.example.com/mcp", scope: "mcp",
};

const setup = () => {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), STORE);
  const code = issueAuthCode(db, params, 1000);
  const exchange = (at = 1001, p: Partial<{ code: string; client_id: string; redirect_uri: string; code_verifier: string }> = {}) =>
    exchangeAuthCode(db, ISS, { code, client_id: "c1", redirect_uri: params.redirect_uri, code_verifier: VERIFIER, ...p }, at, KEYS);
  return { db, code, exchange };
};

const use = (db: DatabaseSync, refresh_token: string, at: number, client_id = "c1", answer: CheckResult = "allowed") =>
  refresh(db, ISS, { refresh_token, client_id }, async () => answer, at);

const ok = (r: TokenResult) => {
  assert.ok(r.ok);
  return r.body;
};
const bad = { ok: false, error: "invalid_grant" };

test("exchange returns tokens with the right shape and claims", () => {
  const { exchange } = setup();
  const body = ok(exchange());
  assert.equal(body.token_type, "Bearer");
  assert.equal(body.expires_in, 900);
  assert.equal(body.scope, "mcp");
  const claims = JSON.parse(Buffer.from(body.access_token.split(".")[1], "base64url").toString());
  assert.equal(claims.aud, params.resource);
  assert.equal(claims.iss, ISS);
  assert.equal(claims.sub, "a@example.com");
  assert.equal(claims.client_id, "c1");
  assert.equal(claims.scope, "mcp");
  assert.equal(claims.exp - claims.iat, 900);
});

test("wrong PKCE verifier is invalid_grant", () => {
  assert.deepEqual(setup().exchange(1001, { code_verifier: "w".repeat(43) }), bad);
});

test("missing verifier is invalid_request", () => {
  assert.deepEqual(setup().exchange(1001, { code_verifier: "" }), { ok: false, error: "invalid_request" });
});

test("code expires after 60 seconds", () => {
  assert.deepEqual(setup().exchange(1061), bad);
  assert.ok(setup().exchange(1059).ok);
});

test("unknown code is invalid_grant", () => {
  assert.deepEqual(setup().exchange(1001, { code: "nope" }), bad);
});

test("the code row holds the address only sealed", () => {
  const { db } = setup();
  const row = db.prepare("SELECT * FROM auth_codes").get()!;
  assert.ok(!Object.values(row).some((v) => typeof v === "string" && v.includes("@")));
  assert.ok(!Buffer.from(row.email_sealed as Uint8Array).includes("a@example.com"));
});

test("a code whose sealed address is corrupted is invalid_grant", () => {
  const { db, exchange } = setup();
  db.prepare("UPDATE auth_codes SET email_sealed = zeroblob(40)").run();
  assert.deepEqual(exchange(), bad);
  assert.equal(listGrants(db).length, 0);
});

test("mismatched client_id or redirect_uri is invalid_grant", () => {
  assert.deepEqual(setup().exchange(1001, { client_id: "c2" }), bad);
  assert.deepEqual(setup().exchange(1001, { redirect_uri: "http://localhost/other" }), bad);
});

test("code reuse revokes the first exchange's refresh token", async () => {
  const { db, exchange } = setup();
  const first = ok(exchange());
  assert.deepEqual(exchange(1002), bad);
  assert.deepEqual(await use(db, first.refresh_token, 1003), bad);
  assert.ok(listGrants(db)[0].revoked_at);
});

test("refresh rotates, and reuse of a rotated token revokes the grant", async () => {
  const { db, exchange } = setup();
  const first = ok(exchange());
  const second = ok(await use(db, first.refresh_token, 1002));
  assert.notEqual(second.refresh_token, first.refresh_token);
  assert.deepEqual(await use(db, first.refresh_token, 1003), bad);
  assert.deepEqual(await use(db, second.refresh_token, 1004), bad);
});

test("refresh with another client_id is invalid_grant", async () => {
  const { db, exchange } = setup();
  const first = ok(exchange());
  assert.deepEqual(await use(db, first.refresh_token, 1002, "c2"), bad);
});

test("a spent refresh token with the wrong client_id still revokes the grant", async () => {
  const { db, exchange } = setup();
  const first = ok(exchange());
  const second = ok(await use(db, first.refresh_token, 1002));
  assert.deepEqual(await use(db, first.refresh_token, 1003, "c2"), bad);
  assert.deepEqual(await use(db, second.refresh_token, 1004), bad);
});

test("reuse is detected before the user check runs", async () => {
  const { db, exchange } = setup();
  const first = ok(exchange());
  ok(await use(db, first.refresh_token, 1002));
  let asked = false;
  const r = await refresh(db, ISS, { refresh_token: first.refresh_token, client_id: "c1" }, async () => { asked = true; return "allowed"; }, 1003);
  assert.deepEqual(r, bad);
  assert.equal(asked, false);
  assert.ok(listGrants(db)[0].revoked_at);
});

test("a denied refresh revokes the grant", async () => {
  const { db, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  assert.deepEqual(await use(db, t, 1002, "c1", "denied"), bad);
  assert.ok(listGrants(db)[0].revoked_at);
  assert.deepEqual(await use(db, t, 1003), bad);
});

test("a check error fails the refresh but leaves the token and grant usable", async () => {
  const { db, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  assert.deepEqual(await use(db, t, 1002, "c1", "error"), bad);
  assert.equal(listGrants(db)[0].revoked_at, null);
  assert.ok((await use(db, t, 1003)).ok);
});

test("two refreshes racing on one token: one wins, the other revokes the grant", async () => {
  const { db, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  const [a, b] = await Promise.all([use(db, t, 1002), use(db, t, 1002)]);
  assert.deepEqual([a.ok, b.ok].sort(), [false, true]);
  assert.ok(listGrants(db)[0].revoked_at);
});

test("refresh token expires after 30 days", async () => {
  const { db, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  assert.deepEqual(await use(db, t, 1001 + 30 * 86400 + 1), bad);
  assert.ok((await use(db, t, 1001 + 30 * 86400)).ok);
});

test("unknown refresh token is invalid_grant", async () => {
  const { db } = setup();
  assert.deepEqual(await use(db, "nope", 1002), bad);
});

test("codes and refresh tokens are not stored in plain text", () => {
  const { db, code, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  const dump = JSON.stringify([db.prepare("SELECT * FROM auth_codes").all(), db.prepare("SELECT * FROM refresh_tokens").all()]);
  assert.ok(!dump.includes(code));
  assert.ok(!dump.includes(t));
});

test("revokeGrant stops refresh", async () => {
  const { db, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  const [g] = listGrants(db);
  assert.equal(g.user_hash, userHash(STORE, "a@example.com"));
  assert.equal(revokeGrant(db, g.id, 1002), true);
  assert.equal(revokeGrant(db, g.id, 1003), false);
  assert.deepEqual(await use(db, t, 1004), bad);
});

test("consent is recorded per email, client and resource", () => {
  const { db } = setup();
  assert.equal(hasConsent(db, STORE, "a@example.com", "c1", params.resource), false);
  recordConsent(db, STORE, "a@example.com", "c1", params.resource, 1000);
  recordConsent(db, STORE, "a@example.com", "c1", params.resource, 1001);
  assert.equal(hasConsent(db, STORE, "a@example.com", "c1", params.resource), true);
  assert.equal(hasConsent(db, STORE, "a@example.com", "c2", params.resource), false);
  assert.equal(hasConsent(db, STORE, "b@example.com", "c1", params.resource), false);
});

test("consent recorded under another STORE_SECRET is not found", () => {
  const { db } = setup();
  recordConsent(db, STORE, "a@example.com", "c1", params.resource, 1000);
  assert.equal(hasConsent(db, Buffer.alloc(32, 8), "a@example.com", "c1", params.resource), false);
});

test("after exchange, consent and two refreshes no grant, refresh or consent row holds an address", async () => {
  const { db, exchange } = setup();
  recordConsent(db, STORE, "a@example.com", "c1", params.resource, 1000);
  const first = ok(exchange());
  const second = ok(await use(db, first.refresh_token, 1002));
  ok(await use(db, second.refresh_token, 1003));
  for (const table of ["grants", "refresh_tokens", "consents"]) {
    const rows = db.prepare(`SELECT * FROM ${table}`).all();
    assert.ok(rows.length > 0);
    for (const row of rows) {
      for (const v of Object.values(row)) {
        assert.ok(v instanceof Uint8Array ? !Buffer.from(v).includes("@example.com") : !String(v).includes("@"), `address in ${table}`);
      }
    }
  }
});

test("refresh issues sub from the opened address and seals it again under the new token", async () => {
  const { db, exchange } = setup();
  const first = ok(exchange());
  const second = ok(await use(db, first.refresh_token, 1002));
  assert.equal(claimsOf(second.access_token).sub, "a@example.com");
  const { email_sealed } = db.prepare("SELECT email_sealed FROM refresh_tokens WHERE used_at IS NULL").get()!;
  assert.equal(openSeal(second.refresh_token, "refresh", email_sealed as Uint8Array), "a@example.com");
  assert.equal(openSeal(first.refresh_token, "refresh", email_sealed as Uint8Array), null);
});

test("a refresh token whose seal won't open is invalid_grant and revokes the grant", async () => {
  const { db, exchange } = setup();
  const t = ok(exchange()).refresh_token;
  db.prepare("UPDATE refresh_tokens SET email_sealed = zeroblob(40)").run();
  let asked = false;
  const r = await refresh(db, ISS, { refresh_token: t, client_id: "c1" }, async () => { asked = true; return "allowed"; }, 1002);
  assert.deepEqual(r, bad);
  assert.equal(asked, false);
  assert.ok(listGrants(db)[0].revoked_at);
});

test("revokeClientGrants revokes grants and deletes consents for that client", () => {
  const { db, exchange } = setup();
  ok(exchange());
  recordConsent(db, STORE, "a@example.com", "c1", params.resource, 1000);
  assert.equal(revokeClientGrants(db, "c1", 1002), 1);
  assert.equal(revokeClientGrants(db, "c1", 1003), 0);
  assert.equal(hasConsent(db, STORE, "a@example.com", "c1", params.resource), false);
});

const claimsOf = (jwt: string) => JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString());

test("access tokens for a configured resource carry rk, at exchange and at refresh", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const pub = { ...publicKey.export({ format: "jwk" }), kid: "k1" };
  const priv = { ...privateKey.export({ format: "jwk" }), kid: "k1" };
  const secret = Buffer.alloc(32, 9);
  const keys = { resourceKeys: { [params.resource]: pub }, resourceKeySecret: secret, storeSecret: STORE };
  const { db, code } = setup();
  const first = ok(exchangeAuthCode(db, ISS, { code, client_id: "c1", redirect_uri: params.redirect_uri, code_verifier: VERIFIER }, 1001, keys));
  const want = deriveResourceKey(secret, params.resource, params.email);
  assert.deepEqual(unwrapResourceKey(claimsOf(first.access_token).rk, priv), want);
  const second = ok(await refresh(db, ISS, { refresh_token: first.refresh_token, client_id: "c1" }, async () => "allowed", 1002, keys));
  assert.deepEqual(unwrapResourceKey(claimsOf(second.access_token).rk, priv), want);
});

test("access tokens for an unconfigured resource have no rk", () => {
  const { exchange } = setup();
  assert.equal("rk" in claimsOf(ok(exchange()).access_token), false);
});

test("the user-check JWT has no rk", () => {
  const { db } = setup();
  assert.equal("rk" in claimsOf(signUserCheck(db, ISS, params.resource, params.email)), false);
});
