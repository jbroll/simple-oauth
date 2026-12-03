import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { deriveResourceKey, wrapResourceKey } from "../src/resourcekey.ts";
import { unwrapResourceKey } from "../kit/resource-server.js";
import type { Jwk } from "../src/keys.ts";

const vector = JSON.parse(readFileSync(new URL("fixtures/resource-key-vector.json", import.meta.url), "utf8"));
const b = (s: string) => Buffer.from(s, "base64url");

function resourceKeyPair(): { pub: Jwk; priv: Jwk } {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const kid = randomBytes(8).toString("base64url");
  return {
    pub: { ...publicKey.export({ format: "jwk" }), kid },
    priv: { ...privateKey.export({ format: "jwk" }), kid },
  };
}

test("deriveResourceKey is deterministic and depends on aud and sub", () => {
  const secret = randomBytes(32);
  const k = deriveResourceKey(secret, "https://r.example/mcp", "a@example.com");
  assert.equal(k.length, 32);
  assert.deepEqual(deriveResourceKey(secret, "https://r.example/mcp", "a@example.com"), k);
  assert.notDeepEqual(deriveResourceKey(secret, "https://r.example/mcp", "b@example.com"), k);
  assert.notDeepEqual(deriveResourceKey(secret, "https://s.example/mcp", "a@example.com"), k);
});

test("wrap then unwrap round-trips a key", () => {
  const { pub, priv } = resourceKeyPair();
  const key = randomBytes(32);
  assert.deepEqual(unwrapResourceKey(wrapResourceKey(key, pub), priv), key);
});

test("wrapped rk is ECDH-ES direct key agreement with A256GCM", () => {
  const { pub } = resourceKeyPair();
  const parts = wrapResourceKey(randomBytes(32), pub).split(".");
  assert.equal(parts.length, 5);
  const header = JSON.parse(b(parts[0]).toString());
  assert.equal(header.alg, "ECDH-ES");
  assert.equal(header.enc, "A256GCM");
  assert.equal(header.kid, pub.kid);
  assert.equal(header.epk.kty, "OKP");
  assert.equal(header.epk.crv, "X25519");
  assert.equal(b(header.epk.x).length, 32);
  assert.equal(parts[1], "");
  assert.equal(b(parts[2]).length, 12);
});

test("fixture vector", () => {
  const K = deriveResourceKey(b(vector.secret), vector.aud, vector.sub);
  assert.equal(K.toString("base64url"), vector.K);
  const rk = wrapResourceKey(K, vector.resource_public_jwk, {
    ephemeralPrivateJwk: vector.ephemeral_private_jwk,
    iv: b(vector.iv),
  });
  assert.equal(rk, vector.rk);
  assert.equal(unwrapResourceKey(vector.rk, vector.resource_private_jwk).toString("base64url"), vector.K);
});

test("unwrapResourceKey rejects another kid", () => {
  const { pub, priv } = resourceKeyPair();
  const rk = wrapResourceKey(randomBytes(32), { ...pub, kid: "other" });
  assert.throws(() => unwrapResourceKey(rk, priv), /kid/);
});

test("unwrapResourceKey rejects a bad tag", () => {
  const { pub, priv } = resourceKeyPair();
  const parts = wrapResourceKey(randomBytes(32), pub).split(".");
  const tag = b(parts[4]);
  tag[0] ^= 1;
  parts[4] = tag.toString("base64url");
  assert.throws(() => unwrapResourceKey(parts.join("."), priv), /unable to authenticate data/);
});

test("unwrapResourceKey needs equal, non-empty kids", () => {
  const { pub, priv } = resourceKeyPair();
  const noKid = (jwk: Jwk) => ({ ...jwk, kid: undefined }) as never;
  const rk = wrapResourceKey(randomBytes(32), noKid(pub));
  assert.throws(() => unwrapResourceKey(rk, noKid(priv)), /kid/);
  const empty = wrapResourceKey(randomBytes(32), { ...pub, kid: "" });
  assert.throws(() => unwrapResourceKey(empty, { ...priv, kid: "" }), /kid/);
});

test("unwrapResourceKey rejects a plaintext that is not 32 bytes", () => {
  const { pub, priv } = resourceKeyPair();
  assert.throws(() => unwrapResourceKey(wrapResourceKey(randomBytes(31), pub), priv), /32 bytes/);
});
