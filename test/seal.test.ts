import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, hkdfSync } from "node:crypto";
import { consentHash, openSeal, seal, userHash } from "../src/seal.ts";

test("seal round-trips", () => {
  assert.equal(openSeal("sid", "session", seal("sid", "session", "a@b.c")), "a@b.c");
});

test("openSeal returns null on wrong secret, wrong label, tampering, or no blob", () => {
  const blob = seal("sid", "session", "a@b.c");
  assert.equal(openSeal("other", "session", blob), null);
  assert.equal(openSeal("sid", "code", blob), null);
  for (const i of [0, 12, blob.length - 1]) {
    const bad = Buffer.from(blob);
    bad[i]! ^= 1;
    assert.equal(openSeal("sid", "session", bad), null);
  }
  assert.equal(openSeal("sid", "session", blob.subarray(0, 10)), null);
  assert.equal(openSeal("sid", "session", null), null);
  assert.equal(openSeal("sid", "session", undefined), null);
});

// A change to the key derivation or blob layout makes every stored seal unreadable.
test("seal matches the spec's key derivation and blob layout", () => {
  const key = Buffer.from(hkdfSync("sha256", "sid", "simple-oauth seal v1", "session", 32));
  const blob = seal("sid", "session", "a@b.c");
  assert.equal(blob.length, "a@b.c".length + 28);
  const d = createDecipheriv("aes-256-gcm", key, blob.subarray(0, 12))
    .setAAD(Buffer.from("session"))
    .setAuthTag(blob.subarray(-16));
  assert.equal(Buffer.concat([d.update(blob.subarray(12, -16)), d.final()]).toString("utf8"), "a@b.c");

  const nonce = Buffer.alloc(12, 3);
  const c = createCipheriv("aes-256-gcm", key, nonce).setAAD(Buffer.from("session"));
  const made = Buffer.concat([nonce, c.update("a@b.c", "utf8"), c.final(), c.getAuthTag()]);
  assert.equal(openSeal("sid", "session", made), "a@b.c");
});

test("two seals of the same input differ", () => {
  assert.notDeepEqual(seal("sid", "session", "a@b.c"), seal("sid", "session", "a@b.c"));
});

test("userHash and consentHash are deterministic hex and differ by input", () => {
  const k = Buffer.alloc(32, 1);
  assert.match(userHash(k, "a@b.c"), /^[0-9a-f]{64}$/);
  assert.equal(userHash(k, "a@b.c"), userHash(k, "a@b.c"));
  assert.notEqual(userHash(k, "a@b.c"), userHash(k, "x@b.c"));
  assert.notEqual(userHash(k, "a@b.c"), userHash(Buffer.alloc(32, 2), "a@b.c"));
  const c = consentHash(k, "a@b.c", "cid", "https://r");
  assert.equal(c, consentHash(k, "a@b.c", "cid", "https://r"));
  assert.notEqual(c, consentHash(k, "a@b.c", "cid2", "https://r"));
  assert.notEqual(c, consentHash(k, "a@b.c", "cid", "https://r2"));
  assert.notEqual(c, userHash(k, "a@b.c"));
});
