import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../src/db.ts";
import { activeKey, jwks, rotateKey } from "../src/keys.ts";

const tempDb = () => openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), Buffer.alloc(32, 7));

test("activeKey creates one key and then reuses it", () => {
  const db = tempDb();
  const { kid } = activeKey(db);
  assert.equal(activeKey(db).kid, kid);
  assert.equal(db.prepare("SELECT count(*) AS n FROM keys").get()?.n, 1);
});

test("jwks publishes the public key only", () => {
  const db = tempDb();
  const { kid } = activeKey(db);
  const { keys } = jwks(db);
  assert.equal(keys.length, 1);
  assert.equal(keys[0].d, undefined);
  assert.deepEqual([keys[0].kid, keys[0].alg, keys[0].use, keys[0].kty, keys[0].crv], [kid, "EdDSA", "sig", "OKP", "Ed25519"]);
});

test("a retired key stays in jwks for 900 seconds", () => {
  const db = tempDb();
  const old = activeKey(db).kid;
  const t = 1_000_000;
  const kid = rotateKey(db, t);
  assert.notEqual(kid, old);
  assert.equal(activeKey(db).kid, kid);
  assert.equal(jwks(db, t + 899).keys.length, 2);
  assert.deepEqual(jwks(db, t + 901).keys.map((k) => k.kid), [kid]);
});
