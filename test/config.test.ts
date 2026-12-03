import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.ts";

process.env.STORE_SECRET = Buffer.alloc(32, 7).toString("base64url");

const dir = mkdtempSync(join(tmpdir(), "so-cfg-"));
const base = JSON.parse(readFileSync("config.example.json", "utf8"));
let n = 0;
const load = (over: Record<string, unknown>) => {
  const p = join(dir, `c${n++}.json`);
  writeFileSync(p, JSON.stringify({ ...base, ...over }));
  return loadConfig(p);
};

test("strips trailing slash from issuer", () => {
  assert.equal(load({ issuer: "https://auth.example.com/" }).issuer, "https://auth.example.com");
});

test("loads STORE_SECRET and requires exactly 32 bytes", () => {
  const saved = process.env.STORE_SECRET;
  try {
    assert.deepEqual(load({}).storeSecret, Buffer.alloc(32, 7));
    delete process.env.STORE_SECRET;
    assert.throws(() => load({}), /STORE_SECRET/);
    process.env.STORE_SECRET = Buffer.alloc(31).toString("base64url");
    assert.throws(() => load({}), /STORE_SECRET/);
  } finally {
    process.env.STORE_SECRET = saved;
  }
});

test("throws on a missing field", () => {
  assert.throws(() => load({ dbPath: undefined }), /config:/);
});

test("throws on an unknown mail transport", () => {
  assert.throws(() => load({ mail: { transport: "carrier-pigeon", from: "a@b.c" } }), /config: mail.transport/);
});

const smtp = { transport: "smtp", from: "a@b.c", host: "h", port: 465, secure: true };

test("smtp credentials fall back to AUTH_EMAIL and AUTH_PASS", (t) => {
  t.after(() => {
    delete process.env.AUTH_EMAIL;
    delete process.env.AUTH_PASS;
  });
  process.env.AUTH_EMAIL = "env@b.c";
  process.env.AUTH_PASS = "envpass";
  assert.deepEqual(load({ mail: smtp }).mail, { ...smtp, user: "env@b.c", pass: "envpass" });
  assert.deepEqual(load({ mail: { ...smtp, user: "cfg@b.c", pass: "p" } }).mail, { ...smtp, user: "cfg@b.c", pass: "p" });
});

test("throws on an smtp user without a password", () => {
  assert.throws(() => load({ mail: { ...smtp, user: "u" } }), /config: "mail.pass"/);
});

test("throws on wrong types", () => {
  assert.throws(() => load({ issuer: null }), /config:/);
  assert.throws(() => load({ port: "8080" }), /config:/);
  assert.throws(() => load({ mail: null }), /config:/);
  assert.throws(() => load({ mail: { transport: "smtp", from: "a@b.c", host: "h", port: 25 } }), /config: "mail.secure"/);
});

test("origins must be https origins, or http on a loopback host", () => {
  const origins = ["https://a.rkroll.com", "http://localhost:3000"];
  assert.deepEqual(load({ origins }).origins, origins);
  for (const bad of ["x", ["https://a.rkroll.com/"], ["https://a.rkroll.com/path"], ["http://a.rkroll.com"]]) {
    assert.throws(() => load({ origins: bad }), /config: "origins"/, JSON.stringify(bad));
  }
  assert.throws(() => load({ origins: undefined, resourceDomain: "rkroll.com" }), /config: "origins"/);
});

const jwk = { kty: "OKP", crv: "X25519", x: "A".repeat(43), kid: "k1" };
const rkConfig = { origins: ["https://code.rkroll.com"], resourceKeys: { "https://code.rkroll.com/mcp": jwk } };

test("resourceKeys defaults to {} and the secret to null", () => {
  const c = load({});
  assert.deepEqual(c.resourceKeys, {});
  assert.equal(c.resourceKeySecret, null);
});

test("resourceKeys are loaded with the secret from RESOURCE_KEY_SECRET", (t) => {
  t.after(() => delete process.env.RESOURCE_KEY_SECRET);
  const secret = Buffer.alloc(32, 7);
  process.env.RESOURCE_KEY_SECRET = secret.toString("base64url");
  const c = load(rkConfig);
  assert.deepEqual(c.resourceKeys, rkConfig.resourceKeys);
  assert.deepEqual(c.resourceKeySecret, secret);
});

test("resourceKeys entries are validated and name the entry", (t) => {
  t.after(() => delete process.env.RESOURCE_KEY_SECRET);
  process.env.RESOURCE_KEY_SECRET = Buffer.alloc(32).toString("base64url");
  const entry = "https://code.rkroll.com/mcp";
  const keys = (v: unknown) => ({ ...rkConfig, resourceKeys: { [entry]: v } });
  assert.throws(() => load({ ...rkConfig, resourceKeys: { "https://other.rkroll.com/mcp": jwk } }), /"resourceKeys" entry "https:\/\/other.rkroll.com\/mcp"/);
  for (const bad of [{ ...jwk, kty: "EC" }, { ...jwk, crv: "Ed25519" }, { ...jwk, x: undefined }, { ...jwk, x: "A".repeat(10) }, { ...jwk, kid: "" }, { ...jwk, kid: undefined }, null]) {
    assert.throws(() => load(keys(bad)), /"resourceKeys" entry "https:\/\/code.rkroll.com\/mcp"/, JSON.stringify(bad));
  }
});

test("resourceKeys needs a 32-byte RESOURCE_KEY_SECRET", (t) => {
  t.after(() => delete process.env.RESOURCE_KEY_SECRET);
  delete process.env.RESOURCE_KEY_SECRET;
  assert.throws(() => load(rkConfig), /RESOURCE_KEY_SECRET/);
  process.env.RESOURCE_KEY_SECRET = Buffer.alloc(31).toString("base64url");
  assert.throws(() => load(rkConfig), /RESOURCE_KEY_SECRET/);
});
