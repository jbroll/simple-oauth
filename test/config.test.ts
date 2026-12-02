import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.ts";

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
