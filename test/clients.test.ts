import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../src/db.ts";
import { MAX_CLIENT_NAME, redirectAllowed,redirectMatches, registerClient, resolveClient, resourceAllowed } from "../src/clients.ts";

const tmpDb = () => openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"));
const cimdId = "https://app.example.com/oauth/client.json";
const publicLookup = async () => [{ address: "93.184.216.34", family: 4 }];
const jsonFetch = (doc: unknown) => async () => new Response(JSON.stringify(doc));
const validDoc = { client_id: cimdId, client_name: "App", redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] };

test("redirectAllowed accepts the allowlist", () => {
  for (const u of [
    "https://claude.ai/api/mcp/auth_callback",
    "http://localhost:3118/callback",
    "http://127.0.0.1/cb",
    "https://code.rkroll.com/x",
    "https://rkroll.com/",
  ]) assert.equal(redirectAllowed(u), true, u);
});

test("redirectAllowed rejects everything else", () => {
  for (const u of [
    "https://claude.ai/other",
    "http://code.rkroll.com/x",
    "https://evilrkroll.com/",
    "https://rkroll.com.evil.com/",
    "https://localhost/x",
    "https://code.rkroll.com/x#f",
    "https://user@code.rkroll.com/x",
    "javascript:alert(1)",
    "not a url",
  ]) assert.equal(redirectAllowed(u), false, u);
});

test("redirectMatches is exact except loopback port", () => {
  assert.equal(redirectMatches(["http://localhost/callback"], "http://localhost:3118/callback"), true);
  assert.equal(redirectMatches(["https://code.rkroll.com/cb"], "https://code.rkroll.com/cb/"), false);
});

test("resourceAllowed accepts canonical https URLs on the domain only", () => {
  for (const r of ["https://code.rkroll.com/mcp", "https://rkroll.com/", "https://a.b.rkroll.com/x"]) {
    assert.equal(resourceAllowed(r, "rkroll.com"), true, r);
  }
  for (const r of [
    "http://code.rkroll.com/mcp", "https://evilrkroll.com/mcp", "https://rkroll.com.evil.com/mcp",
    "https://code.rkroll.com/mcp?x=1", "https://code.rkroll.com/mcp#f", "https://u@code.rkroll.com/mcp",
    "https://Code.rkroll.com/mcp", "https://code.rkroll.com:443/mcp", "https://rkroll.com", "not a url",
  ]) {
    assert.equal(resourceAllowed(r, "rkroll.com"), false, r);
  }
  assert.equal(resourceAllowed("http://127.0.0.1:9100/mcp", "127.0.0.1"), true);
  assert.equal(resourceAllowed("http://127.0.0.1:9100/mcp", "rkroll.com"), false);
  assert.equal(redirectMatches(["https://code.rkroll.com/cb"], "https://code.rkroll.com/cb"), true);
  assert.equal(redirectMatches(["https://code.rkroll.com:8443/cb"], "https://code.rkroll.com/cb"), false);
  assert.equal(redirectMatches(["http://localhost/callback"], "http://127.0.0.1:3118/callback"), false);
});

test("registerClient stores a public client", () => {
  const db = tmpDb();
  const r = registerClient(db, { client_name: "CLI", redirect_uris: ["http://localhost/callback"] });
  assert.equal(r.status, 201);
  const json = r.json as Record<string, unknown>;
  assert.equal(typeof json.client_id, "string");
  assert.equal(json.token_endpoint_auth_method, "none");
  assert.deepEqual(json.grant_types, ["authorization_code", "refresh_token"]);
  assert.deepEqual(json.response_types, ["code"]);
  assert.equal(typeof json.client_id_issued_at, "number");
  const row = db.prepare("SELECT * FROM clients WHERE client_id = ?").get(json.client_id as string);
  assert.equal(row?.client_name, "CLI");
  assert.equal(row?.redirect_uris, '["http://localhost/callback"]');
});

test("registerClient keeps the first 100 characters of client_name", () => {
  const db = tmpDb();
  const r = registerClient(db, { client_name: "x".repeat(500), redirect_uris: ["http://localhost/callback"] });
  const row = db.prepare("SELECT client_name FROM clients WHERE client_id = ?").get((r.json as { client_id: string }).client_id);
  assert.equal(row?.client_name, "x".repeat(MAX_CLIENT_NAME));
});

test("registerClient rejects bad metadata", () => {
  const db = tmpDb();
  const cases: [unknown, string][] = [
    [{}, "invalid_redirect_uri"],
    [null, "invalid_redirect_uri"],
    [{ redirect_uris: [] }, "invalid_redirect_uri"],
    [{ redirect_uris: ["https://evil.com/cb"] }, "invalid_redirect_uri"],
    [{ redirect_uris: ["http://localhost/cb"], token_endpoint_auth_method: "client_secret_basic" }, "invalid_client_metadata"],
    [{ redirect_uris: ["http://localhost/cb"], grant_types: ["authorization_code", "client_credentials"] }, "invalid_client_metadata"],
  ];
  for (const [body, error] of cases) {
    const r = registerClient(db, body);
    assert.equal(r.status, 400, JSON.stringify(body));
    assert.deepEqual(r.json, { error });
  }
  assert.equal(db.prepare("SELECT count(*) AS n FROM clients").get()?.n, 0);
});

test("resolveClient fetches a valid CIMD document", async () => {
  const c = await resolveClient(tmpDb(), cimdId, jsonFetch(validDoc), publicLookup);
  assert.deepEqual(c, { ...validDoc, metadataHost: "app.example.com" });
});

test("resolveClient rejects a client_id mismatch", async () => {
  const doc = { ...validDoc, client_id: "https://other.example.com/c.json" };
  assert.equal(await resolveClient(tmpDb(), cimdId, jsonFetch(doc), publicLookup), null);
});

test("resolveClient rejects disallowed redirects and auth methods", async () => {
  for (const doc of [
    { ...validDoc, redirect_uris: ["https://evil.com/cb"] },
    { ...validDoc, redirect_uris: [] },
    { ...validDoc, token_endpoint_auth_method: "private_key_jwt" },
  ]) assert.equal(await resolveClient(tmpDb(), cimdId, jsonFetch(doc), publicLookup), null);
});

test("resolveClient rejects a body over 10 KB", async () => {
  const big = { ...validDoc, pad: "x".repeat(20 * 1024) };
  assert.equal(await resolveClient(tmpDb(), cimdId, jsonFetch(big), publicLookup), null);
});

test("resolveClient refuses hosts resolving to private addresses without fetching", async () => {
  let fetched = false;
  const fetchImpl = async () => {
    fetched = true;
    return new Response(JSON.stringify(validDoc));
  };
  for (const address of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:a00:1"]) {
    const lookup = async () => [{ address: "93.184.216.34", family: 4 }, { address, family: address.includes(":") ? 6 : 4 }];
    assert.equal(await resolveClient(tmpDb(), cimdId, fetchImpl, lookup), null, address);
  }
  assert.equal(fetched, false);
});

test("resolveClient rejects bad CIMD URLs without lookup", async () => {
  let looked = false;
  const lookup = async () => {
    looked = true;
    return [{ address: "93.184.216.34", family: 4 }];
  };
  for (const id of [
    "https://10.0.0.1/x",
    "https://[::1]/x",
    "https://localhost/x",
    "https://app.example.com/",
    "https://app.example.com:8443/c.json",
    "https://app.example.com/c.json#f",
    "https://u:p@app.example.com/c.json",
  ]) assert.equal(await resolveClient(tmpDb(), id, jsonFetch({ ...validDoc, client_id: id }), lookup), null, id);
  assert.equal(looked, false);
});

test("resolveClient gives up on a hung fetch", async () => {
  const start = Date.now();
  const hung = () => new Promise<Response>(() => {});
  assert.equal(await resolveClient(tmpDb(), cimdId, hung, publicLookup, 50), null);
  assert.ok(Date.now() - start < 1000);
});

test("a failing resolve logs host and reason, never the body", async (t) => {
  const err = t.mock.method(console, "error", () => {});
  const secret = "SECRET-BODY-TEXT";
  assert.equal(await resolveClient(tmpDb(), cimdId, async () => new Response(secret), publicLookup), null);
  assert.equal(err.mock.callCount(), 1);
  const line = String(err.mock.calls[0].arguments[0]);
  assert.match(line, /app\.example\.com/);
  assert.match(line, /bad-json/);
  assert.ok(!line.includes(secret));
});

test("resolveClient reads registered clients from the table", async () => {
  const db = tmpDb();
  assert.equal(await resolveClient(db, "unknown-id"), null);
  const { json } = registerClient(db, { redirect_uris: ["http://localhost/callback"] });
  const id = (json as { client_id: string }).client_id;
  assert.deepEqual(await resolveClient(db, id), { client_id: id, client_name: undefined, redirect_uris: ["http://localhost/callback"] });
});
