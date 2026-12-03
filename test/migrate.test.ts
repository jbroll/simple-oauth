import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { pkceS256 } from "../src/crypto.ts";
import { openDb } from "../src/db.ts";
import { startEmailLogin, verifyEmailCode } from "../src/emaillogin.ts";
import { exchangeAuthCode, hasConsent, issueAuthCode } from "../src/grants.ts";

const STORE = Buffer.alloc(32, 7);
const RES = "https://code.example.com/mcp";
const ADDRESS_TABLES = ["sessions", "email_logins", "auth_codes", "grants", "refresh_tokens"];

// The schema at 1c7660c, plus the users table that f2266ad stopped creating but never dropped.
const OLD = `
CREATE TABLE users(email TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE clients(client_id TEXT PRIMARY KEY, client_name TEXT, redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE keys(kid TEXT PRIMARY KEY, private_jwk TEXT NOT NULL, public_jwk TEXT NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER);
CREATE TABLE sessions(id_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, email TEXT, expires_at INTEGER NOT NULL);
CREATE TABLE email_logins(session_hash TEXT PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, link_hash TEXT NOT NULL UNIQUE, client_name TEXT NOT NULL, client_host TEXT NOT NULL, resource TEXT NOT NULL, ip TEXT NOT NULL, user_agent TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, approved_at INTEGER);
CREATE TABLE consents(email TEXT, client_id TEXT, resource TEXT, created_at INTEGER NOT NULL, PRIMARY KEY(email, client_id, resource));
CREATE TABLE auth_codes(code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, email TEXT NOT NULL, redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires_at INTEGER NOT NULL, used_grant_id TEXT);
CREATE TABLE grants(id TEXT PRIMARY KEY, email TEXT NOT NULL, client_id TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE TABLE refresh_tokens(token_hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants(id), expires_at INTEGER NOT NULL, used_at INTEGER);
INSERT INTO users VALUES ('a@example.com', 1);
INSERT INTO clients VALUES ('c1', 'App', '["http://localhost/cb"]', 1);
INSERT INTO keys VALUES ('k1', '{}', '{}', 1, 2);
INSERT INTO sessions VALUES ('sh', 'csrf', 'a@example.com', 9999999999);
INSERT INTO email_logins VALUES ('lh', 'a@example.com', 'ch', 'lk', 'App', 'app.example.com', '${RES}', '192.0.2.1', 'UA', 9999999999, 0, NULL);
INSERT INTO consents VALUES ('a@example.com', 'c1', '${RES}', 11), ('b@example.com', 'c2', '${RES}', 12);
INSERT INTO auth_codes VALUES ('ah', 'c1', 'a@example.com', 'http://localhost/cb', 'chal', '${RES}', 'mcp', 9999999999, NULL);
INSERT INTO grants VALUES ('g1', 'a@example.com', 'c1', '${RES}', 'mcp', 1, NULL);
INSERT INTO refresh_tokens VALUES ('rh', 'g1', 9999999999, NULL);
`;

const fixture = () => {
  const path = join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite");
  const db = new DatabaseSync(path);
  db.exec(OLD);
  // Rows deleted before the upgrade leave their addresses in free pages, which only VACUUM clears.
  db.exec(`PRAGMA secure_delete = OFF;
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500)
    INSERT INTO sessions SELECT 'gone' || i, 'csrf', 'gone' || i || '@example.com', 1 FROM n;
    DELETE FROM sessions WHERE expires_at = 1;`);
  db.close();
  return path;
};

const count = (db: DatabaseSync, table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n;

const dump = (db: DatabaseSync) => JSON.stringify(
  db.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all().map((t) => ({
    ...t, rows: t.sql ? db.prepare(`SELECT * FROM "${t.name}"`).all() : null,
  })),
  (_, v) => (v instanceof Uint8Array ? Buffer.from(v).toString("hex") : v),
);

const schemaOf = (db: DatabaseSync) => db.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all();

test("an old database keeps consents as hashes, loses every address row and the users table", async () => {
  const path = fixture();
  const logs: string[] = [];
  const db = openDb(path, STORE, (s) => logs.push(s));
  assert.deepEqual(logs, []);

  assert.ok(hasConsent(db, STORE, "a@example.com", "c1", RES));
  assert.ok(hasConsent(db, STORE, "b@example.com", "c2", RES));
  assert.deepEqual(db.prepare("SELECT client_id, created_at FROM consents ORDER BY client_id").all().map((r) => ({ ...r })),
    [{ client_id: "c1", created_at: 11 }, { client_id: "c2", created_at: 12 }]);
  for (const t of ADDRESS_TABLES) assert.equal(count(db, t), 0, t);
  assert.equal(count(db, "clients"), 1);
  assert.equal(count(db, "keys"), 1);
  const fresh = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), STORE);
  assert.deepEqual(schemaOf(db), schemaOf(fresh));

  const sent: string[] = [];
  const req = { clientName: "App", clientHost: "app.example.com", resource: RES, ip: "192.0.2.1", userAgent: "UA" };
  await startEmailLogin(db, async (_, __, text) => { sent.push(text); }, async () => "allowed",
    "https://auth.example.com", "s1", "a@example.com", req, 1000);
  assert.equal(verifyEmailCode(db, "s1", sent[0]!.match(/\b\d{6}\b/)![0], 1001), "a@example.com");
  const verifier = "v".repeat(43);
  const code = issueAuthCode(db, {
    client_id: "c1", email: "a@example.com", redirect_uri: "http://localhost/cb",
    code_challenge: pkceS256(verifier), resource: RES, scope: "mcp",
  }, 1002);
  const r = exchangeAuthCode(db, "https://auth.example.com",
    { code, client_id: "c1", redirect_uri: "http://localhost/cb", code_verifier: verifier }, 1003,
    { resourceKeys: {}, resourceKeySecret: null, storeSecret: STORE });
  assert.ok(r.ok);
  db.close();

  for (const file of [path, `${path}-wal`]) {
    if (existsSync(file)) assert.ok(!readFileSync(file).includes("@example.com"), file);
  }
});

test("opening a migrated database again changes nothing", () => {
  const path = fixture();
  openDb(path, STORE).close();
  let db = openDb(path, STORE);
  const before = dump(db);
  db.close();
  const logs: string[] = [];
  db = openDb(path, STORE, (s) => logs.push(s));
  assert.equal(dump(db), before);
  assert.deepEqual(logs, []);
});

test("a migration that fails rolls back and leaves the old rows", (t) => {
  const path = fixture();
  const exec = DatabaseSync.prototype.exec;
  t.mock.method(DatabaseSync.prototype, "exec", function (this: DatabaseSync, sql: string) {
    if (sql === "COMMIT") throw new Error("injected commit failure");
    return exec.call(this, sql);
  });
  assert.throws(() => openDb(path, STORE), /injected commit failure/);
  t.mock.restoreAll();

  const db = new DatabaseSync(path);
  assert.ok(db.prepare("SELECT 1 FROM pragma_table_info('grants') WHERE name = 'email'").get());
  for (const t of [...ADDRESS_TABLES, "users", "clients"]) assert.equal(count(db, t), 1, t);
  assert.equal(count(db, "consents"), 2);
});

test("a database another process migrated while this one waited for the lock is left alone", (t) => {
  const path = fixture();
  const exec = DatabaseSync.prototype.exec;
  let raced = false;
  t.mock.method(DatabaseSync.prototype, "exec", function (this: DatabaseSync, sql: string) {
    if (sql === "BEGIN IMMEDIATE" && !raced) {
      raced = true;
      openDb(path, STORE).close();
    }
    return exec.call(this, sql);
  });
  const logs: string[] = [];
  const db = openDb(path, STORE, (s) => logs.push(s));
  assert.ok(raced);
  assert.deepEqual(logs, []);
  assert.ok(hasConsent(db, STORE, "a@example.com", "c1", RES));
  assert.equal(count(db, "consents"), 2);
});

test("a scrub failure is logged, the database opens, and the next open scrubs it", (t) => {
  const path = fixture();
  const exec = DatabaseSync.prototype.exec;
  t.mock.method(DatabaseSync.prototype, "exec", function (this: DatabaseSync, sql: string) {
    if (sql === "VACUUM") throw new Error("injected vacuum failure");
    return exec.call(this, sql);
  });
  const logs: string[] = [];
  let db = openDb(path, STORE, (s) => logs.push(s));
  assert.deepEqual(logs, ["migration scrub failed: injected vacuum failure"]);
  assert.ok(hasConsent(db, STORE, "a@example.com", "c1", RES));
  assert.equal(count(db, "grants"), 0);
  db.close();
  t.mock.restoreAll();
  assert.ok(readFileSync(path).includes("@example.com"));

  db = openDb(path, STORE, (s) => logs.push(s));
  assert.equal(logs.length, 1);
  assert.equal(db.prepare("PRAGMA user_version").get()!.user_version, 2);
  assert.ok(!readFileSync(path).includes("@example.com"));
});

test("a fresh database is never scrubbed", (t) => {
  const exec = t.mock.method(DatabaseSync.prototype, "exec");
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), STORE);
  assert.ok(!exec.mock.calls.some((c) => c.arguments[0] === "VACUUM"));
  assert.equal(db.prepare("PRAGMA user_version").get()!.user_version, 0);
});
