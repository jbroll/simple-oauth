import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../src/db.ts";
import { runAdmin } from "../src/admin.ts";
import { activeKey } from "../src/keys.ts";
import { recordConsent } from "../src/grants.ts";
import { userHash } from "../src/seal.ts";

const STORE = Buffer.alloc(32, 7);
const A = userHash(STORE, "a@example.com");

const setup = (storeSecret = STORE) => {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), STORE);
  const lines: string[] = [];
  const run = (...argv: string[]) => runAdmin(db, storeSecret, argv, (s) => lines.push(s));
  const grant = (id: string, user: string, clientId = "c1") =>
    db.prepare("INSERT INTO grants (id, user_hash, client_id, resource, scope, created_at) VALUES (?, ?, ?, 'r', 'mcp', 1)")
      .run(id, user, clientId);
  return { db, lines, run, grant };
};

const revoked = (db: ReturnType<typeof openDb>, id: string) =>
  db.prepare("SELECT revoked_at FROM grants WHERE id = ?").get(id)!.revoked_at !== null;

test("clients revoke removes the registration and revokes its grants", () => {
  const { db, lines, run, grant } = setup();
  db.prepare("INSERT INTO clients (client_id, client_name, redirect_uris, created_at) VALUES ('c1', 'One', '[]', 1)").run();
  grant("g1", A, "https://cimd.example/c");
  grant("g2", A, "c1");
  run("clients", "list");
  assert.match(lines.join("\n"), /c1/);
  assert.match(lines.join("\n"), /https:\/\/cimd\.example\/c/);
  assert.equal(run("clients", "revoke", "c1"), 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM clients").get()!.n, 0);
  assert.notEqual(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g2'").get()!.revoked_at, null);
  assert.equal(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g1'").get()!.revoked_at, null);
});

test("clients list shows a metadata-document client that has consents but no grants", () => {
  const { db, lines, run } = setup();
  recordConsent(db, STORE, "a@example.com", "https://cimd.example/c", "r", 1);
  run("clients", "list");
  assert.deepEqual(lines, ["https://cimd.example/c\tcimd\t"]);
  assert.equal(run("clients", "revoke", "https://cimd.example/c"), 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM consents").get()!.n, 0);
});

test("grants list and revoke", () => {
  const { db, lines, run, grant } = setup();
  grant("g1", A);
  run("grants", "list");
  assert.equal(lines[0]!.split("\t").slice(0, 3).join("\t"), `g1\t${A.slice(0, 12)}\tc1`);
  assert.ok(!lines.join("\n").includes("@"));
  assert.equal(run("grants", "revoke", "g1"), 0);
  assert.notEqual(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g1'").get()!.revoked_at, null);
  assert.equal(run("grants", "revoke", "nope"), 1);
});

test("grants revoke-user revokes that user's grants and prints the count", () => {
  const { db, lines, run, grant } = setup();
  grant("g1", A);
  grant("g2", A, "c2");
  grant("g3", userHash(STORE, "b@example.com"));
  assert.equal(run("grants", "revoke-user", "a@example.com"), 0);
  assert.deepEqual(lines, ["2"]);
  assert.deepEqual(["g1", "g2", "g3"].map((id) => revoked(db, id)), [true, true, false]);
  assert.equal(run("grants", "revoke-user", "a@example.com"), 1);
  assert.equal(run("grants", "revoke-user", "z@example.com"), 1);
  assert.deepEqual(lines, ["2", "0", "0"]);
});

test("grants revoke-user trims and lowercases the address, as sign-in does", () => {
  const { db, lines, run, grant } = setup();
  grant("g1", A);
  assert.equal(run("grants", "revoke-user", " A@Example.com "), 0);
  assert.deepEqual(lines, ["1"]);
  assert.equal(revoked(db, "g1"), true);
});

test("grants revoke-user under another STORE_SECRET matches nothing", () => {
  const { db, lines, run, grant } = setup(Buffer.alloc(32, 8));
  grant("g1", A);
  assert.equal(run("grants", "revoke-user", "a@example.com"), 1);
  assert.deepEqual(lines, ["0"]);
  assert.equal(revoked(db, "g1"), false);
});

test("keys rotate changes the active kid", () => {
  const { db, lines, run } = setup();
  const before = activeKey(db).kid;
  assert.equal(run("keys", "rotate"), 0);
  assert.notEqual(activeKey(db).kid, before);
  assert.equal(lines[0], activeKey(db).kid);
});

test("unknown command prints usage and exits 2", () => {
  const { lines, run } = setup();
  assert.equal(run("bogus"), 2);
  assert.match(lines.join("\n"), /usage/i);
  assert.equal(run("clients", "revoke"), 2);
  assert.equal(run("grants", "revoke-user"), 2);
  assert.equal(run("users", "list"), 2);
});
