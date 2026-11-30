import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../src/db.ts";
import { runAdmin } from "../src/admin.ts";
import { activeKey } from "../src/keys.ts";

const setup = () => {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"));
  const lines: string[] = [];
  const run = (...argv: string[]) => runAdmin(db, argv, (s) => lines.push(s));
  return { db, lines, run };
};

test("users add, list and remove lowercase the email", () => {
  const { db, lines, run } = setup();
  assert.equal(run("users", "add", "Bob@Example.com"), 0);
  assert.equal(run("users", "list"), 0);
  assert.match(lines.join("\n"), /^bob@example\.com\t/m);
  db.prepare("INSERT INTO sessions (id_hash, csrf, email, expires_at) VALUES ('h', 'c', 'bob@example.com', 9999999999)").run();
  db.prepare("INSERT INTO grants (id, email, client_id, resource, scope, created_at) VALUES ('g1', 'bob@example.com', 'c1', 'r', 'mcp', 1)").run();
  assert.equal(run("users", "remove", "BOB@example.com"), 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM users").get()!.n, 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM sessions").get()!.n, 0);
  assert.notEqual(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g1'").get()!.revoked_at, null);
});

test("clients revoke removes the registration and revokes its grants", () => {
  const { db, lines, run } = setup();
  db.prepare("INSERT INTO clients (client_id, client_name, redirect_uris, created_at) VALUES ('c1', 'One', '[]', 1)").run();
  db.prepare("INSERT INTO grants (id, email, client_id, resource, scope, created_at) VALUES ('g1', 'a@example.com', 'https://cimd.example/c', 'r', 'mcp', 1)").run();
  db.prepare("INSERT INTO grants (id, email, client_id, resource, scope, created_at) VALUES ('g2', 'a@example.com', 'c1', 'r', 'mcp', 1)").run();
  run("clients", "list");
  assert.match(lines.join("\n"), /c1/);
  assert.match(lines.join("\n"), /https:\/\/cimd\.example\/c/);
  assert.equal(run("clients", "revoke", "c1"), 0);
  assert.equal(db.prepare("SELECT count(*) AS n FROM clients").get()!.n, 0);
  assert.notEqual(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g2'").get()!.revoked_at, null);
  assert.equal(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g1'").get()!.revoked_at, null);
});

test("grants list and revoke", () => {
  const { db, lines, run } = setup();
  db.prepare("INSERT INTO grants (id, email, client_id, resource, scope, created_at) VALUES ('g1', 'a@example.com', 'c1', 'r', 'mcp', 1)").run();
  run("grants", "list");
  assert.match(lines[0]!, /^g1\t/);
  assert.equal(run("grants", "revoke", "g1"), 0);
  assert.notEqual(db.prepare("SELECT revoked_at FROM grants WHERE id = 'g1'").get()!.revoked_at, null);
  assert.equal(run("grants", "revoke", "nope"), 1);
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
  assert.equal(run("users", "add"), 2);
});
