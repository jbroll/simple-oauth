import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../src/db.ts";

test("openDb turns secure_delete on", () => {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"));
  assert.equal(db.prepare("PRAGMA secure_delete").get()?.secure_delete, 1);
  db.close();
});

test("openDb is idempotent and creates all tables", () => {
  const path = join(mkdtempSync(join(tmpdir(), "so-")), "sub", "db.sqlite");
  openDb(path).close();
  const db = openDb(path);
  const names = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
    .all()
    .map((r) => r.name);
  for (const t of ["clients", "keys", "sessions", "email_logins", "consents", "auth_codes", "grants", "refresh_tokens"]) {
    assert.ok(names.includes(t), t);
  }
  assert.equal(db.prepare("PRAGMA foreign_keys").get()?.foreign_keys, 1);
});
