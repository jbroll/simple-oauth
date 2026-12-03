import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cleanup, cleanupTick } from "../src/cleanup.ts";
import { openDb } from "../src/db.ts";
import { revokeGrant } from "../src/grants.ts";

const AT = 1000;

const setup = () => {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), Buffer.alloc(32, 7));
  const blob = Buffer.alloc(1);
  for (const [id, exp] of [["old", AT], ["new", AT + 1]] as const) {
    db.prepare("INSERT INTO sessions VALUES (?, 'csrf', NULL, ?)").run(id, exp);
    db.prepare("INSERT INTO email_logins (session_hash, email_by_session, email_by_link, code_hash, link_hash, client_name, client_host, resource, ip, user_agent, expires_at) VALUES (?, ?, ?, 'c', ?, 'App', 'h', 'r', 'ip', 'ua', ?)")
      .run(id, blob, blob, id, exp);
    db.prepare("INSERT INTO auth_codes VALUES (?, 'c1', ?, 'cb', 'ch', 'r', 'mcp', ?, NULL)").run(id, blob, exp);
  }
  const grant = (id: string) => db.prepare("INSERT INTO grants VALUES (?, 'u', 'c1', 'r', 'mcp', 1, NULL)").run(id);
  const token = (hash: string, grantId: string, exp: number, used: number | null = null) =>
    db.prepare("INSERT INTO refresh_tokens VALUES (?, ?, ?, ?, ?)").run(hash, grantId, blob, exp, used);
  return { db, grant, token };
};

const ids = (db: ReturnType<typeof openDb>, table: string, col: string) =>
  db.prepare(`SELECT ${col} AS id FROM ${table} ORDER BY ${col}`).all().map((r) => r.id);

test("cleanup deletes expired sessions, sign-in requests and auth codes", () => {
  const { db } = setup();
  cleanup(db, AT);
  assert.deepEqual(ids(db, "sessions", "id_hash"), ["new"]);
  assert.deepEqual(ids(db, "email_logins", "session_hash"), ["new"]);
  assert.deepEqual(ids(db, "auth_codes", "code_hash"), ["new"]);
});

test("cleanup deletes expired refresh tokens and keeps an unexpired used one", () => {
  const { db, grant, token } = setup();
  grant("g1");
  token("expired", "g1", AT);
  token("used", "g1", AT + 1, AT - 5);
  cleanup(db, AT);
  assert.deepEqual(ids(db, "refresh_tokens", "token_hash"), ["used"]);
  assert.deepEqual(ids(db, "grants", "id"), ["g1"]);
});

test("cleanup deletes grants left with no refresh tokens, revoked ones included, and keeps one with a live token", () => {
  const { db, grant, token } = setup();
  grant("empty");
  grant("expired");
  grant("live");
  grant("revoked");
  revokeGrant(db, "revoked", AT - 10);
  token("t1", "expired", AT);
  token("t2", "live", AT + 1);
  token("t3", "revoked", AT);
  cleanup(db, AT);
  assert.deepEqual(ids(db, "grants", "id"), ["live"]);
  assert.equal(revokeGrant(db, "revoked", AT), false);
});

test("the hourly tick logs a failure instead of throwing", () => {
  const { db } = setup();
  db.close();
  const logs: string[] = [];
  cleanupTick(db, AT, (s) => logs.push(s));
  assert.equal(logs.length, 1);
  assert.match(logs[0]!, /^cleanup failed: /);
});
