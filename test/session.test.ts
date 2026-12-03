import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";
import { openDb } from "../src/db.ts";
import { getSession, newSession } from "../src/session.ts";

const setup = () => {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), Buffer.alloc(32, 7));
  const start = (email: string | null) => {
    let cookie = "";
    const res = { setHeader: (_: string, v: string) => { cookie = v.split(";")[0]!; } } as unknown as ServerResponse;
    const s = newSession(db, res, email, 1000);
    return { s, req: { headers: { cookie } } as IncomingMessage };
  };
  return { db, start };
};

test("a signed-in session stores its address sealed and opens it with the cookie", () => {
  const { db, start } = setup();
  const { s, req } = start("a@example.com");
  const row = db.prepare("SELECT * FROM sessions").get()!;
  assert.ok(!Object.values(row).some((v) => typeof v === "string" && v.includes("@")));
  assert.ok(!Buffer.from(row.email_sealed as Uint8Array).includes("a@example.com"));
  assert.deepEqual(getSession(db, req, 1001), s);
  assert.equal(s.email, "a@example.com");
});

test("an anonymous session has no sealed address", () => {
  const { db, start } = setup();
  const { req } = start(null);
  assert.equal(db.prepare("SELECT email_sealed FROM sessions").get()!.email_sealed, null);
  assert.equal(getSession(db, req, 1001)!.email, null);
});

test("a session whose sealed address belongs to another sid is no session", () => {
  const { db, start } = setup();
  const a = start("a@example.com");
  const b = start(null);
  db.prepare("UPDATE sessions SET email_sealed = (SELECT email_sealed FROM sessions WHERE id_hash = ?) WHERE id_hash = ?")
    .run(a.s.idHash, b.s.idHash);
  assert.equal(getSession(db, b.req, 1001), null);
});
