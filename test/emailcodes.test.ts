import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDb } from "../src/db.ts";
import { startEmailLogin, verifyEmailCode } from "../src/emailcodes.ts";
import { createMailer } from "../src/mail.ts";

const setup = () => {
  const dir = mkdtempSync(join(tmpdir(), "so-"));
  const db = openDb(join(dir, "db.sqlite"));
  db.prepare("INSERT INTO users (email, created_at) VALUES (?, ?)").run("a@example.com", 0);
  const sent: { to: string; subject: string; text: string }[] = [];
  const mailer = async (to: string, subject: string, text: string) => { sent.push({ to, subject, text }); };
  const codeOf = () => sent.at(-1)!.text.match(/\b\d{6}\b/)![0];
  return { dir, db, sent, mailer, codeOf };
};

test("allowlisted email gets one mail with a 6-digit code", async () => {
  const { db, sent, mailer } = setup();
  await startEmailLogin(db, mailer, "s1", " A@Example.com ", 1000);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, "a@example.com");
  assert.match(sent[0].text, /\b\d{6}\b/);
});

test("unknown email gets no mail and no row", async () => {
  const { db, sent, mailer } = setup();
  await startEmailLogin(db, mailer, "s1", "x@example.com", 1000);
  assert.equal(sent.length, 0);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_codes").get()!.n, 0);
});

test("correct code returns the email once", async () => {
  const { db, mailer, codeOf } = setup();
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  const code = codeOf();
  assert.equal(verifyEmailCode(db, "s1", code, 1001), "a@example.com");
  assert.equal(verifyEmailCode(db, "s1", code, 1002), null);
});

test("code from another session fails", async () => {
  const { db, mailer, codeOf } = setup();
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  assert.equal(verifyEmailCode(db, "s2", codeOf(), 1001), null);
});

test("expired code returns null and deletes the row", async () => {
  const { db, mailer, codeOf } = setup();
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  assert.equal(verifyEmailCode(db, "s1", codeOf(), 1601), null);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_codes").get()!.n, 0);
});

test("five wrong codes burn the row, even for the right code", async () => {
  const { db, mailer, codeOf } = setup();
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  const code = codeOf();
  const wrong = code === "000000" ? "111111" : "000000";
  for (let i = 0; i < 4; i++) assert.equal(verifyEmailCode(db, "s1", wrong, 1001), null);
  assert.equal(verifyEmailCode(db, "s1", "abc", 1001), null);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_codes").get()!.n, 0);
  assert.equal(verifyEmailCode(db, "s1", code, 1002), null);
});

test("a new login replaces the previous row for the session", async () => {
  const { db, mailer } = setup();
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_codes").get()!.n, 1);
});

test("the row never holds the code in plain text", async () => {
  const { db, mailer, codeOf } = setup();
  await startEmailLogin(db, mailer, "s1", "a@example.com", 1000);
  const row = db.prepare("SELECT * FROM email_codes").get()!;
  assert.ok(!JSON.stringify(row).includes(codeOf()));
});

test("mail failure is swallowed and does not log the code", async () => {
  const { db } = setup();
  const logged: string[] = [];
  const orig = console.error;
  console.error = (...a: unknown[]) => { logged.push(a.join(" ")); };
  try {
    await startEmailLogin(db, async () => { throw new Error("boom"); }, "s1", "a@example.com", 1000);
    await new Promise((r) => setImmediate(r));
  } finally {
    console.error = orig;
  }
  assert.equal(logged.length, 1);
  assert.ok(!/\d{6}/.test(logged[0]));
});

test("file mailer appends To/Subject/body blocks", async () => {
  const { dir } = setup();
  const path = join(dir, "mail.txt");
  const mailer = createMailer({ transport: "file", from: "f@example.com", path });
  await mailer("a@example.com", "Hi", "body 123456");
  await mailer("b@example.com", "Yo", "body2");
  const out = readFileSync(path, "utf8");
  assert.match(out, /To: a@example.com\nSubject: Hi\n\nbody 123456/);
  assert.match(out, /To: b@example.com/);
});
