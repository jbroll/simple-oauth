import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256 } from "../src/crypto.ts";
import { openDb } from "../src/db.ts";
import {
  approveLink, completeLogin, deadLogin, findLink, loginStatus, startEmailLogin, verifyEmailCode,
} from "../src/emaillogin.ts";
import { createMailer, type Mailer } from "../src/mail.ts";
import type { UserCheck } from "../src/usercheck.ts";

const RESOURCE = "https://code.example.com/mcp";
const ISSUER = "https://auth.example.com";
const REQ = { clientName: "App", clientHost: "app.example.com", resource: RESOURCE, ip: "192.0.2.1", userAgent: "UA" };
const S1 = sha256("s1");

const setup = () => {
  const dir = mkdtempSync(join(tmpdir(), "so-"));
  const db = openDb(join(dir, "db.sqlite"), Buffer.alloc(32, 7));
  const sent: { to: string; subject: string; text: string }[] = [];
  const mailer = async (to: string, subject: string, text: string) => { sent.push({ to, subject, text }); };
  const asked: string[][] = [];
  const check: UserCheck = async (email, resource) => {
    asked.push([email, resource]);
    return email === "a@example.com" ? "allowed" : email === "e@example.com" ? "error" : "denied";
  };
  const start = (session: string, email: string, m: Mailer = mailer, req = REQ) =>
    startEmailLogin(db, m, check, ISSUER, session, email, req, 1000);
  const codeOf = () => sent.at(-1)!.text.match(/\b\d{6}\b/)![0];
  const tokenOf = () => new URL(sent.at(-1)!.text.match(/https:\S+/)![0]).searchParams.get("t")!;
  const rows = () => db.prepare("SELECT * FROM email_logins").all();
  return { dir, db, sent, asked, start, codeOf, tokenOf, rows };
};

test("an allowed email gets one mail with a link and a 6-digit code", async () => {
  const { sent, asked, start } = setup();
  await start("s1", " A@Example.com ");
  assert.deepEqual(asked, [["a@example.com", RESOURCE]]);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to, "a@example.com");
  assert.equal(sent[0].subject, "Sign in to code.example.com");
  assert.match(sent[0].text, /\b\d{6}\b/);
  assert.match(sent[0].text, new RegExp(`${ISSUER}/login/link\\?t=[A-Za-z0-9_-]{43}\\n`));
  assert.match(sent[0].text, /expire in 10 minutes/);
});

test("the client name does not appear in the email", async () => {
  const { sent, start } = setup();
  await start("s1", "a@example.com", undefined, { ...REQ, clientName: "Evil Corp" });
  assert.ok(!sent[0].subject.includes("Evil") && !sent[0].text.includes("Evil"));
});

test("a denied or errored email gets no mail, and its pending row can never sign in", async () => {
  const { db, sent, start, rows } = setup();
  await start("s1", "x@example.com");
  await start("s2", "e@example.com");
  assert.equal(sent.length, 0);
  assert.equal(loginStatus(db, S1, 1001), "pending");
  assert.deepEqual(rows().map((r) => r.code_hash), ["", ""]);
});

test("the row holds neither the code nor the link token in plain text", async () => {
  const { start, codeOf, tokenOf, rows } = setup();
  await start("s1", "a@example.com");
  const row = JSON.stringify(rows());
  assert.ok(!row.includes(codeOf()));
  assert.ok(!row.includes(tokenOf()));
});

test("the row holds the address only sealed", async () => {
  const { db, start, rows } = setup();
  await start("s1", "a@example.com");
  deadLogin(db, "s2", "b@example.com", REQ, 1000);
  for (const row of rows()) {
    for (const v of Object.values(row)) {
      assert.ok(v instanceof Uint8Array ? !Buffer.from(v).includes("@example.com") : !String(v).includes("@"));
    }
  }
});

test("a sealed address opens only with its own session and its own link", async () => {
  const { db, start, codeOf, tokenOf } = setup();
  await start("s1", "a@example.com");
  const [t1, c1] = [tokenOf(), codeOf()];
  await start("s2", "a@example.com");
  const [t2, c2] = [tokenOf(), codeOf()];
  db.prepare(`UPDATE email_logins SET email_by_session = (SELECT email_by_session FROM email_logins WHERE session_hash = ?),
    email_by_link = (SELECT email_by_link FROM email_logins WHERE session_hash = ?) WHERE session_hash = ?`)
    .run(S1, S1, sha256("s2"));
  assert.equal(findLink(db, t2, 1001), null);
  assert.equal(verifyEmailCode(db, "s2", c2, 1001), null);
  assert.equal(findLink(db, t1, 1001)!.email, "a@example.com");
  assert.equal(verifyEmailCode(db, "s1", c1, 1001), "a@example.com");
});

test("the user agent is stored truncated to 200 characters", async () => {
  const { db, start, tokenOf } = setup();
  await start("s1", "a@example.com", undefined, { ...REQ, userAgent: "x".repeat(500) });
  assert.equal(findLink(db, tokenOf(), 1001)!.userAgent.length, 200);
});

test("correct code returns the email once", async () => {
  const { db, start, codeOf } = setup();
  await start("s1", "a@example.com");
  const code = codeOf();
  assert.equal(verifyEmailCode(db, "s1", code, 1001), "a@example.com");
  assert.equal(verifyEmailCode(db, "s1", code, 1002), null);
});

test("code from another session fails", async () => {
  const { db, start, codeOf } = setup();
  await start("s1", "a@example.com");
  assert.equal(verifyEmailCode(db, "s2", codeOf(), 1001), null);
});

test("expired code returns null and deletes the row", async () => {
  const { db, start, codeOf, rows } = setup();
  await start("s1", "a@example.com");
  assert.equal(verifyEmailCode(db, "s1", codeOf(), 1601), null);
  assert.equal(rows().length, 0);
});

test("five wrong codes burn the row, even for the right code", async () => {
  const { db, start, codeOf, rows } = setup();
  await start("s1", "a@example.com");
  const code = codeOf();
  const wrong = code === "000000" ? "111111" : "000000";
  for (let i = 0; i < 4; i++) assert.equal(verifyEmailCode(db, "s1", wrong, 1001), null);
  assert.equal(verifyEmailCode(db, "s1", "abc", 1001), null);
  assert.equal(rows().length, 0);
  assert.equal(verifyEmailCode(db, "s1", code, 1002), null);
});

test("a new login replaces the previous row and its link for the session", async () => {
  const { db, start, tokenOf, rows } = setup();
  await start("s1", "a@example.com");
  const first = tokenOf();
  await start("s1", "a@example.com");
  assert.equal(rows().length, 1);
  assert.equal(findLink(db, first, 1001), null);
  assert.ok(findLink(db, tokenOf(), 1001));
});

test("findLink shows the request and changes nothing", async () => {
  const { db, start, tokenOf, rows } = setup();
  await start("s1", "a@example.com");
  const before = JSON.stringify(rows());
  assert.deepEqual(findLink(db, tokenOf(), 1061), { ...REQ, email: "a@example.com", ageSeconds: 61 });
  assert.equal(JSON.stringify(rows()), before);
  assert.equal(findLink(db, "nope", 1001), null);
});

test("approving the link makes the session approved and uses up the code; a repeat approve answers the same until completion", async () => {
  const { db, start, tokenOf, codeOf } = setup();
  await start("s1", "a@example.com");
  const token = tokenOf();
  assert.equal(loginStatus(db, S1, 1001), "pending");
  assert.equal(approveLink(db, token, 1001), S1);
  assert.equal(loginStatus(db, S1, 1002), "approved");
  assert.equal(approveLink(db, token, 1002), S1);
  assert.equal(findLink(db, token, 1002), null);
  assert.equal(verifyEmailCode(db, "s1", codeOf(), 1002), null);
  assert.equal(completeLogin(db, "s1", 1003), "a@example.com");
  assert.equal(loginStatus(db, S1, 1004), "gone");
  assert.equal(approveLink(db, token, 1004), null);
  assert.equal(completeLogin(db, "s1", 1004), null);
});

test("a dead login is pending and no code signs it in", () => {
  const { db, sent } = setup();
  deadLogin(db, "s1", "a@example.com", REQ, 1000);
  assert.equal(sent.length, 0);
  assert.equal(loginStatus(db, S1, 1001), "pending");
  for (const code of ["000000", "123456", ""]) assert.equal(verifyEmailCode(db, "s1", code, 1001), null);
});

test("a denied request whose check answers late does not blank a newer request on the same session", async () => {
  const { db, sent, codeOf } = setup();
  const mailer = async (to: string, subject: string, text: string) => { sent.push({ to, subject, text }); };
  let release!: () => void;
  const slow: UserCheck = (email) =>
    email === "x@example.com" ? new Promise((r) => { release = () => r("denied"); }) : Promise.resolve("allowed");
  const first = startEmailLogin(db, mailer, slow, ISSUER, "s1", "x@example.com", REQ, 1000);
  await startEmailLogin(db, mailer, slow, ISSUER, "s1", "a@example.com", REQ, 1001);
  release();
  await first;
  assert.equal(verifyEmailCode(db, "s1", codeOf(), 1002), "a@example.com");
});

test("completeLogin before approval returns null and keeps the request", async () => {
  const { db, start } = setup();
  await start("s1", "a@example.com");
  assert.equal(completeLogin(db, "s1", 1001), null);
  assert.equal(loginStatus(db, S1, 1001), "pending");
});

test("an expired link cannot be shown or approved, and the request is gone", async () => {
  const { db, start, tokenOf } = setup();
  await start("s1", "a@example.com");
  assert.equal(findLink(db, tokenOf(), 1600), null);
  assert.equal(approveLink(db, tokenOf(), 1600), null);
  assert.equal(loginStatus(db, S1, 1600), "gone");
});

test("using the code makes the link unusable", async () => {
  const { db, start, tokenOf, codeOf } = setup();
  await start("s1", "a@example.com");
  assert.equal(verifyEmailCode(db, "s1", codeOf(), 1001), "a@example.com");
  assert.equal(approveLink(db, tokenOf(), 1002), null);
});

test("mail failure is swallowed and logs neither the code nor the link", async () => {
  const { start } = setup();
  const logged: string[] = [];
  const orig = console.error;
  console.error = (...a: unknown[]) => { logged.push(a.join(" ")); };
  try {
    await start("s1", "a@example.com", async () => { throw new Error("boom"); });
  } finally {
    console.error = orig;
  }
  assert.equal(logged.length, 1);
  assert.ok(!/\d{6}|login\/link/.test(logged[0]));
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
