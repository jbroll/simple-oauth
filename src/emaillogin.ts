import { randomInt } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { now, randomToken, safeEqual, sha256 } from "./crypto.ts";
import type { Mailer } from "./mail.ts";
import { openSeal, seal } from "./seal.ts";
import type { UserCheck } from "./usercheck.ts";

const TTL = 600;
const MAX_ATTEMPTS = 5;
const MAX_USER_AGENT = 200;

export type LoginStatus = "approved" | "pending" | "gone";
export type LoginRequest = { clientName: string; clientHost: string; resource: string; ip: string; userAgent: string };
export type LinkView = LoginRequest & { email: string; ageSeconds: number };

type Row = {
  session_hash: string; email_by_session: Uint8Array; email_by_link: Uint8Array; code_hash: string;
  client_name: string; client_host: string; resource: string; ip: string; user_agent: string; expires_at: number; attempts: number; approved_at: number | null;
};

const hashCode = (sessionHash: string, code: string) => sha256(sessionHash + ":" + code);

const del = (db: DatabaseSync, sessionHash: string) =>
  db.prepare("DELETE FROM email_logins WHERE session_hash = ?").run(sessionHash);

// Expired rows count as gone.
function bySession(db: DatabaseSync, sessionHash: string, at: number): Row | null {
  const row = db.prepare("SELECT * FROM email_logins WHERE session_hash = ?").get(sessionHash) as Row | undefined;
  if (!row) return null;
  if (row.expires_at > at) return row;
  del(db, sessionHash);
  return null;
}

function insert(db: DatabaseSync, sid: string, email: string, codeHash: string, linkToken: string, req: LoginRequest, at: number) {
  email = email.trim().toLowerCase();
  db.prepare(`INSERT OR REPLACE INTO email_logins
    (session_hash, email_by_session, email_by_link, code_hash, link_hash, client_name, client_host, resource, ip, user_agent,
     expires_at, attempts, approved_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)`)
    .run(sha256(sid), seal(sid, "login-session", email), seal(linkToken, "login-link", email), codeHash, sha256(linkToken),
      req.clientName, req.clientHost, req.resource, req.ip, req.userAgent.slice(0, MAX_USER_AGENT), at + TTL);
}

// A request that can never sign in: no code matches an empty hash, and its link token is never sent.
// /login/wait reports it as pending, like a real one.
export function deadLogin(db: DatabaseSync, sid: string, email: string, req: LoginRequest, at = now()): void {
  insert(db, sid, email, "", randomToken(), req, at);
}

// Callers must not await this: the response would then reveal whether the app allows the address.
// The row is written before the check, so /login/wait answers the same way for every address.
export async function startEmailLogin(
  db: DatabaseSync, mailer: Mailer, check: UserCheck, issuer: string, sid: string, email: string,
  req: LoginRequest, at = now(),
): Promise<void> {
  email = email.trim().toLowerCase();
  const sessionHash = sha256(sid);
  const code = String(randomInt(0, 1e6)).padStart(6, "0");
  const token = randomToken();
  insert(db, sid, email, hashCode(sessionHash, code), token, req, at);
  if ((await check(email, req.resource)) !== "allowed") {
    // Scoped to this request's link: a newer request from the same session may have replaced the row.
    db.prepare("UPDATE email_logins SET code_hash = '' WHERE session_hash = ? AND link_hash = ?").run(sessionHash, sha256(token));
    return;
  }
  const link = `${issuer}/login/link?t=${token}`;
  await mailer(email, `Sign in to ${new URL(req.resource).host}`,
    `Open this link to sign in:\n${link}\n\nOr enter this code in the window where you started: ${code}\n\n` +
    "The link and the code expire in 10 minutes. If you did not try to sign in, you can ignore this email.")
    .catch(() => console.error(`mail send failed for domain ${email.split("@")[1]}`));
}

export function verifyEmailCode(db: DatabaseSync, sid: string, code: string, at = now()): string | null {
  const sessionHash = sha256(sid);
  const row = bySession(db, sessionHash, at);
  if (!row || row.approved_at !== null) return null;
  if (/^\d{6}$/.test(code) && safeEqual(row.code_hash, hashCode(sessionHash, code))) {
    del(db, sessionHash);
    return openSeal(sid, "login-session", row.email_by_session);
  }
  if (row.attempts + 1 >= MAX_ATTEMPTS) del(db, sessionHash);
  else db.prepare("UPDATE email_logins SET attempts = attempts + 1 WHERE session_hash = ?").run(sessionHash);
  return null;
}

// Read-only, so a mail scanner that prefetches the link changes nothing.
export function findLink(db: DatabaseSync, token: string, at = now()): LinkView | null {
  const row = db.prepare("SELECT * FROM email_logins WHERE link_hash = ? AND approved_at IS NULL AND expires_at > ?")
    .get(sha256(token), at) as Row | undefined;
  const email = row && openSeal(token, "login-link", row.email_by_link);
  return row && email
    ? {
      clientName: row.client_name, clientHost: row.client_host, resource: row.resource, ip: row.ip, userAgent: row.user_agent,
      email, ageSeconds: at - (row.expires_at - TTL),
    }
    : null;
}

// Returns the request's session hash, also when it was already approved, so a second press of Sign in
// gets the same answer. Null once the request is used up or expired.
export function approveLink(db: DatabaseSync, token: string, at = now()): string | null {
  db.prepare("UPDATE email_logins SET approved_at = ? WHERE link_hash = ? AND approved_at IS NULL AND expires_at > ?")
    .run(at, sha256(token), at);
  const row = db.prepare("SELECT session_hash FROM email_logins WHERE link_hash = ? AND expires_at > ?")
    .get(sha256(token), at) as { session_hash: string } | undefined;
  return row?.session_hash ?? null;
}

export function loginStatus(db: DatabaseSync, sessionHash: string, at = now()): LoginStatus {
  const row = bySession(db, sessionHash, at);
  return !row ? "gone" : row.approved_at === null ? "pending" : "approved";
}

// Returns the email of an approved request and uses the request up.
export function completeLogin(db: DatabaseSync, sid: string, at = now()): string | null {
  const row = bySession(db, sha256(sid), at);
  if (!row || row.approved_at === null) return null;
  del(db, row.session_hash);
  return openSeal(sid, "login-session", row.email_by_session);
}
