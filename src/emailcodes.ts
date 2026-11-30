import { randomInt } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { now, safeEqual, sha256 } from "./crypto.ts";
import type { Mailer } from "./mail.ts";
import type { UserCheck } from "./usercheck.ts";

const CODE_TTL = 600;
const MAX_ATTEMPTS = 5;

const hashCode = (sessionHash: string, code: string) => sha256(sessionHash + ":" + code);

// Callers must not await this: the response would then reveal whether the app allows the address.
export async function startEmailLogin(
  db: DatabaseSync, mailer: Mailer, check: UserCheck, sessionHash: string, email: string, resource: string, at = now(),
): Promise<void> {
  email = email.trim().toLowerCase();
  if ((await check(email, resource)) !== "allowed") return;
  const code = String(randomInt(0, 1e6)).padStart(6, "0");
  db.prepare("INSERT OR REPLACE INTO email_codes (session_hash, email, code_hash, expires_at, attempts) VALUES (?, ?, ?, ?, 0)")
    .run(sessionHash, email, hashCode(sessionHash, code), at + CODE_TTL);
  await mailer(email, "Your sign-in code", `Your sign-in code is ${code}. It expires in 10 minutes.`)
    .catch(() => console.error(`mail send failed for domain ${email.split("@")[1]}`));
}

export function verifyEmailCode(db: DatabaseSync, sessionHash: string, code: string, at = now()): string | null {
  const row = db.prepare("SELECT email, code_hash, expires_at, attempts FROM email_codes WHERE session_hash = ?")
    .get(sessionHash) as { email: string; code_hash: string; expires_at: number; attempts: number } | undefined;
  if (!row) return null;
  const del = () => db.prepare("DELETE FROM email_codes WHERE session_hash = ?").run(sessionHash);
  if (row.expires_at < at) { del(); return null; }
  if (/^\d{6}$/.test(code) && safeEqual(row.code_hash, hashCode(sessionHash, code))) {
    del();
    return row.email;
  }
  if (row.attempts + 1 >= MAX_ATTEMPTS) del();
  else db.prepare("UPDATE email_codes SET attempts = attempts + 1 WHERE session_hash = ?").run(sessionHash);
  return null;
}
