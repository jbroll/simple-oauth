import type { IncomingMessage, ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { now, randomToken, sha256 } from "./crypto.ts";
import { openSeal, seal } from "./seal.ts";

// `id` is the raw cookie value: the database holds only its hash, and it is the key to the sealed address.
export type Session = { id: string; idHash: string; csrf: string; email: string | null };

const SESSION_TTL = 86400;

export function getSession(db: DatabaseSync, req: IncomingMessage, at = now()): Session | null {
  const id = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
  if (!id) return null;
  const row = db.prepare("SELECT id_hash, csrf, email_sealed FROM sessions WHERE id_hash = ? AND expires_at > ?")
    .get(sha256(id), at) as { id_hash: string; csrf: string; email_sealed: Uint8Array | null } | undefined;
  if (!row) return null;
  const email = row.email_sealed ? openSeal(id, "session", row.email_sealed) : null;
  if (row.email_sealed && !email) return null;
  return { id, idHash: row.id_hash, csrf: row.csrf, email };
}

export function newSession(db: DatabaseSync, res: ServerResponse, email: string | null, at = now()): Session {
  const id = randomToken();
  const s = { id, idHash: sha256(id), csrf: randomToken(), email };
  db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(at);
  db.prepare("INSERT INTO sessions (id_hash, csrf, email_sealed, expires_at) VALUES (?, ?, ?, ?)")
    .run(s.idHash, s.csrf, email === null ? null : seal(id, "session", email), at + SESSION_TTL);
  res.setHeader("Set-Cookie", `sid=${id}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL}`);
  return s;
}

export function endSession(db: DatabaseSync, idHash: string): void {
  db.prepare("DELETE FROM sessions WHERE id_hash = ?").run(idHash);
  db.prepare("DELETE FROM email_logins WHERE session_hash = ?").run(idHash);
}
