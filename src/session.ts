import type { IncomingMessage, ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { now, randomToken, sha256 } from "./crypto.ts";

export type Session = { idHash: string; csrf: string; email: string | null };

const SESSION_TTL = 86400;

export function getSession(db: DatabaseSync, req: IncomingMessage, at = now()): Session | null {
  const id = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
  if (!id) return null;
  const row = db.prepare("SELECT id_hash, csrf, email FROM sessions WHERE id_hash = ? AND expires_at > ?")
    .get(sha256(id), at) as { id_hash: string; csrf: string; email: string | null } | undefined;
  return row ? { idHash: row.id_hash, csrf: row.csrf, email: row.email } : null;
}

export function newSession(db: DatabaseSync, res: ServerResponse, email: string | null, at = now()): Session {
  const id = randomToken();
  const s = { idHash: sha256(id), csrf: randomToken(), email };
  db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(at);
  db.prepare("INSERT INTO sessions (id_hash, csrf, email, expires_at) VALUES (?, ?, ?, ?)")
    .run(s.idHash, s.csrf, email, at + SESSION_TTL);
  res.setHeader("Set-Cookie", `sid=${id}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL}`);
  return s;
}

export function endSession(db: DatabaseSync, idHash: string): void {
  db.prepare("DELETE FROM sessions WHERE id_hash = ?").run(idHash);
  db.prepare("DELETE FROM email_logins WHERE session_hash = ?").run(idHash);
}
