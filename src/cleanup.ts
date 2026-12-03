import type { DatabaseSync } from "node:sqlite";

// A used refresh token stays until it expires, so reuse detection works for its whole lifetime.
export function cleanup(db: DatabaseSync, at: number): void {
  for (const t of ["sessions", "email_logins", "auth_codes", "refresh_tokens"]) {
    db.prepare(`DELETE FROM ${t} WHERE expires_at <= ?`).run(at);
  }
  db.exec("DELETE FROM grants WHERE id NOT IN (SELECT grant_id FROM refresh_tokens)");
}
