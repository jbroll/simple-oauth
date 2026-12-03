import type { DatabaseSync } from "node:sqlite";
import { recordConsent } from "./grants.ts";
import { SCHEMA } from "./schema.ts";

type OldConsent = { email: string; client_id: string; resource: string; created_at: number };

const isOld = (db: DatabaseSync) => db.prepare("SELECT 1 FROM pragma_table_info('grants') WHERE name = 'email'").get();

// Old rows other than consents can't be sealed: the server holds only hashes of their secrets.
export function migrate(db: DatabaseSync, storeSecret: Buffer, log: (s: string) => void): void {
  if (!isOld(db)) return;
  db.exec("BEGIN IMMEDIATE");
  try {
    if (!isOld(db)) {
      db.exec("COMMIT");
      return;
    }
    const consents = db.prepare("SELECT email, client_id, resource, created_at FROM consents").all() as OldConsent[];
    for (const t of ["users", "refresh_tokens", "grants", "auth_codes", "email_logins", "sessions", "consents"]) {
      db.exec(`DROP TABLE IF EXISTS ${t}`);
    }
    db.exec(SCHEMA);
    for (const c of consents) recordConsent(db, storeSecret, c.email, c.client_id, c.resource, c.created_at);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  // VACUUM clears old addresses from free pages, the checkpoint from the WAL. Neither runs in a transaction.
  try {
    db.exec("VACUUM");
    if (db.prepare("PRAGMA wal_checkpoint(TRUNCATE)").get()!.busy) throw new Error("WAL checkpoint busy");
  } catch (e) {
    log(`migration scrub failed: ${(e as Error).message}`);
  }
}
