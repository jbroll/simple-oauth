import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { migrate } from "./migrate.ts";
import { SCHEMA } from "./schema.ts";

export function openDb(path: string, storeSecret: Buffer, log: (s: string) => void = console.error): DatabaseSync {
  mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path, { timeout: 5000 });
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;");
  migrate(db, storeSecret, log);
  db.exec(SCHEMA);
  return db;
}
