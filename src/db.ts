import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { migrate } from "./migrate.ts";

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS clients(client_id TEXT PRIMARY KEY, client_name TEXT, redirect_uris TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS keys(kid TEXT PRIMARY KEY, private_jwk TEXT NOT NULL, public_jwk TEXT NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER);
CREATE TABLE IF NOT EXISTS sessions(id_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, email_sealed BLOB, expires_at INTEGER NOT NULL);
DROP TABLE IF EXISTS email_codes;
CREATE TABLE IF NOT EXISTS email_logins(session_hash TEXT PRIMARY KEY, email_by_session BLOB NOT NULL, email_by_link BLOB NOT NULL, code_hash TEXT NOT NULL, link_hash TEXT NOT NULL UNIQUE, client_name TEXT NOT NULL, client_host TEXT NOT NULL, resource TEXT NOT NULL, ip TEXT NOT NULL, user_agent TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, approved_at INTEGER);
CREATE TABLE IF NOT EXISTS consents(consent_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS auth_codes(code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, email_sealed BLOB NOT NULL, redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, expires_at INTEGER NOT NULL, used_grant_id TEXT);
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, user_hash TEXT NOT NULL, client_id TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS refresh_tokens(token_hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants(id), email_sealed BLOB NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
`;

export function openDb(path: string, storeSecret: Buffer, log: (s: string) => void = console.error): DatabaseSync {
  mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path, { timeout: 5000 });
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;");
  migrate(db, storeSecret, log);
  db.exec(SCHEMA);
  return db;
}
