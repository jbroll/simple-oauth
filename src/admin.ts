#!/usr/bin/env node
import type { DatabaseSync } from "node:sqlite";
import { loadConfig } from "./config.ts";
import { now } from "./crypto.ts";
import { openDb } from "./db.ts";
import { listGrants, revokeClientGrants, revokeGrant } from "./grants.ts";
import { rotateKey } from "./keys.ts";

const USAGE = `usage: simple-oauth-admin <command>
  users add EMAIL | users remove EMAIL | users list
  clients list | clients revoke CLIENT_ID
  grants list | grants revoke GRANT_ID
  keys rotate`;

const time = (t: number | null) => (t === null ? "" : new Date(t * 1000).toISOString());

export function runAdmin(db: DatabaseSync, argv: string[], out: (s: string) => void): number {
  const [group, action, arg] = argv;
  const key = `${group} ${action}`;
  const needsArg = ["users add", "users remove", "clients revoke", "grants revoke"].includes(key);
  const known = needsArg || ["users list", "clients list", "grants list", "keys rotate"].includes(key);
  if (!known || (needsArg && !arg) || argv.length > (needsArg ? 3 : 2)) {
    out(USAGE);
    return 2;
  }
  const at = now();
  switch (key) {
    case "users add":
      db.prepare("INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)").run(arg!.toLowerCase(), at);
      return 0;
    case "users remove": {
      const email = arg!.toLowerCase();
      db.prepare("DELETE FROM users WHERE email = ?").run(email);
      db.prepare("DELETE FROM sessions WHERE email = ?").run(email);
      db.prepare("UPDATE grants SET revoked_at = ? WHERE email = ? AND revoked_at IS NULL").run(at, email);
      return 0;
    }
    case "users list":
      for (const u of db.prepare("SELECT email, created_at FROM users ORDER BY email").all()) {
        out(`${u.email}\t${time(u.created_at as number)}`);
      }
      return 0;
    case "clients list":
      for (const c of db.prepare("SELECT client_id, client_name FROM clients ORDER BY created_at").all()) {
        out(`${c.client_id}\tregistered\t${c.client_name ?? ""}`);
      }
      for (const c of db.prepare(
        "SELECT DISTINCT client_id FROM grants WHERE client_id NOT IN (SELECT client_id FROM clients) ORDER BY client_id",
      ).all()) {
        out(`${c.client_id}\tcimd\t`);
      }
      return 0;
    case "clients revoke":
      db.prepare("DELETE FROM clients WHERE client_id = ?").run(arg!);
      out(String(revokeClientGrants(db, arg!, at)));
      return 0;
    case "grants list":
      for (const g of listGrants(db)) {
        out([g.id, g.email, g.client_id, g.resource, g.scope, time(g.created_at), time(g.revoked_at)].join("\t"));
      }
      return 0;
    case "grants revoke":
      return revokeGrant(db, arg!, at) ? 0 : 1;
    default:
      out(rotateKey(db, at));
      return 0;
  }
}

if (import.meta.main) {
  process.exitCode = runAdmin(openDb(loadConfig().dbPath), process.argv.slice(2), console.log);
}
