#!/usr/bin/env node
import type { DatabaseSync } from "node:sqlite";
import { loadConfig } from "./config.ts";
import { now } from "./crypto.ts";
import { openDb } from "./db.ts";
import { listGrants, revokeClientGrants, revokeGrant, revokeUserGrants } from "./grants.ts";
import { rotateKey } from "./keys.ts";

const USAGE = `usage: simple-oauth-admin <command>
  clients list | clients revoke CLIENT_ID
  grants list | grants revoke GRANT_ID | grants revoke-user EMAIL
  keys rotate`;

const time = (t: number | null) => (t === null ? "" : new Date(t * 1000).toISOString());

export function runAdmin(db: DatabaseSync, storeSecret: Buffer, argv: string[], out: (s: string) => void): number {
  const [group, action, arg] = argv;
  const key = `${group} ${action}`;
  const needsArg = ["clients revoke", "grants revoke", "grants revoke-user"].includes(key);
  const known = needsArg || ["clients list", "grants list", "keys rotate"].includes(key);
  if (!known || (needsArg && !arg) || argv.length > (needsArg ? 3 : 2)) {
    out(USAGE);
    return 2;
  }
  const at = now();
  switch (key) {
    case "clients list":
      for (const c of db.prepare("SELECT client_id, client_name FROM clients ORDER BY created_at").all()) {
        out(`${c.client_id}\tregistered\t${c.client_name ?? ""}`);
      }
      for (const c of db.prepare(
        `SELECT client_id FROM grants UNION SELECT client_id FROM consents
         EXCEPT SELECT client_id FROM clients ORDER BY client_id`,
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
        out([g.id, g.user_hash.slice(0, 12), g.client_id, g.resource, g.scope, time(g.created_at), time(g.revoked_at)].join("\t"));
      }
      return 0;
    case "grants revoke":
      return revokeGrant(db, arg!, at) ? 0 : 1;
    case "grants revoke-user": {
      const n = revokeUserGrants(db, storeSecret, arg!.trim().toLowerCase(), at);
      out(String(n));
      return n ? 0 : 1;
    }
    default:
      out(rotateKey(db, at));
      return 0;
  }
}

if (import.meta.main) {
  const cfg = loadConfig();
  process.exitCode = runAdmin(openDb(cfg.dbPath, cfg.storeSecret), cfg.storeSecret, process.argv.slice(2), console.log);
}
