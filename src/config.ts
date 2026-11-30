import { readFileSync } from "node:fs";

export type Config = {
  issuer: string;
  host: string;
  port: number;
  dbPath: string;
  resources: string[];
  scopes: string[];
  trustProxy: boolean;
  mail:
    | { transport: "smtp"; from: string; host: string; port: number; secure: boolean; user?: string; pass?: string }
    | { transport: "file"; from: string; path: string };
};

export function loadConfig(path = process.env.SIMPLE_OAUTH_CONFIG ?? "./config.json"): Config {
  const c = JSON.parse(readFileSync(path, "utf8"));
  for (const k of ["issuer", "host", "port", "dbPath", "resources", "scopes", "trustProxy", "mail"]) {
    if (c[k] === undefined) throw new Error(`config: missing "${k}"`);
  }
  const m = c.mail;
  const needed = m.transport === "smtp" ? ["from", "host", "port", "secure"] : m.transport === "file" ? ["from", "path"] : null;
  if (!needed) throw new Error(`config: mail.transport must be "smtp" or "file"`);
  for (const k of needed) if (m[k] === undefined) throw new Error(`config: missing "mail.${k}"`);
  return { ...c, issuer: String(c.issuer).replace(/\/$/, "") };
}
