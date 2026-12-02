import { readFileSync } from "node:fs";
import { LOOPBACK_HOSTS } from "./clients.ts";

export type Config = {
  issuer: string;
  host: string;
  port: number;
  dbPath: string;
  origins: string[];
  scopes: string[];
  trustProxy: boolean;
  mail:
    | { transport: "smtp"; from: string; host: string; port: number; secure: boolean; user?: string; pass?: string }
    | { transport: "file"; from: string; path: string };
};

const checks: Record<string, (v: unknown) => boolean> = {
  string: (v) => typeof v === "string",
  integer: (v) => Number.isInteger(v),
  boolean: (v) => typeof v === "boolean",
  strings: (v) => Array.isArray(v) && v.every((x) => typeof x === "string"),
};

function check(obj: Record<string, unknown>, shape: Record<string, string>, prefix = ""): void {
  for (const [k, type] of Object.entries(shape)) {
    if (!checks[type]!(obj[k])) throw new Error(`config: "${prefix}${k}" must be ${type === "strings" ? "an array of strings" : `a ${type}`}`);
  }
}

const isOrigin = (e: string): boolean => {
  try {
    const u = new URL(e);
    return u.origin === e && (u.protocol === "https:" || (u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname)));
  } catch {
    return false;
  }
};

export function loadConfig(path = process.env.SIMPLE_OAUTH_CONFIG ?? "./config.json"): Config {
  const c = JSON.parse(readFileSync(path, "utf8"));
  if (c === null || typeof c !== "object") throw new Error("config: must be a JSON object");
  check(c, { issuer: "string", host: "string", port: "integer", dbPath: "string", origins: "strings", scopes: "strings", trustProxy: "boolean" });
  const bad = c.origins.find((e: string) => !isOrigin(e));
  if (bad !== undefined) throw new Error(`config: "origins" entry ${JSON.stringify(bad)} must be a bare https origin, or http on localhost, 127.0.0.1 or [::1]`);
  const m = c.mail;
  if (m === null || typeof m !== "object") throw new Error(`config: "mail" must be an object`);
  if (m.transport === "smtp") {
    m.user ??= process.env.AUTH_EMAIL;
    m.pass ??= process.env.AUTH_PASS;
    check(m, { from: "string", host: "string", port: "integer", secure: "boolean" }, "mail.");
    if (m.user !== undefined) check(m, { user: "string", pass: "string" }, "mail.");
  } else if (m.transport === "file") check(m, { from: "string", path: "string" }, "mail.");
  else throw new Error(`config: mail.transport must be "smtp" or "file"`);
  return { ...c, issuer: c.issuer.replace(/\/$/, "") };
}
