import { readFileSync } from "node:fs";

export type Config = {
  issuer: string;
  host: string;
  port: number;
  dbPath: string;
  resourceDomain: string;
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

export function loadConfig(path = process.env.SIMPLE_OAUTH_CONFIG ?? "./config.json"): Config {
  const c = JSON.parse(readFileSync(path, "utf8"));
  if (c === null || typeof c !== "object") throw new Error("config: must be a JSON object");
  check(c, { issuer: "string", host: "string", port: "integer", dbPath: "string", resourceDomain: "string", scopes: "strings", trustProxy: "boolean" });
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
