import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { LOOPBACK_HOSTS } from "./clients.ts";
import type { Jwk } from "./keys.ts";

export type Config = {
  issuer: string;
  host: string;
  port: number;
  dbPath: string;
  origins: string[];
  scopes: string[];
  trustProxy: boolean;
  resourceKeys: Record<string, Jwk>;
  resourceKeySecret: Buffer | null;
  storeSecret: Buffer;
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

const parsesAsPublicKey = (k: Jwk): boolean => {
  try {
    createPublicKey({ key: k, format: "jwk" });
    return true;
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
  const keys: Record<string, Jwk> = c.resourceKeys ?? {};
  for (const [resource, k] of Object.entries(keys)) {
    const entry = `config: "resourceKeys" entry ${JSON.stringify(resource)}`;
    if (!c.origins.includes(URL.canParse(resource) ? new URL(resource).origin : "")) throw new Error(`${entry} must be a resource on an origin in "origins"`);
    if (k?.kty !== "OKP" || k.crv !== "X25519" || typeof k.x !== "string" || typeof k.kid !== "string" || !k.kid || !parsesAsPublicKey(k)) {
      throw new Error(`${entry} must be an X25519 public JWK with kty, crv, x and a non-empty kid`);
    }
  }
  let resourceKeySecret: Buffer | null = null;
  if (Object.keys(keys).length > 0) {
    resourceKeySecret = Buffer.from(process.env.RESOURCE_KEY_SECRET ?? "", "base64url");
    if (resourceKeySecret.length !== 32) throw new Error("config: RESOURCE_KEY_SECRET must be 32 random bytes, base64url");
  }
  const storeSecret = Buffer.from(process.env.STORE_SECRET ?? "", "base64url");
  if (storeSecret.length !== 32) throw new Error("config: STORE_SECRET must be 32 random bytes, base64url");
  const m = c.mail;
  if (m === null || typeof m !== "object") throw new Error(`config: "mail" must be an object`);
  if (m.transport === "smtp") {
    m.user ??= process.env.AUTH_EMAIL;
    m.pass ??= process.env.AUTH_PASS;
    check(m, { from: "string", host: "string", port: "integer", secure: "boolean" }, "mail.");
    if (m.user !== undefined) check(m, { user: "string", pass: "string" }, "mail.");
  } else if (m.transport === "file") check(m, { from: "string", path: "string" }, "mail.");
  else throw new Error(`config: mail.transport must be "smtp" or "file"`);
  return { ...c, issuer: c.issuer.replace(/\/$/, ""), resourceKeys: keys, resourceKeySecret, storeSecret };
}
