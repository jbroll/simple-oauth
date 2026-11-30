import type { DatabaseSync } from "node:sqlite";
import { readCapped, withTimeout } from "./clients.ts";
import { now } from "./crypto.ts";
import { signJwt } from "./keys.ts";

export type CheckResult = "allowed" | "denied" | "error";
export type UserCheck = (email: string, resource: string) => Promise<CheckResult>;

const CHECK_TTL = 60;
const MAX_BYTES = 1024;

// Same derivation as the kit's userCheckUrl; deploys ship src/ without kit/.
export const userCheckUrl = (resource: string): string => {
  const u = new URL(resource);
  return `${u.origin}/.well-known/oauth-user-check${u.pathname === "/" ? "" : u.pathname}${u.search}`;
};

// typ differs from at+jwt so a resource server never accepts a check JWT as an access token.
export const signUserCheck = (db: DatabaseSync, iss: string, aud: string, sub: string, at = now()): string =>
  signJwt(db, "user-check+jwt", { iss, aud, sub, iat: at, exp: at + CHECK_TTL });

const fail = (reason: string): never => {
  throw new Error(reason);
};

async function ask(url: string, jwt: string, fetchImpl: typeof fetch, signal: AbortSignal): Promise<CheckResult> {
  const res = await fetchImpl(url, { headers: { Authorization: `Bearer ${jwt}` }, redirect: "error", signal });
  if (res.status !== 200) {
    await res.body?.cancel();
    fail("http-status");
  }
  const text = (await readCapped(res, MAX_BYTES)) ?? fail("too-large");
  let allowed: unknown;
  try {
    allowed = JSON.parse(text)?.allowed;
  } catch {
    fail("bad-json");
  }
  if (typeof allowed !== "boolean") fail("bad-answer");
  return allowed ? "allowed" : "denied";
}

const REASONS = new Set(["http-status", "too-large", "bad-json", "bad-answer"]);

export const createUserCheck = (db: DatabaseSync, issuer: string, fetchImpl: typeof fetch = fetch, timeoutMs = 5000): UserCheck =>
  (email, resource) =>
    withTimeout((signal) => ask(userCheckUrl(resource), signUserCheck(db, issuer, resource, email), fetchImpl, signal), timeoutMs)
      .catch((err) => {
        const msg = err instanceof Error ? err.message : "";
        const reason = REASONS.has(msg) ? msg : err instanceof Error && err.name === "TimeoutError" ? "timeout" : "fetch-error";
        console.error(`user check failed host=${URL.parse(resource)?.host ?? "-"} reason=${reason}`);
        return "error" as const;
      });
