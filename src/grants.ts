import type { DatabaseSync } from "node:sqlite";
import { now, randomToken, sha256, verifyPkce } from "./crypto.ts";
import { signAccessToken, type Jwk } from "./keys.ts";
import { deriveResourceKey, wrapResourceKey } from "./resourcekey.ts";
import { consentHash, openSeal, seal, userHash } from "./seal.ts";
import type { UserCheck } from "./usercheck.ts";

export type TokenResponse = { access_token: string; token_type: "Bearer"; expires_in: 900; refresh_token: string; scope: string };
export type TokenResult = { ok: true; body: TokenResponse } | { ok: false; error: "invalid_grant" | "invalid_request" };
export type Grant = {
  id: string; user_hash: string; client_id: string; resource: string; scope: string; created_at: number; revoked_at: number | null;
};

export type ResourceKeys = { resourceKeys: Record<string, Jwk>; resourceKeySecret: Buffer | null };
const noKeys: ResourceKeys = { resourceKeys: {}, resourceKeySecret: null };
type StoreKeys = ResourceKeys & { storeSecret: Buffer };

const CODE_TTL = 60;
const REFRESH_TTL = 30 * 86400;

const invalidGrant: TokenResult = { ok: false, error: "invalid_grant" };
const invalidRequest: TokenResult = { ok: false, error: "invalid_request" };

// Commits on return, so a reuse failure still persists its grant revocation.
function tx<T>(db: DatabaseSync, fn: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
}

const revoke = (db: DatabaseSync, grantId: string, at: number) =>
  db.prepare("UPDATE grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").run(at, grantId).changes > 0;

function issueTokens(db: DatabaseSync, issuer: string, g: Grant, email: string, at: number, keys: ResourceKeys): TokenResult {
  const refresh_token = randomToken();
  db.prepare("INSERT INTO refresh_tokens (token_hash, grant_id, email_sealed, expires_at) VALUES (?, ?, ?, ?)")
    .run(sha256(refresh_token), g.id, seal(refresh_token, "refresh", email), at + REFRESH_TTL);
  const publicJwk = keys.resourceKeys[g.resource];
  const rk = publicJwk && keys.resourceKeySecret
    ? { rk: wrapResourceKey(deriveResourceKey(keys.resourceKeySecret, g.resource, email), publicJwk) }
    : {};
  const access_token = signAccessToken(
    db, { iss: issuer, sub: email, aud: g.resource, client_id: g.client_id, scope: g.scope, ...rk }, at,
  );
  return { ok: true, body: { access_token, token_type: "Bearer", expires_in: 900, refresh_token, scope: g.scope } };
}

export const hasConsent = (db: DatabaseSync, storeSecret: Buffer, email: string, clientId: string, resource: string): boolean =>
  !!db.prepare("SELECT 1 FROM consents WHERE consent_hash = ?").get(consentHash(storeSecret, email, clientId, resource));

export function recordConsent(
  db: DatabaseSync, storeSecret: Buffer, email: string, clientId: string, resource: string, at = now(),
): void {
  db.prepare("INSERT OR IGNORE INTO consents (consent_hash, client_id, created_at) VALUES (?, ?, ?)")
    .run(consentHash(storeSecret, email, clientId, resource), clientId, at);
}

export function issueAuthCode(
  db: DatabaseSync,
  p: { client_id: string; email: string; redirect_uri: string; code_challenge: string; resource: string; scope: string },
  at = now(),
): string {
  const code = randomToken();
  db.prepare(`INSERT INTO auth_codes (code_hash, client_id, email_sealed, redirect_uri, code_challenge, resource, scope, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(sha256(code), p.client_id, seal(code, "code", p.email), p.redirect_uri, p.code_challenge, p.resource, p.scope, at + CODE_TTL);
  return code;
}

export function exchangeAuthCode(
  db: DatabaseSync, issuer: string,
  p: { code: string; client_id: string; redirect_uri: string; code_verifier: string },
  at = now(), keys: StoreKeys,
): TokenResult {
  if (!p.code || !p.client_id || !p.redirect_uri || !p.code_verifier) return invalidRequest;
  return tx(db, () => {
    const row = db.prepare("SELECT * FROM auth_codes WHERE code_hash = ?").get(sha256(p.code)) as
      | { client_id: string; email_sealed: Uint8Array; redirect_uri: string; code_challenge: string; resource: string; scope: string;
          expires_at: number; used_grant_id: string | null }
      | undefined;
    if (!row) return invalidGrant;
    if (row.used_grant_id) {
      revoke(db, row.used_grant_id, at);
      return invalidGrant;
    }
    if (row.expires_at < at || row.client_id !== p.client_id || row.redirect_uri !== p.redirect_uri
      || !verifyPkce(p.code_verifier, row.code_challenge)) return invalidGrant;
    const email = openSeal(p.code, "code", row.email_sealed);
    if (!email) return invalidGrant;
    const g: Grant = {
      id: randomToken(16), user_hash: userHash(keys.storeSecret, email), client_id: row.client_id, resource: row.resource, scope: row.scope,
      created_at: at, revoked_at: null,
    };
    db.prepare("INSERT INTO grants (id, user_hash, client_id, resource, scope, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(g.id, g.user_hash, g.client_id, g.resource, g.scope, at);
    db.prepare("UPDATE auth_codes SET used_grant_id = ? WHERE code_hash = ?").run(g.id, sha256(p.code));
    return issueTokens(db, issuer, g, email, at, keys);
  });
}

export async function refresh(
  db: DatabaseSync, issuer: string, p: { refresh_token: string; client_id: string }, check: UserCheck, at = now(), keys = noKeys,
): Promise<TokenResult> {
  if (!p.refresh_token) return invalidRequest;
  const hash = sha256(p.refresh_token);
  const found = tx(db, (): TokenResult | (Grant & { email: string }) => {
    const row = db.prepare(`SELECT r.expires_at AS token_expires_at, r.used_at, r.email_sealed, g.* FROM refresh_tokens r
      JOIN grants g ON g.id = r.grant_id WHERE r.token_hash = ?`).get(hash) as
      | (Grant & { token_expires_at: number; used_at: number | null; email_sealed: Uint8Array })
      | undefined;
    if (row && row.used_at !== null) {
      revoke(db, row.id, at);
      return invalidGrant;
    }
    if (!p.client_id) return invalidRequest;
    if (!row || row.client_id !== p.client_id) return invalidGrant;
    if (row.revoked_at !== null || row.token_expires_at < at) return invalidGrant;
    const email = openSeal(p.refresh_token, "refresh", row.email_sealed);
    if (!email) {
      revoke(db, row.id, at);
      return invalidGrant;
    }
    return { ...row, email };
  });
  if ("ok" in found) return found;
  // The token is spent only after the check, so a check error leaves it usable for a retry.
  const verdict = await check(found.email, found.resource);
  if (verdict === "denied") revoke(db, found.id, at);
  if (verdict !== "allowed") return invalidGrant;
  return tx(db, () => {
    const spent = db.prepare(`UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL
      AND grant_id IN (SELECT id FROM grants WHERE revoked_at IS NULL)`).run(at, hash).changes;
    // Spent by a concurrent refresh while the check ran: the same reuse that revokes above.
    if (!spent) {
      revoke(db, found.id, at);
      return invalidGrant;
    }
    return issueTokens(db, issuer, found, found.email, at, keys);
  });
}

export const listGrants = (db: DatabaseSync): Grant[] =>
  db.prepare("SELECT id, user_hash, client_id, resource, scope, created_at, revoked_at FROM grants ORDER BY created_at")
    .all() as Grant[];

export const revokeGrant = (db: DatabaseSync, id: string, at = now()): boolean => revoke(db, id, at);

export const revokeUserGrants = (db: DatabaseSync, storeSecret: Buffer, email: string, at = now()): number =>
  Number(db.prepare("UPDATE grants SET revoked_at = ? WHERE user_hash = ? AND revoked_at IS NULL")
    .run(at, userHash(storeSecret, email)).changes);

export function revokeClientGrants(db: DatabaseSync, clientId: string, at = now()): number {
  return tx(db, () => {
    db.prepare("DELETE FROM consents WHERE client_id = ?").run(clientId);
    return Number(db.prepare("UPDATE grants SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL")
      .run(at, clientId).changes);
  });
}
