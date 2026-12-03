import { createPrivateKey, generateKeyPairSync, sign, type KeyObject, type webcrypto } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { now, randomToken } from "./crypto.ts";

export type Jwk = webcrypto.JsonWebKey & { kid: string };

const ACCESS_TOKEN_TTL = 900;
// Retired keys stay published for one access-token lifetime so tokens they signed still verify.
const RETIRED_KEY_GRACE = ACCESS_TOKEN_TTL;

function createKey(db: DatabaseSync, at: number): string {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const kid = randomToken(8);
  db.prepare("INSERT INTO keys(kid, private_jwk, public_jwk, created_at) VALUES (?, ?, ?, ?)").run(
    kid,
    JSON.stringify(privateKey.export({ format: "jwk" })),
    JSON.stringify(publicKey.export({ format: "jwk" })),
    at,
  );
  return kid;
}

export function activeKey(db: DatabaseSync): { kid: string; privateKey: KeyObject } {
  const row = db.prepare("SELECT kid, private_jwk FROM keys WHERE retired_at IS NULL").get();
  if (!row) {
    createKey(db, now());
    return activeKey(db);
  }
  return {
    kid: row.kid as string,
    privateKey: createPrivateKey({ key: JSON.parse(row.private_jwk as string), format: "jwk" }),
  };
}

export function rotateKey(db: DatabaseSync, at = now()): string {
  db.prepare("UPDATE keys SET retired_at = ? WHERE retired_at IS NULL").run(at);
  return createKey(db, at);
}

export function jwks(db: DatabaseSync, at = now()): { keys: Jwk[] } {
  activeKey(db);
  const rows = db
    .prepare("SELECT kid, public_jwk FROM keys WHERE retired_at IS NULL OR retired_at > ? ORDER BY created_at")
    .all(at - RETIRED_KEY_GRACE);
  return {
    keys: rows.map((r) => ({ ...JSON.parse(r.public_jwk as string), kid: r.kid as string, alg: "EdDSA", use: "sig" })),
  };
}

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");

export function signJwt(db: DatabaseSync, typ: string, claims: object): string {
  const { kid, privateKey } = activeKey(db);
  const input = `${b64({ alg: "EdDSA", typ, kid })}.${b64(claims)}`;
  return `${input}.${sign(null, Buffer.from(input), privateKey).toString("base64url")}`;
}

export const signAccessToken = (
  db: DatabaseSync,
  claims: { iss: string; sub: string; aud: string; client_id: string; scope: string; rk?: string },
  at = now(),
): string => signJwt(db, "at+jwt", { ...claims, iat: at, exp: at + ACCESS_TOKEN_TTL });
