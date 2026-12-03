import { createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, verify } from "node:crypto";

const CACHE_MS = 10 * 60_000;
const REFETCH_MS = 30_000;
const CLOCK_SKEW = 30;

// issuer -> { keys: Map<kid, KeyObject>, fetchedAt, refetchedAt }
const cache = new Map();

async function fetchKeys(issuer) {
  const res = await fetch(`${issuer}/jwks.json`);
  if (!res.ok) throw new Error(`jwks fetch failed: ${res.status}`);
  const { keys } = await res.json();
  return new Map(keys.map((jwk) => [jwk.kid, createPublicKey({ key: jwk, format: "jwk" })]));
}

async function publicKey(issuer, kid) {
  let entry = cache.get(issuer);
  const t = Date.now();
  if (!entry || t - entry.fetchedAt > CACHE_MS) {
    entry = { keys: await fetchKeys(issuer), fetchedAt: t, refetchedAt: entry?.refetchedAt ?? 0 };
    cache.set(issuer, entry);
  } else if (!entry.keys.has(kid) && t - entry.refetchedAt >= REFETCH_MS) {
    entry.refetchedAt = t;
    entry.keys = await fetchKeys(issuer);
    entry.fetchedAt = t;
  }
  const key = entry.keys.get(kid);
  if (!key) throw new Error("unknown kid");
  return key;
}

const decode = (s) => JSON.parse(Buffer.from(s, "base64url").toString());

async function verifyJwt(token, typ, resource, issuer) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const [h, p, s] = parts;
  const header = decode(h);
  if (header.alg !== "EdDSA" || header.typ !== typ) throw new Error("bad header");
  const key = await publicKey(issuer, header.kid);
  if (!verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(s, "base64url"))) throw new Error("bad signature");
  const claims = decode(p);
  if (claims.iss !== issuer) throw new Error("bad iss");
  if (claims.aud !== resource) throw new Error("bad aud");
  if (typeof claims.exp !== "number" || claims.exp <= Date.now() / 1000 - CLOCK_SKEW) throw new Error("expired");
  return claims;
}

export const verifyAccessToken = (token, resource, issuer) => verifyJwt(token, "at+jwt", resource, issuer);

const bearer = (req) => /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "")?.[1];

const wellKnownUrl = (name, resource) => {
  const u = new URL(resource);
  const path = u.pathname === "/" ? "" : u.pathname;
  return `${u.origin}/.well-known/${name}${path}${u.search}`;
};

export const protectedResourceMetadataUrl = (resource) => wellKnownUrl("oauth-protected-resource", resource);

export const userCheckUrl = (resource) => wellKnownUrl("oauth-user-check", resource);

// Returns true once the request is its own; the reply is sent after the JWT verifies.
export function userCheckHandler({ resource, issuer, isAllowed }) {
  const path = new URL(userCheckUrl(resource)).pathname;
  return (req, res) => {
    if (new URL(req.url ?? "/", "http://x").pathname !== path) return false;
    if (req.method !== "GET") {
      res.writeHead(405, { Allow: "GET" }).end();
      return true;
    }
    (async () => {
      let claims;
      try {
        claims = await verifyJwt(bearer(req) ?? "", "user-check+jwt", resource, issuer);
      } catch {
        res.writeHead(401, { "Cache-Control": "no-store" }).end();
        return;
      }
      const allowed = (await isAllowed(claims.sub)) === true;
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(JSON.stringify({ allowed }));
    })().catch(() => res.writeHead(500).end());
    return true;
  };
}

export function protectedResourceHandler({ resource, issuer, scopes }) {
  const paths = [new URL(protectedResourceMetadataUrl(resource)).pathname, "/.well-known/oauth-protected-resource"];
  const body = JSON.stringify({
    resource,
    authorization_servers: [issuer],
    scopes_supported: scopes,
    bearer_methods_supported: ["header"],
  });
  return (req, res) => {
    if (!paths.includes(new URL(req.url ?? "/", "http://x").pathname)) return false;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(body);
    return true;
  };
}

const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};

// Inverse of simple-oauth's wrapResourceKey: JWE compact, ECDH-ES direct key agreement, A256GCM.
export function unwrapResourceKey(rk, privateJwk) {
  const parts = rk.split(".");
  if (parts.length !== 5 || parts[1] !== "") throw new Error("malformed rk");
  const [h, , iv, ciphertext, tag] = parts;
  const header = decode(h);
  if (header.alg !== "ECDH-ES" || header.enc !== "A256GCM") throw new Error("bad rk header");
  if (typeof header.kid !== "string" || !header.kid || header.kid !== privateJwk.kid) throw new Error("rk kid mismatch");
  const z = diffieHellman({
    privateKey: createPrivateKey({ key: privateJwk, format: "jwk" }),
    publicKey: createPublicKey({ key: { kty: "OKP", crv: "X25519", x: header.epk?.x }, format: "jwk" }),
  });
  // RFC 7518 §4.6.2 Concat KDF with AlgorithmID "A256GCM", empty apu and apv.
  const cek = createHash("sha256")
    .update(Buffer.concat([u32(1), z, u32(7), Buffer.from("A256GCM"), u32(0), u32(0), u32(256)]))
    .digest();
  const decipher = createDecipheriv("aes-256-gcm", cek, Buffer.from(iv, "base64url"), { authTagLength: 16 })
    .setAAD(Buffer.from(h))
    .setAuthTag(Buffer.from(tag, "base64url"));
  const key = Buffer.concat([decipher.update(Buffer.from(ciphertext, "base64url")), decipher.final()]);
  if (key.length !== 32) throw new Error("rk key is not 32 bytes");
  return key;
}

export async function requireBearer(req, res, { resource, issuer }) {
  const token = bearer(req);
  if (token) {
    try {
      return await verifyAccessToken(token, resource, issuer);
    } catch {}
  }
  res.writeHead(401, { "WWW-Authenticate": `Bearer resource_metadata="${protectedResourceMetadataUrl(resource)}"` });
  res.end();
  return null;
}
