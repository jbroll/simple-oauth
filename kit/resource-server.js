import { createPublicKey, verify } from "node:crypto";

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

export async function verifyAccessToken(token, resource, issuer) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const [h, p, s] = parts;
  const header = decode(h);
  if (header.alg !== "EdDSA" || header.typ !== "at+jwt") throw new Error("bad header");
  const key = await publicKey(issuer, header.kid);
  if (!verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(s, "base64url"))) throw new Error("bad signature");
  const claims = decode(p);
  if (claims.iss !== issuer) throw new Error("bad iss");
  if (claims.aud !== resource) throw new Error("bad aud");
  if (typeof claims.exp !== "number" || claims.exp <= Date.now() / 1000 - CLOCK_SKEW) throw new Error("expired");
  return claims;
}

export function protectedResourceMetadataUrl(resource) {
  const u = new URL(resource);
  const path = u.pathname === "/" ? "" : u.pathname;
  return `${u.origin}/.well-known/oauth-protected-resource${path}${u.search}`;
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

export async function requireBearer(req, res, { resource, issuer }) {
  const m = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "");
  if (m) {
    try {
      return await verifyAccessToken(m[1], resource, issuer);
    } catch {}
  }
  res.writeHead(401, { "WWW-Authenticate": `Bearer resource_metadata="${protectedResourceMetadataUrl(resource)}"` });
  res.end();
  return null;
}
