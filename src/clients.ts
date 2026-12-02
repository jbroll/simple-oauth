import { lookup as dnsLookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import type { DatabaseSync } from "node:sqlite";
import { now, randomToken } from "./crypto.ts";

export type Client = { client_id: string; client_name?: string; redirect_uris: string[]; metadataHost?: string };
type Lookup = (host: string, opts: { all: true }) => Promise<{ address: string; family: number }[]>;

const CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const MAX_METADATA_BYTES = 10_240;
export const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
export const MAX_CLIENT_NAME = 100;

const clientName = (v: unknown): string | undefined => (typeof v === "string" ? v.slice(0, MAX_CLIENT_NAME) : undefined);

const parse = (s: string): URL | null => {
  try {
    return new URL(s);
  } catch {
    return null;
  }
};

export const redirectAllowed = (uri: string, origins: string[]): boolean => {
  const u = parse(uri);
  if (!u || uri.includes("#") || u.username || u.password) return false;
  if (u.protocol === "http:") return u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:") return false;
  return uri === CLAUDE_CALLBACK || origins.includes(u.origin);
};

// The resource becomes the token's exact `aud`, so only the canonical spelling is accepted.
export const resourceAllowed = (resource: string, origins: string[]): boolean => {
  const u = parse(resource);
  if (!u || u.href !== resource || u.username || u.password || u.search || u.hash) return false;
  return origins.includes(u.origin);
};

// Registered client_ids are random tokens, so an https client_id means a metadata document.
export const firstParty = (client: Client, redirectUri: string, origins: string[]): boolean => {
  const id = parse(client.client_id);
  const redirect = parse(redirectUri);
  return id?.protocol === "https:" && origins.includes(id.origin) && !!redirect && origins.includes(redirect.origin);
};

const withoutPort = (u: URL): string => {
  u.port = "";
  return u.href;
};

export const redirectMatches = (registered: string[], requested: string): boolean => {
  if (registered.includes(requested)) return true;
  const req = parse(requested);
  if (req?.protocol !== "http:" || !LOOPBACK_HOSTS.has(req.hostname)) return false;
  const reqHref = withoutPort(req);
  return registered.some((r) => {
    const u = parse(r);
    return u?.protocol === "http:" && withoutPort(u) === reqHref;
  });
};

const GRANT_TYPES = ["authorization_code", "refresh_token"];

const validUris = (v: unknown, origins: string[]): v is string[] =>
  Array.isArray(v) && v.length > 0 && v.every((u) => typeof u === "string" && redirectAllowed(u, origins));

export const registerClient = (db: DatabaseSync, origins: string[], body: unknown): { status: number; json: object } => {
  const b = (typeof body === "object" && body !== null ? body : {}) as Record<string, unknown>;
  if (!validUris(b.redirect_uris, origins)) return { status: 400, json: { error: "invalid_redirect_uri" } };
  const grants = b.grant_types;
  if (
    (b.token_endpoint_auth_method !== undefined && b.token_endpoint_auth_method !== "none") ||
    (grants !== undefined && !(Array.isArray(grants) && grants.every((g) => GRANT_TYPES.includes(g))))
  ) return { status: 400, json: { error: "invalid_client_metadata" } };
  const client_id = randomToken(16);
  const client_id_issued_at = now();
  const client_name = clientName(b.client_name);
  db.prepare("INSERT INTO clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)")
    .run(client_id, client_name ?? null, JSON.stringify(b.redirect_uris), client_id_issued_at);
  return {
    status: 201,
    json: {
      client_id,
      client_id_issued_at,
      client_name,
      redirect_uris: b.redirect_uris,
      token_endpoint_auth_method: "none",
      grant_types: GRANT_TYPES,
      response_types: ["code"],
    },
  };
};

const blocked = new BlockList();
for (const [net, prefix] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.168.0.0", 16]] as const)
  blocked.addSubnet(net, prefix, "ipv4");
// BlockList also matches IPv4-mapped IPv6 (::ffff:127.0.0.1) against the IPv4 rules.
for (const [net, prefix] of [["::", 128], ["::1", 128], ["fc00::", 7], ["fe80::", 10]] as const)
  blocked.addSubnet(net, prefix, "ipv6");

export const readCapped = async (res: Response, max: number): Promise<string | null> => {
  if (!res.body) return null;
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
};

const fail = (reason: string): never => {
  throw new Error(reason);
};

const fetchMetadata = async (clientId: string, origins: string[], fetchImpl: typeof fetch, lookup: Lookup, signal: AbortSignal): Promise<Client> => {
  const u = parse(clientId);
  if (
    !u || u.protocol !== "https:" || u.port || u.pathname === "/" || clientId.includes("#") ||
    u.username || u.password || u.hostname.startsWith("[") || isIP(u.hostname) || u.hostname === "localhost"
  ) return fail("bad-url");
  const addresses = await lookup(u.hostname, { all: true }).catch(() => fail("dns"));
  if (addresses.length === 0) fail("dns");
  if (addresses.some((a) => blocked.check(a.address, a.family === 6 ? "ipv6" : "ipv4"))) fail("blocked-address");
  const res = await fetchImpl(clientId, { redirect: "error", signal });
  if (!res.ok) fail("http-status");
  const text = await readCapped(res, MAX_METADATA_BYTES);
  if (text === null) return fail("too-large");
  const doc = (() => {
    try {
      return JSON.parse(text);
    } catch {
      return fail("bad-json");
    }
  })();
  if (
    doc?.client_id !== clientId || !validUris(doc.redirect_uris, origins) ||
    (doc.token_endpoint_auth_method !== undefined && doc.token_endpoint_auth_method !== "none")
  ) fail("invalid-document");
  const client_name = clientName(doc.client_name);
  return { client_id: clientId, client_name, redirect_uris: doc.redirect_uris, metadataHost: u.host };
};

// Races the abort too, so a fetch that ignores its signal still gives up. `run` starts inside
// the chain so a synchronous throw becomes a rejection and `aborted` always has a handler.
export const withTimeout = <T>(run: (signal: AbortSignal) => Promise<T>, ms: number): Promise<T> => {
  const signal = AbortSignal.timeout(ms);
  const aborted = new Promise<never>((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));
  return Promise.race([Promise.resolve().then(() => run(signal)), aborted]);
};

const REASONS = new Set(["dns", "blocked-address", "http-status", "too-large", "bad-json", "invalid-document", "bad-url"]);

const logFailure = (clientId: string, err: unknown) => {
  const msg = err instanceof Error ? err.message : "";
  const reason = REASONS.has(msg) ? msg : err instanceof Error && err.name === "TimeoutError" ? "timeout" : "fetch-error";
  console.error(`cimd fetch failed host=${parse(clientId)?.host ?? "-"} reason=${reason}`);
};

export const resolveClient = async (
  db: DatabaseSync,
  clientId: string,
  origins: string[],
  fetchImpl: typeof fetch = fetch,
  lookup: Lookup = dnsLookup,
  timeoutMs = 5000,
): Promise<Client | null> => {
  if (clientId.startsWith("https://")) {
    return withTimeout((signal) => fetchMetadata(clientId, origins, fetchImpl, lookup, signal), timeoutMs).catch((err) => {
      logFailure(clientId, err);
      return null;
    });
  }
  const row = db.prepare("SELECT client_id, client_name, redirect_uris FROM clients WHERE client_id = ?").get(clientId);
  if (!row) return null;
  return {
    client_id: row.client_id as string,
    client_name: (row.client_name as string | null) ?? undefined,
    redirect_uris: JSON.parse(row.redirect_uris as string),
  };
};
