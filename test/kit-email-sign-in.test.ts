import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { clientMetadataHandler, emailSignIn, emailSignInProvider, PROVIDER_ID } from "../kit/email-sign-in.js";

const origin = "https://app.example.com";
const redirectUri = `${origin}/api/auth/callback/auth-rkroll`;
const resource = `${origin}/`;

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1" };
const other = generateKeyPairSync("ed25519").privateKey;

let jwksServer: Server;
let issuer: string;

before(async () => {
  jwksServer = createServer((req, res) => {
    if (req.url !== "/jwks.json") return void res.writeHead(404).end();
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  jwksServer.listen(0, "127.0.0.1");
  await once(jwksServer, "listening");
  const addr = jwksServer.address();
  assert.ok(addr && typeof addr === "object");
  issuer = `http://127.0.0.1:${addr.port}`;
});

after(() => jwksServer.close());

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");

const token = (over: { aud?: string; iss?: string; key?: KeyObject } = {}) => {
  const head = b64({ alg: "EdDSA", typ: "at+jwt", kid: "k1" });
  const body = b64({ iss: over.iss ?? issuer, sub: "a@rkroll.com", aud: over.aud ?? resource, exp: Date.now() / 1000 + 900 });
  const sig = sign(null, Buffer.from(`${head}.${body}`), over.key ?? privateKey).toString("base64url");
  return `${head}.${body}.${sig}`;
};

const metadataDoc = {
  client_id: `${origin}/.well-known/oauth-client.json`,
  client_name: "Demo",
  redirect_uris: [redirectUri],
  token_endpoint_auth_method: "none",
  grant_types: ["authorization_code"],
  response_types: ["code"],
};

test("provider carries the spec values and strips trailing slashes", () => {
  const { getUserInfo, ...rest } = emailSignInProvider({ issuer: "https://auth.example.com/", origin: `${origin}/`, redirectUri });
  assert.equal(typeof getUserInfo, "function");
  assert.deepEqual(rest, {
    providerId: PROVIDER_ID,
    clientId: `${origin}/.well-known/oauth-client.json`,
    authorizationUrl: "https://auth.example.com/authorize",
    tokenUrl: "https://auth.example.com/token",
    redirectURI: redirectUri,
    pkce: true,
    issuer: "https://auth.example.com",
    requireIssuerValidation: true,
    discoveryUrl: "https://auth.example.com/.well-known/oauth-authorization-server",
    requireIdTokenVerification: true,
    scopes: [],
    authorizationUrlParams: { resource, prompt: "login" },
  });
  assert.equal(PROVIDER_ID, "auth-rkroll");
});

test("getUserInfo maps a valid token's sub to the profile", async () => {
  const p = emailSignInProvider({ issuer, origin, redirectUri });
  assert.deepEqual(await p.getUserInfo({ accessToken: token() }), {
    id: "a@rkroll.com",
    email: "a@rkroll.com",
    name: "a@rkroll.com",
    emailVerified: true,
  });
});

test("getUserInfo returns null for wrong aud, bad signature and a missing token", async () => {
  const p = emailSignInProvider({ issuer, origin, redirectUri });
  assert.equal(await p.getUserInfo({ accessToken: token({ aud: "https://x.example.com/" }) }), null);
  assert.equal(await p.getUserInfo({ accessToken: token({ key: other }) }), null);
  assert.equal(await p.getUserInfo({}), null);
});

test("getUserInfo returns null when the JWKS server is down", async () => {
  const p = emailSignInProvider({ issuer: "http://127.0.0.1:1", origin, redirectUri });
  assert.equal(await p.getUserInfo({ accessToken: token({ iss: "http://127.0.0.1:1" }) }), null);
});

test("metadata handler serves the client document, 405s other methods, ignores other paths", async () => {
  const handle = clientMetadataHandler({ origin, clientName: "Demo", redirectUri });
  const s = createServer((req, res) => {
    if (!handle(req, res)) res.writeHead(404).end();
  });
  s.listen(0, "127.0.0.1");
  await once(s, "listening");
  const addr = s.address();
  assert.ok(addr && typeof addr === "object");
  const base = `http://127.0.0.1:${addr.port}`;
  try {
    const ok = await fetch(`${base}/.well-known/oauth-client.json`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("content-type"), "application/json");
    assert.deepEqual(await ok.json(), metadataDoc);
    const post = await fetch(`${base}/.well-known/oauth-client.json`, { method: "POST" });
    assert.equal(post.status, 405);
    assert.equal((await fetch(`${base}/other`)).status, 404);
  } finally {
    s.close();
  }
  assert.equal(handle({ url: "/other", method: "GET" } as never, {} as never), false);
});

test("emailSignIn bundles provider, handler, resource and clientId; handle serves both well-known paths", async () => {
  const kit = emailSignIn({ issuer, origin, clientName: "Demo", redirectUri, isAllowed: (e) => e === "a@rkroll.com" });
  assert.equal(kit.resource, resource);
  assert.equal(kit.clientId, metadataDoc.client_id);
  assert.equal(kit.provider.clientId, kit.clientId);
  const s = createServer((req, res) => {
    if (!kit.handle(req, res)) res.writeHead(404).end();
  });
  s.listen(0, "127.0.0.1");
  await once(s, "listening");
  const addr = s.address();
  assert.ok(addr && typeof addr === "object");
  const base = `http://127.0.0.1:${addr.port}`;
  try {
    assert.deepEqual(await (await fetch(`${base}/.well-known/oauth-client.json`)).json(), metadataDoc);
    assert.equal((await fetch(`${base}/.well-known/oauth-user-check`)).status, 401);
  } finally {
    s.close();
  }
});
