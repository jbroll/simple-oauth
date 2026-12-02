import { test, beforeEach, afterEach, describe } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import Database from "better-sqlite3";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { toNodeHandler } from "better-auth/node";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { emailSignInAuthOptions } from "../kit/better-auth.js";

const ORIGIN = "http://localhost";
const PASSWORD = "correct-horse-battery";

const listen = async (server: Server) => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return `http://127.0.0.1:${addr.port}`;
};
const close = (server: Server) => new Promise<void>((resolve) => server.close(() => resolve()));

// Stands in for auth.rkroll.com: /token issues an at+jwt for `sub`, /jwks.json serves its key.
async function startIssuer() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1" };
  const state = { sub: "", jwksUp: true };
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const server = createServer((req, res) => {
    if (req.url === "/.well-known/oauth-authorization-server") {
      return void res.writeHead(200, { "Content-Type": "application/json" }).end(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks.json`,
          authorization_response_iss_parameter_supported: true,
        }),
      );
    }
    if (req.url === "/jwks.json") {
      if (!state.jwksUp) return void res.writeHead(503).end();
      return void res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ keys: [jwk] }));
    }
    if (req.url === "/token" && req.method === "POST") {
      const head = `${b64({ alg: "EdDSA", typ: "at+jwt", kid: "k1" })}.${b64({
        iss: issuer,
        aud: `${ORIGIN}/`,
        sub: state.sub,
        exp: Math.floor(Date.now() / 1000) + 600,
      })}`;
      const jws = `${head}.${sign(null, Buffer.from(head), privateKey).toString("base64url")}`;
      return void res
        .writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ access_token: jws, token_type: "Bearer", expires_in: 600 }));
    }
    res.writeHead(404).end();
  });
  const issuer = await listen(server);
  return { issuer, state, server };
}

let issuerStub: Awaited<ReturnType<typeof startIssuer>>;
let app: Server;
let db: Database.Database;
let base: string;
let googleEmail = "";

async function startApp() {
  db = new Database(":memory:");
  const email = emailSignInAuthOptions({
    genericOAuth,
    issuer: issuerStub.issuer,
    clientName: "Test",
    isAllowed: () => true,
    baseURL: `${ORIGIN}/api/auth`,
  });
  const config = {
    database: db,
    baseURL: `${ORIGIN}/api/auth`,
    secret: "test-secret-test-secret-test-secret",
    plugins: [email.plugin],
    account: email.account,
    emailAndPassword: { enabled: true, requireEmailVerification: false },
    socialProviders: {
      google: {
        clientId: "test-client",
        clientSecret: "test-secret",
        verifyIdToken: async () => true,
        getUserInfo: async () => ({
          user: { email: googleEmail, name: "G", emailVerified: true },
          data: { sub: `g-${googleEmail}` } as never,
        }),
      },
    },
    databaseHooks: { account: { create: { before: email.onAccountCreating, after: email.onAccountCreated } } },
    logger: { disabled: true },
  };
  await (await getMigrations(config)).runMigrations();
  const authHandler = toNodeHandler(betterAuth(config));
  app = createServer((req, res) => {
    if (!email.handle(req, res)) void authHandler(req, res);
  });
  base = await listen(app);
}

const cookiesOf = (res: Response) =>
  res.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .join("; ");

const post = (path: string, body: object, cookie = "") =>
  fetch(`${base}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN, Cookie: cookie },
    body: JSON.stringify(body),
  });

const startSignIn = () =>
  post("/api/auth/sign-in/social", { provider: "auth-rkroll", callbackURL: "/", errorCallbackURL: "/sign-in-error" });

const googleSignIn = (email: string) => {
  googleEmail = email;
  return post("/api/auth/sign-in/social", { provider: "google", idToken: { token: "stub" } });
};

async function emailSignIn(sub: string, iss?: string) {
  issuerStub.state.sub = sub;
  const start = await startSignIn();
  const { url } = (await start.json()) as { url: string };
  const state = new URL(url).searchParams.get("state") ?? "";
  const q = new URLSearchParams({ code: "c", state, iss: iss ?? issuerStub.issuer });
  return fetch(`${base}/api/auth/callback/auth-rkroll?${q}`, {
    headers: { Cookie: cookiesOf(start) },
    redirect: "manual",
  });
}

async function signUp(email: string) {
  const res = await post("/api/auth/sign-up/email", { name: "P", email, password: PASSWORD });
  assert.equal(res.status, 200);
  return { id: ((await res.json()) as { user: { id: string } }).user.id, cookie: cookiesOf(res) };
}

const sessionUser = async (cookie: string) => {
  const res = await fetch(`${base}/api/auth/get-session`, { headers: { Cookie: cookie } });
  return ((await res.json()) as { user: { id: string; emailVerified: boolean } } | null)?.user ?? null;
};

const rows = (sql: string, ...args: unknown[]) => db.prepare(sql).all(...args) as Record<string, unknown>[];
const providers = (userId: string) =>
  rows("SELECT providerId FROM account WHERE userId = ? ORDER BY providerId", userId).map((r) => r.providerId);
const verify = (id: string) => db.prepare("UPDATE user SET emailVerified = 1 WHERE id = ?").run(id);

describe("email sign-in through a real better-auth", () => {
  beforeEach(async () => {
    issuerStub = await startIssuer();
    await startApp();
  });

  afterEach(async () => {
    await close(app);
    await close(issuerStub.server);
    db.close();
  });

  test("starts an authorization request with the app's client_id, resource, prompt and PKCE", async () => {
    const url = new URL(((await (await startSignIn()).json()) as { url: string }).url);
    assert.equal(url.origin + url.pathname, `${issuerStub.issuer}/authorize`);
    assert.equal(url.searchParams.get("client_id"), `${ORIGIN}/.well-known/oauth-client.json`);
    assert.equal(url.searchParams.get("resource"), `${ORIGIN}/`);
    assert.equal(url.searchParams.get("prompt"), "login");
    assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    assert.ok(url.searchParams.get("code_challenge"));
    assert.equal(url.searchParams.get("redirect_uri"), `${ORIGIN}/api/auth/callback/auth-rkroll`);
  });

  test("handle serves the client metadata document", async () => {
    const res = await fetch(`${base}/.well-known/oauth-client.json`);
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as { client_id: string }).client_id, `${ORIGIN}/.well-known/oauth-client.json`);
  });

  test("creates a verified user for a new email and signs it in", async () => {
    const res = await emailSignIn("new@example.com");
    assert.equal(res.status, 302);
    assert.equal(res.headers.get("location"), "/");
    const user = await sessionUser(cookiesOf(res));
    assert.equal(user?.emailVerified, true);
    assert.deepEqual(providers(user?.id ?? ""), ["auth-rkroll"]);
  });

  test("links to an existing verified password user and keeps the password", async () => {
    const { id } = await signUp("v@example.com");
    verify(id);
    const res = await emailSignIn("v@example.com");
    assert.equal((await sessionUser(cookiesOf(res)))?.id, id);
    assert.deepEqual(providers(id), ["auth-rkroll", "credential"]);
  });

  test("verifies an existing unverified password user, drops the password and earlier sessions", async () => {
    const { id, cookie: earlier } = await signUp("u@example.com");
    assert.notEqual(await sessionUser(earlier), null);
    const res = await emailSignIn("u@example.com");
    assert.equal((await sessionUser(cookiesOf(res)))?.id, id);
    assert.deepEqual(rows("SELECT emailVerified FROM user WHERE id = ?", id), [{ emailVerified: 1 }]);
    assert.deepEqual(providers(id), ["auth-rkroll"]);
    assert.equal(rows("SELECT id FROM session WHERE userId = ?", id).length, 1);
    const signIn = await post("/api/auth/sign-in/email", { email: "u@example.com", password: PASSWORD });
    assert.equal(signIn.status, 401);
  });

  test("matches an existing user whose email was registered in mixed case", async () => {
    const { id } = await signUp("A@Example.com");
    const res = await emailSignIn("a@example.com");
    assert.equal((await sessionUser(cookiesOf(res)))?.id, id);
  });

  test("signs a linked user in again without a second link or touching the password", async () => {
    const { id } = await signUp("v@example.com");
    verify(id);
    await emailSignIn("v@example.com");
    const res = await emailSignIn("v@example.com");
    assert.equal((await sessionUser(cookiesOf(res)))?.id, id);
    assert.deepEqual(providers(id), ["auth-rkroll", "credential"]);
    const signIn = await post("/api/auth/sign-in/email", { email: "v@example.com", password: PASSWORD });
    assert.equal(signIn.status, 200);
  });

  test("redirects to the error callback when the issuer's keys cannot be fetched", async () => {
    issuerStub.state.jwksUp = false;
    const res = await emailSignIn("new@example.com");
    assert.equal(res.status, 302);
    assert.match(res.headers.get("location") ?? "", /^\/sign-in-error\?error=/);
    assert.equal(rows("SELECT id FROM user").length, 0);
  });

  test("refuses a callback whose iss differs from the issuer", async () => {
    const res = await emailSignIn("new@example.com", "https://evil.example");
    assert.equal(res.status, 302);
    assert.match(res.headers.get("location") ?? "", /^\/sign-in-error\?error=/);
    assert.equal(rows("SELECT id FROM user").length, 0);
  });

  test("still refuses to link another provider to an unverified password user", async () => {
    const { id } = await signUp("u@example.com");
    assert.equal((await googleSignIn("u@example.com")).status, 401);
    assert.deepEqual(providers(id), ["credential"]);
    assert.equal((await googleSignIn("fresh@example.com")).status, 200);
  });
});

describe("account hooks", () => {
  type Ctx = Parameters<ReturnType<typeof emailSignInAuthOptions>["onAccountCreated"]>[1];
  const calls = () => {
    const log: Record<string, unknown[][]> = {};
    const fn =
      <T>(name: string, result: T) =>
      async (...args: unknown[]) => {
        (log[name] ??= []).push(args);
        return result;
      };
    return { log, fn };
  };
  // Each call stands for one request: better-auth hands its before and after hooks the same object.
  function request(user: { id: string; emailVerified: boolean }) {
    const { log, fn } = calls();
    const internalAdapter = {
      findUserById: fn("findUserById", user),
      findAccounts: fn("findAccounts", [{ id: "a1", providerId: "credential" }]),
      updateUser: fn("updateUser", user),
      deleteAccount: fn("deleteAccount", undefined),
      listSessions: fn("listSessions", [{ token: "s1" }]),
      deleteSessions: fn("deleteSessions", undefined),
    };
    return { log, ctx: { context: { internalAdapter, newSession: null } } as unknown as Ctx };
  }
  const opts = () =>
    emailSignInAuthOptions({
      genericOAuth,
      issuer: "https://auth.example",
      clientName: "Test",
      isAllowed: () => true,
      baseURL: "http://localhost/api/auth",
    });
  const link = { userId: "u1", providerId: "auth-rkroll" };

  test("strips the password of a user who was unverified in the same request", async () => {
    const o = opts();
    const { log, ctx } = request({ id: "u1", emailVerified: false });
    await o.onAccountCreating(link, ctx);
    await o.onAccountCreated(link, ctx);
    assert.deepEqual(log.deleteAccount, [["a1"]]);
    assert.deepEqual(log.deleteSessions, [[["s1"]]]);
  });

  test("keeps a verified user's password when an earlier request's link never completed", async () => {
    const o = opts();
    const failed = request({ id: "u1", emailVerified: false });
    await o.onAccountCreating(link, failed.ctx);

    const later = request({ id: "u1", emailVerified: true });
    await o.onAccountCreating(link, later.ctx);
    await o.onAccountCreated(link, later.ctx);

    assert.equal(later.log.updateUser, undefined);
    assert.equal(later.log.deleteAccount, undefined);
    assert.equal(later.log.deleteSessions, undefined);
  });
});
