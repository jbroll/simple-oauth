import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import type { Config } from "../src/config.ts";
import { openDb } from "../src/db.ts";
import { pkceS256, randomToken } from "../src/crypto.ts";
import { createServer } from "../src/server.ts";
import type { CheckResult } from "../src/usercheck.ts";
import { verifyAccessToken } from "../kit/resource-server.js";

const RESOURCE = "https://code.rkroll.com/mcp";
const REDIRECT = "http://localhost:9999/cb";
const VERIFIER = randomToken(48);

async function setup(t: TestContext) {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"));
  const sent: { to: string; text: string }[] = [];
  const logs: string[] = [];
  const cfg: Config = {
    issuer: "", host: "127.0.0.1", port: 0, dbPath: "", resourceDomain: "rkroll.com", scopes: ["mcp"], trustProxy: false,
    mail: { transport: "file", from: "x@example.com", path: "unused" },
  };
  // Tests replace `answer` to change what the app says about a user.
  const app = {
    answer: (email: string, _resource: string): CheckResult | Promise<CheckResult> => (email === "a@example.com" ? "allowed" : "denied"),
  };
  const server = createServer(
    cfg, db, async (to, _subject, text) => { sent.push({ to, text }); }, async (e, r) => app.answer(e, r), (l) => logs.push(l),
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => { server.closeAllConnections(); server.close(); });
  cfg.issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { base: cfg.issuer, db, sent, logs, app };
}

// Node fetch has no cookie jar; this one keeps `sid` and sends it even over http, ignoring `Secure`.
const browser = (base: string) => {
  let sid = "";
  return async (path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (sid) headers.set("cookie", `sid=${sid}`);
    const res = await fetch(base + path, { ...init, headers, redirect: "manual" });
    for (const c of res.headers.getSetCookie()) {
      const m = /^sid=([^;]*)/.exec(c);
      if (m) sid = m[1]!;
    }
    return res;
  };
};

const post = (fields: Record<string, string>): RequestInit => ({ method: "POST", body: new URLSearchParams(fields) });
const csrfOf = (html: string) => /name="csrf" value="([^"]+)"/.exec(html)![1]!;

async function register(base: string): Promise<string> {
  const res = await fetch(`${base}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_name: "Test App", redirect_uris: [REDIRECT] }),
  });
  assert.equal(res.status, 201);
  return ((await res.json()) as { client_id: string }).client_id;
}

const authzParams = (clientId: string) => new URLSearchParams({
  response_type: "code", client_id: clientId, redirect_uri: REDIRECT, code_challenge: pkceS256(VERIFIER),
  code_challenge_method: "S256", resource: RESOURCE, state: "xyz",
});

const token = (base: string, fields: Record<string, string>) => fetch(`${base}/token`, post(fields));

test("discovery is served at both paths with every field", async (t) => {
  const { base } = await setup(t);
  const a = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
  const b = await (await fetch(`${base}/.well-known/openid-configuration`)).json();
  assert.deepEqual(a, b);
  assert.deepEqual(a, {
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    registration_endpoint: `${base}/register`,
    jwks_uri: `${base}/jwks.json`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    authorization_response_iss_parameter_supported: true,
    token_endpoint_auth_methods_supported: ["none"],
    client_id_metadata_document_supported: true,
    scopes_supported: ["mcp"],
  });
});

test("full flow: sign in, consent, code, tokens, refresh, then a second authorize skips both", async (t) => {
  const { base, sent, logs } = await setup(t);
  const clientId = await register(base);
  const q = authzParams(clientId).toString();
  const b = browser(base);

  let res = await b(`/authorize?${q}`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(res.headers.get("content-security-policy"), "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.match(res.headers.get("set-cookie")!, /^sid=[^;]+; HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=86400$/);
  let html = await res.text();
  assert.match(html, /action="\/login\/email"/);

  res = await b("/login/email", post({ csrf: csrfOf(html), email: "a@example.com", authz: q }));
  assert.equal(res.status, 200);
  html = await res.text();
  assert.match(html, /action="\/login\/code"/);
  assert.equal(sent.length, 1);
  const emailCode = sent[0]!.text.match(/\b\d{6}\b/)![0];

  const anonCsrf = csrfOf(html);
  res = await b("/login/code", post({ csrf: anonCsrf, code: emailCode, authz: q }));
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), `/authorize?${q}`);

  res = await b(res.headers.get("location")!);
  assert.equal(res.status, 200);
  html = await res.text();
  assert.notEqual(csrfOf(html), anonCsrf);
  assert.match(html, /Test App \(registered client\) wants to access https:\/\/code\.rkroll\.com\/mcp as a@example\.com\. It will return to localhost:9999\./);

  res = await b("/consent", post({ csrf: csrfOf(html), authz: q, decision: "approve" }));
  assert.equal(res.status, 303);
  res = await b(res.headers.get("location")!);
  assert.equal(res.status, 302);
  const cb = new URL(res.headers.get("location")!);
  assert.equal(cb.origin + cb.pathname, REDIRECT);
  assert.equal(cb.searchParams.get("state"), "xyz");
  assert.equal(cb.searchParams.get("iss"), base);
  const code = cb.searchParams.get("code")!;

  res = await token(base, { grant_type: "authorization_code", code, client_id: clientId, redirect_uri: REDIRECT, code_verifier: VERIFIER });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const tokens = (await res.json()) as { access_token: string; refresh_token: string };
  const claims = await verifyAccessToken(tokens.access_token, RESOURCE, base);
  assert.equal(claims.sub, "a@example.com");
  assert.equal(claims.client_id, clientId);
  assert.equal(claims.scope, "mcp");

  res = await token(base, { grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: clientId });
  assert.equal(res.status, 200);
  const refreshed = (await res.json()) as { access_token: string; refresh_token: string };
  assert.notEqual(refreshed.refresh_token, tokens.refresh_token);

  res = await b(`/authorize?${q}`);
  assert.equal(res.status, 302);
  const code2 = new URL(res.headers.get("location")!).searchParams.get("code")!;
  assert.ok(code2);

  assert.ok(logs.length > 0);
  for (const secret of [emailCode, code, code2, tokens.access_token, tokens.refresh_token, refreshed.access_token, refreshed.refresh_token]) {
    assert.ok(!logs.some((l) => l.includes(secret)), "secret in log");
  }
  assert.ok(!logs.some((l) => l.includes("?")), "query string in log");
});

test("unknown client_id is a 400 page, never a redirect", async (t) => {
  const { base } = await setup(t);
  const res = await fetch(`${base}/authorize?${authzParams("nope")}`, { redirect: "manual" });
  assert.equal(res.status, 400);
  assert.equal(res.headers.get("location"), null);
  assert.match(res.headers.get("content-type")!, /text\/html/);
});

test("unregistered redirect_uri is a 400 page, never a redirect", async (t) => {
  const { base } = await setup(t);
  const p = authzParams(await register(base));
  p.set("redirect_uri", "https://evil.example/cb");
  const res = await fetch(`${base}/authorize?${p}`, { redirect: "manual" });
  assert.equal(res.status, 400);
  assert.equal(res.headers.get("location"), null);
});

test("missing resource redirects with invalid_target", async (t) => {
  const { base } = await setup(t);
  const p = authzParams(await register(base));
  p.delete("resource");
  const res = await fetch(`${base}/authorize?${p}`, { redirect: "manual" });
  assert.equal(res.status, 302);
  const loc = new URL(res.headers.get("location")!);
  assert.equal(loc.searchParams.get("error"), "invalid_target");
  assert.equal(loc.searchParams.get("state"), "xyz");
});

test("a resource off the configured domain redirects with invalid_target", async (t) => {
  const { base } = await setup(t);
  const p = authzParams(await register(base));
  p.set("resource", "https://evil.example.com/mcp");
  const loc = new URL((await fetch(`${base}/authorize?${p}`, { redirect: "manual" })).headers.get("location")!);
  assert.equal(loc.searchParams.get("error"), "invalid_target");
});

test("code_challenge_method=plain redirects with invalid_request", async (t) => {
  const { base } = await setup(t);
  const p = authzParams(await register(base));
  p.set("code_challenge_method", "plain");
  const res = await fetch(`${base}/authorize?${p}`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.equal(new URL(res.headers.get("location")!).searchParams.get("error"), "invalid_request");
});

test("unknown scope redirects with invalid_scope", async (t) => {
  const { base } = await setup(t);
  const p = authzParams(await register(base));
  p.set("scope", "mcp admin");
  const res = await fetch(`${base}/authorize?${p}`, { redirect: "manual" });
  assert.equal(new URL(res.headers.get("location")!).searchParams.get("error"), "invalid_scope");
});

test("/login/email without a CSRF token or with another session's is 403", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const a = browser(base);
  const other = browser(base);
  await a(`/authorize?${q}`);
  const otherCsrf = csrfOf(await (await other(`/authorize?${q}`)).text());
  assert.equal((await a("/login/email", post({ email: "a@example.com", authz: q }))).status, 403);
  assert.equal((await a("/login/email", post({ csrf: otherCsrf, email: "a@example.com", authz: q }))).status, 403);
  assert.equal(sent.length, 0);
});

test("a denied email gets the same response as an allowed one, and no mail; a check error sends none either", async (t) => {
  const { base, sent, app } = await setup(t);
  app.answer = (email) => (email === "a@example.com" ? "allowed" : email === "e@example.com" ? "error" : "denied");
  const q = authzParams(await register(base)).toString();
  const submit = async (email: string) => {
    const b = browser(base);
    const csrf = csrfOf(await (await b(`/authorize?${q}`)).text());
    const res = await b("/login/email", post({ csrf, email, authz: q }));
    return { status: res.status, html: (await res.text()).replace(csrf, "") };
  };
  const known = await submit("a@example.com");
  assert.deepEqual(await submit("z@example.com"), known);
  assert.deepEqual(await submit("e@example.com"), known);
  assert.deepEqual(sent.map((m) => m.to), ["a@example.com"]);
});

test("the email response does not wait for the app's answer", async (t) => {
  const { base, sent, app } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const b = browser(base);
  const csrf = csrfOf(await (await b(`/authorize?${q}`)).text());
  app.answer = () => new Promise(() => {});
  const res = await b("/login/email", post({ csrf, email: "a@example.com", authz: q }));
  assert.equal(res.status, 200);
  assert.match(await res.text(), /action="\/login\/code"/);
  assert.equal(sent.length, 0);
});

test("a signed-in user the second app denies is sent back with access_denied", async (t) => {
  const { base, sent, app } = await setup(t);
  const clientId = await register(base);
  const { b } = await toConsent(base, sent, authzParams(clientId).toString());
  app.answer = (email, resource) => (resource === RESOURCE && email === "a@example.com" ? "allowed" : "denied");
  const p = authzParams(clientId);
  p.set("resource", "https://other.rkroll.com/mcp");
  const res = await b(`/authorize?${p}`);
  assert.equal(res.status, 302);
  const cb = new URL(res.headers.get("location")!);
  assert.equal(cb.origin + cb.pathname, REDIRECT);
  assert.equal(cb.searchParams.get("error"), "access_denied");
  assert.equal(cb.searchParams.get("state"), "xyz");
});

test("an app that denies after consent gets access_denied and no code is issued", async (t) => {
  const { base, db, sent, app } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html } = await toConsent(base, sent, q);
  assert.equal((await b("/consent", post({ csrf: csrfOf(html), authz: q, decision: "approve" }))).status, 303);
  app.answer = () => "denied";
  const cb = new URL((await b(`/authorize?${q}`)).headers.get("location")!);
  assert.equal(cb.searchParams.get("error"), "access_denied");
  assert.equal(cb.searchParams.get("state"), "xyz");
  assert.equal(cb.searchParams.get("code"), null);
  assert.equal(db.prepare("SELECT count(*) AS n FROM auth_codes").get()!.n, 0);
});

// Signs in, consents, and exchanges the code; returns the refresh token.
async function tokens(base: string, sent: { text: string }[]) {
  const clientId = await register(base);
  const q = authzParams(clientId).toString();
  const { b, html } = await toConsent(base, sent, q);
  await b("/consent", post({ csrf: csrfOf(html), authz: q, decision: "approve" }));
  const code = new URL((await b(`/authorize?${q}`)).headers.get("location")!).searchParams.get("code")!;
  const res = await token(base, { grant_type: "authorization_code", code, client_id: clientId, redirect_uri: REDIRECT, code_verifier: VERIFIER });
  return { clientId, refresh_token: ((await res.json()) as { refresh_token: string }).refresh_token };
}

const revokedAt = (db: ReturnType<typeof openDb>) => db.prepare("SELECT revoked_at FROM grants").get()!.revoked_at;

test("refresh after the app starts denying is invalid_grant and revokes the grant", async (t) => {
  const { base, db, sent, app } = await setup(t);
  const { clientId, refresh_token } = await tokens(base, sent);
  app.answer = () => "denied";
  const res = await token(base, { grant_type: "refresh_token", refresh_token, client_id: clientId });
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: "invalid_grant" });
  assert.notEqual(revokedAt(db), null);
});

test("refresh during a check error is invalid_grant and leaves the grant", async (t) => {
  const { base, db, sent, app } = await setup(t);
  const { clientId, refresh_token } = await tokens(base, sent);
  app.answer = () => "error";
  const res = await token(base, { grant_type: "refresh_token", refresh_token, client_id: clientId });
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: "invalid_grant" });
  assert.equal(revokedAt(db), null);
});

test("/token with a JSON body is invalid_request", async (t) => {
  const { base } = await setup(t);
  const res = await fetch(`${base}/token`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ grant_type: "refresh_token" }),
  });
  assert.equal(res.status, 400);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.deepEqual(await res.json(), { error: "invalid_request" });
});

test("/token with an unknown grant_type is unsupported_grant_type", async (t) => {
  const { base } = await setup(t);
  const res = await token(base, { grant_type: "password" });
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: "unsupported_grant_type" });
});

test("a body over 16 KB is 413", async (t) => {
  const { base } = await setup(t);
  const res = await token(base, { grant_type: "x".repeat(17_000) });
  assert.equal(res.status, 413);
});

// Signs in through the email and code forms and returns the CSP of each page plus the consent page HTML.
async function toConsent(base: string, sent: { text: string }[], q: string) {
  const b = browser(base);
  const emailRes = await b(`/authorize?${q}`);
  const codeRes = await b("/login/email", post({ csrf: csrfOf(await emailRes.text()), email: "a@example.com", authz: q }));
  const code = sent.at(-1)!.text.match(/\b\d{6}\b/)![0];
  const loc = (await b("/login/code", post({ csrf: csrfOf(await codeRes.text()), code, authz: q }))).headers.get("location")!;
  const consentRes = await b(loc);
  const csp = (r: Response) => r.headers.get("content-security-policy");
  return { b, csp: { email: csp(emailRes), code: csp(codeRes), consent: csp(consentRes) }, html: await consentRes.text() };
}

test("code and consent pages add the redirect origin to form-action; the email page does not", async (t) => {
  const { base, sent } = await setup(t);
  const { csp } = await toConsent(base, sent, authzParams(await register(base)).toString());
  const self = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'";
  assert.equal(csp.email, self);
  assert.equal(csp.code, `${self} http://localhost:9999`);
  assert.equal(csp.consent, `${self} http://localhost:9999`);
});

test("a request target of //host/authorize is a path, not an authority", async (t) => {
  const { base } = await setup(t);
  const res = await fetch(`${base}//evil/authorize?${authzParams(await register(base))}`, { redirect: "manual" });
  assert.equal(res.status, 404);
});

test("deny on consent redirects with access_denied", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html } = await toConsent(base, sent, q);
  const res = await b("/consent", post({ csrf: csrfOf(html), authz: q, decision: "deny" }));
  assert.equal(res.status, 302);
  const cb = new URL(res.headers.get("location")!);
  assert.equal(cb.origin + cb.pathname, REDIRECT);
  assert.equal(cb.searchParams.get("error"), "access_denied");
  assert.equal(cb.searchParams.get("state"), "xyz");
});

test("an unexpected throw is a generic 500 and a log line without the query", async (t) => {
  const { base, db, logs } = await setup(t);
  db.close();
  const res = await fetch(`${base}/jwks.json?secret=1`);
  assert.equal(res.status, 500);
  assert.equal(await res.text(), "Internal server error");
  assert.deepEqual(logs.map((l) => l.replace(/ \d+$/, "")), ["error GET /jwks.json Error", "GET /jwks.json 500"]);
});

test("a wrong email code shows the code form with an error", async (t) => {
  const { base } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const b = browser(base);
  let html = await (await b(`/authorize?${q}`)).text();
  html = await (await b("/login/email", post({ csrf: csrfOf(html), email: "a@example.com", authz: q }))).text();
  const res = await b("/login/code", post({ csrf: csrfOf(html), code: "abcdef", authz: q }));
  assert.equal(res.status, 400);
  assert.match(await res.text(), /action="\/login\/code"/);
});
