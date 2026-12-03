import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import type { Config } from "../src/config.ts";
import { openDb } from "../src/db.ts";
import { pkceS256, randomToken } from "../src/crypto.ts";
import { resolveClient } from "../src/clients.ts";
import { createServer } from "../src/server.ts";
import type { CheckResult } from "../src/usercheck.ts";
import { verifyAccessToken } from "../kit/resource-server.js";

const RESOURCE = "https://code.rkroll.com/mcp";
const REDIRECT = "http://localhost:9999/cb";
const VERIFIER = randomToken(48);

const CSP = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'";

const CIMD_ID = "https://code.rkroll.com/.well-known/oauth-client.json";
const CIMD_DOC = { client_id: CIMD_ID, client_name: "Code", redirect_uris: [REDIRECT] };

async function setup(t: TestContext, waitMs = 5000) {
  const db = openDb(join(mkdtempSync(join(tmpdir(), "so-")), "db.sqlite"), Buffer.alloc(32, 7));
  const sent: { to: string; text: string }[] = [];
  const logs: string[] = [];
  const cfg: Config = {
    issuer: "", host: "127.0.0.1", port: 0, dbPath: "", origins: ["https://code.rkroll.com", "http://localhost:9999"], scopes: ["mcp"], trustProxy: false, resourceKeys: {}, resourceKeySecret: null, storeSecret: Buffer.alloc(32, 7),
    mail: { transport: "file", from: "x@example.com", path: "unused" },
  };
  // Tests replace `answer` to change what the app says about a user.
  const app = {
    answer: (email: string, _resource: string): CheckResult | Promise<CheckResult> => (email === "a@example.com" ? "allowed" : "denied"),
  };
  const server = createServer(
    cfg, db, async (to, _subject, text) => { sent.push({ to, text }); }, async (e, r) => app.answer(e, r), (l) => logs.push(l),
    {
      waitMs,
      resolve: (id: string) =>
        resolveClient(db, id, cfg.origins, async () => new Response(JSON.stringify(CIMD_DOC)), async () => [{ address: "93.184.216.34", family: 4 }]),
    },
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => { server.closeAllConnections(); server.close(); });
  cfg.issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { base: cfg.issuer, db, sent, logs, app };
}

// Node fetch has no cookie jar; this one keeps `sid` and sends it even over http, ignoring `Secure`.
const browser = (base: string, sid = "") => {
  const b = async (path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (sid) headers.set("cookie", `sid=${sid}`);
    const res = await fetch(base + path, { ...init, headers, redirect: "manual" });
    for (const c of res.headers.getSetCookie()) {
      const m = /^sid=([^;]*)/.exec(c);
      if (m) sid = m[1]!;
    }
    return res;
  };
  return Object.assign(b, { sid: () => sid });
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
  assert.equal(res.headers.get("content-security-policy"), CSP);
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

test("a resource on an unlisted origin redirects with invalid_target", async (t) => {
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
    return { status: res.status, html: (await res.text()).replaceAll(csrf, "") };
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
  p.set("resource", "https://code.rkroll.com/other");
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

test("waiting and consent pages add the redirect origin to form-action; the email page does not", async (t) => {
  const { base, sent } = await setup(t);
  const { csp } = await toConsent(base, sent, authzParams(await register(base)).toString());
  assert.equal(csp.email, CSP);
  assert.equal(csp.code, `${CSP} http://localhost:9999`);
  assert.equal(csp.consent, `${CSP} http://localhost:9999`);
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

// Submits the email form and returns the waiting browser, its page, and the emailed link token and code.
async function startLogin(base: string, sent: { text: string }[], q: string) {
  const b = browser(base);
  const csrf = csrfOf(await (await b(`/authorize?${q}`)).text());
  const res = await b("/login/email", { ...post({ csrf, email: "a@example.com", authz: q }), headers: { "user-agent": "<b>Agent</b>" } });
  const html = await res.text();
  const text = sent.at(-1)!.text;
  const link = text.match(/http:\S+/)![0];
  return { b, res, html, link, t: new URL(link).searchParams.get("t")!, code: text.match(/\b\d{6}\b/)![0] };
}

const approve = (base: string, t: string) => fetch(`${base}/login/link`, post({ t }));
const waitStatus = async (res: Response) => ((await res.json()) as { status: string }).status;
const rows = (db: ReturnType<typeof openDb>) => JSON.stringify(db.prepare("SELECT * FROM email_logins").all());

test("the waiting page loads /login.js, carries the code and Continue forms, and /login.js is served", async (t) => {
  const { base, sent } = await setup(t);
  const { html } = await startLogin(base, sent, authzParams(await register(base)).toString());
  assert.match(html, /<script src="\/login\.js" defer><\/script>/);
  assert.match(html, /action="\/login\/code"/);
  assert.match(html, /action="\/login\/complete"/);
  assert.ok(!/<script>/.test(html));
  const js = await fetch(`${base}/login.js`);
  assert.equal(js.status, 200);
  assert.match(js.headers.get("content-type")!, /^text\/javascript/);
  assert.match(await js.text(), /\/login\/wait/);
});

test("a link approved from a browser with no session signs in the waiting window", async (t) => {
  const { base, sent, logs } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html, link, t: token } = await startLogin(base, sent, q);
  assert.ok(link.startsWith(`${base}/login/link?t=`));

  let res = await fetch(link);
  assert.equal(res.status, 200);
  const confirm = await res.text();
  assert.match(confirm, /Sign in as a@example\.com to https:\/\/code\.rkroll\.com\/mcp\?/);
  assert.match(confirm, /Requested less than a minute ago from 127\.0\.0\.1\./);
  assert.match(confirm, /app Test App \(registered client\), browser &#60;b&#62;Agent&#60;\/b&#62;/);
  assert.match(confirm, /action="\/login\/link"/);

  res = await approve(base, token);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Go back to the window where you started/);

  res = await b("/login/wait");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(await waitStatus(res), "approved");

  res = await b("/login/complete", post({ csrf: csrfOf(html), authz: q }));
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), `/authorize?${q}`);
  assert.match(await (await b(`/authorize?${q}`)).text(), /wants to access https:\/\/code\.rkroll\.com\/mcp as a@example\.com/);
  assert.equal(await waitStatus(await b("/login/wait")), "signed_in");
  assert.ok(!logs.some((l) => l.includes(token) || l.includes("?")), "token or query in log");
});

test("GET /login/link changes nothing", async (t) => {
  const { base, db, sent } = await setup(t);
  const { link } = await startLogin(base, sent, authzParams(await register(base)).toString());
  const before = rows(db);
  assert.equal((await fetch(link)).status, 200);
  assert.equal((await fetch(link)).status, 200);
  assert.equal(rows(db), before);
});

test("an expired link is no longer valid", async (t) => {
  const { base, db, sent } = await setup(t);
  const { link, t: token } = await startLogin(base, sent, authzParams(await register(base)).toString());
  db.prepare("UPDATE email_logins SET expires_at = 0").run();
  let res = await fetch(link);
  assert.equal(res.status, 400);
  assert.match(await res.text(), /no longer valid/);
  res = await approve(base, token);
  assert.equal(res.status, 400);
  assert.match(await res.text(), /no longer valid/);
});

test("a link shows once, a repeat Sign in gets the same answer, and it is dead after sign-in", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html, link, t: token } = await startLogin(base, sent, q);
  assert.equal((await approve(base, token)).status, 200);
  assert.equal((await fetch(link)).status, 400);
  assert.equal((await approve(base, token)).status, 200);
  assert.equal((await b("/login/complete", post({ csrf: csrfOf(html), authz: q }))).status, 303);
  assert.equal((await approve(base, token)).status, 400);
});

test("the link page cuts a long stored client name to 100 characters", async (t) => {
  const { base, db, sent } = await setup(t);
  const { link } = await startLogin(base, sent, authzParams(await register(base)).toString());
  db.prepare("UPDATE email_logins SET client_name = ?").run("n".repeat(300));
  const html = await (await fetch(link)).text();
  assert.ok(html.includes(`app ${"n".repeat(100)} (`));
});

test("over the per-address limit no mail is sent and /login/wait still answers pending", async (t) => {
  const { base, sent } = await setup(t, 200);
  const q = authzParams(await register(base)).toString();
  for (let i = 0; i < 5; i++) await startLogin(base, sent, q);
  const mails = sent.length;
  const b = browser(base);
  const csrf = csrfOf(await (await b(`/authorize?${q}`)).text());
  const res = await b("/login/email", post({ csrf, email: "a@example.com", authz: q }));
  assert.equal(res.status, 200);
  assert.match(await res.text(), /action="\/login\/complete"/);
  assert.equal(await waitStatus(await b("/login/wait")), "pending");
  assert.equal(sent.length, mails);
});

test("signing in with the code answers the session's pending wait with signed_in", async (t) => {
  const { base, sent } = await setup(t, 10_000);
  const q = authzParams(await register(base)).toString();
  const { b, html, code } = await startLogin(base, sent, q);
  const waiting = b("/login/wait");
  await new Promise((r) => setTimeout(r, 100));
  assert.equal((await b("/login/code", post({ csrf: csrfOf(html), code, authz: q }))).status, 303);
  assert.equal(await waitStatus(await waiting), "signed_in");
});

test("the code fails after the link was approved", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html, t: token, code } = await startLogin(base, sent, q);
  await approve(base, token);
  assert.equal((await b("/login/code", post({ csrf: csrfOf(html), code, authz: q }))).status, 400);
});

test("the link fails after the code was used", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html, t: token, code } = await startLogin(base, sent, q);
  assert.equal((await b("/login/code", post({ csrf: csrfOf(html), code, authz: q }))).status, 303);
  assert.equal((await approve(base, token)).status, 400);
});

test("/login/complete before approval re-shows the waiting page and does not sign in", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const { b, html } = await startLogin(base, sent, q);
  const res = await b("/login/complete", post({ csrf: csrfOf(html), authz: q }));
  assert.equal(res.status, 400);
  assert.match(await res.text(), /not been approved yet/);
  assert.match(await (await b(`/authorize?${q}`)).text(), /action="\/login\/email"/);
});

test("/login/wait without a session is gone", async (t) => {
  const { base } = await setup(t);
  const res = await fetch(`${base}/login/wait`);
  assert.equal(res.status, 200);
  assert.equal(await waitStatus(res), "gone");
});

test("/login/wait answers pending when the hold times out", async (t) => {
  const { base, sent } = await setup(t, 200);
  const { b } = await startLogin(base, sent, authzParams(await register(base)).toString());
  const start = performance.now();
  assert.equal(await waitStatus(await b("/login/wait")), "pending");
  assert.ok(performance.now() - start >= 150);
});

test("/login/wait answers approved as soon as the link is approved", async (t) => {
  const { base, sent } = await setup(t, 10_000);
  const { b, t: token } = await startLogin(base, sent, authzParams(await register(base)).toString());
  const start = performance.now();
  const waiting = b("/login/wait");
  await new Promise((r) => setTimeout(r, 100));
  await approve(base, token);
  assert.equal(await waitStatus(await waiting), "approved");
  assert.ok(performance.now() - start < 2000);
});

test("a second wait for the same session answers the first with pending", async (t) => {
  const { base, sent } = await setup(t, 10_000);
  const { b, t: token } = await startLogin(base, sent, authzParams(await register(base)).toString());
  const first = b("/login/wait");
  await new Promise((r) => setTimeout(r, 100));
  const second = b("/login/wait");
  assert.equal(await waitStatus(await first), "pending");
  await approve(base, token);
  assert.equal(await waitStatus(await second), "approved");
});

test("the database holds neither the emailed code nor the link token", async (t) => {
  const { base, db, sent } = await setup(t);
  const { t: token, code } = await startLogin(base, sent, authzParams(await register(base)).toString());
  const stored = rows(db);
  assert.ok(!stored.includes(token));
  assert.ok(!stored.includes(code));
});

const assertNoAddress = (db: ReturnType<typeof openDb>) => {
  for (const table of ["sessions", "email_logins", "auth_codes", "grants", "refresh_tokens", "consents"]) {
    for (const row of db.prepare(`SELECT * FROM ${table}`).all()) {
      for (const v of Object.values(row)) {
        assert.ok(v instanceof Uint8Array ? !Buffer.from(v).includes("@example.com") : !String(v).includes("@"), `address in ${table}`);
      }
    }
  }
};

const exchangeSub = async (base: string, clientId: string, code: string) => {
  const res = await token(base, { grant_type: "authorization_code", code, client_id: clientId, redirect_uri: REDIRECT, code_verifier: VERIFIER });
  return (await verifyAccessToken(((await res.json()) as { access_token: string }).access_token, RESOURCE, base)).sub;
};

test("code sign-in leaves no address in sessions, sign-in requests or auth codes", async (t) => {
  const { base, db, sent } = await setup(t);
  const clientId = await register(base);
  const q = authzParams(clientId).toString();
  const { b, html } = await toConsent(base, sent, q);
  assertNoAddress(db);
  await b("/consent", post({ csrf: csrfOf(html), authz: q, decision: "approve" }));
  const code = codeFrom(await b(`/authorize?${q}`))!;
  assertNoAddress(db);
  assert.equal(await exchangeSub(base, clientId, code), "a@example.com");
  assertNoAddress(db);
});

test("link sign-in leaves no address in sessions, sign-in requests or auth codes", async (t) => {
  const { base, db, sent } = await setup(t);
  const clientId = await register(base);
  const q = authzParams(clientId).toString();
  const { b, html, link, t: linkToken } = await startLogin(base, sent, q);
  assertNoAddress(db);
  assert.match(await (await fetch(link)).text(), /Sign in as a@example\.com/);
  await approve(base, linkToken);
  await b("/login/complete", post({ csrf: csrfOf(html), authz: q }));
  const consent = await (await b(`/authorize?${q}`)).text();
  assert.match(consent, /as a@example\.com/);
  await b("/consent", post({ csrf: csrfOf(consent), authz: q, decision: "approve" }));
  const code = codeFrom(await b(`/authorize?${q}`))!;
  assertNoAddress(db);
  assert.equal(await exchangeSub(base, clientId, code), "a@example.com");
});

test("after consent, exchange and two refreshes no table holds an address, and refresh keeps sub", async (t) => {
  const { base, db, sent } = await setup(t);
  const { clientId, refresh_token } = await tokens(base, sent);
  assert.equal(db.prepare("SELECT count(*) AS n FROM consents").get()!.n, 1);
  let rt = refresh_token;
  for (let i = 0; i < 2; i++) {
    const res = await token(base, { grant_type: "refresh_token", refresh_token: rt, client_id: clientId });
    const body = (await res.json()) as { access_token: string; refresh_token: string };
    assert.equal((await verifyAccessToken(body.access_token, RESOURCE, base)).sub, "a@example.com");
    rt = body.refresh_token;
  }
  assertNoAddress(db);
});

// Signs in with the emailed code and returns the browser and the location /login/code redirects to.
async function signInWithCode(b: ReturnType<typeof browser>, sent: { text: string }[], q: string) {
  const emailPage = await (await b(`/authorize?${q}`)).text();
  assert.match(emailPage, /action="\/login\/email"/);
  const codePage = await (await b("/login/email", post({ csrf: csrfOf(emailPage), email: "a@example.com", authz: q }))).text();
  const code = sent.at(-1)!.text.match(/\b\d{6}\b/)![0];
  const res = await b("/login/code", post({ csrf: csrfOf(codePage), code, authz: q }));
  assert.equal(res.status, 303);
  return res.headers.get("location")!;
}

const codeFrom = (res: Response) => {
  assert.equal(res.status, 302);
  const cb = new URL(res.headers.get("location")!);
  assert.equal(cb.origin + cb.pathname, REDIRECT);
  return cb.searchParams.get("code");
};

test("a metadata-document client on a listed origin skips consent and records none", async (t) => {
  const { base, db, sent } = await setup(t);
  const q = authzParams(CIMD_ID).toString();
  const b = browser(base);
  const loc = await signInWithCode(b, sent, q);
  assert.ok(codeFrom(await b(loc)));
  assert.ok(codeFrom(await b(`/authorize?${q}`)));
  assert.equal(db.prepare("SELECT count(*) AS n FROM consents").get()!.n, 0);
});

test("a registered client with a listed redirect still sees the consent page", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(await register(base)).toString();
  const b = browser(base);
  const res = await b(await signInWithCode(b, sent, q));
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Allow access\?/);
});

test("prompt=login ends a signed-in session and signs in again", async (t) => {
  const { base, sent } = await setup(t);
  const q = authzParams(CIMD_ID).toString();
  const b = browser(base);
  await signInWithCode(b, sent, q);
  const oldSid = b.sid();
  assert.ok(codeFrom(await b(`/authorize?${q}`)));

  const qLogin = `${q}&prompt=login`;
  const res = await b(`/authorize?${qLogin}`);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /action="\/login\/email"/);
  assert.notEqual(b.sid(), oldSid);
  const old = await browser(base, oldSid)(`/authorize?${q}`);
  assert.equal(old.status, 200);
  assert.match(await old.text(), /action="\/login\/email"/);

  const loc = await signInWithCode(b, sent, qLogin);
  assert.equal(loc, `/authorize?${q}`);
  assert.ok(codeFrom(await b(loc)));
});
