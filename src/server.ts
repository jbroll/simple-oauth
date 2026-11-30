import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import { type Client, redirectMatches, registerClient, resolveClient, resourceAllowed } from "./clients.ts";
import type { Config } from "./config.ts";
import { safeEqual } from "./crypto.ts";
import { startEmailLogin, verifyEmailCode } from "./emailcodes.ts";
import { exchangeAuthCode, hasConsent, issueAuthCode, recordConsent, refresh, type TokenResult } from "./grants.ts";
import { jwks } from "./keys.ts";
import type { Mailer } from "./mail.ts";
import { codePage, consentPage, emailPage, errorPage } from "./pages.ts";
import { RateLimiter } from "./ratelimit.ts";
import { endSession, getSession, newSession, type Session } from "./session.ts";
import type { UserCheck } from "./usercheck.ts";

const MAX_BODY = 16_384;
const HOUR = 3600;
const HTML_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=63072000",
};
const CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'";

type Authz = { client: Client; redirect_uri: string; state: string | null; code_challenge: string; resource: string; scope: string };
type Validation = { ok: Authz } | { page: string } | { redirect: string };

const json = (res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) =>
  res.writeHead(status, { "Content-Type": "application/json", ...headers }).end(JSON.stringify(body));
// Browsers apply form-action to every redirect after a form post, so pages whose submit
// ends at the client's callback must also allow that callback's origin.
const html = (res: ServerResponse, status: number, body: string, redirectUri?: string) =>
  res.writeHead(status, {
    ...HTML_HEADERS,
    "Content-Security-Policy": redirectUri ? `${CSP} ${new URL(redirectUri).origin}` : CSP,
  }).end(body);
const redirect = (res: ServerResponse, status: number, location: string) => res.writeHead(status, { Location: location }).end();
const reject = (res: ServerResponse, v: { page: string } | { redirect: string }) =>
  "page" in v ? html(res, 400, errorPage(v.page)) : redirect(res, 302, v.redirect);

const mediaType = (req: IncomingMessage) => (req.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();

// Drains past the cap instead of destroying the stream, so the 413 can still be sent.
async function readBody(req: IncomingMessage): Promise<string | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size <= MAX_BODY) chunks.push(chunk);
  }
  return size > MAX_BODY ? null : Buffer.concat(chunks).toString("utf8");
}

export function createServer(
  cfg: Config, db: DatabaseSync, mailer: Mailer, userCheck: UserCheck, log: (line: string) => void = console.log,
): http.Server {
  const limits = {
    emailAddress: new RateLimiter(5, HOUR),
    emailIp: new RateLimiter(20, HOUR),
    verifyIp: new RateLimiter(30, HOUR),
    registerIp: new RateLimiter(20, HOUR),
  };

  const clientIp = (req: IncomingMessage): string => {
    const forwarded = cfg.trustProxy ? String(req.headers["x-forwarded-for"] ?? "").split(",").at(-1)!.trim() : "";
    return forwarded || req.socket.remoteAddress || "unknown";
  };

  const back = (redirectUri: string, params: Record<string, string | null>): string => {
    const u = new URL(redirectUri);
    for (const [k, v] of Object.entries({ ...params, iss: cfg.issuer })) if (v !== null) u.searchParams.set(k, v);
    return u.href;
  };

  // Client and redirect_uri are checked before anything can redirect, so a bad request never leaves this host.
  async function validate(p: URLSearchParams): Promise<Validation> {
    const clientId = p.get("client_id");
    const redirectUri = p.get("redirect_uri");
    const client = clientId ? await resolveClient(db, clientId) : null;
    if (!client) return { page: "Unknown client." };
    if (!redirectUri || !redirectMatches(client.redirect_uris, redirectUri)) {
      return { page: "The redirect address is not registered for this client." };
    }
    const state = p.get("state");
    const fail = (error: string) => ({ redirect: back(redirectUri, { error, state }) });
    const code_challenge = p.get("code_challenge");
    if (p.get("response_type") !== "code" || !code_challenge || p.get("code_challenge_method") !== "S256") return fail("invalid_request");
    const resource = p.get("resource");
    if (!resource || !resourceAllowed(resource, cfg.resourceDomain)) return fail("invalid_target");
    const scopes = (p.get("scope") ?? "").split(" ").filter(Boolean);
    if (!scopes.every((s) => cfg.scopes.includes(s))) return fail("invalid_scope");
    const scope = scopes.length ? scopes.join(" ") : cfg.scopes.join(" ");
    return { ok: { client, redirect_uri: redirectUri, state, code_challenge, resource, scope } };
  }

  async function authorize(req: IncomingMessage, res: ServerResponse, authz: string) {
    const v = await validate(new URLSearchParams(authz));
    if (!("ok" in v)) return reject(res, v);
    const a = v.ok;
    const session = getSession(db, req);
    if (!session?.email) return html(res, 200, emailPage((session ?? newSession(db, res, null)).csrf, authz));
    // The 24 h session may come from signing in for a different app.
    if ((await userCheck(session.email, a.resource)) !== "allowed") {
      return redirect(res, 302, back(a.redirect_uri, { error: "access_denied", state: a.state }));
    }
    if (!hasConsent(db, session.email, a.client.client_id, a.resource)) {
      return html(res, 200, consentPage(session.csrf, authz, {
        clientName: a.client.client_name ?? a.client.client_id,
        clientHost: a.client.metadataHost ?? "registered client",
        resource: a.resource,
        email: session.email,
        redirectHost: new URL(a.redirect_uri).host,
      }), a.redirect_uri);
    }
    const code = issueAuthCode(db, {
      client_id: a.client.client_id, email: session.email, redirect_uri: a.redirect_uri,
      code_challenge: a.code_challenge, resource: a.resource, scope: a.scope,
    });
    redirect(res, 302, back(a.redirect_uri, { code, state: a.state }));
  }

  // Reads a browser form and checks its CSRF token. On failure the response is already sent.
  async function formPost(req: IncomingMessage, res: ServerResponse): Promise<{ form: URLSearchParams; session: Session; authz: string } | null> {
    const body = await readBody(req);
    if (body === null) {
      html(res, 413, errorPage("The form was too large."));
      return null;
    }
    const form = new URLSearchParams(body);
    const session = getSession(db, req);
    if (!session || !safeEqual(form.get("csrf") ?? "", session.csrf)) {
      html(res, 403, errorPage("This form has expired. Start signing in again from the application."));
      return null;
    }
    // Re-encoded so it can only ever be a query string appended to /authorize?.
    return { form, session, authz: new URLSearchParams(form.get("authz") ?? "").toString() };
  }

  // Only a redirect_uri that passes validation is added to the code page's form-action.
  async function codeForm(res: ServerResponse, status: number, f: { session: Session; authz: string }, error?: string) {
    const v = await validate(new URLSearchParams(f.authz));
    html(res, status, codePage(f.session.csrf, f.authz, error), "ok" in v ? v.ok.redirect_uri : undefined);
  }

  async function token(req: IncomingMessage, res: ServerResponse) {
    const send = (status: number, body: unknown) => json(res, status, body, { "Cache-Control": "no-store" });
    if (mediaType(req) !== "application/x-www-form-urlencoded") return send(400, { error: "invalid_request" });
    const body = await readBody(req);
    if (body === null) return send(413, { error: "invalid_request" });
    const f = new URLSearchParams(body);
    const g = (k: string) => f.get(k) ?? "";
    const grantType = f.get("grant_type");
    const r: TokenResult | { ok: false; error: string } =
      grantType === "authorization_code"
        ? exchangeAuthCode(db, cfg.issuer, { code: g("code"), client_id: g("client_id"), redirect_uri: g("redirect_uri"), code_verifier: g("code_verifier") })
        : grantType === "refresh_token"
          ? await refresh(db, cfg.issuer, { refresh_token: g("refresh_token"), client_id: g("client_id") }, userCheck)
          : { ok: false, error: "unsupported_grant_type" };
    return r.ok ? send(200, r.body) : send(400, { error: r.error });
  }

  async function register(req: IncomingMessage, res: ServerResponse) {
    if (!limits.registerIp.hit(clientIp(req))) return json(res, 429, { error: "too_many_requests" });
    if (mediaType(req) !== "application/json") return json(res, 400, { error: "invalid_client_metadata" });
    const body = await readBody(req);
    if (body === null) return json(res, 413, { error: "invalid_client_metadata" });
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return json(res, 400, { error: "invalid_client_metadata" });
    }
    const r = registerClient(db, parsed);
    json(res, r.status, r.json);
  }

  async function handle(req: IncomingMessage, res: ServerResponse, url: URL) {
    switch (`${req.method} ${url.pathname}`) {
      case "GET /.well-known/oauth-authorization-server":
      case "GET /.well-known/openid-configuration":
        return json(res, 200, {
          issuer: cfg.issuer,
          authorization_endpoint: `${cfg.issuer}/authorize`,
          token_endpoint: `${cfg.issuer}/token`,
          registration_endpoint: `${cfg.issuer}/register`,
          jwks_uri: `${cfg.issuer}/jwks.json`,
          response_types_supported: ["code"],
          grant_types_supported: ["authorization_code", "refresh_token"],
          code_challenge_methods_supported: ["S256"],
          authorization_response_iss_parameter_supported: true,
          token_endpoint_auth_methods_supported: ["none"],
          client_id_metadata_document_supported: true,
          scopes_supported: cfg.scopes,
        });
      case "GET /jwks.json":
        return json(res, 200, jwks(db));
      case "POST /register":
        return register(req, res);
      case "POST /token":
        return token(req, res);
      case "GET /authorize":
        return authorize(req, res, url.searchParams.toString());
      case "POST /login/email": {
        const f = await formPost(req, res);
        if (!f) return;
        const email = (f.form.get("email") ?? "").trim().toLowerCase();
        const v = await validate(new URLSearchParams(f.authz));
        // Over the limit the page is unchanged, so it reveals nothing about the address.
        if ("ok" in v && email && limits.emailIp.hit(clientIp(req)) && limits.emailAddress.hit(email)) {
          // Not awaited: the response must not wait on the app's answer or the send.
          void startEmailLogin(db, mailer, userCheck, f.session.idHash, email, v.ok.resource)
            .catch((e) => log(`error sign-in mail ${e instanceof Error ? e.name : "unknown"}`));
        }
        return html(res, 200, codePage(f.session.csrf, f.authz), "ok" in v ? v.ok.redirect_uri : undefined);
      }
      case "POST /login/code": {
        const f = await formPost(req, res);
        if (!f) return;
        if (!limits.verifyIp.hit(clientIp(req))) return codeForm(res, 429, f, "Too many attempts. Try again later.");
        const email = verifyEmailCode(db, f.session.idHash, f.form.get("code") ?? "");
        if (!email) return codeForm(res, 400, f, "That code is wrong or has expired.");
        endSession(db, f.session.idHash);
        newSession(db, res, email);
        return redirect(res, 303, `/authorize?${f.authz}`);
      }
      case "POST /consent": {
        const f = await formPost(req, res);
        if (!f) return;
        if (!f.session.email) return redirect(res, 303, `/authorize?${f.authz}`);
        const v = await validate(new URLSearchParams(f.authz));
        if (!("ok" in v)) return reject(res, v);
        const decision = f.form.get("decision");
        if (decision === "approve") {
          recordConsent(db, f.session.email, v.ok.client.client_id, v.ok.resource);
          return redirect(res, 303, `/authorize?${f.authz}`);
        }
        if (decision === "deny") return redirect(res, 302, back(v.ok.redirect_uri, { error: "access_denied", state: v.ok.state }));
        return html(res, 400, errorPage("Unknown decision."));
      }
      default:
        res.writeHead(404, { "Content-Type": "text/plain" }).end("Not found");
    }
  }

  return http.createServer(async (req, res) => {
    const start = performance.now();
    let path = "-";
    // Path only: query strings and bodies carry codes and tokens.
    res.on("finish", () => log(`${req.method} ${path} ${res.statusCode} ${Math.round(performance.now() - start)}`));
    try {
      // Prefixing keeps a target like //host/path a path, not an authority.
      const url = new URL(`http://localhost${req.url ?? "/"}`);
      path = url.pathname;
      await handle(req, res, url);
    } catch (e) {
      log(`error ${req.method} ${path} ${e instanceof Error ? e.name : "unknown"}`);
      if (res.headersSent) res.destroy();
      else res.writeHead(500, { "Content-Type": "text/plain" }).end("Internal server error");
    }
  });
}
