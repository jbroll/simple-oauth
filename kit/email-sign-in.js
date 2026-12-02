import { userCheckHandler, verifyAccessToken } from "./resource-server.js";

export const PROVIDER_ID = "auth-rkroll";

const trim = (url) => url.replace(/\/+$/, "");

export function emailSignInProvider({ issuer, origin, redirectUri }) {
  issuer = trim(issuer);
  origin = trim(origin);
  const resource = `${origin}/`;
  return {
    providerId: PROVIDER_ID,
    clientId: `${origin}/.well-known/oauth-client.json`,
    authorizationUrl: `${issuer}/authorize`,
    tokenUrl: `${issuer}/token`,
    redirectURI: redirectUri,
    pkce: true,
    issuer,
    requireIssuerValidation: true,
    // better-auth 1.7 learns the issuer only from discovery, and checks the callback's iss against it.
    // Requiring a usable jwks_uri makes a failed fetch skip the provider (retried per request) instead of
    // leaving it without the iss check.
    discoveryUrl: `${issuer}/.well-known/oauth-authorization-server`,
    requireIdTokenVerification: true,
    scopes: [],
    authorizationUrlParams: { resource, prompt: "login" },
    async getUserInfo({ accessToken }) {
      try {
        const { sub } = await verifyAccessToken(accessToken ?? "", resource, issuer);
        return { id: sub, email: sub, name: sub, emailVerified: true };
      } catch {
        return null;
      }
    },
  };
}

export function clientMetadataHandler({ origin, clientName, redirectUri }) {
  origin = trim(origin);
  const body = JSON.stringify({
    client_id: `${origin}/.well-known/oauth-client.json`,
    client_name: clientName,
    redirect_uris: [redirectUri],
    token_endpoint_auth_method: "none",
    grant_types: ["authorization_code"],
    response_types: ["code"],
  });
  return (req, res) => {
    if (new URL(req.url ?? "/", "http://x").pathname !== "/.well-known/oauth-client.json") return false;
    if (req.method !== "GET") {
      res.writeHead(405, { Allow: "GET" }).end();
      return true;
    }
    res.writeHead(200, { "Content-Type": "application/json" }).end(body);
    return true;
  };
}

export function emailSignIn({ issuer, origin, clientName, redirectUri, isAllowed }) {
  issuer = trim(issuer);
  origin = trim(origin);
  const resource = `${origin}/`;
  const provider = emailSignInProvider({ issuer, origin, redirectUri });
  const metadata = clientMetadataHandler({ origin, clientName, redirectUri });
  const userCheck = userCheckHandler({ resource, issuer, isAllowed });
  return {
    provider,
    handle: (req, res) => metadata(req, res) || userCheck(req, res),
    resource,
    clientId: provider.clientId,
  };
}
