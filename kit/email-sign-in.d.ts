import type { IncomingMessage, ServerResponse } from "node:http";

export const PROVIDER_ID: "auth-rkroll";

export type Handler = (req: IncomingMessage, res: ServerResponse) => boolean;

export type EmailSignInOptions = {
  issuer: string;
  origin: string;
  clientName: string;
  redirectUri: string;
  isAllowed: (email: string) => boolean | Promise<boolean>;
};

export type EmailSignInProvider = {
  providerId: "auth-rkroll";
  clientId: string;
  authorizationUrl: string;
  tokenUrl: string;
  redirectURI: string;
  pkce: true;
  issuer: string;
  requireIssuerValidation: true;
  discoveryUrl: string;
  requireIdTokenVerification: true;
  scopes: string[];
  authorizationUrlParams: { resource: string; prompt: "login" };
  getUserInfo(tokens: { accessToken?: string }): Promise<{ id: string; email: string; name: string; emailVerified: true } | null>;
};

export function emailSignInProvider(options: { issuer: string; origin: string; redirectUri: string }): EmailSignInProvider;

export function clientMetadataHandler(options: { origin: string; clientName: string; redirectUri: string }): Handler;

export function emailSignIn(options: EmailSignInOptions): {
  provider: EmailSignInProvider;
  handle: Handler;
  resource: string;
  clientId: string;
};
