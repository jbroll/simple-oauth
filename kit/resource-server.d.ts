import type { IncomingMessage, ServerResponse } from "node:http";

export type AccessClaims = {
  iss: string;
  sub: string;
  aud: string;
  client_id: string;
  scope: string;
  iat: number;
  exp: number;
};

export function verifyAccessToken(token: string, resource: string, issuer: string): Promise<AccessClaims>;

export function protectedResourceMetadataUrl(resource: string): string;

export function protectedResourceHandler(options: {
  resource: string;
  issuer: string;
  scopes?: string[];
}): (req: IncomingMessage, res: ServerResponse) => boolean;

export function userCheckUrl(resource: string): string;

export function userCheckHandler(options: {
  resource: string;
  issuer: string;
  isAllowed: (email: string) => boolean | Promise<boolean>;
}): (req: IncomingMessage, res: ServerResponse) => boolean;

export function unwrapResourceKey(rk: string, privateJwk: object): Buffer;

export function requireBearer(
  req: IncomingMessage,
  res: ServerResponse,
  options: { resource: string; issuer: string },
): Promise<AccessClaims | null>;
