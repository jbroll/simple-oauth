import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const randomToken = (bytes = 32): string => randomBytes(bytes).toString("base64url");

export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

export const safeEqual = (a: string, b: string): boolean =>
  timingSafeEqual(Buffer.from(sha256(a)), Buffer.from(sha256(b)));

export const pkceS256 = (verifier: string): string =>
  createHash("sha256").update(verifier).digest("base64url");

export const verifyPkce = (verifier: string, challenge: string): boolean =>
  /^[A-Za-z0-9\-._~]{43,128}$/.test(verifier) && safeEqual(pkceS256(verifier), challenge);

export const now = (): number => Math.floor(Date.now() / 1000);
