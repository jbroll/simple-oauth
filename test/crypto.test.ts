import { test } from "node:test";
import assert from "node:assert/strict";
import { pkceS256, verifyPkce, safeEqual, randomToken } from "../src/crypto.ts";

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

test("pkceS256 matches RFC 7636 appendix B", () => {
  assert.equal(pkceS256(verifier), challenge);
});

test("verifyPkce accepts the matching pair", () => {
  assert.equal(verifyPkce(verifier, challenge), true);
});

test("verifyPkce rejects a wrong verifier", () => {
  assert.equal(verifyPkce("x".repeat(43), challenge), false);
});

test("verifyPkce rejects a 42-char verifier", () => {
  const short = verifier.slice(0, 42);
  assert.equal(verifyPkce(short, pkceS256(short)), false);
});

test("safeEqual compares strings", () => {
  assert.equal(safeEqual("a", "a"), true);
  assert.equal(safeEqual("a", "ab"), false);
});

test("randomToken is 43 chars and unique", () => {
  assert.equal(randomToken().length, 43);
  assert.notEqual(randomToken(), randomToken());
});
