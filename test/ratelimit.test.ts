import { test } from "node:test";
import assert from "node:assert/strict";
import { RateLimiter } from "../src/ratelimit.ts";

test("allows up to the limit per window, then resets", () => {
  const rl = new RateLimiter(2, 60);
  assert.equal(rl.hit("a", 100), true);
  assert.equal(rl.hit("a", 101), true);
  assert.equal(rl.hit("a", 102), false);
  assert.equal(rl.hit("b", 102), true);
  assert.equal(rl.hit("a", 161), true);
});
