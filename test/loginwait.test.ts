import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import type { ServerResponse } from "node:http";
import type { LoginStatus } from "../src/emaillogin.ts";
import { LoginWaiters, type WaitStatus } from "../src/loginwait.ts";

const fakeRes = () => Object.assign(new EventEmitter(), { headersSent: false, destroyed: false }) as unknown as ServerResponse;

test("a closed request is dropped without an answer", () => {
  const w = new LoginWaiters(() => "pending", 10_000);
  const res = fakeRes();
  const got: WaitStatus[] = [];
  w.wait("s1", res, (s) => got.push(s));
  assert.equal(w.size, 1);
  Object.assign(res, { destroyed: true }).emit("close");
  assert.equal(w.size, 0);
  assert.deepEqual(got, []);
});

test("a timed-out wait answers pending and is dropped", async () => {
  const w = new LoginWaiters(() => "pending", 10);
  const got = await new Promise<WaitStatus>((r) => w.wait("s1", fakeRes(), r));
  assert.equal(got, "pending");
  assert.equal(w.size, 0);
});

test("notify answers with the current status and drops the waiter", () => {
  let status: LoginStatus = "pending";
  const w = new LoginWaiters(() => status, 10_000);
  const got: WaitStatus[] = [];
  w.wait("s1", fakeRes(), (s) => got.push(s));
  status = "approved";
  w.notify("s1");
  w.notify("s1");
  assert.deepEqual(got, ["approved"]);
  assert.equal(w.size, 0);
});

test("notify with a status answers with that status", () => {
  const w = new LoginWaiters(() => "pending", 10_000);
  const got: WaitStatus[] = [];
  w.wait("s1", fakeRes(), (s) => got.push(s));
  w.notify("s1", "signed_in");
  assert.deepEqual(got, ["signed_in"]);
});

test("a timed-out wait answers the status current at the timeout", async () => {
  let status: LoginStatus = "pending";
  const w = new LoginWaiters(() => status, 10);
  const got = new Promise<WaitStatus>((r) => w.wait("s1", fakeRes(), r));
  status = "gone";
  assert.equal(await got, "gone");
});
