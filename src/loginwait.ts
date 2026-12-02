import type { ServerResponse } from "node:http";
import type { LoginStatus } from "./emaillogin.ts";

// "signed_in": the session already finished signing in, so another tab should move on, not report expiry.
export type WaitStatus = LoginStatus | "signed_in";

// Long-poll requests for GET /login/wait, one per session. A newer wait answers the older one with "pending".
export class LoginWaiters {
  #waiting = new Map<string, (status: WaitStatus) => void>();
  #status: (sessionHash: string) => LoginStatus;
  #holdMs: number;

  constructor(status: (sessionHash: string) => LoginStatus, holdMs: number) {
    this.#status = status;
    this.#holdMs = holdMs;
  }

  get size(): number {
    return this.#waiting.size;
  }

  wait(sessionHash: string, res: ServerResponse, send: (status: WaitStatus) => void): void {
    const status = this.#status(sessionHash);
    if (status !== "pending") return send(status);
    this.#waiting.get(sessionHash)?.("pending");
    const done = (s: WaitStatus) => {
      clearTimeout(timer);
      if (this.#waiting.get(sessionHash) === done) this.#waiting.delete(sessionHash);
      if (!res.headersSent && !res.destroyed) send(s);
    };
    const timer = setTimeout(() => done(this.#status(sessionHash)), this.#holdMs);
    res.on("close", () => done("pending"));
    this.#waiting.set(sessionHash, done);
  }

  // Answers the session's waiter with `status`, or with the request's current status.
  notify(sessionHash: string, status?: WaitStatus): void {
    this.#waiting.get(sessionHash)?.(status ?? this.#status(sessionHash));
  }
}
