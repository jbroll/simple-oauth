import type { ServerResponse } from "node:http";
import type { LoginStatus } from "./emaillogin.ts";

// Long-poll requests for GET /login/wait, one per session. A newer wait answers the older one with "pending".
export class LoginWaiters {
  #waiting = new Map<string, (status: LoginStatus) => void>();
  #status: (sessionHash: string) => LoginStatus;
  #holdMs: number;

  constructor(status: (sessionHash: string) => LoginStatus, holdMs: number) {
    this.#status = status;
    this.#holdMs = holdMs;
  }

  get size(): number {
    return this.#waiting.size;
  }

  wait(sessionHash: string, res: ServerResponse, send: (status: LoginStatus) => void): void {
    const status = this.#status(sessionHash);
    if (status !== "pending") return send(status);
    this.#waiting.get(sessionHash)?.("pending");
    const done = (s: LoginStatus) => {
      clearTimeout(timer);
      if (this.#waiting.get(sessionHash) === done) this.#waiting.delete(sessionHash);
      if (!res.headersSent && !res.destroyed) send(s);
    };
    const timer = setTimeout(() => done("pending"), this.#holdMs);
    res.on("close", () => done("pending"));
    this.#waiting.set(sessionHash, done);
  }

  notify(sessionHash: string): void {
    this.#waiting.get(sessionHash)?.(this.#status(sessionHash));
  }
}
