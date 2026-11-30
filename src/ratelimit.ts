import { now } from "./crypto.ts";

export class RateLimiter {
  #limit: number;
  #window: number;
  #hits = new Map<string, { count: number; resetAt: number }>();

  constructor(limit: number, windowSeconds: number) {
    this.#limit = limit;
    this.#window = windowSeconds;
  }

  hit(key: string, at = now()): boolean {
    for (const [k, v] of this.#hits) if (v.resetAt <= at) this.#hits.delete(k);
    let entry = this.#hits.get(key);
    if (!entry) {
      entry = { count: 0, resetAt: at + this.#window };
      this.#hits.set(key, entry);
    }
    entry.count++;
    return entry.count <= this.#limit;
  }
}
