import { sleep } from "./utils";

export class RateLimiter {
  private nextAvailable = 0;

  constructor(private readonly minIntervalMs: number) {}

  async waitTurn(): Promise<void> {
    const now = Date.now();
    const waitMs = Math.max(0, this.nextAvailable - now);
    this.nextAvailable = Math.max(this.nextAvailable, now) + this.minIntervalMs;

    if (waitMs > 0) {
      await sleep(waitMs);
    }
  }
}

