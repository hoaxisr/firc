export const realTimeout = globalThis.setTimeout;
export const realClear = globalThis.clearTimeout;
export const settle = () => new Promise((resolve) => realTimeout(resolve, 0));

export class Clock {
  now = 0;
  #n = 0;
  #due = new Map<number, { at: number; run: () => void }>();
  constructor() {
    (globalThis as any).setTimeout = (run: () => void, ms = 0) => {
      this.#due.set(++this.#n, { at: this.now + ms, run });
      return this.#n;
    };
    (globalThis as any).clearTimeout = (id: number) => void this.#due.delete(id);
  }
  get waiting() {
    return this.#due.size;
  }
  async pass(ms: number) {
    const end = this.now + ms;
    for (;;) {
      const next = [...this.#due].filter(([, d]) => d.at <= end).sort((a, b) => a[1].at - b[1].at);
      if (next.length === 0) break;
      const [id, { at, run }] = next[0];
      this.#due.delete(id);
      this.now = at;
      run();
      await settle();
    }
    this.now = end;
    await settle();
  }
}
