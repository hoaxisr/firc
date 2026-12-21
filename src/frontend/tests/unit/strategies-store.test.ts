import assert from "node:assert";
import { afterEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const memory = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  value: {
    getItem: (k: string) => (memory.has(k) ? memory.get(k)! : null),
    setItem: (k: string, v: string) => void memory.set(k, String(v)),
    removeItem: (k: string) => void memory.delete(k),
  },
  configurable: true,
  writable: true,
});
(globalThis as any).window = {
  dispatchEvent: () => true,
  addEventListener: () => {},
  removeEventListener: () => {},
};

const { loadStrategies, strategies } = await import("../../src/modules/tunnels/strategies.svelte");

function slowDaemon() {
  const releases: (() => void)[] = [];
  let gets = 0;
  const original = globalThis.fetch;
  (globalThis as any).fetch = () => {
    gets++;
    const n = gets;
    return new Promise((resolve) => {
      releases.push(() =>
        resolve({
          ok: true,
          status: 200,
          json: async () => ({ strategies: [{ id: `user:v${n}`, kind: "user", name: `v${n}` }] }),
        }),
      );
    });
  };
  return {
    gets: () => gets,
    release: () => releases.shift()!(),
    restore: () => {
      (globalThis as any).fetch = original;
    },
  };
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("strategies store", () => {
  let daemon: ReturnType<typeof slowDaemon>;
  afterEach(() => daemon.restore());

  it("three forced loads during one slow answer make two requests and the last sees the newer rows", async () => {
    daemon = slowDaemon();
    const first = loadStrategies(true);
    const second = loadStrategies(true);
    const third = loadStrategies(true);
    const fourth = loadStrategies(true);
    await tick();
    assert.strictEqual(daemon.gets(), 1);
    daemon.release();
    await first;
    await tick();
    assert.strictEqual(daemon.gets(), 2);
    assert.strictEqual(strategies.rows[0].id, "user:v1");
    daemon.release();
    await Promise.all([second, third, fourth]);
    assert.strictEqual(daemon.gets(), 2);
    assert.strictEqual(strategies.rows[0].id, "user:v2");
  });
});
