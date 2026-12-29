import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

Object.defineProperty(globalThis, "localStorage", {
  value: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  configurable: true,
  writable: true,
});

const { fetcher } = await import("../../src/utils/fetcher");
const { pollEvents } = await import("../../src/data/events.svelte");
const { pollCapture, startCapture } = await import("../../src/data/capture.svelte");
const { loadStrategies, strategiesFresh } =
  await import("../../src/modules/tunnels/strategies.svelte");

describe("what a reader of the daemon says of its read", () => {
  const original = globalThis.fetch;
  let waiting: ((json: unknown, status?: number) => void)[];
  let signals: (AbortSignal | undefined)[];

  beforeEach(() => {
    waiting = [];
    signals = [];
    (globalThis as any).fetch = (_: string, init: { signal?: AbortSignal } = {}) =>
      new Promise((done, fail) => {
        signals.push(init.signal);
        init.signal?.addEventListener("abort", () => fail(init.signal!.reason));
        waiting.push((json, status = 200) =>
          done({
            ok: status < 300,
            status,
            body: true,
            text: async () => JSON.stringify(json),
            json: async () => json,
          }),
        );
      });
  });

  afterEach(() => void (globalThis.fetch = original));

  it("a request without an answer is given up after 15 s", async () => {
    const real = AbortSignal.timeout;
    const hung = new AbortController();
    const asked: number[] = [];
    AbortSignal.timeout = (ms) => (asked.push(ms), hung.signal);
    try {
      const read = fetcher.read("/x");
      hung.abort(new DOMException("late", "TimeoutError"));
      await assert.rejects(read, { name: "TimeoutError" });
      assert.deepStrictEqual([asked, signals], [[15_000], [hung.signal]]);
    } finally {
      AbortSignal.timeout = real;
    }
  });

  it("the journal asked for during its own read was not read", async () => {
    const first = pollEvents();
    assert.strictEqual(await pollEvents(), false);
    waiting[0]({ events: [], next: 0, dropped: 0, boot: "b" });
    assert.strictEqual(await first, true);
    assert.strictEqual(waiting.length, 1);
  });

  it("the capture overtaken by a start was not read", async () => {
    const read = pollCapture();
    const start = startCapture();
    waiting[0]({ running: false });
    assert.strictEqual(await read, false);
    waiting[1]({ running: true, secondsLeft: 300 });
    await start;
    const next = pollCapture();
    waiting[2]({ running: true, secondsLeft: 200 });
    assert.strictEqual(await next, true);
  });

  it("the strategies are stale from the first miss until the next answer", async () => {
    const miss = loadStrategies(true);
    waiting[0]({ error: "bad gateway" }, 502);
    await miss;
    assert.strictEqual(strategiesFresh(), false);
    const next = loadStrategies(true);
    waiting[1]({ strategies: [], running: false });
    await next;
    assert.strictEqual(strategiesFresh(), true);
  });
});
