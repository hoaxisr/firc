import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

Object.defineProperty(globalThis, "localStorage", {
  value: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  configurable: true,
  writable: true,
});

const { nextGeneration, rereadSettings, settings, take } =
  await import("../../src/modules/settings/settings.svelte");

const answer = (values: Record<string, unknown>) => ({
  settings: values,
  classes: {},
  boot: "b",
  pendingRestart: [],
});

describe("settings read again behind an open page", () => {
  const original = globalThis.fetch;
  let reads: number;
  let during: () => void;

  beforeEach(() => {
    reads = 0;
    during = () => {};
    Object.assign(settings, { saving: false, restarting: false, loaded: false });
    take(answer({ ttl: 60, names: ["a"] }) as any);
    (globalThis as any).fetch = async () => {
      reads++;
      during();
      const json = answer({ ttl: 30, names: ["a", "b"] });
      return { ok: true, status: 200, body: true, json: async () => json };
    };
  });

  afterEach(() => void (globalThis.fetch = original));

  it("takes another page's change and keeps the edit of this one", async () => {
    settings.draft.ttl = 5;
    assert.strictEqual(await rereadSettings(), true);
    assert.deepStrictEqual(settings.draft, { ttl: 5, names: ["a", "b"] });
    assert.deepStrictEqual(settings.saved, { ttl: 30, names: ["a", "b"] });
  });

  it("waits, and says so, while a save, a restart or a refusal is on", async () => {
    const busy = [
      { saving: true },
      { restarting: true },
      { fieldError: { field: "ttl", error: "no" } },
    ];
    for (const state of busy) {
      Object.assign(settings, { saving: false, restarting: false, fieldError: null }, state);
      assert.strictEqual(await rereadSettings(), false);
    }
    assert.strictEqual(reads, 0);
    settings.fieldError = null;
    assert.strictEqual(await rereadSettings(), true);
    assert.strictEqual(reads, 1);
  });

  it("an answer overtaken by a save is dropped and asked for again", async () => {
    during = () => void nextGeneration();
    assert.strictEqual(await rereadSettings(), false);
    assert.strictEqual(settings.saved.ttl, 60);
  });

  it("asks for nothing before the page has loaded them", async () => {
    settings.loaded = false;
    assert.strictEqual(await rereadSettings(), true);
    assert.strictEqual(reads, 0);
  });
});
