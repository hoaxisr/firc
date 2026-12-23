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

const {
  addStrategies,
  loadStrategies,
  removeStrategyFile,
  strategies,
  strategyFiles,
  uploadStrategyFile,
} = await import("../../src/modules/tunnels/strategies.svelte");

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

describe("strategy files and adds", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    (globalThis as any).fetch = original;
  });

  function daemon(status = 204, refusal: object = {}) {
    const calls: { method: string; path: string; body?: any }[] = [];
    (globalThis as any).fetch = async (input: string, init: any = {}) => {
      const method = init.method ?? "GET";
      const path = String(input).replace(/^.*\/api\/v1/, "");
      calls.push({ method, path, ...(init.body ? { body: JSON.parse(init.body) } : {}) });
      const json =
        method !== "GET"
          ? refusal
          : path === "/strategies"
            ? { strategies: [{ id: "user:a", kind: "user", name: "a", text: "" }], running: true }
            : { files: [{ name: "x.bin", size: 2, at: 1, usedBy: ["a"] }] };
      const code = method === "GET" ? 200 : status;
      return {
        ok: code < 300,
        status: code,
        body: true,
        text: async () => JSON.stringify(json),
        json: async () => json,
      };
    };
    return calls;
  }

  it("an upload sends the bytes as base64 and refreshes the rows and the files", async () => {
    const calls = daemon();
    strategies.running = false;
    strategyFiles.list = [];
    await uploadStrategyFile("x.bin", new Blob([new Uint8Array([0xff, 0x00, 0x16])]));
    assert.deepStrictEqual(calls, [
      { method: "PUT", path: "/strategy-files/x.bin", body: { data: "/wAW" } },
      { method: "GET", path: "/strategies" },
      { method: "GET", path: "/strategy-files" },
    ]);
    assert.strictEqual(strategies.running, true);
    assert.deepStrictEqual(
      strategyFiles.list.map((f) => f.name),
      ["x.bin"],
    );
  });

  it("an empty or too big file is refused before anything is sent", async () => {
    const calls = daemon();
    for (const size of [0, 8193]) {
      await assert.rejects(
        uploadStrategyFile("x.bin", new Blob([new Uint8Array(size)])),
        (e: any) => JSON.parse(e.message).code === "size",
        String(size),
      );
    }
    assert.deepStrictEqual(calls, []);
    await uploadStrategyFile("x.bin", new Blob([new Uint8Array(8192)]));
    assert.strictEqual(calls[0].method, "PUT");
  });

  it("an add sends the whole list in one request", async () => {
    const calls = daemon(201, { added: [] });
    await addStrategies([
      { name: "a", text: "1" },
      { name: "b", text: "2" },
    ]);
    assert.deepStrictEqual(calls[0], {
      method: "POST",
      path: "/strategies",
      body: {
        strategies: [
          { name: "a", text: "1" },
          { name: "b", text: "2" },
        ],
      },
    });
  });

  it("a refused delete of a file throws the refusal after both lists are asked again", async () => {
    const calls = daemon(409, { error: "in use", code: "used", arg: "a", usedBy: ["a"] });
    strategyFiles.list = [{ name: "x.bin", size: 2, at: 1, usedBy: [] }];
    await assert.rejects(removeStrategyFile("x.bin"), (e: any) => e.status === 409);
    assert.deepStrictEqual(
      calls.map((c) => [c.method, c.path]),
      [
        ["DELETE", "/strategy-files/x.bin"],
        ["GET", "/strategies"],
        ["GET", "/strategy-files"],
      ],
    );
    assert.deepStrictEqual(strategyFiles.list[0].usedBy, ["a"]);
  });
});

describe("the order of the two lists", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    (globalThis as any).fetch = original;
    strategyFiles.watched = false;
  });

  function heldDaemon() {
    const held: { path: string; answer: (json: object) => void }[] = [];
    const calls: string[] = [];
    (globalThis as any).fetch = (input: string, init: any = {}) => {
      const method = init.method ?? "GET";
      const path = String(input).replace(/^.*\/api\/v1/, "");
      calls.push(`${method} ${path}`);
      if (method !== "GET") return Promise.resolve({ ok: true, status: 204 });
      return new Promise((resolve) => {
        const answer = (json: object) => resolve({ ok: true, status: 200, json: async () => json });
        held.push({ path, answer });
      });
    };
    return {
      calls,
      answer: async (path: string, json: object) => {
        const at = held.findIndex((h) => h.path === path);
        assert.notStrictEqual(at, -1, `no open GET of ${path}`);
        held.splice(at, 1)[0].answer(json);
        await tick();
      },
    };
  }
  const user = (name: string, code = "") => ({ id: `user:${name}`, kind: "user", name, code });
  const file = (name: string) => ({ name, size: 1, at: 1, usedBy: [] });
  const ROWS = "/strategies";
  const FILES = "/strategy-files";

  it("a file list asked for before a delete never replaces the one asked for after it", async () => {
    const d = heldDaemon();
    const opened = loadStrategies(true, true);
    const removed = removeStrategyFile("old.bin");
    await tick();
    await d.answer(ROWS, { strategies: [user("a")] });
    assert.strictEqual(d.calls.filter((c) => c === `GET ${FILES}`).length, 1);
    await d.answer(FILES, { files: [file("old.bin")] });
    await opened;
    await tick();
    await d.answer(ROWS, { strategies: [user("a")] });
    await d.answer(FILES, { files: [] });
    await removed;
    assert.deepStrictEqual(strategyFiles.list, []);
  });

  it("a poll asks for the files only when somebody looks at them or an own row has changed", async () => {
    const d = heldDaemon();
    const poll = async (rows: object[]) => {
      d.calls.length = 0;
      const done = loadStrategies(true);
      await tick();
      await d.answer(ROWS, { strategies: rows });
      const asked = d.calls.includes(`GET ${FILES}`);
      if (asked) await d.answer(FILES, { files: [file("x.bin")] });
      await done;
      return asked;
    };
    await poll([user("a")]);
    assert.strictEqual(await poll([user("a")]), false);
    assert.strictEqual(await poll([user("a"), user("b")]), true);
    assert.strictEqual(await poll([user("a"), user("b", "file")]), true);
    assert.strictEqual(await poll([user("a"), user("b", "file")]), false);
    strategyFiles.watched = true;
    assert.strictEqual(await poll([user("a"), user("b", "file")]), true);
  });

  it("one lost poll over loaded lists is silent, the second in a row is not, an asked load tells at once", async () => {
    let down = "";
    const calls: string[] = [];
    (globalThis as any).fetch = async (input: string) => {
      const path = String(input).replace(/^.*\/api\/v1/, "");
      calls.push(path);
      const ok = !down.split(" ").includes(path);
      return {
        ok,
        status: ok ? 200 : 500,
        body: true,
        text: async () => "{}",
        json: async () => ({ strategies: [user("a")], files: [file("x.bin")] }),
      };
    };
    const shown = () => [strategies.failed, strategyFiles.failed];
    await loadStrategies(true, true);
    assert.deepStrictEqual(shown(), [false, false]);
    strategyFiles.watched = true;
    down = `${ROWS} ${FILES}`;
    await loadStrategies(true);
    assert.deepStrictEqual(shown(), [false, false]);
    await loadStrategies(true);
    assert.deepStrictEqual(shown(), [true, true]);
    down = "";
    await loadStrategies(true);
    assert.deepStrictEqual(shown(), [false, false]);
    down = `${ROWS} ${FILES}`;
    await loadStrategies(true, true);
    assert.deepStrictEqual(shown(), [true, true]);
    strategyFiles.watched = false;
    down = "";
    calls.length = 0;
    await loadStrategies(true);
    assert.deepStrictEqual(calls, [ROWS, FILES]);
    assert.deepStrictEqual(shown(), [false, false]);
  });
});
