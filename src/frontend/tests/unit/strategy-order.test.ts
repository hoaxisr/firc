import assert from "node:assert";
import { afterEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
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

const { orderOf, orderReason, placed, placeText, statusOf, stepped } =
  await import("../../src/modules/tunnels/strategies.ts");
const {
  addStrategies,
  loadStrategies,
  ordering,
  removeStrategy,
  saveOrder,
  shownOrder,
  strategies,
} = await import("../../src/modules/tunnels/strategies.svelte");

const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
const en = (key: string) => key;

type Order = { above: string[]; below: string[] };
type Call = {
  method: string;
  url: string;
  body: any;
  answer: (status: number, json?: any) => void;
};

function daemon(names: string[], order?: Order) {
  const calls: Call[] = [];
  const original = globalThis.fetch;
  const rows = () => names.map((name) => ({ id: `user:${name}`, kind: "user", name }));
  (globalThis as any).fetch = (url: string, init: any = {}) =>
    new Promise((resolve) => {
      const method = String(init.method ?? "GET").toUpperCase();
      const answer = (status: number, json?: any) =>
        resolve({
          ok: status < 300,
          status,
          body: json === undefined ? null : {},
          text: async () => JSON.stringify(json),
          json: async () => json,
        });
      if (url.endsWith("/strategy-files")) return answer(200, { files: [] });
      calls.push({ method, url, body: init.body ? JSON.parse(init.body) : undefined, answer });
    });
  const pending = (method: string) => calls.filter((c) => c.method === method);
  return {
    calls,
    pending,
    answerGet(withOrder = order) {
      const call = calls.find((c) => c.method === "GET" && !(c as any).done)!;
      (call as any).done = true;
      call.answer(200, {
        strategies: rows(),
        running: true,
        ...(withOrder ? { order: withOrder } : {}),
      });
    },
    answer(method: string, status: number, json?: any) {
      const call = calls.find((c) => c.method === method && !(c as any).done)!;
      (call as any).done = true;
      call.answer(status, json);
    },
    open: (method: string) => calls.filter((c) => c.method === method && !(c as any).done).length,
    setNames(next: string[]) {
      names = next;
    },
    restore() {
      (globalThis as any).fetch = original;
    },
  };
}

const tick = async () => {
  for (let i = 0; i < 5; i++) await new Promise((resolve) => setTimeout(resolve, 0));
};

async function loaded(d: ReturnType<typeof daemon>, order?: Order) {
  const load = loadStrategies(true);
  await tick();
  d.answerGet(order);
  await load;
}

describe("the place of a strategy in the order", () => {
  it("without a saved order own strategies stand by name above the built-in ones", () => {
    assert.deepStrictEqual(placed(["b", "a10", "a2"]), ["a2", "a10", "b", "*"]);
  });

  it("a saved order keeps its places, puts untold names first by name and drops gone ones", () => {
    assert.deepStrictEqual(
      placed(["x", "y", "z", "new2", "new10"], { above: ["y", "gone"], below: ["x"] }),
      ["new10", "new2", "z", "y", "*", "x"],
    );
  });

  it("an order is split at the built-in row", () => {
    assert.deepStrictEqual(orderOf(["a", "*", "b", "c"]), { above: ["a"], below: ["b", "c"] });
    assert.deepStrictEqual(orderOf(["*", "a"]), { above: [], below: ["a"] });
  });

  it("a step moves one place and stops at either end", () => {
    assert.deepStrictEqual(stepped(["a", "*", "b"], "b", -1), ["a", "b", "*"]);
    assert.deepStrictEqual(stepped(["a", "*", "b"], "a", 1), ["*", "a", "b"]);
    assert.deepStrictEqual(stepped(["a", "*"], "a", -1), ["a", "*"]);
    assert.deepStrictEqual(stepped(["a", "*"], "*", 1), ["a", "*"]);
  });

  it("the new place is told with the side of the built-in row", () => {
    assert.strictEqual(placeText(["a", "*", "b"], "b", tr), "b: место 3 из 3, после встроенных");
    assert.strictEqual(placeText(["b", "a", "*"], "b", tr), "b: место 1 из 3, до встроенных");
    assert.strictEqual(placeText(["a", "*", "b"], "*", tr), "Встроенные стратегии: место 2 из 3");
    assert.strictEqual(placeText(["*", "a"], "a", en), "a: place 2 of 2, after the built-in ones");
  });

  it("a strategy with a window part says it slows the connection", () => {
    const row = {
      id: "user:wide",
      kind: "user" as const,
      name: "wide",
      text: "",
      parts: [{ kind: "window", arg: "1" }],
      stats: { tried: 0, won: 0, names: [] },
    };
    assert.strictEqual(
      statusOf(row, true, tr, "ru").text,
      "За последние сутки не пробовалась. Замедляет соединение",
    );
    assert.strictEqual(
      statusOf({ ...row, parts: [{ kind: "split", arg: "1" }] }, true, tr, "ru").text,
      "За последние сутки не пробовалась",
    );
  });
});

describe("why an order was not saved", () => {
  it("each code of the router is told in plain words", () => {
    const said = (code: string, arg: string) =>
      orderReason(JSON.stringify({ error: "english", code, arg }), tr);
    assert.strictEqual(said("unknown", "loser"), "На роутере нет стратегии loser: её удалили");
    assert.strictEqual(said("twice", "loser"), "loser стоит в порядке дважды");
    assert.strictEqual(said("name", "Bad Name"), "Bad Name — не имя стратегии");
    assert.strictEqual(said("io", ""), "Роутер не смог записать порядок");
    assert.strictEqual(said("other", "write"), "Роутер не смог записать порядок");
    assert.strictEqual(said("odd", "x"), "english");
  });
});

describe("one key for one text", () => {
  it("a cut at the start reads apart from a place at the start", () => {
    assert.strictEqual(tr("at the start"), "в начало");
    assert.strictEqual(tr("at the beginning"), "в начале");
  });
});

describe("saving the order", () => {
  let d: ReturnType<typeof daemon>;
  afterEach(async () => {
    await tick();
    const left = d.calls.filter((c) => !(c as any).done).map((c) => c.method);
    d.restore();
    ordering.wanted = null;
    ordering.failed = "";
    strategies.order = undefined;
    strategies.rows = [];
    assert.deepStrictEqual(left, []);
  });

  it("shows the new order at once and keeps it over a reload that answers the old one", async () => {
    d = daemon(["a", "b"]);
    await loaded(d);
    assert.strictEqual(shownOrder(), undefined);
    const poll = loadStrategies(true);
    const save = saveOrder({ above: ["b"], below: ["a"] });
    assert.deepStrictEqual(shownOrder(), { above: ["b"], below: ["a"] });
    await tick();
    d.answerGet(undefined);
    await poll;
    assert.deepStrictEqual(shownOrder(), { above: ["b"], below: ["a"] });
    await tick();
    const put = d.calls.find((c) => c.method === "PUT")!;
    assert.match(put.url, /\/strategies\/order$/);
    assert.deepStrictEqual(put.body, { above: ["b"], below: ["a"] });
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["b"], below: ["a"] });
    await save;
    assert.strictEqual(ordering.wanted, null);
    assert.deepStrictEqual(shownOrder(), { above: ["b"], below: ["a"] });
  });

  it("a refused order goes back to the saved one and says why", async () => {
    d = daemon(["a", "b"]);
    await loaded(d, { above: ["a"], below: ["b"] });
    const save = saveOrder({ above: ["a", "b"], below: [] });
    await tick();
    d.answer("PUT", 400, { error: "unknown strategy b", code: "unknown", arg: "b" });
    await tick();
    assert.deepStrictEqual(shownOrder(), { above: ["a"], below: ["b"] });
    assert.strictEqual(ordering.failed, "The router has no strategy b: it was deleted");
    d.answerGet({ above: ["a"], below: ["b"] });
    await save;
    assert.deepStrictEqual(shownOrder(), { above: ["a"], below: ["b"] });
  });

  it("drops made while one is saved go as one request with the last order", async () => {
    d = daemon(["a", "b", "c"]);
    await loaded(d);
    const first = saveOrder({ above: ["b"], below: ["a", "c"] });
    await tick();
    saveOrder({ above: ["c"], below: ["a", "b"] });
    const last = saveOrder({ above: ["a"], below: ["b", "c"] });
    assert.deepStrictEqual(shownOrder(), { above: ["a"], below: ["b", "c"] });
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["b"], below: ["a", "c"] });
    await first;
    assert.deepStrictEqual(shownOrder(), { above: ["a"], below: ["b", "c"] });
    await tick();
    const puts = d.calls.filter((c) => c.method === "PUT");
    assert.strictEqual(puts.length, 2);
    assert.deepStrictEqual(puts[1].body, { above: ["a"], below: ["b", "c"] });
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["a"], below: ["b", "c"] });
    await last;
    assert.strictEqual(d.calls.filter((c) => c.method === "PUT").length, 2);
    assert.strictEqual(ordering.wanted, null);
  });

  it("the automatic order sends both lists empty", async () => {
    d = daemon(["a"]);
    await loaded(d, { above: [], below: ["a"] });
    const save = saveOrder(undefined);
    assert.strictEqual(shownOrder(), undefined);
    await tick();
    assert.deepStrictEqual(d.calls.find((c) => c.method === "PUT")!.body, { above: [], below: [] });
    d.answer("PUT", 204);
    await tick();
    d.answerGet(undefined);
    await save;
    assert.strictEqual(shownOrder(), undefined);
  });

  it("a delete waits for the order in flight and the next order leaves the deleted name out", async () => {
    d = daemon(["a", "b", "c"]);
    await loaded(d);
    const save = saveOrder({ above: ["c"], below: ["a", "b"] });
    await tick();
    const gone = removeStrategy("b");
    await tick();
    assert.strictEqual(d.open("DELETE"), 0);
    const next = saveOrder({ above: ["a", "c"], below: ["b"] });
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["c"], below: ["a", "b"] });
    await save;
    await tick();
    assert.strictEqual(d.open("DELETE"), 1);
    assert.strictEqual(d.open("PUT"), 0);
    d.setNames(["a", "c"]);
    d.answer("DELETE", 204);
    await tick();
    d.answerGet({ above: ["c"], below: ["a"] });
    await gone;
    await tick();
    assert.deepStrictEqual(d.calls.filter((c) => c.method === "PUT")[1].body, {
      above: ["a", "c"],
      below: [],
    });
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["a", "c"], below: [] });
    await next;
    assert.deepStrictEqual(strategies.order, { above: ["a", "c"], below: [] });
  });

  it("a refused order keeps a drop made meanwhile and sends it", async () => {
    d = daemon(["a", "b"]);
    await loaded(d);
    const first = saveOrder({ above: ["b"], below: ["a"] });
    await tick();
    const second = saveOrder({ above: [], below: ["a", "b"] });
    d.answer("PUT", 500, { error: "write", code: "io", arg: "" });
    await tick();
    assert.deepStrictEqual(shownOrder(), { above: [], below: ["a", "b"] });
    d.answerGet(undefined);
    await first;
    await tick();
    assert.deepStrictEqual(d.calls.filter((c) => c.method === "PUT")[1].body, {
      above: [],
      below: ["a", "b"],
    });
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: [], below: ["a", "b"] });
    await second;
    assert.strictEqual(ordering.failed, "");
    assert.strictEqual(ordering.wanted, null);
    assert.deepStrictEqual(shownOrder(), { above: [], below: ["a", "b"] });
  });

  it("a saved order stays shown when the reload after it fails, until one answers", async () => {
    d = daemon(["a", "b"]);
    await loaded(d);
    const save = saveOrder({ above: ["b"], below: ["a"] });
    await tick();
    d.answer("PUT", 204);
    await tick();
    d.answer("GET", 500, { error: "down" });
    await save;
    assert.deepStrictEqual(shownOrder(), { above: ["b"], below: ["a"] });
    const poll = loadStrategies(true);
    await tick();
    d.answerGet({ above: ["b"], below: ["a"] });
    await poll;
    assert.strictEqual(ordering.wanted, null);
    assert.deepStrictEqual(shownOrder(), { above: ["b"], below: ["a"] });
  });

  it("an add during a save waits for it and the new strategy stands first", async () => {
    d = daemon(["a", "b"]);
    await loaded(d);
    const save = saveOrder({ above: ["b"], below: ["a"] });
    await tick();
    const add = addStrategies([{ name: "c", text: "--lua-desync=multisplit" }]);
    await tick();
    assert.strictEqual(d.open("POST"), 0);
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["b"], below: ["a"] });
    await save;
    await tick();
    assert.strictEqual(d.open("POST"), 1);
    d.setNames(["a", "b", "c"]);
    d.answer("POST", 201, { added: [{ id: "user:c" }] });
    await tick();
    d.answerGet({ above: ["c", "b"], below: ["a"] });
    await add;
    assert.deepStrictEqual(placed(["a", "b", "c"], shownOrder()), ["c", "b", "*", "a"]);
    assert.strictEqual(d.calls.filter((c) => c.method === "PUT").length, 1);
  });

  it("the automatic order pressed during a save wins and is sent next", async () => {
    d = daemon(["a", "b"]);
    await loaded(d);
    const save = saveOrder({ above: ["b"], below: ["a"] });
    await tick();
    const auto = saveOrder(undefined);
    assert.strictEqual(shownOrder(), undefined);
    d.answer("PUT", 204);
    await tick();
    d.answerGet({ above: ["b"], below: ["a"] });
    await save;
    assert.strictEqual(shownOrder(), undefined);
    await tick();
    assert.deepStrictEqual(d.calls.filter((c) => c.method === "PUT")[1].body, {
      above: [],
      below: [],
    });
    d.answer("PUT", 204);
    await tick();
    d.answerGet(undefined);
    await auto;
    assert.strictEqual(ordering.wanted, null);
    assert.strictEqual(shownOrder(), undefined);
  });
});
