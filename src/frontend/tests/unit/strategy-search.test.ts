import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const memory = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  value: {
    getItem: (k: string) => (memory.has(k) ? memory.get(k)! : null),
    setItem: (k: string, v: string) => {
      memory.set(k, String(v));
    },
    removeItem: (k: string) => void memory.delete(k),
  },
  configurable: true,
  writable: true,
});

const { StrategySearch } = await import("../../src/modules/tunnels/strategy-search.svelte");
const { strategies } = await import("../../src/modules/tunnels/strategies.svelte");

type Json = Record<string, any>;
type Call = { method: string; path: string; body?: any; signal?: AbortSignal };

const realTimeout = globalThis.setTimeout;
const realClear = globalThis.clearTimeout;
const settle = () => new Promise((resolve) => realTimeout(resolve, 0));

class Clock {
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

const refuse = (status: number, body: Json) => ({ __status: status, body });

const find = (
  text: string,
  family: number,
  opened: number,
  ms: number,
  extra: Json = {},
): Json => ({
  text,
  family,
  opened,
  ms,
  tried: 3,
  name: `strategy-${text}`,
  parts: [],
  ...extra,
});

const view = (extra: Json = {}): Json => ({
  id: 7,
  mode: "find",
  state: "running",
  done: 120,
  total: 270,
  leftS: 300,
  sites: [{ host: "a.ru", tcp: { state: "closed", opened: 0, tried: 3 } }],
  pick: [],
  rows: [],
  ...extra,
});

const IDLE = view({ id: 0, mode: "check", state: "idle", done: 0, total: 0, sites: [] });
const NONE = { id: 0, site: "", set: "", found: [] };
const hunted = (found: Json[], extra: Json = {}) => ({
  id: 7,
  site: "a.ru",
  set: "quick",
  found,
  ...extra,
});
const FINDS = [
  find("a", 1, 2, 100),
  find("b", 2, 3, 900),
  find("c", 3, 3, 200),
  find("d", 1, 3, 500),
  find("e", 4, 3, 100, { same: "golden:5" }),
  find("f", 5, 2, 50),
];

describe("the search for strategies", () => {
  const originalFetch = globalThis.fetch;
  let clock: Clock;
  let calls: Call[];
  let answers: Record<string, any>;

  beforeEach(() => {
    memory.clear();
    clock = new Clock();
    calls = [];
    strategies.rows = [];
    answers = {
      "GET /strategy-check": IDLE,
      "GET /strategy-finds": NONE,
      "POST /strategy-check": { id: 7 },
      "DELETE /strategy-check": null,
      "POST /strategies": { added: [] },
      "GET /strategies": { strategies: [], running: true },
      "GET /strategy-files": { files: [] },
    };
    (globalThis as any).fetch = async (input: string, init: any = {}) => {
      const method = init.method ?? "GET";
      const path = String(input).replace(/^.*\/api\/v1/, "");
      calls.push({
        method,
        path,
        ...(init.body ? { body: JSON.parse(init.body) } : {}),
        ...(init.signal ? { signal: init.signal } : {}),
      });
      const key = `${method} ${path.replace(/\?.*/, "")}`;
      assert.ok(key in answers, `unexpected ${key}`);
      const answer = await (typeof answers[key] === "function"
        ? answers[key](init.body && JSON.parse(init.body))
        : answers[key]);
      const status = answer?.__status ?? (answer === null ? 204 : 200);
      const json = answer?.__status ? answer.body : answer;
      return {
        ok: status < 300,
        status,
        body: true,
        text: async () => JSON.stringify(json),
        json: async () => structuredClone(json),
      };
    };
  });

  afterEach(() => {
    (globalThis as any).fetch = originalFetch;
    globalThis.setTimeout = realTimeout;
    globalThis.clearTimeout = realClear;
  });

  const asked = (method: string, path: string) =>
    calls.filter((c) => c.method === method && c.path.startsWith(path));
  const texts = (list: any[]) => list.map((c) => c.text).join("");
  const rows = (search: any) =>
    search.families.map((f: any) => `${texts(f.rows)}${f.hidden && !f.open ? `+${f.hidden}` : ""}`);

  async function opened(check: Json = IDLE, found: Json[] = []) {
    answers["GET /strategy-check"] = { ...check, found: found.length };
    answers["GET /strategy-finds"] = hunted(found);
    const search = new StrategySearch();
    search.watch("dialog");
    await clock.pass(0);
    return search;
  }

  const done = (extra: Json = {}) => view({ state: "done", end: "none", ...extra });

  it("finds go best first, one family under its best one", async () => {
    const search = await opened(done(), FINDS);
    assert.deepStrictEqual(rows(search), ["e", "c", "d+1", "b", "f"]);
    search.unfold(1);
    assert.deepStrictEqual(rows(search), ["e", "c", "da", "b", "f"]);
    search.unfold(1);
    assert.deepStrictEqual(rows(search), ["e", "c", "d+1", "b", "f"]);
  });

  it("the best three new ones are ticked, a known one has no tick and takes no place", async () => {
    const search = await opened(done(), FINDS);
    assert.strictEqual(texts(search.chosen), "cdb");
    const known = search.families[0].rows[0];
    assert.deepStrictEqual([known.state, known.same], ["known", "golden:5"]);
    search.toggle(known.n);
    assert.strictEqual(texts(search.chosen), "cdb");
  });

  it("a find saved meanwhile is known by its text", async () => {
    const search = await opened(done(), FINDS);
    strategies.rows = [{ id: "user:mine", kind: "user", name: "mine", text: "c" }] as any;
    assert.strictEqual(search.families[1].rows[0].same, "user:mine");
    assert.strictEqual(texts(search.chosen), "dbf");
  });

  it("a tick and a name the user changed stay when better finds come, and stay in sight", async () => {
    const search = await opened(view(), FINDS);
    const of = (text: string) => search.found.find((c) => c.text === text)!;
    search.toggle(of("d").n);
    search.toggle(of("f").n);
    search.rename(of("d").n, "mine");
    answers["GET /strategy-check"] = view({ found: 9 });
    answers["GET /strategy-finds"] = hunted([
      ...FINDS,
      find("g", 1, 3, 10),
      find("h", 6, 3, 20),
      find("i", 7, 3, 30),
    ]);
    await clock.pass(1000);
    assert.deepStrictEqual(rows(search), ["gd+1", "h", "i", "e", "c", "b", "f"]);
    assert.strictEqual(texts(search.chosen), "ghif");
    assert.strictEqual(search.nameOf(of("d")), "mine");
    search.toggle(of("d").n);
    assert.strictEqual(texts(search.chosen), "gdhif");
  });

  it("a ticked member of a kind stays in sight without a name of its own", async () => {
    const search = await opened(done(), FINDS);
    search.unfold(1);
    search.toggle(search.found.find((c) => c.text === "a")!.n);
    search.unfold(1);
    assert.deepStrictEqual(rows(search), ["e", "c", "da", "b", "f"]);
  });

  it("a start asks for the one site and the set, and remembers the site", async () => {
    const search = await opened();
    search.site = " https://Rutracker.org/forum ";
    search.set = "full";
    answers["GET /strategy-check"] = view({
      sites: [{ host: "rutracker.org", tcp: { state: "wait" } }],
    });
    await search.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[0].body, {
      sites: ["rutracker.org"],
      find: "full",
    });
    assert.deepStrictEqual([search.running, search.site], [true, "rutracker.org"]);
    assert.strictEqual(new StrategySearch().site, "rutracker.org");
  });

  it("a new search drops the finds, ticks and names of the old one", async () => {
    const search = await opened(done(), FINDS);
    search.rename(search.chosen[0].n, "mine");
    search.toggle(search.chosen[1].n);
    answers["POST /strategy-check"] = { id: 8 };
    await search.start();
    assert.strictEqual(search.found.length, 0);
    answers["GET /strategy-check"] = view({ id: 8, found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8 });
    await clock.pass(1000);
    assert.strictEqual(texts(search.chosen), "cdb");
    assert.strictEqual(search.nameOf(search.chosen[0]), "strategy-c");
  });

  it("no site, no start; a running check blocks it and is stopped only when asked to", async () => {
    const search = await opened(view({ id: 5, mode: "check" }));
    assert.deepStrictEqual([search.running, search.other?.id, search.canStart], [false, 5, false]);
    await search.start();
    assert.strictEqual(asked("POST", "/strategy-check").length, 0);
    answers["GET /strategy-check"] = view({ id: 5, mode: "check", state: "stopped" });
    await search.stop();
    assert.strictEqual(asked("DELETE", "/strategy-check")[0].path, "/strategy-check?id=5");
    assert.deepStrictEqual([search.other, search.canStart], [null, true]);
    search.site = "nonsense";
    await search.start();
    assert.strictEqual(asked("POST", "/strategy-check").length, 0);
  });

  it("a start refused because something runs shows it and stops nothing", async () => {
    const busy = refuse(409, { error: "a check is running", code: "running", id: 9 });
    for (const mode of ["check", "find"]) {
      const search = await opened();
      answers["POST /strategy-check"] = busy;
      answers["GET /strategy-check"] = view({ id: 9, mode });
      await search.start();
      assert.strictEqual(search.other?.id, mode === "check" ? 9 : undefined, mode);
      assert.strictEqual(search.running, mode === "find");
      assert.deepStrictEqual([search.problem, search.busy], [null, false]);
      search.watch("off");
    }
    assert.strictEqual(asked("DELETE", "/strategy-check").length, 0);
  });

  it("a start refused by something that ended meanwhile is sent again", async () => {
    const search = await opened();
    let first = true;
    answers["POST /strategy-check"] = () => {
      if (!first) return { id: 10 };
      first = false;
      return refuse(409, { error: "a check is running", code: "running", id: 9 });
    };
    await search.start();
    assert.deepStrictEqual([search.running, search.check?.id], [true, 10]);
  });

  it("a refused start keeps the router's words", async () => {
    const search = await opened();
    answers["POST /strategy-check"] = refuse(503, { error: "DNS over HTTPS is not running" });
    await search.start();
    assert.match((search.problem as Error).message, /DNS over HTTPS/);
    assert.deepStrictEqual([search.running, search.busy], [false, false]);
  });

  it("a late answer about the old search never replaces the one just started", async () => {
    const search = await opened(done({ id: 6 }), []);
    let late!: (check: Json) => void;
    answers["GET /strategy-check"] = () => new Promise((resolve) => (late = resolve));
    const old = search.look();
    await settle();
    answers["POST /strategy-check"] = { id: 9 };
    await search.start();
    late(done({ id: 6, found: 0 }));
    await old;
    assert.deepStrictEqual(
      [search.check.id, search.check.state, search.finds.id],
      [9, "running", 9],
    );
  });

  it("old questions that fail after a new one was answered are no misses", async () => {
    const search = await opened(view(), []);
    const fails: (() => void)[] = [];
    answers["GET /strategy-check"] = () =>
      new Promise((resolve) => fails.push(() => resolve(refuse(502, { error: "bad gateway" }))));
    const old = [search.look(), search.look(), search.look(), search.look()];
    await settle();
    answers["GET /strategy-check"] = view({ found: 0 });
    await search.look();
    for (const fail of fails) fail();
    await Promise.all(old);
    assert.strictEqual(fails.length, 4);
    assert.strictEqual(search.silent, false);
  });

  it("two presses start one search", async () => {
    const search = await opened();
    search.site = "a.ru";
    await Promise.all([search.start(), search.start()]);
    assert.strictEqual(asked("POST", "/strategy-check").length, 1);
    assert.strictEqual(search.running, true);
  });

  it("a hidden page asks nothing, and asks again once it is seen", async () => {
    const search = await opened(view(), []);
    const page = { visibilityState: "hidden" };
    (globalThis as any).document = page;
    try {
      const before = asked("GET", "/strategy-check").length;
      await clock.pass(60_000);
      assert.strictEqual(asked("GET", "/strategy-check").length, before);
      page.visibilityState = "visible";
      await search.look();
      await clock.pass(1000);
      assert.strictEqual(asked("GET", "/strategy-check").length, before + 2);
    } finally {
      delete (globalThis as any).document;
    }
  });

  it("the page asks often only while there is something to see", async () => {
    const polls = () => asked("GET", "/strategy-check").length;
    const search = await opened(view());
    await clock.pass(3000);
    assert.strictEqual(polls(), 4);
    search.watch("block");
    await clock.pass(0);
    await clock.pass(6000);
    assert.strictEqual(polls(), 7);
    answers["GET /strategy-check"] = done();
    await clock.pass(3000);
    const before = polls();
    await clock.pass(20000);
    assert.strictEqual(polls(), before + 2);
    search.watch("off");
    await clock.pass(60000);
    assert.strictEqual(polls(), before + 2);
    assert.strictEqual(clock.waiting, 0);
  });

  it("the part that is done never goes back during one search", async () => {
    const search = await opened(view({ done: 135, total: 270 }));
    answers["GET /strategy-check"] = view({ done: 136, total: 300 });
    await clock.pass(1000);
    assert.strictEqual(search.progress.part, 0.5);
    answers["GET /strategy-check"] = view({ id: 8, done: 0, total: 0 });
    await clock.pass(1000);
    assert.strictEqual(search.progress.part, 0);
  });

  it("the finds of the last search show when a check came after it", async () => {
    const search = await opened(done({ mode: "check", id: 9 }), FINDS);
    assert.deepStrictEqual([search.ended, search.found.length], [false, 6]);
  });

  it("the finds are asked for only in the dialog, and only when there is something new", async () => {
    const reads = () => asked("GET", "/strategy-finds").length;
    answers["GET /strategy-check"] = view({ found: 2 });
    const search = new StrategySearch();
    search.watch("block");
    await clock.pass(0);
    await clock.pass(9000);
    assert.deepStrictEqual([reads(), search.check?.found], [0, 2]);
    answers["GET /strategy-finds"] = hunted(FINDS.slice(0, 2));
    search.watch("dialog");
    await clock.pass(0);
    await clock.pass(5000);
    assert.deepStrictEqual([reads(), search.found.length], [1, 2]);
    answers["GET /strategy-check"] = view({ found: 3, done: 130 });
    answers["GET /strategy-finds"] = hunted(FINDS.slice(0, 3));
    await clock.pass(5000);
    assert.deepStrictEqual([reads(), search.found.length], [2, 3]);
    answers["GET /strategy-check"] = done({ found: 3 });
    await clock.pass(20000);
    assert.strictEqual(reads(), 3);
  });

  it("finds of another search never show under the ticks, the site or the end of this one", async () => {
    const search = await opened(done(), FINDS);
    search.toggle(search.chosen[0].n);
    search.rename(search.chosen[0].n, "mine");
    answers["GET /strategy-check"] = view({ id: 9, mode: "check" });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8, site: "b.ru", set: "full" });
    await clock.pass(10000);
    assert.deepStrictEqual([search.site, search.set, search.check], ["b.ru", "full", null]);
    assert.strictEqual(texts(search.chosen), "cdb");
    assert.strictEqual(search.nameOf(search.chosen[0]), "strategy-c");
  });

  it("finds that already belong to the next search wait for its turn", async () => {
    const search = await opened(view({ id: 7 }), []);
    answers["GET /strategy-check"] = view({ id: 7, found: 1 });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8 });
    await clock.pass(1000);
    assert.strictEqual(search.found.length, 0);
    answers["GET /strategy-finds"] = hunted(FINDS.slice(0, 1));
    await clock.pass(1000);
    assert.strictEqual(search.found.length, 1);
  });

  it("the finds are read again when the own strategies change or the dialog opens", async () => {
    const mine = { same: "user:mine", name: "" };
    const search = await opened(done(), [find("a", 1, 3, 100, mine), find("b", 2, 3, 200)]);
    const b = search.found[1];
    search.rename(b.n, "typed");
    assert.strictEqual(texts(search.chosen), "b");
    answers["GET /strategy-finds"] = hunted([
      find("a", 1, 3, 100, { name: "free-1" }),
      find("b", 2, 3, 200, { name: "free-2" }),
    ]);
    await search.refresh();
    assert.strictEqual(texts(search.chosen), "ab");
    assert.deepStrictEqual(
      search.chosen.map((c) => search.nameOf(c)),
      ["free-1", "typed"],
    );
    answers["GET /strategy-finds"] = hunted([find("a", 1, 3, 100, mine), find("b", 2, 3, 200)]);
    search.watch("block");
    await clock.pass(0);
    search.watch("dialog");
    await clock.pass(0);
    assert.strictEqual(texts(search.chosen), "b");
  });

  it("finds made elsewhere before a check are read once that check is seen", async () => {
    const search = await opened(IDLE, []);
    answers["GET /strategy-check"] = view({ mode: "check", id: 9 });
    answers["GET /strategy-finds"] = hunted(FINDS);
    await clock.pass(10000);
    assert.deepStrictEqual([search.other?.id, search.found.length], [9, 6]);
  });

  it("a search begun on another page shows its own site and set", async () => {
    answers["GET /strategy-check"] = view();
    answers["GET /strategy-finds"] = hunted([], { set: "full" });
    const search = new StrategySearch();
    assert.deepStrictEqual([search.site, search.set], ["youtube.com", "quick"]);
    search.watch("dialog");
    await clock.pass(0);
    assert.deepStrictEqual([search.site, search.set], ["a.ru", "full"]);
    answers["GET /strategy-check"] = done();
    await clock.pass(3000);
    search.site = "b.ru";
    search.set = "quick";
    await clock.pass(10000);
    assert.deepStrictEqual([search.site, search.set], ["b.ru", "quick"]);
  });

  for (const [front, kept] of [
    ["dialog", 6],
    ["block", 0],
  ] as const) {
    it(`a router that restarts in the middle of a search breaks it off in sight, ${front}`, async () => {
      answers["GET /strategy-check"] = view({ found: 6 });
      answers["GET /strategy-finds"] = hunted(FINDS);
      const search = new StrategySearch();
      search.watch(front);
      await clock.pass(0);
      answers["GET /strategy-check"] = IDLE;
      answers["GET /strategy-finds"] = NONE;
      for (let polls = 0; polls < 3; polls++) {
        await clock.pass(10000);
        assert.deepStrictEqual([search.running, search.check?.state], [false, "failed"]);
        assert.deepStrictEqual([search.check?.done, search.check?.found], [120, kept]);
        assert.strictEqual(search.found.length, kept);
        assert.strictEqual(search.news, front === "block");
      }
      assert.strictEqual(texts(search.chosen), kept ? "cdb" : "");
      assert.strictEqual(search.canStart, true);
    });
  }

  it("a search that another check followed unseen has broken off here, its finds stay", async () => {
    const search = await opened(view(), FINDS);
    answers["GET /strategy-check"] = view({ id: 9, mode: "check" });
    await clock.pass(1000);
    assert.deepStrictEqual([search.check?.state, search.other?.id], ["failed", 9]);
    assert.strictEqual(search.found.length, 6);
  });

  it("an idle answer is never taken for a search", async () => {
    const search = await opened(view({ id: 0, mode: "find", state: "idle", sites: [] }));
    assert.deepStrictEqual([search.ended, search.running, search.check], [false, false, null]);
  });

  it("a refused stop is forgotten once the search ends by itself", async () => {
    const search = await opened(view());
    answers["DELETE /strategy-check"] = refuse(500, { error: "no" });
    await search.stop();
    await clock.pass(2000);
    assert.match((search.problem as Error).message, /no/);
    answers["GET /strategy-check"] = done();
    await clock.pass(1000);
    assert.strictEqual(search.problem, null);
  });

  it("a stop refused right after the start is still told after the next poll", async () => {
    const search = await opened();
    answers["GET /strategy-check"] = view();
    answers["DELETE /strategy-check"] = refuse(500, { error: "no" });
    await search.start();
    await search.stop();
    const before = asked("GET", "/strategy-check").length;
    await clock.pass(2000);
    assert.strictEqual(asked("GET", "/strategy-check").length, before + 2);
    assert.match((search.problem as Error)?.message, /no/);
  });

  it("what was typed before the first answer stays, unless a search is running", async () => {
    answers["GET /strategy-check"] = done();
    answers["GET /strategy-finds"] = hunted([], { set: "full" });
    const typed = async () => {
      const search = new StrategySearch();
      search.watch("dialog");
      search.site = "discord.com";
      await clock.pass(0);
      search.watch("off");
      return [search.site, search.set];
    };
    assert.deepStrictEqual(await typed(), ["discord.com", "full"]);
    answers["GET /strategy-check"] = view();
    assert.deepStrictEqual(await typed(), ["a.ru", "full"]);
  });

  it("a set picked before the first answer stays, unless a search is running", async () => {
    const picked = async (check: Json) => {
      answers["GET /strategy-check"] = check;
      answers["GET /strategy-finds"] = hunted([], { set: "quick" });
      const search = new StrategySearch();
      search.watch("dialog");
      search.set = "full";
      await clock.pass(0);
      search.watch("off");
      return [search.site, search.set];
    };
    assert.deepStrictEqual(await picked(done()), ["a.ru", "full"]);
    assert.deepStrictEqual(await picked(view()), ["a.ru", "quick"]);
  });

  it("the finds of the next search are read even when it looks just like the last one", async () => {
    const search = await opened(done(), FINDS);
    answers["GET /strategy-check"] = done({ id: 8, found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8 });
    await clock.pass(10_000);
    assert.deepStrictEqual([search.finds.id, search.found.length], [8, 6]);
  });

  it("two presses on stop send one", async () => {
    const search = await opened(view());
    let answer!: (gone: null) => void;
    answers["DELETE /strategy-check"] = () => new Promise((resolve) => (answer = resolve));
    const stops = [search.stop(), search.stop()];
    await settle();
    assert.strictEqual(asked("DELETE", "/strategy-check").length, 1);
    answer(null);
    await Promise.all(stops);
    assert.strictEqual(search.busy, false);
  });

  it("an ended search is news until it was looked at, on the next page too", async () => {
    const search = await opened(done(), FINDS);
    assert.strictEqual(search.news, false);
    memory.clear();
    const block = new StrategySearch();
    block.watch("block");
    await clock.pass(0);
    assert.strictEqual(block.news, true);
    block.watch("dialog");
    await clock.pass(0);
    assert.strictEqual(block.news, false);
    const next = new StrategySearch();
    next.watch("block");
    await clock.pass(0);
    assert.strictEqual(next.news, false);
  });

  for (const [state, news] of [
    ["done", false],
    ["running", true],
  ] as const) {
    it(`a dialog closed before its first answer has shown what the page held, ${state}`, async () => {
      answers["GET /strategy-check"] = view({ state, end: "none" });
      const search = new StrategySearch();
      search.watch("block");
      await clock.pass(0);
      assert.strictEqual(search.news, state === "done");
      answers["GET /strategy-check"] = () => new Promise(() => {});
      search.watch("dialog");
      await clock.pass(100);
      answers["GET /strategy-check"] = done();
      search.watch("block");
      await clock.pass(30_000);
      assert.deepStrictEqual([search.ended, search.news], [true, news]);
      const next = new StrategySearch();
      next.watch("block");
      await clock.pass(0);
      assert.strictEqual(next.news, news);
    });
  }

  it("a new search folds its kinds and drops the refusal of the old one's add", async () => {
    const search = await opened(done(), FINDS);
    const taken = refuse(409, { error: "taken", code: "taken", name: "strategy-d" });
    search.unfold(1);
    answers["POST /strategies"] = taken;
    await search.add();
    assert.strictEqual(search.failure?.n, search.found.find((c) => c.text === "d")!.n);
    answers["GET /strategy-check"] = view({ id: 8, found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8 });
    await clock.pass(10_000);
    assert.strictEqual(search.finds.id, 8);
    assert.strictEqual(search.failure, null);
    assert.deepStrictEqual(rows(search), ["e", "c", "d+1", "b", "f"]);
  });

  it("an add refused after the next search came marks none of its rows", async () => {
    const search = await opened(done(), FINDS);
    let answer!: (refusal: Json) => void;
    answers["POST /strategies"] = () => new Promise((resolve) => (answer = resolve));
    const adding = search.add();
    await settle();
    answers["GET /strategy-check"] = view({ id: 8, found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8 });
    await clock.pass(10_000);
    assert.strictEqual(search.finds.id, 8);
    answer(refuse(409, { error: "taken", code: "taken", name: "strategy-d" }));
    await adding;
    assert.strictEqual(search.failure?.n, 0);
  });

  it("an add sends the ticked under their names and ticks nothing in their place", async () => {
    const search = await opened(done(), FINDS);
    search.rename(search.chosen[0].n, "mine");
    answers["GET /strategies"] = {
      strategies: ["c", "d", "b"].map((x) => ({ id: `user:${x}`, kind: "user", name: x, text: x })),
      running: true,
    };
    const before = rows(search);
    assert.deepStrictEqual(await search.add(), ["mine", "strategy-d", "strategy-b"]);
    assert.deepStrictEqual(rows(search), before);
    assert.deepStrictEqual(asked("POST", "/strategies")[0].body, {
      strategies: [
        { name: "mine", text: "c" },
        { name: "strategy-d", text: "d" },
        { name: "strategy-b", text: "b" },
      ],
    });
    assert.strictEqual(search.chosen.length, 0);
    search.toggle(search.found.find((c) => c.text === "f")!.n);
    assert.strictEqual(texts(search.chosen), "f");
    answers["GET /strategy-check"] = view({ id: 8, found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { id: 8 });
    strategies.rows = [];
    await clock.pass(10000);
    assert.strictEqual(texts(search.chosen), "cdb");
  });

  it("the free places are counted from the saved ones that can run", async () => {
    const search = await opened(done(), FINDS);
    strategies.rows = Array.from({ length: 31 }, (_, i) => ({
      id: `user:s${i}`,
      kind: "user",
      name: `s${i}`,
      text: `s${i}`,
      ...(i === 0 ? { code: "file" } : {}),
    })) as any;
    assert.deepStrictEqual([search.free, search.over, search.canAdd], [2, 1, false]);
  });

  it("no question to the router waits for ever, and finds that do not come are a miss", async () => {
    const search = await opened(view());
    for (const path of ["/strategy-check", "/strategy-finds"]) {
      assert.ok(asked("GET", path)[0].signal instanceof AbortSignal, path);
    }
    answers["GET /strategy-check"] = view({ found: 1 });
    answers["GET /strategy-finds"] = () => Promise.reject(new DOMException("late", "TimeoutError"));
    await clock.pass(3000);
    assert.strictEqual(search.silent, true);
  });

  it("a router that does not answer is told after three polls", async () => {
    const search = await opened(view());
    answers["GET /strategy-check"] = refuse(502, { error: "bad gateway" });
    await clock.pass(2000);
    assert.strictEqual(search.silent, false);
    await clock.pass(1000);
    assert.strictEqual(search.silent, true);
    answers["GET /strategy-check"] = view();
    await clock.pass(1000);
    assert.strictEqual(search.silent, false);
  });
});
