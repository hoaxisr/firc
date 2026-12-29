import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { Clock, realClear, realTimeout, settle } from "../mocks/clock";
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

const { changes } = await import("../../src/data/changes");
const { StrategySearch } = await import("../../src/modules/tunnels/strategy-search.svelte");
const { slows } = await import("../../src/modules/tunnels/strategies.ts");
const { strategies } = await import("../../src/modules/tunnels/strategies.svelte");

type Json = Record<string, any>;
type Call = { method: string; path: string; body?: any; signal?: AbortSignal };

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
  total: 331,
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

  const offer = { site: "video.example", set: "quic", tunnel: "dsy2" } as const;
  const filled = (search: any) => [search.site, search.set, search.tunnel];

  it("an offer opens the dialog on its site, set and tunnel, and they are what is sent", async () => {
    const search = new StrategySearch();
    search.open(offer);
    assert.strictEqual(search.finding, true);
    assert.deepStrictEqual(filled(search), ["video.example", "quic", "dsy2"]);
    search.watch("dialog");
    await clock.pass(0);
    await search.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[0].body, {
      sites: ["video.example"],
      find: "quic",
      tunnel: "dsy2",
    });
    search.close();
    assert.strictEqual(search.finding, false);
  });

  it("an offer changes nothing while a search runs, it only opens the dialog", async () => {
    const search = await opened(view(), FINDS);
    search.tunnel = "dsy1";
    search.open(offer);
    assert.strictEqual(search.finding, true);
    assert.deepStrictEqual(filled(search), ["a.ru", "quick", "dsy1"]);
  });

  it("an opening without an offer keeps what was typed and forgets the last refusal", async () => {
    const search = await opened();
    search.site = "typed.example";
    search.set = "full";
    search.tunnel = "dsy1";
    search.problem = new Error("refused");
    search.open();
    assert.strictEqual(search.problem, null);
    assert.deepStrictEqual(filled(search), ["typed.example", "full", "dsy1"]);
    search.problem = new Error("refused");
    search.close();
    assert.strictEqual(search.problem, null);
  });

  it("an offer closed unused gives the site and the set back", async () => {
    const search = await opened();
    search.site = "typed.example";
    search.set = "full";
    search.open(offer);
    search.close();
    search.open({ ...offer, site: "next.example" });
    search.close();
    search.open();
    assert.deepStrictEqual([search.site, search.set], ["typed.example", "full"]);
    search.site = "later.example";
    search.close();
    search.open();
    assert.strictEqual(search.site, "later.example");
  });

  it("after an unused offer the finds read under it are opened as they would be without it", async () => {
    answers["GET /strategy-check"] = done();
    answers["GET /strategy-finds"] = hunted(FINDS, { set: "full" });
    const search = new StrategySearch();
    search.open(offer);
    search.watch("dialog");
    await clock.pass(0);
    assert.deepStrictEqual([search.site, search.set], ["video.example", "quic"]);
    search.close();
    search.open();
    assert.deepStrictEqual([search.site, search.set], ["a.ru", "full"]);
  });

  it("an offer that was started keeps its site and set, a refused one does not", async () => {
    const search = await opened();
    search.site = "typed.example";
    search.set = "full";
    search.open(offer);
    answers["POST /strategy-check"] = refuse(400, { error: "e", code: "value", arg: "tunnel" });
    await search.start();
    search.close();
    search.open();
    assert.deepStrictEqual([search.site, search.set], ["typed.example", "full"]);
    search.open(offer);
    answers["POST /strategy-check"] = { id: 7 };
    await search.start();
    search.close();
    search.open();
    assert.deepStrictEqual([search.site, search.set], ["video.example", "quic"]);
  });

  it("an offer started at once keeps its site and set after the search has ended", async () => {
    const search = await opened();
    search.site = "typed.example";
    search.set = "full";
    search.open(offer);
    answers["POST /strategy-check"] = { id: 7 };
    await search.start();
    const site = { host: "video.example", state: "blocked", opened: 0, tried: 3 };
    answers["GET /strategy-check"] = done({ id: 7, sites: [site] });
    answers["GET /strategy-finds"] = hunted([], { id: 7, site: "video.example", set: "quic" });
    await clock.pass(1000);
    assert.strictEqual(search.ended, true);
    search.close();
    search.open();
    assert.deepStrictEqual([search.site, search.set], ["video.example", "quic"]);
  });

  it("a refused add is forgotten when the dialog closes or opens", async () => {
    const search = await opened(done(), FINDS);
    const failure = { n: 0, error: new Error("e"), file: false };
    search.failure = failure;
    search.close();
    assert.strictEqual(search.failure, null);
    search.failure = failure;
    search.open(offer);
    assert.strictEqual(search.failure, null);
  });

  const ways = (...on: boolean[]) =>
    on.map((enable, i) => ({ id: `dsy${i + 1}`, name: `Tunnel ${i + 1}`, enable }));

  it("a tunnel that is off or gone gives way to the first one that is on", async () => {
    const search = await opened();
    const kept = (tunnel: string, ...on: boolean[]) => {
      search.tunnel = tunnel;
      search.keepTo(ways(...on));
      return search.tunnel;
    };
    assert.strictEqual(kept("dsy2", true, true), "dsy2");
    assert.strictEqual(kept("dsy2", true, false), "dsy1");
    assert.strictEqual(kept("dsy1", false, false, true), "dsy3");
    assert.strictEqual(kept("dsy9", true, true), "dsy1");
    assert.strictEqual(kept("dsy1", false), "");
    assert.strictEqual(kept("", true), "");
    search.watch("off");
    const running = await opened(view({ tunnel: "dsy2" }));
    running.keepTo(ways(true, false));
    assert.strictEqual(running.tunnel, "dsy2");
  });

  it("a refused tunnel is told by the name of the one that was asked", async () => {
    const search = await opened();
    search.tunnel = "dsy2";
    answers["POST /strategy-check"] = refuse(400, { error: "e", code: "value", arg: "tunnel" });
    assert.strictEqual(search.refusal(ways(true, true)), "");
    await search.start();
    search.tunnel = "dsy1";
    assert.strictEqual(
      search.refusal(ways(true, true)),
      "The tunnel Tunnel 2 is turned off or deleted, no search was started",
    );
    assert.strictEqual(
      search.refusal(ways(true)),
      "The desync tunnel is turned off or deleted, no search was started",
    );
  });

  it("the finds of the last search do not take the place of an offer, a running search does", async () => {
    const over = async (check: Json) => {
      answers["GET /strategy-check"] = check;
      answers["GET /strategy-finds"] = hunted([]);
      const search = new StrategySearch();
      search.open({ site: search.site, set: search.set, tunnel: "dsy2" });
      search.watch("dialog");
      await clock.pass(0);
      search.watch("off");
      return filled(search);
    };
    assert.deepStrictEqual(await over(done({ tunnel: "dsy1" })), ["youtube.com", "quick", "dsy2"]);
    assert.deepStrictEqual(await over(view({ tunnel: "dsy1" })), ["a.ru", "quick", "dsy1"]);
  });

  it("an offer fills the fields while a check runs, and over finds that were already read", async () => {
    const busy = await opened(view({ id: 9, mode: "check" }));
    busy.open(offer);
    assert.strictEqual(busy.other?.id, 9);
    assert.deepStrictEqual(filled(busy), ["video.example", "quic", "dsy2"]);
    await clock.pass(3000);
    assert.deepStrictEqual(filled(busy), ["video.example", "quic", "dsy2"]);
    busy.watch("off");
    const read = await opened(done(), FINDS);
    assert.strictEqual(read.apart, false);
    read.open(offer);
    await clock.pass(20_000);
    assert.deepStrictEqual(filled(read), ["video.example", "quic", "dsy2"]);
    assert.deepStrictEqual([read.finds.site, read.found.length, read.apart], ["a.ru", 6, true]);
  });

  it("finds stand apart when the site, the set or the tunnel asked for is another one", async () => {
    answers["GET /strategy-check"] = view({ tunnel: "dsy1", found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { tunnel: "dsy1" });
    const search = new StrategySearch();
    assert.strictEqual(search.apart, false);
    search.watch("dialog");
    await clock.pass(0);
    search.site = "b.ru";
    assert.strictEqual(search.apart, false);
    answers["GET /strategy-check"] = done({ tunnel: "dsy1", found: 6 });
    await clock.pass(1000);
    assert.strictEqual(search.apart, true);
    search.site = "https://A.ru/";
    assert.strictEqual(search.apart, false);
    search.set = "full";
    assert.strictEqual(search.apart, true);
    search.set = "quick";
    search.tunnel = "dsy2";
    assert.strictEqual(search.apart, true);
    search.tunnel = "dsy1";
    assert.strictEqual(search.apart, false);
  });

  it("a search over before its first poll still takes the tunnel the router chose", async () => {
    const search = await opened();
    search.site = "a.ru";
    answers["GET /strategy-check"] = done({ tunnel: "dsy1", found: 6 });
    answers["GET /strategy-finds"] = hunted(FINDS, { tunnel: "dsy1" });
    await search.start();
    assert.deepStrictEqual([search.running, search.tunnel], [true, ""]);
    await clock.pass(1000);
    assert.deepStrictEqual([search.ended, search.tunnel, search.apart], [true, "dsy1", false]);
  });

  it("the finds of an ended search are unread until they come or are known to be gone", async () => {
    const seen = async () => {
      answers["GET /strategy-check"] = done({ found: 6 });
      const search = new StrategySearch();
      search.watch("block");
      await clock.pass(0);
      search.openLast();
      assert.strictEqual(search.unread, true);
      return search;
    };
    const read = await seen();
    answers["GET /strategy-finds"] = hunted(FINDS, { set: "full" });
    read.watch("dialog");
    await clock.pass(0);
    assert.deepStrictEqual([read.unread, read.set], [false, "full"]);
    read.watch("off");
    const lost = await seen();
    answers["GET /strategy-check"] = IDLE;
    answers["GET /strategy-finds"] = NONE;
    lost.watch("dialog");
    await clock.pass(0);
    assert.deepStrictEqual([lost.ended, lost.unread, lost.canStart], [true, false, true]);
  });

  it("the last search is opened with its site, set and tunnel, after an unused offer too", async () => {
    const quic = { host: "a.ru", quic: { state: "closed", opened: 0, tried: 3 } };
    for (const [set, sites] of [
      ["quic", [quic]],
      ["full", view().sites],
    ]) {
      memory.clear();
      answers["GET /strategy-check"] = done({ tunnel: "dsy1", sites });
      answers["GET /strategy-finds"] = hunted([], { set, tunnel: "dsy1" });
      const search = new StrategySearch();
      search.watch("block");
      await clock.pass(0);
      search.open(offer);
      search.close();
      search.openLast();
      assert.deepStrictEqual([search.finding, search.site, search.tunnel], [true, "a.ru", "dsy1"]);
      search.watch("dialog");
      await clock.pass(0);
      assert.deepStrictEqual(filled(search), ["a.ru", set, "dsy1"]);
      search.open(offer);
      search.openLast();
      assert.deepStrictEqual(filled(search), ["a.ru", set, "dsy1"]);
      search.watch("off");
    }
  });

  it("no tunnel is sent when none is known, and a repeat goes through that of the search seen", async () => {
    const search = await opened();
    search.site = "a.ru";
    await search.start();
    assert.strictEqual("tunnel" in asked("POST", "/strategy-check")[0].body, false);
    search.watch("off");
    const next = await opened(view({ tunnel: "dsy2" }), FINDS);
    answers["GET /strategy-check"] = done({ tunnel: "dsy2", found: 6 });
    await clock.pass(1000);
    assert.deepStrictEqual([next.ended, next.tunnel], [true, "dsy2"]);
    await next.start();
    assert.strictEqual(asked("POST", "/strategy-check")[1].body.tunnel, "dsy2");
  });

  it("finds of a QUIC set are for QUIC, those of the others for TCP", async () => {
    for (const [set, proto] of [
      ["quic", "quic"],
      ["quick", "tcp"],
      ["full", "tcp"],
    ]) {
      answers["GET /strategy-check"] = done();
      answers["GET /strategy-finds"] = hunted(FINDS, { set });
      const search = new StrategySearch();
      search.watch("dialog");
      await clock.pass(0);
      assert.deepStrictEqual([...new Set(search.found.map((c) => c.proto))], [proto], set);
      search.watch("off");
    }
  });

  const slow = { parts: [{ kind: "window", arg: "" }] };

  it("a find that slows the site goes last and is ticked only by hand", async () => {
    const found = [find("w", 1, 3, 10, slow), find("a", 2, 2, 900), find("b", 3, 2, 800)];
    const search = await opened(done(), found);
    assert.deepStrictEqual(rows(search), ["b", "a", "w"]);
    assert.strictEqual(texts(search.chosen), "ba");
    search.toggle(search.found.find((c) => c.text === "w")!.n);
    assert.strictEqual(texts(search.chosen), "baw");
  });

  it("the only find is not ticked when it slows, and a kind shows its quick member first", async () => {
    const search = await opened(done(), [find("w", 1, 3, 10, slow)]);
    assert.deepStrictEqual([rows(search), texts(search.chosen)], [["w"], ""]);
    search.watch("off");
    const other = await opened(done(), [find("w", 1, 3, 10, slow), find("a", 1, 2, 900)]);
    assert.deepStrictEqual([rows(other), texts(other.chosen)], [["a+1"], "a"]);
  });

  it("only a small window slows", () => {
    const parts = (...kinds: string[]) => ({ parts: kinds.map((kind) => ({ kind, arg: "" })) });
    assert.strictEqual(slows(parts("split", "window")), true);
    assert.strictEqual(slows(parts("split", "overlap")), false);
    assert.strictEqual(slows(parts()), false);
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

  it("a look that did not get the finds says so, and the next one gets them", async () => {
    const search = await opened();
    answers["GET /strategy-check"] = done({ found: 1 });
    answers["GET /strategy-finds"] = refuse(502, { error: "bad gateway" });
    assert.strictEqual(await search.look(), false);
    answers["GET /strategy-finds"] = hunted([find("a", 1, 3, 100)]);
    assert.strictEqual(await search.look(), true);
    assert.deepStrictEqual([search.unread, search.finds.found.length], [false, 1]);
  });

  it("a dialog opened on a live stream asks again after a failure, and then rests", async () => {
    changes.live = true;
    try {
      answers["GET /strategy-check"] = done({ found: 1 });
      answers["GET /strategy-finds"] = refuse(502, { error: "bad gateway" });
      const search = new StrategySearch();
      search.watch("dialog");
      await settle();
      assert.strictEqual(search.finds.found.length, 0);
      answers["GET /strategy-finds"] = hunted([find("a", 1, 3, 100)]);
      await clock.pass(10_000);
      assert.strictEqual(search.finds.found.length, 1);
      const before = asked("GET", "/strategy-check").length;
      await clock.pass(600_000);
      assert.strictEqual(asked("GET", "/strategy-check").length, before);
    } finally {
      changes.live = false;
    }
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
    strategies.rows = Array.from({ length: 63 }, (_, i) => ({
      id: `user:s${i}`,
      kind: "user",
      name: `s${i}`,
      text: `s${i}`,
      ...(i === 0 ? { code: "file" } : {}),
    })) as any;
    assert.deepStrictEqual([search.free, search.over, search.canAdd], [2, 1, false]);
  });

  it("QUIC has 21 places of its own, and never more than are free", async () => {
    const search = await opened(done(), FINDS);
    const own = (quic: number, broken: number, tcp: number) => {
      strategies.rows = Array.from({ length: quic + broken + tcp }, (_, i) => ({
        id: `user:s${i}`,
        kind: "user",
        proto: i < quic + broken ? "quic" : "tcp",
        name: `s${i}`,
        text: `s${i}`,
        ...(i < broken ? { code: "file" } : {}),
      })) as any;
      return search.freeQuic;
    };
    assert.strictEqual(own(0, 0, 0), 21);
    assert.strictEqual(own(20, 1, 0), 1);
    assert.strictEqual(own(22, 0, 0), 0);
    assert.strictEqual(own(0, 0, 62), 2);
    assert.strictEqual(own(0, 0, 65), 0);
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
