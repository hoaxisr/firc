import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { Clock, realClear, realTimeout, settle } from "../mocks/clock";
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const memory = new Map<string, string>();
let blocked = false;
Object.defineProperty(globalThis, "localStorage", {
  value: {
    getItem: (k: string) => (memory.has(k) ? memory.get(k)! : null),
    setItem: (k: string, v: string) => {
      if (blocked) throw new Error("blocked");
      memory.set(k, String(v));
    },
    removeItem: (k: string) => void memory.delete(k),
  },
  configurable: true,
  writable: true,
});

const { StrategyImport, estimateS } =
  await import("../../src/modules/tunnels/strategy-check.svelte");
const { strategies, strategyFailure } = await import("../../src/modules/tunnels/strategies.svelte");

type Json = Record<string, any>;
type Call = { method: string; path: string; body?: any };

const refuse = (status: number, body: Json) => ({ __status: status, body });

const found = (n: number, extra: Json = {}): Json => ({
  n,
  state: "ok",
  proto: "tcp",
  name: `strategy-${n}`,
  text: `--lua-desync=multisplit:pos=${n}`,
  parts: [{ kind: "split", arg: String(n) }],
  ...extra,
});

const site = (host: string, state = "closed", opened = 0, tried = 3) => ({
  host,
  tcp: { state, opened, tried },
});

const both = (host: string, tcp: string, quic: string) => ({
  host,
  tcp: { state: tcp, opened: 0, tried: 3 },
  quic: { state: quic, opened: 0, tried: 3 },
});

const cell = (opened: number, tried = opened ? 3 : 1, state = "end") => ({ state, opened, tried });

const withProto = (view: Json): Json => ({
  ...view,
  rows: view.rows.map((row: Json) => ({ proto: "tcp", ...row })),
});

const run = (extra: Json = {}): Json => ({
  id: 7,
  state: "running",
  done: 0,
  total: 12,
  leftS: 30,
  sites: [site("a.ru", "wait", 0, 0), site("b.ru", "wait", 0, 0)],
  pick: [1, 2, 3],
  rows: [1, 2, 3].map((n) => ({ n, cells: [cell(0, 0, "wait"), cell(0, 0, "wait")] })),
  ...extra,
});

const IDLE = run({ id: 0, state: "idle", total: 0, leftS: 0, sites: [], pick: [], rows: [] });

const DONE = run({
  state: "done",
  sites: [site("a.ru"), site("b.ru")],
  rows: [
    { n: 1, cells: [cell(0), cell(0)] },
    { n: 2, cells: [cell(0), cell(3)] },
    { n: 3, cells: [cell(1), cell(0)] },
  ],
});

describe("the paste dialog's state", () => {
  const originalFetch = globalThis.fetch;
  let clock: Clock;
  let calls: Call[];
  let answers: Record<string, any>;

  beforeEach(() => {
    memory.clear();
    blocked = false;
    clock = new Clock();
    calls = [];
    strategies.rows = [];
    answers = {
      "POST /strategies/parse": { found: [found(1), found(2), found(3)], free: 29, freeQuic: 8 },
      "POST /strategy-check": { id: 7 },
      "GET /strategy-check": IDLE,
      "DELETE /strategy-check": null,
      "POST /strategies": { added: [] },
      "GET /strategies": { strategies: [], running: true },
      "GET /strategy-files": { files: [] },
    };
    (globalThis as any).fetch = async (input: string, init: any = {}) => {
      const method = init.method ?? "GET";
      const path = String(input).replace(/^.*\/api\/v1/, "");
      calls.push({ method, path, ...(init.body ? { body: JSON.parse(init.body) } : {}) });
      const key = `${method} ${path.replace(/\?.*/, "")}`;
      assert.ok(key in answers, `unexpected ${key}`);
      const answer = await (typeof answers[key] === "function"
        ? answers[key](init.body && JSON.parse(init.body))
        : answers[key]);
      const status = answer?.__status ?? (answer === null ? 204 : 200);
      const json = answer?.__status ? answer.body : answer?.rows ? withProto(answer) : answer;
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

  async function pasted(text = "paste") {
    const imp = new StrategyImport();
    imp.setText(text);
    await clock.pass(400);
    assert.strictEqual(imp.parsing, false);
    return imp;
  }

  async function checked(result: Json = DONE) {
    const imp = await pasted();
    imp.sites = ["a.ru", "b.ru"];
    answers["GET /strategy-check"] = result;
    await imp.start();
    await clock.pass(1000);
    return imp;
  }

  const ticks = (imp: InstanceType<typeof StrategyImport>) => imp.chosen.map((c) => c.n);
  const order = (imp: InstanceType<typeof StrategyImport>) => imp.ordered.map((c) => c.n);

  it("a paste is parsed once, 400 ms after the last key", async () => {
    const imp = new StrategyImport();
    imp.setText("a");
    await clock.pass(399);
    imp.setText("ab");
    await clock.pass(399);
    assert.strictEqual(asked("POST", "/strategies/parse").length, 0);
    assert.strictEqual(imp.parsing, true);
    await clock.pass(1);
    assert.deepStrictEqual(
      asked("POST", "/strategies/parse").map((c) => c.body),
      [{ text: "ab" }],
    );
    assert.strictEqual(imp.found.length, 3);
    assert.strictEqual(imp.free, 29);
  });

  it("an older parse answer never replaces a newer one, nor lands while the text is newer", async () => {
    const held: ((v: Json) => void)[] = [];
    answers["POST /strategies/parse"] = () => new Promise((resolve) => held.push(resolve));
    const imp = new StrategyImport();
    imp.setText("old");
    await clock.pass(400);
    imp.setText("new");
    await clock.pass(400);
    held[1]({ found: [found(1, { name: "newer" })], free: 5, freeQuic: 8 });
    await settle();
    held[0]({ found: [found(1, { name: "older" })], free: 9, freeQuic: 8 });
    await settle();
    assert.deepStrictEqual([imp.found[0].name, imp.free], ["newer", 5]);

    imp.setText("one");
    await clock.pass(400);
    imp.setText("two");
    held[2]({ found: [found(1, { name: "late" })], free: 1, freeQuic: 8 });
    await settle();
    assert.deepStrictEqual([imp.found[0].name, imp.parsing], ["newer", true]);
  });

  it("an emptied field asks nothing and empties the list", async () => {
    const imp = await pasted();
    imp.setText("  \n");
    await clock.pass(1000);
    assert.deepStrictEqual([imp.found.length, imp.parsing], [0, false]);
    assert.strictEqual(asked("POST", "/strategies/parse").length, 1);
  });

  it("a paste over 65536 bytes is refused without a request, bytes and not letters", async () => {
    const imp = new StrategyImport();
    imp.setText("ы".repeat(32769));
    await clock.pass(400);
    assert.strictEqual(asked("POST", "/strategies/parse").length, 0);
    assert.strictEqual(JSON.parse((imp.parseError as Error).message).code, "text_long");
    imp.setText("ы".repeat(32768));
    await clock.pass(400);
    assert.strictEqual(asked("POST", "/strategies/parse").length, 1);
    assert.strictEqual(imp.parseError, null);
  });

  it("a refused parse empties the list and keeps the refusal", async () => {
    const imp = await pasted();
    answers["POST /strategies/parse"] = refuse(400, { error: "no", code: "no_tls", arg: "" });
    imp.setText("hello");
    await clock.pass(400);
    assert.strictEqual(imp.found.length, 0);
    assert.strictEqual(JSON.parse((imp.parseError as Error).message).code, "no_tls");
  });

  it("the sites start with two and the last set is remembered", () => {
    const first = new StrategyImport();
    assert.deepStrictEqual(first.sites, ["youtube.com", "rutracker.org"]);
    assert.strictEqual(first.addSite("discord.com"), "");
    first.removeSite("youtube.com");
    assert.deepStrictEqual(new StrategyImport().sites, ["rutracker.org", "discord.com"]);
  });

  it("a browser that keeps nothing still lets the sites be changed", async () => {
    const imp = await checked();
    blocked = true;
    assert.strictEqual(imp.addSite("c.ru"), "");
    imp.removeSite("a.ru");
    assert.deepStrictEqual([imp.sites, imp.check], [["b.ru", "c.ru"], null]);
  });

  it("a removed last site and a damaged memory both come back as the two of the start", () => {
    const imp = new StrategyImport();
    imp.removeSite("youtube.com");
    imp.removeSite("rutracker.org");
    assert.deepStrictEqual(imp.sites, []);
    assert.deepStrictEqual(new StrategyImport().sites, ["rutracker.org"]);
    for (const bad of ["{", "7", "[]", '["<b>",5]']) {
      memory.set("strategy-sites", bad);
      assert.deepStrictEqual(new StrategyImport().sites, ["youtube.com", "rutracker.org"], bad);
    }
  });

  it("a pasted address becomes its host, in punycode, and what is no host is refused", () => {
    const imp = new StrategyImport();
    for (const [typed, host] of [
      ["https://www.YouTube.com/watch?v=1#t", "www.youtube.com"],
      ["discord.com/app", "discord.com"],
      [" http://пример.рф:8080/ ", "xn--e1afmkfd.xn--p1ai"],
    ]) {
      imp.sites = [];
      assert.strictEqual(imp.addSite(typed), "", typed);
      assert.deepStrictEqual(imp.sites, [host]);
    }
    imp.sites = ["a.ru"];
    for (const typed of [
      "localhost",
      "1.1.1.1",
      "https://[::1]/",
      "two words",
      "a_b.ru",
      "x..ru",
    ]) {
      assert.strictEqual(imp.addSite(typed), "bad", typed);
    }
    assert.deepStrictEqual(imp.sites, ["a.ru"]);
  });

  it("a sixth site is refused and one already there changes nothing", async () => {
    const imp = await checked();
    assert.strictEqual(imp.addSite("https://a.ru/"), "");
    assert.deepStrictEqual(imp.sites, ["a.ru", "b.ru"]);
    assert.notStrictEqual(imp.check, null);
    for (const host of ["c.ru", "d.ru", "e.ru"]) assert.strictEqual(imp.addSite(host), "");
    assert.strictEqual(imp.addSite("f.ru"), "many");
    assert.strictEqual(imp.sites.length, 5);
  });

  it("before a check every usable strategy is ticked and nothing else can be", async () => {
    answers["POST /strategies/parse"] = {
      found: [
        found(1),
        found(2, { state: "refused", code: "http" }),
        found(3, { state: "refused", proto: "quic", code: "no_quic" }),
        found(4, { state: "known", same: "golden:3" }),
        found(5, { state: "file", code: "file", arg: "x.bin" }),
        found(6),
      ],
      free: 32,
      freeQuic: 8,
    };
    const imp = await pasted();
    assert.deepStrictEqual(ticks(imp), [1, 6]);
    for (const n of [2, 3, 4, 5, 6]) imp.toggle(n);
    assert.deepStrictEqual(ticks(imp), [1]);
  });

  it("a check sends the paste itself, the sites and the ticked numbers", async () => {
    const imp = await pasted();
    imp.toggle(2);
    await imp.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[0].body, {
      sites: ["youtube.com", "rutracker.org"],
      text: "paste",
      pick: [1, 3],
    });
  });

  it("what opens a closed site stays ticked and goes up, one of three and none lose the tick", async () => {
    const imp = await checked();
    assert.deepStrictEqual(ticks(imp), [2]);
    assert.deepStrictEqual(order(imp), [2, 3, 1]);
  });

  it("two of three opens, and more opened sites go before a cleaner single one", async () => {
    const imp = await checked({
      ...DONE,
      rows: [
        { n: 1, cells: [cell(3), cell(0)] },
        { n: 2, cells: [cell(0), cell(0)] },
        { n: 3, cells: [cell(2), cell(2)] },
      ],
    });
    assert.deepStrictEqual(ticks(imp), [3, 1]);
    assert.deepStrictEqual(order(imp), [3, 1, 2]);
  });

  it("while the check runs neither ticks nor the order move", async () => {
    const imp = await checked({ ...DONE, state: "running" });
    assert.deepStrictEqual(ticks(imp), [1, 2, 3]);
    assert.deepStrictEqual(order(imp), [1, 2, 3]);
  });

  it("a tick set by hand is never changed by results", async () => {
    const imp = await pasted();
    imp.sites = ["a.ru", "b.ru"];
    imp.toggle(1);
    imp.toggle(1);
    imp.toggle(2);
    imp.toggle(2);
    answers["GET /strategy-check"] = run({ sites: [site("a.ru"), site("b.ru")] });
    await imp.start();
    await clock.pass(1000);
    imp.toggle(2);
    answers["GET /strategy-check"] = DONE;
    await clock.pass(1000);
    assert.deepStrictEqual(ticks(imp), [1]);
  });

  it("with no closed site nothing is proven and the ticks stay as they were", async () => {
    const imp = await checked({
      ...DONE,
      sites: [site("a.ru", "open", 3), site("b.ru", "silent")],
      rows: [1, 2, 3].map((n) => ({ n, cells: [cell(0, 0, "wait"), cell(0, 0, "wait")] })),
    });
    assert.deepStrictEqual(ticks(imp), [1, 2, 3]);
    assert.deepStrictEqual(order(imp), [1, 2, 3]);
  });

  const only = (n: number, opened: number, extra: Json = {}) =>
    run({
      id: 8,
      state: "done",
      sites: [site("a.ru"), site("b.ru")],
      pick: [n],
      rows: [{ n, cells: [cell(opened), cell(0)] }],
      ...extra,
    });

  it("a second check never ticks what the first one unticked, neither running nor lost", async () => {
    const imp = await checked();
    assert.deepStrictEqual(ticks(imp), [2]);
    answers["POST /strategy-check"] = { id: 8 };
    answers["GET /strategy-check"] = only(2, 0, { state: "running" });
    await imp.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[1].body.pick, [2]);
    assert.deepStrictEqual(ticks(imp), [2]);
    await clock.pass(1000);
    assert.deepStrictEqual(ticks(imp), [2]);
    imp.toggle(3);
    answers["GET /strategy-check"] = only(2, 0);
    await clock.pass(1000);
    assert.deepStrictEqual(ticks(imp), [3]);
  });

  it("a second check stopped before its first result leaves only its own ticks", async () => {
    const imp = await checked();
    answers["POST /strategy-check"] = { id: 8 };
    const none = { rows: [{ n: 2, cells: [cell(0, 0, "wait"), cell(0, 0, "wait")] }] };
    answers["GET /strategy-check"] = only(2, 0, { state: "stopped", ...none });
    await imp.start();
    await clock.pass(1000);
    assert.strictEqual(imp.check?.state, "stopped");
    assert.deepStrictEqual(ticks(imp), [2]);
  });

  it("two opened tries are enough also when the check was stopped before the third", async () => {
    const imp = await checked(
      run({
        state: "stopped",
        sites: [site("a.ru"), site("b.ru")],
        rows: [
          { n: 1, cells: [cell(1, 1, "run"), cell(0, 0, "wait")] },
          { n: 2, cells: [cell(0), cell(0)] },
          { n: 3, cells: [cell(2, 2, "run"), cell(0, 0, "wait")] },
        ],
      }),
    );
    assert.deepStrictEqual([ticks(imp), imp.works, imp.judged], [[3], 1, 2]);
    assert.deepStrictEqual(order(imp), [3, 1, 2]);
  });

  it("a strategy with an attempt counts as tried, with or without a verdict", async () => {
    const wait = cell(0, 0, "wait");
    const imp = await checked(
      run({
        state: "uplink_changed",
        sites: [site("a.ru"), site("b.ru", "open", 1, 1)],
        rows: [
          { n: 1, cells: [cell(1, 1, "run"), wait] },
          { n: 2, cells: [cell(0), wait] },
          { n: 3, cells: [wait, cell(1, 1)] },
        ],
      }),
    );
    assert.deepStrictEqual([imp.tried, imp.judged], [2, 1]);
  });

  it("could-not-send and could-not-connect are no loss of the strategy", async () => {
    const imp = await checked({
      ...DONE,
      rows: [
        { n: 1, cells: [cell(0, 0, "unsent"), cell(0, 0, "noconn")] },
        { n: 2, cells: [cell(0, 0, "unsent"), cell(0)] },
        { n: 3, cells: [cell(0, 0, "unsent"), cell(0, 0, "unsent")] },
      ],
    });
    assert.deepStrictEqual(ticks(imp), [1, 3]);
  });

  it("tries that opened before the site went quiet count for the order", async () => {
    const imp = await checked({
      ...DONE,
      rows: [
        { n: 1, cells: [cell(0, 0, "noconn"), cell(0, 0, "noconn")] },
        { n: 2, cells: [cell(1, 2, "noconn"), cell(0, 0, "noconn")] },
        { n: 3, cells: [cell(2, 2, "noconn"), cell(0, 0, "noconn")] },
      ],
    });
    assert.deepStrictEqual(order(imp), [3, 2, 1]);
    assert.deepStrictEqual([ticks(imp), imp.works, imp.judged], [[3], 1, 1]);
  });

  for (const [what, change] of [
    ["the text", (imp: any) => imp.setText("other")],
    ["a new site", (imp: any) => imp.addSite("c.ru")],
    ["a removed site", (imp: any) => imp.removeSite("a.ru")],
  ] as const) {
    it(`changing ${what} stops a running check and drops its results`, async () => {
      const imp = await checked(run({ done: 6 }));
      assert.strictEqual(imp.check?.done, 6);
      change(imp);
      await settle();
      assert.deepStrictEqual(
        asked("DELETE", "/strategy-check").map((c) => c.path),
        ["/strategy-check?id=7"],
      );
      assert.strictEqual(imp.check, null);
      const polls = asked("GET", "/strategy-check").length;
      await clock.pass(5000);
      assert.strictEqual(asked("GET", "/strategy-check").length, polls);
      assert.strictEqual(imp.check, null);
    });
  }

  it("the part that is done never goes back during one check, and a new one starts anew", async () => {
    const imp = await checked(run({ done: 3, total: 4 }));
    assert.strictEqual(imp.progress.part, 0.75);
    answers["GET /strategy-check"] = run({ done: 4, total: 8 });
    await clock.pass(1000);
    assert.strictEqual(imp.progress.part, 0.75);
    answers["GET /strategy-check"] = run({ done: 7, total: 8 });
    await clock.pass(1000);
    assert.strictEqual(imp.progress.part, 0.875);
    answers["GET /strategy-check"] = DONE;
    await clock.pass(1000);
    answers["POST /strategy-check"] = { id: 8 };
    answers["GET /strategy-check"] = run({ id: 8, done: 1, total: 4 });
    await imp.start();
    assert.strictEqual(imp.progress.part, 0);
    await clock.pass(1000);
    assert.strictEqual(imp.progress.part, 0.25);
  });

  it("a finished check is dropped by a change without asking to stop it", async () => {
    const imp = await checked();
    imp.setText("other");
    await settle();
    assert.strictEqual(imp.check, null);
    assert.strictEqual(asked("DELETE", "/strategy-check").length, 0);
  });

  it("an upload goes under the wanted name, stops the check and makes the strategy usable", async () => {
    const needy = found(2, { state: "file", code: "file", arg: "x.bin" });
    answers["POST /strategies/parse"] = {
      found: [found(1), needy, found(3)],
      free: 9,
      freeQuic: 8,
    };
    answers["PUT /strategy-files/x.bin"] = null;
    const imp = await pasted();
    imp.toggle(3);
    imp.rename(1, "mine");
    answers["GET /strategy-check"] = run();
    await imp.start();
    answers["POST /strategies/parse"] = {
      found: [found(1), found(2, { file: { name: "x.bin", at: 5 } }), found(3)],
      free: 9,
      freeQuic: 8,
    };
    await imp.upload(2, new Blob([new Uint8Array([1])]));
    await settle();
    assert.strictEqual(asked("PUT", "/strategy-files/x.bin").length, 1);
    assert.strictEqual(asked("DELETE", "/strategy-check").length, 1);
    assert.strictEqual(imp.check, null);
    assert.deepStrictEqual(ticks(imp), [1, 2]);
    assert.strictEqual(imp.nameOf(imp.found[0]), "mine");
    await imp.upload(2, new Blob([new Uint8Array([2])]));
    assert.strictEqual(asked("PUT", "/strategy-files/x.bin").length, 2);
  });

  it("a missing optional file is uploaded under its name and the paste is read again", async () => {
    const poor = found(1, { notes: [{ code: "skip_blob", arg: "x.bin" }] });
    answers["POST /strategies/parse"] = { found: [poor], free: 9, freeQuic: 8 };
    answers["PUT /strategy-files/x.bin"] = null;
    const imp = await pasted();
    assert.deepStrictEqual(ticks(imp), [1]);
    answers["POST /strategies/parse"] = {
      found: [found(1, { file: { name: "x.bin", at: 5 } })],
      free: 9,
      freeQuic: 8,
    };
    await imp.upload(1, new Blob([new Uint8Array([1])]));
    assert.strictEqual(asked("PUT", "/strategy-files/x.bin").length, 1);
    assert.strictEqual(imp.found[0].notes, undefined);
    assert.strictEqual(imp.found[0].file?.name, "x.bin");
  });

  it("a refused upload is kept at its strategy and leaves the results", async () => {
    answers["POST /strategies/parse"] = {
      found: [found(1, { file: { name: "x.bin", at: 5 } }), found(2), found(3)],
      free: 9,
      freeQuic: 8,
    };
    answers["PUT /strategy-files/x.bin"] = refuse(409, { error: "in use", code: "used", arg: "a" });
    const imp = await checked();
    await imp.upload(1, new Blob([new Uint8Array([1])]));
    assert.strictEqual(imp.failure?.n, 1);
    assert.strictEqual(imp.failure?.file, true);
    assert.strictEqual(imp.check?.state, "done");
  });

  it("a lost parse answer hides the list and forgets neither names nor ticks", async () => {
    const imp = await pasted();
    imp.rename(1, "mine");
    imp.toggle(2);
    const good = answers["POST /strategies/parse"];
    answers["POST /strategies/parse"] = () => Promise.reject(new TypeError("Failed to fetch"));
    imp.setText("paste ");
    await clock.pass(400);
    assert.deepStrictEqual([imp.found.length, ticks(imp), imp.canAdd], [0, [], false]);
    answers["POST /strategies/parse"] = good;
    await imp.parse();
    assert.strictEqual(imp.nameOf(imp.found[0]), "mine");
    assert.deepStrictEqual(ticks(imp), [1, 3]);
  });

  it("a name and a tick follow their strategy to its new place in the text", async () => {
    const imp = await pasted();
    imp.rename(2, "mine");
    imp.toggle(3);
    answers["POST /strategies/parse"] = {
      found: [found(9), found(3), found(2)].map((c, i) => ({ ...c, n: i + 1 })),
      free: 29,
      freeQuic: 8,
    };
    imp.setText("again");
    await clock.pass(400);
    assert.deepStrictEqual(ticks(imp), [1, 3]);
    assert.deepStrictEqual(
      imp.found.map((c) => imp.nameOf(c)),
      ["strategy-9", "strategy-3", "mine"],
    );
  });

  it("a refused repeat of the same text does not take the name and the tick from the first", async () => {
    const twin = found(2, { text: found(1).text, state: "refused", code: "same", arg: "1" });
    answers["POST /strategies/parse"] = {
      found: [found(1), twin, found(3)],
      free: 29,
      freeQuic: 8,
    };
    const imp = await pasted();
    imp.rename(1, "mine");
    imp.toggle(1);
    imp.setText("again");
    await clock.pass(400);
    assert.strictEqual(imp.nameOf(imp.found[0]), "mine");
    assert.deepStrictEqual(ticks(imp), [3]);
  });

  it("a change before the start is answered stops that check too, and the next start waits for it", async () => {
    let answer!: (v: Json) => void;
    answers["POST /strategy-check"] = () => new Promise((resolve) => (answer = resolve));
    const imp = await pasted();
    const first = imp.start();
    await settle();
    assert.strictEqual(imp.busy, true);
    imp.addSite("c.ru");
    assert.strictEqual(imp.busy, false);
    const second = imp.start();
    await settle();
    assert.strictEqual(asked("POST", "/strategy-check").length, 1);
    answers["POST /strategy-check"] = { id: 8 };
    answers["GET /strategy-check"] = run({ id: 8 });
    answer({ id: 7 });
    await Promise.all([first, second]);
    assert.deepStrictEqual(
      calls.filter((c) => c.path.startsWith("/strategy-check")).map((c) => `${c.method} ${c.path}`),
      ["POST /strategy-check", "DELETE /strategy-check?id=7", "POST /strategy-check"],
    );
    assert.strictEqual(imp.check?.id, 8);
  });

  it("a stop keeps the rows that are ready and only what opened stays ticked", async () => {
    const half = {
      sites: [site("a.ru"), site("b.ru")],
      rows: [
        { n: 1, cells: [cell(3), cell(0)] },
        { n: 2, cells: [cell(0), cell(0, 0, "wait")] },
        { n: 3, cells: [cell(0, 0, "wait"), cell(0, 0, "wait")] },
      ],
    };
    const imp = await checked(run(half));
    answers["DELETE /strategy-check"] = () => {
      answers["GET /strategy-check"] = run({ ...half, state: "stopped" });
      return null;
    };
    await imp.stop();
    assert.strictEqual(imp.check?.state, "stopped");
    assert.deepStrictEqual(ticks(imp), [1]);
    const polls = asked("GET", "/strategy-check").length;
    await clock.pass(5000);
    assert.strictEqual(asked("GET", "/strategy-check").length, polls);
  });

  it("a start refused after the text changed says nothing and frees nothing", async () => {
    const waiting: ((answer: Json) => void)[] = [];
    answers["POST /strategy-check"] = () => new Promise((resolve) => waiting.push(resolve));
    const imp = await pasted();
    const first = imp.start();
    await settle();
    imp.setText("another");
    await clock.pass(400);
    const second = imp.start();
    waiting[0](refuse(503, { error: "too late" }));
    await first;
    await settle();
    assert.deepStrictEqual([waiting.length, imp.problem, imp.busy], [2, null, true]);
    answers["GET /strategy-check"] = run({ id: 8 });
    waiting[1]({ id: 8 });
    await second;
    assert.deepStrictEqual([imp.check?.id, imp.busy], [8, false]);
  });

  it("a stop before anything opened leaves the ticks of what was not tried", async () => {
    const imp = await checked(
      run({
        state: "stopped",
        sites: [site("a.ru"), site("b.ru")],
        rows: [
          { n: 1, cells: [cell(0), cell(0)] },
          { n: 2, cells: [cell(0, 0, "wait"), cell(0, 0, "wait")] },
          { n: 3, cells: [cell(0, 0, "wait"), cell(0, 0, "wait")] },
        ],
      }),
    );
    assert.deepStrictEqual(ticks(imp), [2, 3]);
  });

  it("closing stops a running check and leaves nothing ticking", async () => {
    const imp = await checked(run());
    imp.close();
    await settle();
    assert.strictEqual(asked("DELETE", "/strategy-check?id=7").length, 1);
    assert.strictEqual(clock.waiting, 0);
  });

  it("closing between the start and its answer stops that check", async () => {
    let answer!: (v: Json) => void;
    answers["POST /strategy-check"] = () => new Promise((resolve) => (answer = resolve));
    const imp = await pasted();
    const started = imp.start();
    await settle();
    imp.close();
    answer({ id: 12 });
    await started;
    assert.strictEqual(asked("DELETE", "/strategy-check?id=12").length, 1);
    assert.strictEqual(clock.waiting, 0);
  });

  it("with nothing ticked after a check the same strategies are checked again", async () => {
    const imp = await checked({
      ...DONE,
      rows: [1, 2, 3].map((n) => ({ n, cells: [cell(0), cell(0)] })),
    });
    assert.deepStrictEqual(ticks(imp), []);
    await imp.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[1].body.pick, [1, 2, 3]);
  });

  it("another check found on opening is shown, watched to its end, and only it is stopped", async () => {
    answers["GET /strategy-check"] = run({ id: 3 });
    const imp = new StrategyImport();
    await imp.open();
    assert.deepStrictEqual([imp.other?.id, imp.check], [3, null]);
    answers["DELETE /strategy-check"] = () => {
      answers["GET /strategy-check"] = run({ id: 3, state: "stopped" });
      return null;
    };
    await imp.stop();
    assert.strictEqual(asked("DELETE", "/strategy-check")[0].path, "/strategy-check?id=3");
    assert.strictEqual(imp.other, null);
    assert.strictEqual(clock.waiting, 0);

    answers["GET /strategy-check"] = run({ id: 4 });
    await imp.open();
    answers["GET /strategy-check"] = run({ id: 4, state: "done" });
    await clock.pass(1000);
    assert.deepStrictEqual([imp.other, imp.check], [null, null]);
  });

  it("a finished check of somebody is not shown on opening", async () => {
    answers["GET /strategy-check"] = DONE;
    const imp = new StrategyImport();
    await imp.open();
    assert.deepStrictEqual([imp.other, imp.check], [null, null]);
  });

  it("closing leaves another check alone", async () => {
    answers["GET /strategy-check"] = run({ id: 3 });
    const imp = new StrategyImport();
    await imp.open();
    imp.close();
    await clock.pass(5000);
    assert.strictEqual(asked("DELETE", "/strategy-check").length, 0);
    assert.strictEqual(clock.waiting, 0);
  });

  it("a start refused because another check runs shows that one", async () => {
    const imp = await pasted();
    answers["POST /strategy-check"] = refuse(409, { error: "a check is running", id: 3 });
    answers["GET /strategy-check"] = run({ id: 3, mode: "find", done: 120, total: 331 });
    await imp.start();
    assert.deepStrictEqual([imp.other?.mode, imp.other?.done, imp.check], ["find", 120, null]);
    assert.deepStrictEqual([imp.busy, imp.problem], [false, null]);
  });

  for (const [what, first] of [
    ["still runs", run({ id: 3 })],
    ["has just ended", run({ id: 3, state: "done" })],
  ] as const) {
    it(`a refused start does nothing more once the dialog is closed, the other check ${what}`, async () => {
      let answer!: (v: Json) => void;
      answers["POST /strategy-check"] = () => new Promise((resolve) => (answer = resolve));
      answers["GET /strategy-check"] = first;
      const imp = await pasted();
      const started = imp.start();
      await settle();
      answers["POST /strategy-check"] = { id: 9 };
      imp.close();
      answer(refuse(409, { error: "a check is running", code: "running", id: 3 }));
      await started;
      await clock.pass(60_000);
      assert.strictEqual(asked("GET", "/strategy-check").length, 0);
      assert.strictEqual(asked("POST", "/strategy-check").length, 1);
      assert.strictEqual(imp.other, null);
    });
  }

  it("an edit after a refused start does not send the old one again", async () => {
    let answer!: (v: Json) => void;
    answers["POST /strategy-check"] = () => new Promise((resolve) => (answer = resolve));
    const imp = await pasted();
    const started = imp.start();
    await settle();
    answers["POST /strategy-check"] = { id: 9 };
    imp.addSite("c.ru");
    answer(refuse(409, { error: "a check is running", code: "running", id: 3 }));
    await started;
    assert.strictEqual(asked("POST", "/strategy-check").length, 1);
    assert.strictEqual(imp.busy, false);
  });

  it("a stop refused right after the start is still told after the next poll", async () => {
    const imp = await pasted();
    answers["GET /strategy-check"] = run();
    answers["DELETE /strategy-check"] = refuse(500, { error: "no" });
    await imp.start();
    await imp.stop();
    const before = asked("GET", "/strategy-check").length;
    await clock.pass(2000);
    assert.strictEqual(asked("GET", "/strategy-check").length, before + 2);
    assert.match((imp.problem as Error)?.message, /no/);
  });

  it("stopping another check asks nothing more once the dialog is closed", async () => {
    answers["GET /strategy-check"] = run({ id: 3 });
    const imp = new StrategyImport();
    await imp.open();
    let answer!: (v: null) => void;
    answers["DELETE /strategy-check"] = () => new Promise((resolve) => (answer = resolve));
    const stopped = imp.stop();
    await settle();
    imp.close();
    answer(null);
    await stopped;
    await clock.pass(60_000);
    assert.strictEqual(asked("GET", "/strategy-check").length, 1);
    assert.strictEqual(imp.other, null);
  });

  it("the first look answered after the start does not break the own check", async () => {
    let look!: (v: Json) => void;
    answers["GET /strategy-check"] = () => new Promise((resolve) => (look = resolve));
    const imp = await pasted();
    void imp.open();
    await settle();
    await imp.start();
    answers["GET /strategy-check"] = run({ done: 4 });
    look(IDLE);
    await settle();
    assert.strictEqual(imp.check?.state, "running");
    await clock.pass(1000);
    assert.strictEqual(imp.check?.done, 4);
    imp.close();
    await settle();
    assert.strictEqual(asked("DELETE", "/strategy-check?id=7").length, 1);
  });

  it("the first look that already names the own check does not show it as another one", async () => {
    let look!: (v: Json) => void;
    let begun!: (v: Json) => void;
    answers["GET /strategy-check"] = () => new Promise((resolve) => (look = resolve));
    answers["POST /strategy-check"] = () => new Promise((resolve) => (begun = resolve));
    const imp = await pasted();
    void imp.open();
    await settle();
    const started = imp.start();
    await settle();
    look(run());
    await settle();
    begun({ id: 7 });
    await started;
    assert.deepStrictEqual([imp.check?.id, imp.other], [7, null]);
  });

  it("a second refusal in a row is kept with its code", async () => {
    const imp = await pasted();
    answers["POST /strategy-check"] = refuse(409, {
      error: "a check is running",
      code: "running",
      id: 3,
    });
    answers["GET /strategy-check"] = () => Promise.reject(new TypeError("Failed to fetch"));
    await imp.start();
    assert.strictEqual(strategyFailure(imp.problem), "Another check is running");
  });

  it("three lost polls in a row are told, and one answer takes that back", async () => {
    const imp = await checked(run());
    answers["GET /strategy-check"] = () => Promise.reject(new TypeError("Failed to fetch"));
    await clock.pass(2000);
    assert.strictEqual(imp.silent, false);
    await clock.pass(1000);
    assert.deepStrictEqual([imp.silent, imp.check?.state], [true, "running"]);
    answers["GET /strategy-check"] = run({ done: 5 });
    await clock.pass(1000);
    assert.deepStrictEqual([imp.silent, imp.check?.done], [false, 5]);
  });

  it("a start refused by a check that has just ended is sent once more", async () => {
    const imp = await pasted();
    answers["POST /strategy-check"] = () => {
      answers["POST /strategy-check"] = { id: 9 };
      return refuse(409, { error: "a check is running", id: 3 });
    };
    answers["GET /strategy-check"] = run({ id: 3, state: "done" });
    await imp.start();
    assert.strictEqual(asked("POST", "/strategy-check").length, 2);
    assert.deepStrictEqual([imp.check?.id, imp.other], [9, null]);
  });

  it("a start that fails says why and leaves the dialog usable", async () => {
    const imp = await pasted();
    answers["POST /strategy-check"] = refuse(400, { error: "bad", code: "value", arg: "sites" });
    await imp.start();
    assert.ok(imp.problem);
    assert.deepStrictEqual([imp.check, imp.busy], [null, false]);
    answers["POST /strategy-check"] = { id: 7 };
    await imp.start();
    assert.strictEqual(imp.problem, null);
  });

  it("a page that slept goes on asking about its own check, however many polls were lost", async () => {
    const imp = await checked(run());
    answers["GET /strategy-check"] = () => Promise.reject(new TypeError("Failed to fetch"));
    await clock.pass(10_000);
    assert.strictEqual(imp.check?.state, "running");
    answers["GET /strategy-check"] = DONE;
    await imp.poll();
    assert.strictEqual(imp.check?.state, "done");
    assert.deepStrictEqual(ticks(imp), [2]);
    assert.strictEqual(clock.waiting, 0);
  });

  it("a check whose rows were replaced by another one ends as failed and the other is shown", async () => {
    const imp = await checked(run());
    answers["GET /strategy-check"] = run({ id: 8 });
    await clock.pass(1000);
    assert.deepStrictEqual([imp.check?.state, imp.other?.id], ["failed", 8]);
    assert.deepStrictEqual(ticks(imp), [1, 2, 3]);
  });

  it("a poll answered after a newer one is ignored", async () => {
    const held: ((v: Json) => void)[] = [];
    const imp = await checked(run());
    answers["GET /strategy-check"] = () => new Promise((resolve) => held.push(resolve));
    const slow = imp.poll();
    const quick = imp.poll();
    await settle();
    held[1](run({ done: 9 }));
    held[0](run({ done: 4 }));
    await Promise.all([slow, quick]);
    assert.strictEqual(imp.check?.done, 9);
  });

  it("an add sends the ticked ones under their names, best first", async () => {
    const imp = await checked({
      ...DONE,
      rows: [
        { n: 1, cells: [cell(2), cell(0)] },
        { n: 2, cells: [cell(0), cell(0)] },
        { n: 3, cells: [cell(3), cell(3)] },
      ],
    });
    imp.rename(3, "best");
    assert.deepStrictEqual(await imp.add(), ["best", "strategy-1"]);
    assert.deepStrictEqual(asked("POST", "/strategies")[1].body, {
      strategies: [
        { name: "best", text: "--lua-desync=multisplit:pos=3" },
        { name: "strategy-1", text: "--lua-desync=multisplit:pos=1" },
      ],
    });
  });

  it("a refused add marks the strategy it names, until that one is changed", async () => {
    const imp = await pasted();
    imp.rename(2, "mine");
    answers["POST /strategies"] = refuse(409, {
      error: "exists",
      code: "taken",
      arg: "mine",
      name: "mine",
    });
    assert.strictEqual(await imp.add(), null);
    assert.deepStrictEqual([imp.failure?.n, imp.failure?.file, imp.adding], [2, false, false]);
    assert.deepStrictEqual(ticks(imp), [1, 2, 3]);
    imp.rename(1, "first");
    assert.strictEqual(imp.failure?.n, 2);
    imp.rename(2, "other");
    assert.strictEqual(imp.failure, null);
    answers["POST /strategies"] = refuse(409, { error: "full", code: "room", arg: "2" });
    await imp.add();
    assert.strictEqual(imp.failure?.n, 0);
  });

  it("an add refused for room counts the free places again", async () => {
    const imp = await pasted();
    imp.rename(2, "mine");
    imp.toggle(3);
    answers["POST /strategies"] = () => {
      answers["POST /strategies/parse"] = {
        found: [found(1), found(2), found(3)],
        free: 1,
        freeQuic: 8,
      };
      return refuse(409, { error: "full", code: "room", arg: "1" });
    };
    assert.strictEqual(await imp.add(), null);
    assert.deepStrictEqual([imp.free, imp.over, imp.canAdd, imp.failure], [1, 1, false, null]);
    assert.deepStrictEqual([ticks(imp), imp.nameOf(imp.found[1])], [[1, 2], "mine"]);
  });

  it("the free places are counted again without touching the results", async () => {
    const imp = await checked();
    answers["POST /strategies/parse"] = {
      found: [found(1), found(2), found(3, { state: "known", same: "user:x" })],
      free: 0,
      freeQuic: 8,
    };
    await imp.refresh();
    assert.deepStrictEqual([imp.free, imp.found[2].state, imp.parsing], [0, "known", false]);
    assert.deepStrictEqual([imp.check?.state, ticks(imp)], ["done", [2]]);
    answers["POST /strategies/parse"] = () => Promise.reject(new TypeError("Failed to fetch"));
    await imp.refresh();
    assert.deepStrictEqual([imp.found.length, imp.parseError], [3, null]);
    answers["POST /strategies/parse"] = {
      found: [1, 2, 3].map((n) => found(n, { name: `strategy-${n + 1}` })),
      free: 5,
      freeQuic: 8,
    };
    await imp.refresh();
    assert.deepStrictEqual(
      [imp.free, imp.found.map((c) => imp.nameOf(c))],
      [5, ["strategy-1", "strategy-2", "strategy-3"]],
    );
  });

  it("counting the free places again never replaces a newer text", async () => {
    const imp = await pasted();
    let late!: (v: Json) => void;
    answers["POST /strategies/parse"] = () => new Promise((resolve) => (late = resolve));
    const counted = imp.refresh();
    await settle();
    answers["POST /strategies/parse"] = { found: [found(9, { n: 1 })], free: 4, freeQuic: 8 };
    imp.setText("newer");
    await clock.pass(400);
    late({ found: [found(1)], free: 30, freeQuic: 8 });
    await counted;
    assert.deepStrictEqual([imp.found[0].name, imp.free], ["strategy-9", 4]);
  });

  it("a refusal that comes after an edit is told for the whole, not at another strategy", async () => {
    const imp = await pasted();
    let answer!: (v: Json) => void;
    answers["POST /strategies"] = () => new Promise((resolve) => (answer = resolve));
    const adding = imp.add();
    await settle();
    answers["POST /strategies/parse"] = { found: [found(9, { n: 1 })], free: 29, freeQuic: 8 };
    imp.setText("another");
    await clock.pass(400);
    answer(refuse(409, { error: "x", code: "taken", arg: "strategy-1", name: "strategy-1" }));
    await adding;
    assert.deepStrictEqual([imp.failure?.n, imp.failure?.file], [0, false]);

    answers["PUT /strategy-files/x.bin"] = () => new Promise((resolve) => (answer = resolve));
    const file = { file: { name: "x.bin", at: 5 } };
    answers["POST /strategies/parse"] = { found: [found(1, file)], free: 29, freeQuic: 8 };
    imp.setText("with a file");
    await clock.pass(400);
    const sent = imp.upload(1, new Blob([new Uint8Array([1])]));
    await settle();
    imp.setText("another again");
    answer(refuse(409, { error: "in use", code: "used", arg: "a" }));
    await sent;
    assert.deepStrictEqual([imp.failure?.n, imp.failure?.file], [0, true]);
    await clock.pass(400);
    assert.strictEqual(imp.failure?.n, 0);
  });

  it("more ticks than free places block the add and say how many to untick", async () => {
    answers["POST /strategies/parse"] = {
      found: [1, 2, 3, 4].map((n) => found(n)),
      free: 2,
      freeQuic: 8,
    };
    const imp = await pasted();
    assert.deepStrictEqual([imp.over, imp.canAdd], [2, false]);
    assert.strictEqual(await imp.add(), null);
    assert.strictEqual(asked("POST", "/strategies")[1], undefined);
    imp.toggle(1);
    assert.deepStrictEqual([imp.over, imp.canAdd], [1, false]);
    imp.toggle(2);
    assert.deepStrictEqual([imp.over, imp.canAdd], [0, true]);
  });

  it("a check of both kinds waits for a base of each, a check of one kind only for its own", async () => {
    answers["POST /strategies/parse"] = {
      found: [found(1), found(2, { proto: "quic" })],
      free: 9,
      freeQuic: 8,
    };
    const imp = await pasted();
    await imp.start();
    const wait = { state: "wait", opened: 0, tried: 0 };
    assert.deepStrictEqual(imp.check!.sites[1], { host: "rutracker.org", tcp: wait, quic: wait });
    assert.deepStrictEqual(
      imp.check!.rows.map((r) => [r.n, r.proto]),
      [
        [1, "tcp"],
        [2, "quic"],
      ],
    );
    assert.strictEqual(imp.check!.total, 16);

    const only = await pasted();
    only.toggle(1);
    await only.start();
    assert.deepStrictEqual(only.check!.sites[0], { host: "youtube.com", quic: wait });
    assert.strictEqual(only.check!.total, 8);
  });

  it("each strategy is judged against the site as its own kind found it", async () => {
    answers["POST /strategies/parse"] = {
      found: [found(1), found(2, { proto: "quic" }), found(3, { proto: "quic" })],
      free: 9,
      freeQuic: 8,
    };
    const view = run({
      state: "done",
      sites: [both("a.ru", "open", "closed"), both("b.ru", "closed", "silent")],
      rows: [
        { n: 1, cells: [cell(0, 0, "wait"), cell(0)] },
        { n: 2, proto: "quic", cells: [cell(3), cell(0, 0, "wait")] },
        { n: 3, proto: "quic", cells: [cell(0), cell(0, 0, "wait")] },
      ],
    });
    const imp = await checked(view);
    assert.deepStrictEqual(ticks(imp), [2]);
    assert.deepStrictEqual([imp.works, imp.judged, imp.ready], [1, 3, 3]);
    assert.strictEqual(imp.everyOpen, false);
  });

  it("a win of one kind takes no tick from an unjudged strategy of the other", async () => {
    answers["POST /strategies/parse"] = {
      found: [found(1), found(2), found(3, { proto: "quic" })],
      free: 9,
      freeQuic: 8,
    };
    const ended = (quic: string) =>
      run({
        state: "done",
        sites: [both("a.ru", "closed", quic)],
        rows: [
          { n: 1, cells: [cell(3)] },
          { n: 2, cells: [cell(0, 0, "noconn")] },
          { n: 3, proto: "quic", cells: [cell(0, 0, "wait")] },
        ],
      });
    assert.deepStrictEqual(ticks(await checked(ended("silent"))), [1, 3]);
  });

  it("a site is open only when it opens in every kind that was checked", async () => {
    const state = (sites: Json[]) => checked(run({ state: "done", sites }));
    assert.strictEqual((await state([both("a.ru", "open", "open")])).everyOpen, true);
    assert.strictEqual((await state([both("a.ru", "open", "closed")])).everyOpen, false);
    assert.strictEqual((await state([both("a.ru", "closed", "open")])).everyOpen, false);
  });

  it("more QUIC ticks than its places block the add, those for sites do not count", async () => {
    answers["POST /strategies/parse"] = {
      found: [found(1), found(2, { proto: "quic" }), found(3, { proto: "quic" })],
      free: 9,
      freeQuic: 1,
    };
    const imp = await pasted();
    assert.deepStrictEqual([imp.over, imp.overQuic, imp.canAdd], [0, 1, false]);
    imp.toggle(1);
    assert.deepStrictEqual([imp.overQuic, imp.canAdd], [1, false]);
    imp.toggle(3);
    assert.deepStrictEqual([imp.overQuic, imp.canAdd], [0, true]);
  });

  it("an add refused for QUIC room counts its free places again", async () => {
    const list = [found(1), found(2, { proto: "quic" })];
    answers["POST /strategies/parse"] = { found: list, free: 9, freeQuic: 1 };
    const imp = await pasted();
    answers["POST /strategies"] = () => {
      answers["POST /strategies/parse"] = { found: list, free: 8, freeQuic: 0 };
      return refuse(409, { error: "full", code: "quic_room", arg: "1" });
    };
    assert.strictEqual(await imp.add(), null);
    assert.deepStrictEqual([imp.freeQuic, imp.overQuic, imp.failure], [0, 1, null]);
  });

  it("a name of a wrong form, a saved one and two equal ones are marked and block the add", async () => {
    strategies.rows = [
      { id: "user:old", kind: "user", name: "old", text: "" },
      { id: "golden:1", kind: "golden", name: "", text: "" },
    ];
    const imp = await pasted();
    const problems = () => [...imp.nameProblems()];
    assert.deepStrictEqual(problems(), []);
    for (const bad of ["", "Mine", "-a", "a b", "a".repeat(33)]) {
      imp.rename(1, bad);
      assert.deepStrictEqual(problems(), [[1, "name"]], bad);
    }
    imp.rename(1, "old");
    assert.deepStrictEqual(problems(), [[1, "taken"]]);
    imp.rename(1, "strategy-3");
    assert.deepStrictEqual(problems(), [
      [1, "taken"],
      [3, "taken"],
    ]);
    assert.strictEqual(imp.canAdd, false);
    imp.toggle(3);
    assert.deepStrictEqual(problems(), []);
    assert.strictEqual(imp.canAdd, true);
    imp.rename(1, `0${"a-_".repeat(10)}a`);
    assert.deepStrictEqual(problems(), []);
  });

  it("nothing can be added or checked while the text is newer than the list", async () => {
    const imp = await pasted();
    assert.deepStrictEqual([imp.canAdd, imp.canCheck], [true, true]);
    imp.setText("newer");
    assert.deepStrictEqual([imp.canAdd, imp.canCheck], [false, false]);
    await imp.start();
    assert.strictEqual(asked("POST", "/strategy-check").length, 0);
  });

  it("all at once unticks every one, and ticking all lets the results decide again", async () => {
    const imp = await pasted();
    imp.toggleAll();
    assert.deepStrictEqual(ticks(imp), []);
    imp.toggle(2);
    imp.toggleAll();
    assert.deepStrictEqual(ticks(imp), []);
    imp.toggleAll();
    assert.deepStrictEqual(ticks(imp), [1, 2, 3]);
    imp.sites = ["a.ru", "b.ru"];
    answers["GET /strategy-check"] = DONE;
    await imp.start();
    await clock.pass(1000);
    assert.deepStrictEqual(ticks(imp), [2]);
  });

  it("a saved strategy is checked by its stored text without a parse", async () => {
    const imp = new StrategyImport([
      { id: "user:mine", kind: "user", name: "mine", text: "--lua-desync=stored", parts: [] },
    ]);
    await imp.open();
    assert.strictEqual(imp.canCheck, true);
    assert.strictEqual(imp.canAdd, false);
    await imp.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[0].body, {
      sites: ["youtube.com", "rutracker.org"],
      text: "--lua-desync=stored",
      pick: [1],
    });
    assert.strictEqual(asked("POST", "/strategies/parse").length, 0);
  });

  it("built-in strategies are checked by their ids, and the ones that open go up", async () => {
    const row = (id: string, kind: "golden" | "quic") => ({ id, kind, name: "", text: "" });
    const imp = new StrategyImport([
      row("golden:4", "golden"),
      row("golden:7", "golden"),
      row("quic:2", "quic"),
    ]);
    await imp.open();
    assert.deepStrictEqual(imp.kinds, { tcp: 2, quic: 1 });
    await imp.start();
    assert.deepStrictEqual(asked("POST", "/strategy-check")[0].body, {
      sites: ["youtube.com", "rutracker.org"],
      builtin: ["golden:4", "golden:7", "quic:2"],
    });
    assert.strictEqual(asked("POST", "/strategies/parse").length, 0);
    answers["GET /strategy-check"] = run({
      state: "done",
      sites: [{ ...site("a.ru"), quic: { state: "closed", opened: 0, tried: 3 } }],
      rows: [
        { n: 1, proto: "tcp", cells: [cell(0)] },
        { n: 2, proto: "tcp", cells: [cell(3)] },
        { n: 3, proto: "quic", cells: [cell(0)] },
      ],
    });
    await clock.pass(1000);
    assert.deepStrictEqual(
      imp.ordered.map((c) => c.n),
      [2, 1, 3],
    );
  });

  it("the ready strategies are counted without the sites that are not checked", async () => {
    const imp = await checked(
      run({
        sites: [site("a.ru"), site("b.ru", "open", 3)],
        rows: [
          { n: 1, cells: [cell(0), cell(0, 0, "wait")] },
          { n: 2, cells: [cell(1, 1, "run"), cell(0, 0, "wait")] },
          { n: 3, cells: [cell(0, 0, "noconn"), cell(0, 0, "wait")] },
        ],
      }),
    );
    assert.strictEqual(imp.ready, 2);
    answers["GET /strategy-check"] = run();
    await clock.pass(1000);
    assert.strictEqual(imp.ready, 0);
  });

  it("the estimate is five seconds an attempt, two at once to a site and four in all", () => {
    assert.strictEqual(estimateS(3, 0, 1), 15);
    assert.strictEqual(estimateS(3, 0, 2), 15);
    assert.strictEqual(estimateS(105, 0, 2), 270);
    assert.strictEqual(estimateS(105, 0, 5), 675);
    assert.strictEqual(estimateS(0, 3, 1), 15);
    assert.strictEqual(estimateS(3, 3, 1), 15);
    assert.strictEqual(estimateS(5, 1, 2), 30);
    assert.strictEqual(estimateS(30, 0, 1), 85);
    assert.strictEqual(estimateS(30, 1, 1), 85);
  });
});
