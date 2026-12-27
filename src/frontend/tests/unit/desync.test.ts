import assert from "node:assert";
import { afterEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { desyncView, pinnedBy } from "../../dev/desync-view.ts";
import ru from "../../src/locales/ru.json" with { type: "json" };
import {
  groupedRows,
  memoryFilters,
  offerFor,
  rowVerdict,
  searchedRows,
  sortedRows,
  strategyLabel,
  unopened,
  unopenedText,
} from "../../src/modules/tunnels/desync.ts";
import { pinFault } from "../../src/modules/tunnels/strategies.ts";
import { fallbackOptions, uplinkOptions } from "../../src/modules/tunnels/tunnel-editor.ts";
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes.ts";

installSvelteRunesMocks();
const memory = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  value: {
    getItem: (k: string) => (memory.has(k) ? memory.get(k)! : null),
    setItem: (k: string, v: string) => void memory.set(k, String(v)),
    removeItem: (k: string) => void memory.delete(k),
    clear: () => memory.clear(),
    key: (i: number) => Array.from(memory.keys())[i] ?? null,
    get length() {
      return memory.size;
    },
  },
  configurable: true,
  writable: true,
});
(globalThis as any).window = {
  dispatchEvent: () => true,
  addEventListener: () => {},
  removeEventListener: () => {},
};
if (!("CustomEvent" in globalThis)) {
  (globalThis as any).CustomEvent = class {
    constructor(
      public type: string,
      public init?: unknown,
    ) {}
  };
}
const { TunnelsStore } = await import("../../src/modules/tunnels/tunnels.svelte.ts");
const { desyncRefusal, defaultDesyncTunnel, defaultTunnel, normalizeTunnel } =
  await import("../../src/modules/tunnels/tunnels-data.ts");
const { loadTunnelDevices, tunnelDevices } = await import("../../src/data/tunnel-devices.svelte");
const { HttpError } = await import("../../src/utils/fetcher.ts");

const t = (key: string) => key;

describe("desync tunnel data", () => {
  it("strategyLabel names every kind of strategy id", () => {
    assert.strictEqual(strategyLabel("none", t), "none");
    assert.strictEqual(strategyLabel("golden:7", t), "Golden #7");
    assert.strictEqual(strategyLabel("golden:45", t), "Golden #45");
    assert.strictEqual(strategyLabel("silver:1", t), "Silver #1");
    assert.strictEqual(strategyLabel("silver:16", t), "Silver #16");
    assert.strictEqual(strategyLabel("quic:24", t), "QUIC #24");
    assert.strictEqual(strategyLabel("user:my-cut", t), "my-cut");
    assert.strictEqual(strategyLabel("bronze:2", t), "bronze:2");
  });

  it("strategyLabel goes through the translation", () => {
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    assert.strictEqual(strategyLabel("none", tr), "нет");
    assert.strictEqual(strategyLabel("golden:12", tr), "Golden №12");
    assert.strictEqual(strategyLabel("silver:3", tr), "Silver №3");
    assert.strictEqual(strategyLabel("quic:4", tr), "QUIC №4");
    assert.strictEqual(strategyLabel("user:my-cut", tr), "my-cut");
  });

  it("labels quic and closed rows", () => {
    const row = (extra: Record<string, unknown>) => ({
      key: "a.example",
      strategy: "golden:9",
      wins: 3,
      losses: 1,
      at: 1,
      proto: "tcp" as const,
      closed: false,
      ...extra,
    });
    assert.strictEqual(rowVerdict(row({}), t), "Golden #9");
    assert.strictEqual(rowVerdict(row({ proto: "quic", strategy: "quic:9" }), t), "QUIC #9");
    assert.strictEqual(rowVerdict(row({ proto: "quic", strategy: "none" }), t), "none");
    assert.strictEqual(rowVerdict(row({ strategy: "none" }), t), "none");
    assert.strictEqual(rowVerdict(row({ wins: 0 }), t), "did not open");
    assert.strictEqual(rowVerdict(row({ wins: 0, strategy: "none" }), t), "did not open");
    assert.strictEqual(rowVerdict(row({ proto: "quic", wins: 0 }), t), "did not open");
    assert.strictEqual(
      rowVerdict(row({ proto: "quic", strategy: "none", wins: 0, losses: 25, closed: true }), t),
      "closed, via TCP",
    );
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    assert.strictEqual(rowVerdict(row({ proto: "quic", strategy: "quic:4" }), tr), "QUIC №4");
    assert.strictEqual(rowVerdict(row({ wins: 0 }), tr), "не открылся");
    assert.strictEqual(
      rowVerdict(row({ proto: "quic", strategy: "none", wins: 0, losses: 25, closed: true }), tr),
      "закрыт, через TCP",
    );
  });

  it("every desync word has a Russian text", () => {
    for (const key of [
      "none",
      "Golden #{n}",
      "Silver #{n}",
      "QUIC #{n}",
      "did not open",
      "closed, via TCP",
    ]) {
      assert.ok((ru as Record<string, string>)[key], key);
    }
  });

  it("groups remembered names including both protocols and unmatched names", () => {
    const row = (key: string, proto: "tcp" | "quic" = "tcp") => ({
      key,
      proto,
      strategy: "none",
      wins: 0,
      losses: 0,
      at: 1,
      closed: false,
    });
    const a = row("a.example");
    const aq = row("a.example", "quic");
    const b = row("b.example");
    const other = row("old.example");
    const groups = groupedRows(
      [
        { id: "1", name: "First", keys: [a.key] },
        { id: "2", name: "Second", keys: [a.key, b.key] },
        { id: "3", name: "Empty", keys: [] },
      ],
      [a, aq, b, other],
    );
    assert.deepStrictEqual(
      groups.map((group) => group.rows),
      [[a, aq], [a, aq, b], [], [other]],
    );
  });

  const learned = (key: string, extra: Record<string, unknown> = {}) => ({
    key,
    proto: "tcp" as const,
    strategy: "golden:7",
    wins: 3,
    losses: 1,
    at: 1,
    closed: false,
    ...extra,
  });
  const lost = (key: string, extra: Record<string, unknown> = {}) =>
    learned(key, { strategy: "none", wins: 0, ...extra });
  const fallback = { via: "fallback", learning: false };
  const quic = { proto: "quic" };
  const seen = (rows: { key: string; at: number }[]) => rows.map(({ key, at }) => [key, at]);

  it("a name lost over both protocols is counted once, by its latest row", () => {
    const rows = [
      lost("a.example", { at: 40 }),
      lost("b.example", { at: 50 }),
      lost("a.example", { at: 60, ...quic }),
      lost("c.example", { at: 70, ...quic }),
      lost("c.example", { at: 20 }),
    ];
    assert.deepStrictEqual(seen(unopened(rows)), [
      ["c.example", 70],
      ["a.example", 60],
      ["b.example", 50],
    ]);
    assert.deepStrictEqual(
      rows.map(({ at }) => at),
      [40, 50, 60, 70, 20],
    );
  });

  it("a learning, a closed and a won row are not counted", () => {
    const rows = [
      lost("learning.example", { via: "fallback", learning: true }),
      lost("closed.example", { closed: true, ...quic }),
      lost("silent.example", { closed: true, ...quic, ...fallback }),
      learned("won.example"),
      learned("back.example", { via: "desync" }),
      lost("probed.example", { via: "desync" }),
    ];
    assert.deepStrictEqual(unopened(rows), []);
  });

  it("a name the router is learning over either protocol is not counted and not offered", () => {
    const learning = { via: "fallback", learning: true };
    const rows = [
      lost("a.example", { at: 60, ...quic, ...fallback }),
      lost("a.example", { at: 50, ...learning }),
      lost("b.example", { at: 40, ...fallback }),
      lost("c.example", { at: 30, ...fallback }),
      lost("c.example", { at: 20, ...quic, ...learning }),
    ];
    assert.deepStrictEqual(seen(unopened(rows)), [["b.example", 40]]);
    assert.strictEqual(offerFor(rows, "dsy").site, "b.example");
  });

  it("a name on the fallback is counted whatever it won before", () => {
    const rows = [learned("a.example", fallback), learned("a.example", { via: "desync", ...quic })];
    assert.deepStrictEqual(seen(unopened(rows)), [["a.example", 1]]);
  });

  it("the offer takes the latest lost name over TCP, a QUIC row too", () => {
    const rows = [
      lost("old.example", { at: 10 }),
      lost("new.example", { at: 20, ...quic, ...fallback }),
      learned("won.example", { at: 30 }),
    ];
    assert.deepStrictEqual(offerFor(rows, "dsy"), {
      site: "new.example",
      set: "quick",
      tunnel: "dsy",
    });
    const both = [...rows, lost("new.example", { at: 5, ...fallback })];
    assert.strictEqual(offerFor(both, "dsy").set, "quick");
    const again = [...rows, learned("new.example", { at: 5, ...fallback })];
    assert.strictEqual(offerFor(again, "dsy").set, "quick");
  });

  it("the offer is for QUIC when the same name has a TCP strategy", () => {
    const offered = { site: "a.example", set: "quic", tunnel: "dsy" };
    const last = lost("a.example", { at: 20, ...quic });
    assert.deepStrictEqual(offerFor([last, learned("a.example")], "dsy"), offered);
    const probed = lost("a.example", { via: "desync" });
    assert.deepStrictEqual(offerFor([{ ...last, ...fallback }, probed], "dsy"), offered);
  });

  it("the line counts domains in both languages and says when they use the fallback", () => {
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    const names = (n: number, extra = {}) =>
      Array.from({ length: n }, (_, i) => lost(`n${i}.example`, extra));
    const said = (n: number, extra = {}, cut = false) =>
      unopenedText(names(n, extra), cut, tr, "ru");
    assert.strictEqual(said(1), "Без стратегии: 1 домен");
    assert.strictEqual(said(3), "Без стратегии: 3 домена");
    assert.strictEqual(said(12), "Без стратегии: 12 доменов");
    assert.strictEqual(said(1, fallback), "Без стратегии: 1 домен, идёт через запасной путь");
    assert.strictEqual(said(22, fallback), "Без стратегии: 22 домена, идут через запасной путь");
    assert.strictEqual(said(12, fallback), "Без стратегии: 12 доменов, идут через запасной путь");
    assert.strictEqual(
      said(12, fallback, true),
      "Без стратегии: 12+ доменов, идут через запасной путь",
    );
    assert.strictEqual(said(2, {}, true), "Без стратегии: 2+ доменов");
    assert.strictEqual(unopenedText(names(1), false, t, "en"), "No strategy: 1 domain");
    assert.strictEqual(
      unopenedText(names(1, fallback), false, t, "en"),
      "No strategy: 1 domain, it goes through the fallback",
    );
    assert.strictEqual(
      unopenedText(names(12, fallback), false, t, "en"),
      "No strategy: 12 domains, they go through the fallback",
    );
  });

  it("the line names the fallback when one of the counted names goes through it", () => {
    const rows = [lost("a.example"), lost("b.example", fallback), lost("c.example")];
    assert.strictEqual(
      unopenedText(rows, false, t, "en"),
      "No strategy: 3 domains, they go through the fallback",
    );
    const other = lost("d.example", { via: "fallback", learning: true });
    assert.strictEqual(
      unopenedText(unopened([lost("a.example"), lost("c.example"), other]), false, t, "en"),
      "No strategy: 2 domains",
    );
  });

  it("a pinned name reads as pinned before anything else", () => {
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    const rows = [
      learned("a.example", { pinned: "golden:5" }),
      lost("a.example", { pinned: "golden:5", ...fallback }),
      lost("a.example", { pinned: "golden:5", closed: true, ...quic }),
    ];
    for (const row of rows) {
      assert.strictEqual(rowVerdict(row, t), "pinned: Golden #5");
      assert.strictEqual(rowVerdict(row, tr), "закреплена Golden №5");
      const torn = { ...row, pinned: "" };
      assert.strictEqual(rowVerdict(torn, t), "the groups pin it differently");
      assert.strictEqual(rowVerdict(torn, tr), "в группах закреплено по-разному");
    }
    assert.strictEqual(
      rowVerdict(lost("a.example", { pinned: "user:my-cut" }), tr),
      "закреплена my-cut",
    );
  });

  it("a pinned plain hello reads as no strategy", () => {
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    for (const row of [learned("a.example"), lost("a.example", { ...quic, ...fallback })]) {
      assert.strictEqual(rowVerdict({ ...row, pinned: "none" }, t), "pinned: no strategy");
      assert.strictEqual(rowVerdict({ ...row, pinned: "none" }, tr), "закреплено: без стратегии");
    }
  });

  it("a pin that cannot play says why", () => {
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    const row = lost("a.example", { pinned: "user:my-cut", ...fallback });
    assert.strictEqual(rowVerdict(row, t, "gone"), "pinned: my-cut, there is no such strategy");
    assert.strictEqual(rowVerdict(row, tr, "gone"), "закреплена my-cut, такой стратегии нет");
    assert.strictEqual(rowVerdict(row, t, "refused"), "pinned: my-cut, the router cannot use it");
    assert.strictEqual(
      rowVerdict(row, tr, "refused"),
      "закреплена my-cut, роутер не может её применить",
    );
  });

  it("a pin fails when its strategy is not there, is refused or is for the other protocol", () => {
    const own = (name: string, extra = {}) => ({
      id: `user:${name}`,
      kind: "user" as const,
      name,
      text: "",
      parts: [],
      ...extra,
    });
    const list = [
      { ...own(""), id: "none", kind: "none" as const },
      { ...own(""), id: "golden:5", kind: "golden" as const },
      own("fine"),
      own("over-quic", { proto: "quic" }),
      own("no-file", { code: "file", arg: "a.bin", error: "needs the file" }),
    ];
    const of = (pinned: string | undefined, extra = {}) =>
      pinFault(lost("a.example", { pinned, ...extra }), list);
    for (const id of [undefined, "", "none", "golden:5", "user:fine"]) {
      assert.strictEqual(of(id), "", id);
    }
    assert.strictEqual(of("user:over-quic", quic), "");
    assert.strictEqual(of("user:gone"), "gone");
    assert.strictEqual(of("golden:46"), "gone");
    assert.strictEqual(of("user:no-file"), "refused");
    assert.strictEqual(of("user:over-quic"), "refused");
    assert.strictEqual(of("user:fine", quic), "refused");
  });

  it("a pinned row is not counted, the other protocol of its name is", () => {
    const rows = [
      lost("a.example", { pinned: "golden:5", at: 50 }),
      lost("a.example", { at: 10, ...quic }),
      lost("b.example", { pinned: "", ...fallback }),
      lost("c.example", { pinned: "user:gone", ...fallback }),
    ];
    assert.deepStrictEqual(seen(unopened(rows)), [["a.example", 10]]);
  });

  it("the offer takes a pinned TCP row for an open one", () => {
    const last = lost("a.example", { at: 20, ...quic, ...fallback });
    const offered = { site: "a.example", set: "quic", tunnel: "dsy" };
    for (const pinned of ["golden:5", ""]) {
      const row = lost("a.example", { pinned, ...fallback });
      assert.deepStrictEqual(offerFor([last, row], "dsy"), offered);
    }
  });

  it("the mock tells the pin of a name when its groups agree", () => {
    const group = (...rules: Record<string, unknown>[]) => ({ rules });
    const pin = (tcp: string) => ({ rule: "a.example", strategy: { tcp } });
    const plain = { rule: "a.example" };
    const one = group(pin("golden:5"));
    assert.strictEqual(
      pinnedBy([one, group({ rule: "b.example" })], "a.example", "tcp"),
      "golden:5",
    );
    assert.strictEqual(pinnedBy([one, one], "a.example", "tcp"), "golden:5");
    assert.strictEqual(pinnedBy([one], "a.example", "quic"), undefined);
    assert.strictEqual(pinnedBy([one], "b.example", "tcp"), undefined);
    assert.strictEqual(pinnedBy([one, group(pin("golden:6"))], "a.example", "tcp"), "");
    assert.strictEqual(pinnedBy([one, group(plain)], "a.example", "tcp"), "");
    assert.strictEqual(pinnedBy([group(plain, pin("golden:5"))], "a.example", "tcp"), undefined);
    const off = { ...plain, enable: false };
    assert.strictEqual(pinnedBy([group(off, pin("golden:5"))], "a.example", "tcp"), "golden:5");
  });

  it("the mock keeps a name closed over the fallback only when it opens over TCP", () => {
    const rows = [
      lost("tcp.example", { closed: true, ...quic }),
      learned("tcp.example"),
      lost("none.example", { closed: true, ...quic }),
      lost("none.example"),
      lost("alone.example", { closed: true, ...quic }),
    ];
    const told = (up: boolean) =>
      desyncView(rows, up, 1000).map(({ closed, via, learning, retryAt }) => [
        closed,
        via,
        learning,
        retryAt,
      ]);
    assert.deepStrictEqual(told(true), [
      [true, undefined, undefined, undefined],
      [false, "desync", false, 0],
      [false, "fallback", false, 2200],
      [false, "fallback", true, 0],
      [false, "fallback", false, 2200],
    ]);
    assert.deepStrictEqual(told(false), [
      [true, undefined, undefined, undefined],
      [false, "desync", false, 0],
      [true, undefined, undefined, undefined],
      [false, undefined, undefined, undefined],
      [true, undefined, undefined, undefined],
    ]);
  });

  it("the mock closes a QUIC name that waits while the name opens over TCP", () => {
    const rows = [
      lost("first.example"),
      lost("waits.example", quic),
      learned("waits.example"),
      lost("learns.example", quic),
      learned("learns.example"),
      lost("next.example"),
    ];
    const told = (over: typeof rows, up = true, plays?: (key: string, proto: string) => any) =>
      desyncView(over, up, 1000, plays).map(({ closed, via }) => [closed, via]);
    const first = rows.slice(1);
    assert.deepStrictEqual(told(first), [
      [true, undefined],
      [false, "desync"],
      [false, "fallback"],
      [false, "desync"],
      [false, "fallback"],
    ]);
    assert.deepStrictEqual(told(first, false)[0], [false, undefined]);
    assert.deepStrictEqual(told(rows)[1], [false, "fallback"]);
  });

  it("the mock reads the pins when it closes a name", () => {
    const quicPin = (key: string, proto: string) => (proto === "quic" ? true : undefined);
    const tcpPin = (plays: boolean) => (key: string, proto: string) =>
      proto === "tcp" ? plays : undefined;
    const won = [lost("a.example", { closed: true, ...quic }), learned("a.example")];
    const open = [lost("a.example", { closed: true, ...quic })];
    const told = (rows: typeof won, plays: (key: string, proto: string) => any) => {
      const [{ closed, via }] = desyncView(rows, true, 1000, plays);
      return [closed, via];
    };
    assert.deepStrictEqual(told(won, quicPin), [false, "fallback"]);
    assert.deepStrictEqual(told(won, tcpPin(false)), [false, "fallback"]);
    assert.deepStrictEqual(told(open, tcpPin(true)), [true, undefined]);
  });

  it("a closed name is refused whatever the fallback does", () => {
    const row = lost("a.example", { closed: true, ...quic });
    assert.strictEqual(rowVerdict({ ...row, ...fallback }, t), "closed, via TCP");
    assert.strictEqual(
      rowVerdict({ ...row, via: "fallback", learning: true }, t),
      "closed, via TCP",
    );
  });

  it("normalizeTunnel keeps desync and defaults it to false", () => {
    assert.strictEqual(
      normalizeTunnel({ id: "a", device: "tunvless0", desync: true }).desync,
      true,
    );
    assert.strictEqual(normalizeTunnel({ id: "a", device: "tunvless0" }).desync, false);
    assert.strictEqual(defaultTunnel([]).desync, false);
  });

  it("defaultDesyncTunnel is a desync tunnel with no sources and no inbounds on a free device", () => {
    const first = defaultTunnel([]);
    const d = defaultDesyncTunnel([first]);
    assert.strictEqual(d.desync, true);
    assert.deepStrictEqual(d.sources, []);
    assert.deepStrictEqual(d.inbounds, []);
    assert.strictEqual(d.id, "tunnel2");
    assert.strictEqual(d.device, "tunvless1");
    assert.strictEqual(d.enable, true);
  });
});

describe("the uplink choices around a desync tunnel", () => {
  const base = (id: string, device: string, extra: Record<string, unknown> = {}) =>
    normalizeTunnel({ id, device, ...extra });

  it("a desync tunnel is offered no tunnel: choice", () => {
    const self = base("a", "tunvless0", { desync: true });
    const other = base("b", "tunvless1");
    const values = uplinkOptions(self, [self, other], [], t).map((o) => o.value);
    assert.ok(values.includes("auto"));
    assert.ok(!values.some((v) => v.startsWith("tunnel:")), values.join());
  });

  it("an ordinary tunnel is not offered a desync tunnel as its way out", () => {
    const self = base("a", "tunvless0");
    const desync = base("b", "tunvless1", { desync: true });
    const plain = base("c", "tunvless2");
    const values = uplinkOptions(self, [self, desync, plain], [], t).map((o) => o.value);
    assert.ok(!values.includes("tunnel:b"));
    assert.ok(values.includes("tunnel:c"));
  });
});

describe("the tunnel devices keep the desync flag", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
  });

  it("keeps desync per device and reads a missing flag as false", async () => {
    (globalThis as any).fetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        tunnels: [
          { id: "a", device: "tunvless0", desync: true },
          { id: "b", device: "tunvless1" },
        ],
      }),
    });
    await loadTunnelDevices();
    assert.deepStrictEqual(tunnelDevices.list, [
      { id: "a", device: "tunvless0", description: undefined, desync: true },
      { id: "b", device: "tunvless1", description: undefined, desync: false },
    ]);
  });
});

describe("the whole memory as a list", () => {
  const row = (key: string, extra: Record<string, unknown> = {}) => ({
    key,
    strategy: "golden:7",
    wins: 1,
    losses: 0,
    at: 1,
    proto: "tcp" as const,
    closed: false,
    ...extra,
  });
  const verdict = (r: any) => rowVerdict(r, t);
  const names = (rows: { key: string }[]) => rows.map(({ key }) => key);

  it("filters by protocol and by what has no strategy", () => {
    const rows = [
      row("won.example"),
      row("lost.example", { wins: 0 }),
      row("away.example", { wins: 3, via: "fallback" }),
      row("away.quic", { proto: "quic", via: "fallback" }),
      row("closed.quic", { proto: "quic", wins: 0, closed: true }),
      row("pinned.example", { wins: 0, pinned: "golden:3" }),
    ];
    const left = (name: keyof typeof memoryFilters) => names(rows.filter(memoryFilters[name]));
    assert.strictEqual(left("all").length, 6);
    assert.deepStrictEqual(left("lost"), ["lost.example", "away.example", "away.quic"]);
    assert.deepStrictEqual(left("quic"), ["away.quic", "closed.quic"]);
    assert.deepStrictEqual(left("tcp"), [
      "won.example",
      "lost.example",
      "away.example",
      "pinned.example",
    ]);
  });

  it("finds a name by a part of it or of its strategy in any case", () => {
    const rows = [
      row("Video.example"),
      row("b.example", { strategy: "silver:3" }),
      row("c.example", { strategy: "user:Video-split" }),
    ];
    assert.deepStrictEqual(names(searchedRows(rows, "  viDEO ", verdict)), [
      "Video.example",
      "c.example",
    ]);
    assert.deepStrictEqual(names(searchedRows(rows, "silver #3", verdict)), ["b.example"]);
    assert.deepStrictEqual(searchedRows(rows, "golden:7", verdict), []);
    assert.strictEqual(searchedRows(rows, "  ", verdict).length, 3);
  });

  it("sorts strategies by their number and leaves the given rows as they were", () => {
    const rows = [
      row("a", { strategy: "golden:10", wins: 9, at: 2 }),
      row("b", { strategy: "golden:9", wins: 10, at: 3 }),
      row("c", { strategy: "golden:1", wins: 2, at: 1 }),
    ];
    const by = (key: any, direction: any) =>
      names(sortedRows(rows, { key, direction }, verdict)).join("");
    assert.strictEqual(by("strategy", "asc"), "cba");
    assert.strictEqual(by("strategy", "desc"), "abc");
    assert.strictEqual(by("wins", "asc"), "cab");
    assert.strictEqual(by("at", "desc"), "bac");
    assert.strictEqual(by("key", "desc"), "cba");
    assert.deepStrictEqual(names(rows), ["a", "b", "c"]);
    assert.strictEqual(sortedRows(rows, undefined, verdict), rows);
  });

  it("rows of one moment are ordered by name whatever order they came in", () => {
    const order = (keys: string[]) =>
      names(
        sortedRows(
          keys.map((key) => row(key, { at: 5 })),
          { key: "at", direction: "desc" },
          verdict,
        ),
      );
    assert.deepStrictEqual(order(["b", "c", "a"]), ["a", "b", "c"]);
  });

  it("a refusal is told by what the daemon said", () => {
    const told = (status: number, error: string) =>
      desyncRefusal(new HttpError(JSON.stringify({ error }), status), t);
    assert.strictEqual(
      told(503, "the tunnel is not running"),
      "The tunnel is not running, try again later",
    );
    assert.strictEqual(
      told(503, "the tunnel stopped before it answered"),
      "The tunnel is not running, try again later",
    );
    assert.strictEqual(
      told(503, "the tunnel is starting or stopping, try again"),
      "The tunnel is starting or stopping, try again",
    );
    assert.strictEqual(
      told(503, "tunnels are not running"),
      "Tunnels are not running, try again later",
    );
    assert.strictEqual(
      told(504, "the tunnel did not answer in time"),
      "The tunnel did not answer, try again",
    );
    assert.strictEqual(told(409, "x"), "This tunnel is no longer a desync tunnel");
    assert.strictEqual(told(500, "x"), "Request failed");
    assert.strictEqual(desyncRefusal(new TypeError("offline"), t), "Request failed");
  });
});

describe("the desync memory in the store", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
  });

  const answer = (status: number, body: unknown) => async () =>
    ({
      ok: status >= 200 && status < 300,
      status,
      body: status === 204 ? null : true,
      statusText: "x",
      text: async () => JSON.stringify(body),
      json: async () => {
        if (status === 204) throw new SyntaxError("Unexpected end of JSON input");
        return body;
      },
    }) as any;

  it("loadDesync keeps the rows of the tunnel it asked for", async () => {
    const rows = [{ key: "youtube.com", strategy: "golden:7", wins: 3, losses: 1, at: 1790000000 }];
    const asked: string[] = [];
    (globalThis as any).fetch = async (input: string) => {
      asked.push(String(input));
      return answer(200, { keys: rows })();
    };
    const store = new TunnelsStore();
    await store.loadDesync("tunnel1");
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.deepStrictEqual(store.desyncRows["tunnel2"], undefined);
    assert.ok(asked[0].endsWith("/tunnels/tunnel1/desync"), asked[0]);
  });

  it("the table is full only while the router says so", async () => {
    const store = new TunnelsStore();
    const load = async (status: number, body: unknown) => {
      (globalThis as any).fetch = answer(status, body);
      await store.loadDesync("tunnel1");
      return store.desyncFull["tunnel1"];
    };
    assert.strictEqual(await load(200, { keys: [], full: true }), true);
    assert.strictEqual(await load(500, { error: "x" }), true);
    assert.strictEqual(await load(200, { keys: [] }), false);
    await load(200, { keys: [], full: true });
    assert.strictEqual(await load(404, { error: "x" }), false);
    await load(200, { keys: [], full: true });
    (globalThis as any).fetch = answer(204, null);
    await store.clearDesync("tunnel1");
    assert.strictEqual(store.desyncFull["tunnel1"], false);
  });

  it("clearDesync empties the rows when the daemon answers 204", async () => {
    (globalThis as any).fetch = answer(204, null);
    const store = new TunnelsStore();
    store.states = [{ id: "tunnel1", desyncKeys: 40 }] as any;
    store.desyncRows["tunnel1"] = [{ key: "a", strategy: "golden:1", wins: 1, losses: 0, at: 1 }];
    assert.strictEqual(await store.clearDesync("tunnel1"), true);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], []);
    assert.strictEqual(store.stateOf("tunnel1")!.desyncKeys, 0);
  });

  it("clearDesync keeps the rows when the tunnel is not live", async () => {
    (globalThis as any).fetch = answer(503, { error: "the tunnel has no process to clear" });
    const store = new TunnelsStore();
    const rows = [{ key: "a", strategy: "golden:1", wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
  });

  const remembered = (key: string, proto = "tcp") => ({
    key,
    proto,
    strategy: "golden:1",
    wins: 1,
    losses: 0,
    at: 1,
    closed: false,
  });

  it("wholeMemory asks for every row and leaves the card's rows alone", async () => {
    const asked: string[] = [];
    (globalThis as any).fetch = async (input: string) => {
      asked.push(String(input));
      return answer(200, { keys: [remembered("a"), remembered("b")] })();
    };
    const store = new TunnelsStore();
    store.desyncRows["tunnel1"] = [remembered("a")] as any;
    assert.strictEqual((await store.wholeMemory("tunnel1")).keys.length, 2);
    assert.ok(asked[0].endsWith("/tunnels/tunnel1/desync?all=1"), asked[0]);
    assert.strictEqual(store.desyncRows["tunnel1"].length, 1);
  });

  for (const status of [204, 404]) {
    it(`forgetDesync takes only the row of that protocol away on ${status}`, async () => {
      const posts: any[] = [];
      const left = [remembered("a"), remembered("b")];
      (globalThis as any).fetch = async (input: string, init: any) => {
        if (init?.method !== "POST") return new Promise(() => {});
        posts.push([String(input).replace(/.*\/tunnels/, ""), JSON.parse(init.body)]);
        return answer(status, status === 404 ? { error: "gone" } : null)();
      };
      const store = new TunnelsStore();
      store.states = [{ id: "tunnel1", desyncKeys: 40 }] as any;
      store.desyncRows["tunnel1"] = [
        remembered("a"),
        remembered("a", "quic"),
        remembered("b"),
      ] as any;
      const row = remembered("a", "quic") as any;
      await store.forgetDesync("tunnel1", row);
      assert.deepStrictEqual(posts, [["/tunnel1/desync/forget", { key: "a", proto: "quic" }]]);
      assert.deepStrictEqual(store.desyncRows["tunnel1"], left);
      assert.strictEqual(store.stateOf("tunnel1")!.desyncKeys, status === 204 ? 39 : 40);
    });
  }

  it("forgetDesync keeps the row when the tunnel does not answer", async () => {
    (globalThis as any).fetch = answer(504, { error: "the tunnel did not answer in time" });
    const store = new TunnelsStore();
    store.states = [{ id: "tunnel1", desyncKeys: 40 }] as any;
    store.desyncRows["tunnel1"] = [remembered("a")] as any;
    await assert.rejects(store.forgetDesync("tunnel1", remembered("a") as any), HttpError);
    assert.strictEqual(store.desyncRows["tunnel1"].length, 1);
    assert.strictEqual(store.stateOf("tunnel1")!.desyncKeys, 40);
  });

  it("loadDesync starts no second request while one is pending", async () => {
    let calls = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    (globalThis as any).fetch = async () => {
      calls++;
      await gate;
      return answer(200, { keys: [] })();
    };
    const store = new TunnelsStore();
    const first = store.loadDesync("tunnel1");
    await store.loadDesync("tunnel1");
    assert.strictEqual(calls, 1);
    release();
    await first;
    (globalThis as any).fetch = async () => {
      calls++;
      return answer(200, { keys: [] })();
    };
    await store.loadDesync("tunnel1");
    assert.strictEqual(calls, 2);
  });

  it("a poll that fails after the section stopped marks nothing and blocks no new poll", async () => {
    let calls = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    (globalThis as any).fetch = async () => {
      calls++;
      await gate;
      return answer(500, { error: "x" })();
    };
    const store = new TunnelsStore();
    const late = store.loadDesync("tunnel1");
    store.stopDesync("tunnel1");
    let held: () => void = () => {};
    const second = new Promise<void>((r) => (held = r));
    (globalThis as any).fetch = async () => {
      calls++;
      await second;
      return answer(200, { keys: [] })();
    };
    const fresh = store.loadDesync("tunnel1");
    assert.strictEqual(calls, 2);
    release();
    await late;
    assert.strictEqual(store.desyncStale["tunnel1"], false);
    held();
    await fresh;
    assert.strictEqual(store.desyncStale["tunnel1"], false);
  });

  it("a failed poll keeps the rows and marks them stale until the next success", async () => {
    const rows = [{ key: "a", strategy: "golden:1", wins: 1, losses: 0, at: 1 }];
    const store = new TunnelsStore();
    (globalThis as any).fetch = answer(200, { keys: rows });
    await store.loadDesync("tunnel1");
    assert.strictEqual(store.desyncStale["tunnel1"], false);
    (globalThis as any).fetch = answer(500, { error: "x" });
    await store.loadDesync("tunnel1");
    assert.strictEqual(store.desyncStale["tunnel1"], true);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    (globalThis as any).fetch = answer(200, { keys: rows });
    await store.loadDesync("tunnel1");
    assert.strictEqual(store.desyncStale["tunnel1"], false);
  });

  it("a 404 or 409 poll empties the rows", async () => {
    for (const status of [404, 409]) {
      const store = new TunnelsStore();
      store.desyncRows["tunnel1"] = [{ key: "a", strategy: "golden:1", wins: 1, losses: 0, at: 1 }];
      (globalThis as any).fetch = answer(status, { error: "x" });
      await store.loadDesync("tunnel1");
      assert.deepStrictEqual(store.desyncRows["tunnel1"], [], String(status));
      assert.strictEqual(store.desyncStale["tunnel1"], true);
    }
  });

  it("addDesyncTunnel adds a desync tunnel only after the list has loaded", async () => {
    (globalThis as any).fetch = answer(200, { tunnels: [] });
    const store = new TunnelsStore();
    store.addDesyncTunnel();
    assert.strictEqual(store.data.length, 0);
    await store.load();
    store.addDesyncTunnel();
    assert.strictEqual(store.data.length, 1);
    assert.strictEqual(store.data[0].desync, true);
    assert.strictEqual(store.dirty, true);
  });
});

describe("the desync fallback", () => {
  const base = (id: string, device: string, extra: Record<string, unknown> = {}) =>
    normalizeTunnel({ id, device, ...extra });
  const iface = (id: string, role = "wan") => ({ id, role }) as any;

  it("fallback_options_exclude_self_desync_devices_and_uplink", () => {
    const self = base("d", "tunvless0", {
      desync: true,
      uplink: { kind: "iface", ref: "ppp0" },
    });
    const other = base("e", "tunvless1", { desync: true });
    const plain = base("v", "tunvless2");
    const off = base("w", "tunvless3", { enable: false });
    const ifaces = [
      iface("ppp0"),
      iface("eth3"),
      iface("tunvless2", "tunnel"),
      iface("blackhole", "other"),
      iface("br0", "lan"),
    ];
    const values = fallbackOptions(self, [self, other, plain, off], ifaces, t).map((o) => o.value);
    assert.deepStrictEqual(values, ["", "v", "w", "iface:eth3", "iface:br0"]);
    assert.strictEqual(fallbackOptions(self, [self], [], t)[0].label, "None");
  });

  it("fallback_and_uplink_options_show_a_tunnel_description", () => {
    const self = base("d", "tunvless0", { desync: true });
    const named = base("v", "tunvless1", { description: "Estonia" });
    const bare = base("w", "tunvless2");
    const fb = fallbackOptions(self, [self, named, bare], [], t);
    assert.strictEqual(fb.find((o) => o.value === "v")?.description, "Estonia");
    assert.strictEqual(fb.find((o) => o.value === "w")?.description, undefined);
    const up = uplinkOptions(bare, [bare, named], [], t);
    assert.strictEqual(up.find((o) => o.value === "tunnel:v")?.description, "Estonia");
  });

  it("fallback_options_keep_a_saved_missing_target", () => {
    const gone = base("d", "tunvless0", { desync: true, desyncFallback: "old" });
    const values = fallbackOptions(gone, [gone], [], t).map((o) => o.value);
    assert.deepStrictEqual(values, ["", "old"]);
    const missing = fallbackOptions(gone, [gone], [], t).find((o) => o.value === "old");
    assert.strictEqual(missing?.missing, true);
    assert.strictEqual(missing?.tag, "not on the router");
    assert.ok(!fallbackOptions(gone, [gone], [], t)[0].missing);
    const ifc = base("d", "tunvless0", { desync: true, desyncFallback: "iface:eth9" });
    const kept = fallbackOptions(ifc, [ifc], [iface("eth3")], t).map((o) => o.value);
    assert.deepStrictEqual(kept, ["", "iface:eth3", "iface:eth9"]);
    const here = base("d", "tunvless0", { desync: true, desyncFallback: "v" });
    const v = base("v", "tunvless1");
    const once = fallbackOptions(here, [here, v], [], t).filter((o) => o.value === "v");
    assert.strictEqual(once.length, 1);
  });

  it("row_verdict_fallback_learning_and_no_strategy", () => {
    const row = (extra: Record<string, unknown>) => ({
      key: "a.example",
      strategy: "none",
      wins: 0,
      losses: 0,
      at: 1,
      proto: "tcp" as const,
      closed: false,
      ...extra,
    });
    assert.strictEqual(
      rowVerdict(row({ via: "fallback", learning: true }), t),
      "learning, via fallback",
    );
    assert.strictEqual(
      rowVerdict(row({ via: "fallback", learning: false, retryAt: 1790000000 }), t),
      "no strategy",
    );
    assert.strictEqual(
      rowVerdict(row({ via: "desync", strategy: "golden:7", wins: 2 }), t),
      "Golden #7",
    );
    assert.strictEqual(rowVerdict(row({ strategy: "user:seven", wins: 2 }), t), "seven");
    assert.strictEqual(rowVerdict(row({ strategy: "golden:7", wins: 2 }), t), "Golden #7");
    assert.strictEqual(rowVerdict(row({ wins: 0 }), t), "did not open");
  });

  it("ru_has_every_new_string", () => {
    for (const key of [
      "None",
      "Fallback",
      "Where flows go when no strategy opens them",
      "Fallback: {target} — up",
      "Fallback: {target} — down",
      "learning, via fallback",
      "no strategy",
    ]) {
      assert.ok((ru as Record<string, string>)[key], key);
    }
  });

  it("normalizeTunnel keeps a fallback and adds none when there is none", () => {
    assert.strictEqual(
      normalizeTunnel({ id: "d", device: "tunvless0", desync: true, desyncFallback: "v" })
        .desyncFallback,
      "v",
    );
    assert.ok(!("desyncFallback" in normalizeTunnel({ id: "d", device: "tunvless0" })));
  });
});
