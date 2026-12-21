import assert from "node:assert";
import { afterEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import { groupedRows, rowVerdict, strategyLabel } from "../../src/modules/tunnels/desync.ts";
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
const { defaultDesyncTunnel, defaultTunnel, normalizeTunnel } =
  await import("../../src/modules/tunnels/tunnels-data.ts");
const { loadTunnelDevices, tunnelDevices } = await import("../../src/data/tunnel-devices.svelte");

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

  it("clearDesync empties the rows when the daemon answers 204", async () => {
    (globalThis as any).fetch = answer(204, null);
    const store = new TunnelsStore();
    store.desyncRows["tunnel1"] = [{ key: "a", strategy: "golden:1", wins: 1, losses: 0, at: 1 }];
    assert.strictEqual(await store.clearDesync("tunnel1"), true);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], []);
  });

  it("clearDesync keeps the rows when the tunnel is not live", async () => {
    (globalThis as any).fetch = answer(503, { error: "the tunnel has no process to clear" });
    const store = new TunnelsStore();
    const rows = [{ key: "a", strategy: "golden:1", wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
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
