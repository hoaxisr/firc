import assert from "node:assert";
import { afterEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import {
  desyncRowIdentity,
  groupedRows,
  normalizeDesyncRow,
  normalizeDesyncRows,
  rowEngine,
  rowStrategyLabel,
  rowVerdict,
  strategyLabel,
} from "../../src/modules/tunnels/desync.ts";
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
const { defaultDesyncTunnel, defaultTunnel, normalizeTunnel, plain } =
  await import("../../src/modules/tunnels/tunnels-data.ts");
const { loadTunnelDevices, tunnelDevices } = await import("../../src/data/tunnel-devices.svelte");

const t = (key: string) => key;

describe("desync tunnel data", () => {
  it("strategyLabel(0) is none and strategyLabel(7) is Golden #7", () => {
    assert.strictEqual(strategyLabel(0, t), "none");
    assert.strictEqual(strategyLabel(7, t), "Golden #7");
    assert.strictEqual(strategyLabel(45, t), "Golden #45");
  });

  it("strategyLabel goes through the translation for the none word and the Golden word", () => {
    const tr = (key: string) =>
      key === "none" ? "нет" : key === "Golden #{n}" ? "Golden №{n}" : key;
    assert.strictEqual(strategyLabel(0, tr), "нет");
    assert.strictEqual(strategyLabel(12, tr), "Golden №12");
  });

  it("labels quic and closed rows", () => {
    const row = (extra: Record<string, unknown>) => ({
      key: "a.example",
      id: 9,
      wins: 3,
      losses: 1,
      at: 1,
      proto: "tcp" as const,
      closed: false,
      ...extra,
    });
    assert.strictEqual(rowVerdict(row({}), t), "Golden #9");
    assert.strictEqual(rowVerdict(row({ proto: "quic" }), t), "QUIC #9");
    assert.strictEqual(rowVerdict(row({ proto: "quic", id: 0 }), t), "none");
    assert.strictEqual(rowVerdict(row({ id: 0 }), t), "none");
    assert.strictEqual(rowVerdict(row({ wins: 0 }), t), "did not open");
    assert.strictEqual(rowVerdict(row({ wins: 0, id: 0 }), t), "did not open");
    assert.strictEqual(rowVerdict(row({ proto: "quic", wins: 0 }), t), "did not open");
    assert.strictEqual(
      rowVerdict(row({ proto: "quic", id: 0, wins: 0, losses: 25, closed: true }), t),
      "closed, via TCP",
    );
    const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
    assert.strictEqual(rowVerdict(row({ proto: "quic", id: 4 }), tr), "QUIC №4");
    assert.strictEqual(rowVerdict(row({ wins: 0 }), tr), "не открылся");
    assert.strictEqual(
      rowVerdict(row({ proto: "quic", id: 0, wins: 0, losses: 25, closed: true }), tr),
      "закрыт, через TCP",
    );
  });

  it("every desync word has a Russian text", () => {
    for (const key of ["none", "Golden #{n}", "QUIC #{n}", "did not open", "closed, via TCP"]) {
      assert.ok((ru as Record<string, string>)[key], key);
    }
  });

  it("groups remembered names including both protocols and unmatched names", () => {
    const row = (key: string, proto: "tcp" | "quic" = "tcp") => ({
      key,
      proto,
      id: 0,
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
      { device: "tunvless0", desync: true },
      { device: "tunvless1", desync: false },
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
    const rows = [{ key: "youtube.com", id: 7, wins: 3, losses: 1, at: 1790000000 }];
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
    store.desyncRows["tunnel1"] = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    assert.strictEqual(await store.clearDesync("tunnel1"), true);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], []);
  });

  it("clearDesync keeps the rows when the tunnel is not live", async () => {
    (globalThis as any).fetch = answer(503, { error: "the tunnel has no process to clear" });
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.strictEqual(store.desyncClearError["tunnel1"], undefined);
  });

  it("clearDesync shows pending, keeps rows until 204 resolves, then empties and resets pending", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    let calls = 0;
    (globalThis as any).fetch = async () => {
      calls++;
      await gate;
      return answer(204, null)();
    };
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    store.desyncGroups["tunnel1"] = [{ id: "1", name: "Group", keys: ["a"] }];
    const pending = store.clearDesync("tunnel1");
    assert.strictEqual(store.desyncClearing["tunnel1"], true);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.deepStrictEqual(store.desyncGroups["tunnel1"], [
      { id: "1", name: "Group", keys: ["a"] },
    ]);
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.strictEqual(calls, 1);
    release();
    assert.strictEqual(await pending, true);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], []);
    assert.deepStrictEqual(store.desyncGroups["tunnel1"], [{ id: "1", name: "Group", keys: [] }]);
    assert.strictEqual(store.desyncClearError["tunnel1"], undefined);
  });

  it("clearDesync ignores an in-flight memory poll and skips polls while pending", async () => {
    let releasePoll: () => void = () => {};
    const pollGate = new Promise<void>((r) => (releasePoll = r));
    let releaseClear: () => void = () => {};
    const clearGate = new Promise<void>((r) => (releaseClear = r));
    let calls = 0;
    (globalThis as any).fetch = async (input: string) => {
      calls++;
      if (String(input).endsWith("/desync")) {
        await pollGate;
        return answer(200, {
          keys: [{ key: "stale.example", id: 9, wins: 1, losses: 0, at: 1 }],
        })();
      }
      await clearGate;
      return answer(204, null)();
    };
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    const poll = store.loadDesync("tunnel1");
    const clearing = store.clearDesync("tunnel1");
    assert.strictEqual(store.desyncClearing["tunnel1"], true);
    releasePoll();
    await poll;
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    const callsBefore = calls;
    await store.loadDesync("tunnel1");
    assert.strictEqual(calls, callsBefore);
    releaseClear();
    assert.strictEqual(await clearing, true);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], []);
  });

  it("clearDesync keeps rows, stores POLICY_IO_FAILED verbatim, resets pending and allows retry", async () => {
    const failedText =
      "POLICY_IO_FAILED: could not write tunnel1.policy: no space left on device (old file is intact)";
    let fail = true;
    (globalThis as any).fetch = async () =>
      fail
        ? answer(500, {
            error: failedText,
            field: "policy",
            tunnel: "tunnel1",
            durabilityUnknown: false,
          })()
        : answer(204, null)();
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.deepStrictEqual(store.desyncClearError["tunnel1"], {
      message: failedText,
      durabilityUnknown: false,
    });
    fail = false;
    assert.strictEqual(await store.clearDesync("tunnel1"), true);
    assert.strictEqual(store.desyncClearError["tunnel1"], undefined);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], []);
  });

  it("clearDesync flags durabilityUnknown, keeps rows and resets pending", async () => {
    const durabilityText =
      "POLICY_IO_DURABILITY_UNKNOWN: directory fsync failed after rename; the file on disk is new, but its durability after a crash is not guaranteed";
    (globalThis as any).fetch = answer(503, {
      error: durabilityText,
      field: "policy",
      tunnel: "tunnel1",
      durabilityUnknown: true,
    });
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.deepStrictEqual(store.desyncClearError["tunnel1"], {
      message: durabilityText,
      durabilityUnknown: true,
    });
  });

  it("clearDesync preserves the old manual/not-desync 409 behavior without an inline error", async () => {
    (globalThis as any).fetch = answer(409, {
      error: "a manual tunnel has no strategy memory",
    });
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.strictEqual(store.desyncClearError["tunnel1"], undefined);
  });

  it("clearDesync resets pending after a network failure and keeps the rows", async () => {
    (globalThis as any).fetch = async () => {
      throw new TypeError("network down");
    };
    const store = new TunnelsStore();
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
    store.desyncRows["tunnel1"] = rows;
    assert.strictEqual(await store.clearDesync("tunnel1"), false);
    assert.deepStrictEqual(store.desyncRows["tunnel1"], rows);
    assert.strictEqual(store.desyncClearing["tunnel1"], undefined);
    assert.strictEqual(store.desyncClearError["tunnel1"], undefined);
  });

  it("loadDesync keeps mixed D1 and D2 rows for the same name/proto and strips stray D2 ids", async () => {
    const d1 = {
      key: "youtube.com",
      id: 7,
      wins: 14,
      losses: 1,
      at: 1790000000,
      proto: "tcp",
      closed: false,
      engine: "desync1",
      strategyId: D1_STRATEGY_ID,
      strategyName: "Golden #7",
    };
    const d2 = {
      key: "youtube.com",
      wins: 2,
      losses: 1,
      at: 1790000001,
      proto: "tcp",
      closed: false,
      engine: "desync2",
      strategyId: D2_STRATEGY_ID,
      strategyName: "Split TLS record",
    };
    const strayD2 = {
      ...d2,
      key: "stray.example",
      id: 0,
      strategyName: "",
    };
    (globalThis as any).fetch = answer(200, { keys: [d1, d2, strayD2] });
    const store = new TunnelsStore();
    await store.loadDesync("tunnel1");
    const rows = store.desyncRows["tunnel1"] as any[];
    assert.strictEqual(rows.length, 3);
    assert.deepStrictEqual(rows[0], d1);
    assert.strictEqual("id" in rows[1], false);
    assert.strictEqual(rows[1].engine, "desync2");
    assert.strictEqual(rows[1].strategyName, "Split TLS record");
    assert.strictEqual("id" in rows[2], false);
    assert.strictEqual(rows[2].engine, "desync2");
    assert.strictEqual(rowStrategyLabel(rows[2], t), D2_STRATEGY_ID);
  });

  it("loadDesync carries optional top-level policy fields and drops them when an old answer omits them", async () => {
    const policy = {
      policyState: "error",
      policyError: "POLICY_IO_FAILED: could not write tunnel1.policy: disk full",
      policyDurableGen: 5,
    };
    (globalThis as any).fetch = answer(200, { keys: [], ...policy });
    const store = new TunnelsStore();
    await store.loadDesync("tunnel1");
    assert.deepStrictEqual(store.desyncPolicy["tunnel1"], policy);
    (globalThis as any).fetch = answer(200, { keys: [] });
    await store.loadDesync("tunnel1");
    assert.strictEqual(store.desyncPolicy["tunnel1"], undefined);
  });

  it("pollState carries optional policy fields from /state entries without breaking old responses", async () => {
    (globalThis as any).fetch = answer(200, {
      tunnels: [
        {
          id: "tunnel1",
          status: "up",
          policyState: "error",
          policyError: "POLICY_IO_FAILED: disk full",
          policyDurableGen: 9,
        },
        { id: "tunnel2", status: "up" },
      ],
    });
    const store = new TunnelsStore();
    await store.pollState();
    assert.strictEqual(store.stateOf("tunnel1")?.policyState, "error");
    assert.strictEqual(store.stateOf("tunnel1")?.policyError, "POLICY_IO_FAILED: disk full");
    assert.strictEqual(store.stateOf("tunnel1")?.policyDurableGen, 9);
    assert.strictEqual(store.stateOf("tunnel2")?.policyState, undefined);
    assert.strictEqual(store.stateOf("tunnel2")?.policyError, undefined);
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
    const rows = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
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
      store.desyncRows["tunnel1"] = [{ key: "a", id: 1, wins: 1, losses: 0, at: 1 }];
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
      id: 0,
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
    assert.strictEqual(rowVerdict(row({ via: "desync", id: 7, wins: 2 }), t), "Golden #7");
    assert.strictEqual(rowVerdict(row({ id: 7, wins: 2 }), t), "Golden #7");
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

const D1_NOOP_ID = `d1:${"1".repeat(64)}`;
const D1_STRATEGY_ID = `d1:${"2".repeat(64)}`;
const D2_STRATEGY_ID = `d2:${"3".repeat(64)}`;

describe("D1 no-op and D2 rows are distinct identities", () => {
  const base = (extra: Record<string, unknown>) => ({
    key: "a.example",
    wins: 3,
    losses: 1,
    at: 1,
    proto: "tcp" as const,
    closed: false,
    ...extra,
  });

  it("renders a D1 no-op row as none, never as a D2 strategy", () => {
    const row = base({
      id: 0,
      engine: "desync1",
      strategyId: D1_NOOP_ID,
      strategyName: "None (TCP)",
    });
    assert.strictEqual(rowVerdict(row as any, t), "none");
    assert.strictEqual(rowStrategyLabel(row as any, t), "none");
    assert.strictEqual(
      rowStrategyLabel(row as any, (k) => (k === "none" ? "нет" : k)),
      "нет",
    );
  });

  it("renders D2 rows without a numeric id by name, catalog lookup or strategy id", () => {
    const named = base({
      engine: "desync2",
      strategyId: D2_STRATEGY_ID,
      strategyName: "Split TLS record",
    });
    assert.strictEqual(rowVerdict(named as any, t), "Split TLS record");
    assert.strictEqual(rowStrategyLabel(named as any, t), "Split TLS record");
    assert.strictEqual("id" in named, false);

    const unnamed = base({
      engine: "desync2",
      strategyId: D2_STRATEGY_ID,
      strategyName: "",
    });
    assert.strictEqual(
      rowStrategyLabel(unnamed as any, t, (id) =>
        id === D2_STRATEGY_ID ? ({ name: "Looked up" } as any) : undefined,
      ),
      "Looked up",
    );
    assert.strictEqual(rowVerdict(unnamed as any, t), D2_STRATEGY_ID);
    assert.strictEqual(rowStrategyLabel(unnamed as any, t), D2_STRATEGY_ID);
    assert.notStrictEqual(rowStrategyLabel(unnamed as any, t), "none");
    assert.notStrictEqual(rowStrategyLabel(unnamed as any, t), "Golden #0");
  });

  it("recognises a D2 row by its d2 strategy id when engine is missing", () => {
    const row = base({ strategyId: D2_STRATEGY_ID, strategyName: "" });
    assert.strictEqual(rowStrategyLabel(row as any, t), D2_STRATEGY_ID);
    const named = base({ strategyId: D2_STRATEGY_ID, strategyName: "From memory" });
    assert.strictEqual(rowVerdict(named as any, t), "From memory");
  });

  it("keeps D1 rows with a numeric slot on their existing labels and names", () => {
    const legacy = base({ id: 7 });
    assert.strictEqual(rowVerdict(legacy as any, t), "Golden #7");
    const labelled = base({
      id: 7,
      engine: "desync1",
      strategyId: D1_STRATEGY_ID,
      strategyName: "Golden #7",
    });
    assert.strictEqual(rowVerdict(labelled as any, t), "Golden #7");
    const noName = base({ id: 4, engine: "desync1", strategyId: D1_STRATEGY_ID, strategyName: "" });
    assert.strictEqual(
      rowVerdict(noName as any, t, (id) =>
        id === D1_STRATEGY_ID ? ({ name: "Catalog D1" } as any) : undefined,
      ),
      "Catalog D1",
    );
    assert.strictEqual(
      rowVerdict(noName as any, t, () => undefined),
      "Golden #4",
    );
    const quicLegacy = base({ id: 3, proto: "quic" });
    assert.strictEqual(rowVerdict(quicLegacy as any, t), "QUIC #3");
    const noopLegacy = base({ id: 0 });
    assert.strictEqual(rowVerdict(noopLegacy as any, t), "none");
  });

  it("strips any stray id from D2 rows and keeps D1 id 0 as the D1 no-op", () => {
    const d2WithZeroId = base({
      id: 0,
      engine: "desync2",
      strategyId: D2_STRATEGY_ID,
      strategyName: "Split TLS record",
    });
    const normalized = normalizeDesyncRow(d2WithZeroId as any);
    assert.strictEqual("id" in normalized, false);
    assert.strictEqual(normalized.engine, "desync2");
    assert.strictEqual((normalized as any).strategyId, D2_STRATEGY_ID);
    assert.strictEqual(rowStrategyLabel(normalized, t), "Split TLS record");
    assert.strictEqual(rowEngine(normalized), "desync2");
    const fromD2Id = normalizeDesyncRow(
      base({ strategyId: D2_STRATEGY_ID, strategyName: "" }) as any,
    );
    assert.strictEqual("id" in fromD2Id, false);
    assert.strictEqual(fromD2Id.engine, "desync2");
    const nullId = normalizeDesyncRow(
      base({
        id: null,
        engine: "desync2",
        strategyId: D2_STRATEGY_ID,
        strategyName: "",
      }) as any,
    );
    assert.strictEqual("id" in nullId, false);
    assert.strictEqual(rowStrategyLabel(nullId, t), D2_STRATEGY_ID);

    const d1Noop = base({
      id: 0,
      engine: "desync1",
      strategyId: D1_NOOP_ID,
      strategyName: "None (TCP)",
    });
    assert.strictEqual(normalizeDesyncRow(d1Noop as any), d1Noop);
    assert.strictEqual((normalizeDesyncRow(d1Noop as any) as any).id, 0);
    assert.strictEqual(rowStrategyLabel(normalizeDesyncRow(d1Noop as any), t), "none");
    assert.strictEqual(rowEngine(normalizeDesyncRow(d1Noop as any)), "desync1");
  });

  it("keeps mixed D1 and D2 rows for the same name and protocol as distinct identities", () => {
    const d1 = base({
      id: 7,
      engine: "desync1",
      strategyId: D1_STRATEGY_ID,
      strategyName: "Golden #7",
    });
    const d1Noop = base({
      id: 0,
      engine: "desync1",
      strategyId: D1_NOOP_ID,
      strategyName: "None (TCP)",
    });
    const d2 = base({
      engine: "desync2",
      strategyId: D2_STRATEGY_ID,
      strategyName: "Split TLS record",
    });
    const rows = normalizeDesyncRows([d1, d1Noop, d2] as any);
    assert.strictEqual(rows.length, 3);
    assert.strictEqual(
      rows.filter((row) => row.key === "a.example" && row.proto === "tcp").length,
      3,
    );
    assert.strictEqual(new Set(rows.map((row) => desyncRowIdentity(row))).size, 3);
    assert.notStrictEqual(desyncRowIdentity(d1 as any), desyncRowIdentity(d2 as any));
    assert.notStrictEqual(desyncRowIdentity(d1 as any), desyncRowIdentity(d1Noop as any));
    assert.strictEqual(rowStrategyLabel(rows[0], t), "Golden #7");
    assert.strictEqual(rowStrategyLabel(rows[1], t), "none");
    assert.strictEqual(rowStrategyLabel(rows[2], t), "Split TLS record");
    const grouped = groupedRows([{ id: "1", name: "Group", keys: ["a.example"] }], rows);
    assert.strictEqual(grouped[0].rows.length, 3);
    assert.strictEqual(
      rowStrategyLabel(rows[2], t, (id) =>
        id === D2_STRATEGY_ID ? ({ name: "Catalog D2" } as any) : undefined,
      ),
      "Split TLS record",
    );
    const skippedName = { ...(rows[2] as any), strategyName: "" };
    assert.strictEqual(
      rowStrategyLabel(skippedName, t, (id) =>
        id === D2_STRATEGY_ID ? ({ name: "Catalog D2" } as any) : undefined,
      ),
      "Catalog D2",
    );
    assert.notStrictEqual(rowStrategyLabel(skippedName, t), "none");
  });

  it("keeps fallback, closed and no-win rows unchanged for both identities", () => {
    const d2 = {
      key: "a.example",
      wins: 3,
      losses: 1,
      at: 1,
      proto: "tcp" as const,
      closed: false,
      engine: "desync2" as const,
      strategyId: D2_STRATEGY_ID,
      strategyName: "Split TLS record",
    };
    assert.strictEqual(
      rowVerdict({ ...d2, via: "fallback", learning: true } as any, t),
      "learning, via fallback",
    );
    assert.strictEqual(
      rowVerdict({ ...d2, via: "fallback", learning: false } as any, t),
      "no strategy",
    );
    assert.strictEqual(rowVerdict({ ...d2, closed: true } as any, t), "closed, via TCP");
    assert.strictEqual(rowVerdict({ ...d2, wins: 0 } as any, t), "did not open");
  });
});

describe("strategy fields in normalized tunnels", () => {
  it("keeps manual mode and its strategy, including a manual tunnel without one", () => {
    const withStrategy = normalizeTunnel({
      id: "d",
      device: "tunvless0",
      desync: true,
      strategyMode: "manual",
      strategy: D1_STRATEGY_ID,
    });
    assert.strictEqual(withStrategy.strategyMode, "manual");
    assert.strictEqual(withStrategy.strategy, D1_STRATEGY_ID);
    const without = normalizeTunnel({
      id: "d",
      device: "tunvless0",
      desync: true,
      strategyMode: "manual",
    });
    assert.strictEqual(without.strategyMode, "manual");
    assert.strictEqual("strategy" in without, false);
  });

  it("drops explicit auto and a strategy without manual mode (downgrade-safe payload)", () => {
    const explicitAuto = normalizeTunnel({
      id: "d",
      device: "tunvless0",
      desync: true,
      strategyMode: "auto",
      strategy: D1_STRATEGY_ID,
    });
    assert.strictEqual("strategyMode" in explicitAuto, false);
    assert.strictEqual("strategy" in explicitAuto, false);
    const stray = normalizeTunnel({
      id: "d",
      device: "tunvless0",
      desync: true,
      strategy: D1_STRATEGY_ID,
    });
    assert.strictEqual("strategyMode" in stray, false);
    assert.strictEqual("strategy" in stray, false);
    const manual = normalizeTunnel({
      id: "d",
      device: "tunvless0",
      desync: true,
      strategyMode: "manual",
      strategy: D1_STRATEGY_ID,
    });
    const downgraded = normalizeTunnel({ ...manual, strategyMode: "auto" });
    assert.strictEqual(JSON.stringify(downgraded).includes("strategy"), false);
  });

  it("keeps manual fields through plain() and leaves defaultDesyncTunnel in auto", () => {
    const manual = normalizeTunnel({
      id: "d",
      device: "tunvless0",
      desync: true,
      strategyMode: "manual",
      strategy: D1_STRATEGY_ID,
    });
    const payload = plain([{ ...manual, key: "client-key" } as any]);
    assert.strictEqual("key" in payload[0], false);
    assert.strictEqual(payload[0].strategyMode, "manual");
    assert.strictEqual(payload[0].strategy, D1_STRATEGY_ID);
    const fresh = defaultDesyncTunnel([]);
    assert.strictEqual("strategyMode" in fresh, false);
    assert.strictEqual("strategy" in fresh, false);
    assert.strictEqual(fresh.desync, true);
  });
});

describe("loadDesync tolerates manual and enriched response fields", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
  });

  it("keeps an empty manual answer compatible and stores enriched D1 rows unchanged", async () => {
    const manualBody = {
      keys: [],
      strategyMode: "manual",
      strategy: D1_STRATEGY_ID,
      strategyInfo: {
        id: D1_STRATEGY_ID,
        engine: "desync1",
        name: "Golden #1",
        description: "",
        tags: [],
        protocols: ["tcp"],
        source: "builtin-d1",
        valid: true,
        compatible: true,
        unavailableReason: "",
      },
    };
    (globalThis as any).fetch = async () =>
      ({
        ok: true,
        status: 200,
        json: async () => manualBody,
        text: async () => JSON.stringify(manualBody),
      }) as any;
    const store = new TunnelsStore();
    await store.loadDesync("d");
    assert.deepStrictEqual(store.desyncRows["d"], []);
    assert.strictEqual(store.desyncStale["d"], false);

    const rows = [
      {
        key: "a.example",
        id: 0,
        wins: 2,
        losses: 0,
        at: 1,
        proto: "tcp",
        closed: false,
        engine: "desync1",
        strategyId: D1_NOOP_ID,
        strategyName: "None (TCP)",
      },
    ];
    globalThis.fetch = async () =>
      ({
        ok: true,
        status: 200,
        json: async () => ({ keys: rows }),
        text: async () => JSON.stringify({ keys: rows }),
      }) as any;
    await store.loadDesync("d");
    assert.deepStrictEqual(store.desyncRows["d"], rows);
  });
});
