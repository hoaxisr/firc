import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const {
  nodeFacts,
  switchFailure,
  switchGate,
  switchedOrder,
  switchOutcome,
  switchRefusal,
  switchWait,
} = await import("../../src/modules/tunnels/node-card.ts");
const { HttpError } = await import("../../src/utils/fetcher.ts");

const id = (key: string) => key;
const strict = (key: string) => {
  const text = (ru as Record<string, string>)[key];
  if (text === undefined) throw new Error(`no Russian text for ${key}`);
  return text;
};

const saved = (extra: Record<string, unknown> = {}) =>
  ({
    id: "main",
    enable: true,
    failback: true,
    select: "order",
    order: [],
    exclude: [],
    ...extra,
  }) as any;

const row = (key: string, extra: Record<string, unknown> = {}) =>
  ({ key, name: key, source: "s", isNew: false, excluded: false, overCap: false, ...extra }) as any;

const state = (nodes: [string, string][]) =>
  ({ id: "main", enable: true, nodes: nodes.map(([key, st]) => ({ key, state: st })) }) as any;

describe("nodeFacts", () => {
  it("lists a VLESS REALITY node in the card's order, with the transport's mode", () => {
    const facts = nodeFacts(
      {
        host: "nl2.example.net",
        port: 443,
        proto: "vless",
        transport: "xhttp",
        mode: "stream-one",
        path: "/api/v2",
        hostHeader: "cdn.example.net",
        security: "reality",
        sni: "www.example.org",
        fp: "firefox",
        flow: "xtls-rprx-vision",
      },
      id,
    );
    assert.deepStrictEqual(
      facts.map((f) => [f.label, f.value]),
      [
        ["Address", "nl2.example.net:443"],
        ["Protocol", "VLESS"],
        ["Transport", "XHTTP, stream-one"],
        ["Path", "/api/v2"],
        ["Host", "cdn.example.net"],
        ["Security", "REALITY"],
        ["SNI", "www.example.org"],
        ["Fingerprint", "firefox"],
        ["Flow", "xtls-rprx-vision"],
      ],
    );
  });

  it("brackets an IPv6 host and adds the hopping range of a Hysteria2 node", () => {
    const facts = nodeFacts(
      {
        host: "2001:db8::7",
        port: 8443,
        proto: "hysteria2",
        security: "tls",
        obfs: "salamander",
        ports: "20000-30000",
        alpn: "h3",
      },
      id,
    );
    assert.deepStrictEqual(
      facts.map((f) => [f.label, f.value]),
      [
        ["Address", "[2001:db8::7]:8443, port hopping 20000-30000"],
        ["Protocol", "Hysteria2"],
        ["Security", "TLS"],
        ["ALPN", "h3"],
        ["Obfuscation", "salamander"],
      ],
    );
  });

  it("names a TrustTunnel node's protocol", () => {
    const facts = nodeFacts({ host: "t.example", port: 443, proto: "trusttunnel" }, id);
    assert.deepStrictEqual(
      facts.find((f) => f.label === "Protocol"),
      { label: "Protocol", value: "TrustTunnel" },
    );
  });

  it("names every transport and a plain node's security in Russian", () => {
    const names = ["tcp", "ws", "grpc", "httpupgrade", "kcp"].map(
      (transport) =>
        nodeFacts({ host: "a.example", port: 1, proto: "vless", transport }, id).find(
          (f) => f.label === "Transport",
        )?.value,
    );
    assert.deepStrictEqual(names, ["TCP", "WebSocket", "gRPC", "HTTPUpgrade", "kcp"]);
    const plain = nodeFacts(
      { host: "a.example", port: 80, proto: "vless", security: "none", service: "tun" },
      strict,
    );
    assert.deepStrictEqual(
      plain.map((f) => [f.label, f.value]),
      [
        ["Адрес", "a.example:80"],
        ["Протокол", "VLESS"],
        ["Сервис", "tun"],
        ["Защита", "нет"],
      ],
    );
  });
});

describe("switchGate", () => {
  const two = state([
    ["s:A", "active"],
    ["s:B", "reserve"],
  ]);

  it("lets a reserve node of a saved order tunnel switch", () => {
    assert.strictEqual(switchGate(saved(), two, true, row("s:B"), false, id), "");
  });

  it("says why in the order of the checks", () => {
    assert.strictEqual(
      switchGate(undefined, two, true, row("s:B"), false, id),
      "Save the tunnel first",
    );
    assert.strictEqual(
      switchGate(saved({ enable: false, select: "latency" }), two, true, row("s:B"), false, id),
      "The tunnel is off",
    );
    assert.strictEqual(
      switchGate(saved({ select: "latency", exclude: ["s:B"] }), two, true, row("s:B"), false, id),
      "The tunnel picks its nodes by latency itself",
    );
    assert.strictEqual(
      switchGate(
        saved({ exclude: ["s:B"] }),
        two,
        true,
        row("s:B", { skipReason: "x" }),
        false,
        id,
      ),
      "The node is excluded",
    );
    assert.strictEqual(
      switchGate(saved(), two, true, row("s:B", { skipReason: "x" }), true, id),
      "The node is excluded",
    );
    assert.strictEqual(
      switchGate(saved(), two, true, row("s:B", { skipReason: "x", overCap: true }), false, id),
      "The tunnel cannot use this node",
    );
    assert.strictEqual(
      switchGate(saved(), two, true, row("s:B", { overCap: true }), false, id),
      "Past the 256-node cap: the tunnel does not use this node",
    );
    assert.strictEqual(
      switchGate(saved(), two, true, row("s:C"), false, id),
      "The node is not in the saved tunnel yet: save the tunnel first",
    );
    assert.strictEqual(
      switchGate(saved(), undefined, true, row("s:B"), false, id),
      "The node is not in the saved tunnel yet: save the tunnel first",
    );
  });

  it("says nothing and offers nothing before the first state", () => {
    assert.strictEqual(switchGate(saved(), undefined, false, row("s:B"), false, id), null);
    assert.strictEqual(
      switchGate(undefined, undefined, false, row("s:B"), false, id),
      "Save the tunnel first",
    );
  });

  it("refuses only an active node that is already first", () => {
    const already = "The tunnel already works through this node";
    assert.strictEqual(switchGate(saved(), two, true, row("s:A"), false, id), already);
    assert.strictEqual(
      switchGate(saved({ order: ["s:B", "s:A"] }), two, true, row("s:A"), false, id),
      "",
    );
    assert.strictEqual(
      switchGate(saved({ order: ["gone:X", "s:A"] }), two, true, row("s:A"), false, id),
      already,
    );
    const second = state([
      ["s:B", "reserve"],
      ["s:A", "active"],
    ]);
    assert.strictEqual(switchGate(saved(), second, true, row("s:A"), false, id), "");
    assert.strictEqual(
      switchGate(saved(), two, true, row("s:A"), false, strict),
      "Туннель уже работает через этот узел",
    );
  });
});

describe("switchedOrder", () => {
  it("takes the router's order when the draft did not touch the order", () => {
    assert.deepStrictEqual(switchedOrder(["s:A", "s:B"], ["s:A", "s:B"], ["s:B", "s:A"], "s:B"), [
      "s:B",
      "s:A",
    ]);
    assert.deepStrictEqual(switchedOrder([], [], ["s:C"], "s:C"), ["s:C"]);
    assert.deepStrictEqual(
      switchedOrder(["gone:X", "s:A"], ["gone:X", "s:A"], ["s:B", "s:A"], "s:B"),
      ["s:B", "s:A"],
    );
  });

  it("moves the key to the front of a draft order of its own", () => {
    assert.deepStrictEqual(
      switchedOrder(["s:C", "s:A", "s:B"], ["s:A", "s:B", "s:C"], ["s:B", "s:A", "s:C"], "s:B"),
      ["s:B", "s:C", "s:A"],
    );
    assert.deepStrictEqual(switchedOrder(["s:A"], [], ["s:B"], "s:B"), ["s:B", "s:A"]);
  });
});

describe("switchOutcome", () => {
  it("is active once the node is, failed only on the switch's own failed check", () => {
    assert.strictEqual(switchOutcome({ state: "active" } as any, true), "active");
    assert.strictEqual(
      switchOutcome({ state: "down", hand: { ok: false, at: 1 } } as any, true),
      "failed",
    );
    assert.strictEqual(
      switchOutcome(
        { state: "reserve", check: { ok: true, at: 2 }, hand: { ok: false, at: 1 } } as any,
        true,
      ),
      "failed",
    );
    assert.strictEqual(
      switchOutcome({ state: "down", check: { ok: false, at: 1 } } as any, true),
      null,
    );
    assert.strictEqual(
      switchOutcome({ state: "reserve", hand: { ok: true, at: 1 } } as any, true),
      null,
    );
    assert.strictEqual(switchOutcome(undefined, true), null);
  });

  it("reads nothing from a state asked for before the router answered", () => {
    assert.strictEqual(switchOutcome({ state: "active" } as any, false), null);
    assert.strictEqual(
      switchOutcome({ state: "down", hand: { ok: false, at: 1 } } as any, false),
      null,
    );
  });
});

describe("switchFailure", () => {
  it("names an unresolved domain and a failed service check, and silence for the rest", () => {
    const texts = ["dns", "service", "probe_timeout", undefined].map((code) =>
      switchFailure(code, strict),
    );
    assert.deepStrictEqual(texts, [
      "Не удалось найти адрес узла по его домену. Туннель остался на прежнем узле",
      "Узел отвечает, но не проходит проверку сервиса группы. Туннель остался на прежнем узле",
      "Узел не отвечает. Туннель остался на прежнем узле",
      "Узел не отвечает. Туннель остался на прежнем узле",
    ]);
  });
});

describe("switchWait", () => {
  it("blames the node only after a state that came 20 s after the click", () => {
    assert.strictEqual(switchWait(21_000, 1000, 19_000), "wait");
    assert.strictEqual(switchWait(21_000, 1000, 21_000), "node");
    assert.strictEqual(switchWait(20_999, 1000, 500), "wait");
  });

  it("says the router is silent when no state came for 20 s", () => {
    assert.strictEqual(switchWait(21_000, 1000, 500), "router");
    assert.strictEqual(switchWait(30_000, 1000, 9_999), "router");
    assert.strictEqual(switchWait(30_000, 1000, 10_001), "wait");
  });
});

describe("switchRefusal", () => {
  const refused = (status: number, body: object) => new HttpError(JSON.stringify(body), status);

  it("words every router code", () => {
    const texts = ["unknown", "excluded", "skipped", "latency", "off", "desync", "full"].map(
      (code) => switchRefusal(refused(400, { error: "x", code }), id),
    );
    assert.deepStrictEqual(texts, [
      "The node is not in the saved tunnel yet: save the tunnel first",
      "The node is excluded",
      "The tunnel cannot use this node",
      "The tunnel picks its nodes by latency itself",
      "The tunnel is off",
      "A desync tunnel has no nodes",
      "Past the 256-node cap: the tunnel does not use this node",
    ]);
  });

  it("says a stopped tunnel is not running only for the code down", () => {
    assert.strictEqual(
      switchRefusal(refused(409, { error: "x", code: "down" }), strict),
      "Туннель сейчас не запущен",
    );
    assert.strictEqual(
      switchRefusal(refused(409, { error: "x", code: "off" }), id),
      "The router could not switch the node",
    );
    assert.strictEqual(
      switchRefusal(refused(400, { error: "x", code: "down" }), id),
      "The router could not switch the node",
    );
  });

  it("words a missing tunnel, a router failure and a broken body", () => {
    assert.strictEqual(
      switchRefusal(refused(404, { error: "x" }), id),
      "The router could not switch the node",
    );
    assert.strictEqual(
      switchRefusal(refused(500, { error: "x" }), id),
      "The router could not switch the node",
    );
    assert.strictEqual(
      switchRefusal(new HttpError("<html>", 400), id),
      "The router could not switch the node",
    );
    assert.strictEqual(
      switchRefusal(new Error("net"), strict),
      strict("The router could not switch the node"),
    );
  });
});
