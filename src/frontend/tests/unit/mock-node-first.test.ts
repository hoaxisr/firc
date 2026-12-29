import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

const { activeNode, nodeFirst, switchCheck, SWITCH_MS } = await import("../../dev/node-first.ts");

const KEYS = ["a:A", "b:Provider-1", "c:Reborn VPN-2", "d:Office-2"];
const on = (extra: Record<string, unknown> = {}) => ({
  enable: true,
  select: "order",
  order: ["b:Provider-1"],
  exclude: [],
  ...extra,
});

describe("the mock's switch to a node, like fircd's", () => {
  it("puts the key first and starts a switch that lands after the delay", () => {
    const answer = nodeFirst(on(), "d:Office-2", KEYS, "a:A", 1000);
    assert.deepStrictEqual(answer.status, 200);
    assert.deepStrictEqual(answer.body, {
      order: ["d:Office-2", "b:Provider-1"],
      active: false,
    });
    assert.deepStrictEqual(answer.started, {
      key: "d:Office-2",
      prev: "a:A",
      at: 1000 + SWITCH_MS,
      silent: true,
    });
    const fine = nodeFirst(on(), "b:Provider-1", KEYS, "a:A", 1000).started;
    assert.strictEqual(activeNode(fine, "a:A", 1000 + SWITCH_MS - 1), "a:A");
    assert.strictEqual(activeNode(fine, "a:A", 1000 + SWITCH_MS), "b:Provider-1");
    assert.strictEqual(activeNode(answer.started, "a:A", 1e9), "a:A");
    assert.strictEqual(activeNode(undefined, "a:A", 0), "a:A");
  });

  it("answers an active node at once and starts nothing", () => {
    const answer = nodeFirst(on(), "a:A", KEYS, "a:A", 0);
    assert.deepStrictEqual(answer.body, { order: ["a:A", "b:Provider-1"], active: true });
    assert.strictEqual(answer.started, undefined);
  });

  it("refuses with the router's codes", () => {
    const codes = [
      nodeFirst(on({ desync: true }), "a:A", KEYS, "", 0),
      nodeFirst(on({ enable: false }), "a:A", KEYS, "", 0),
      nodeFirst(on({ select: "latency" }), "a:A", KEYS, "", 0),
      nodeFirst(on(), "z:Z", KEYS, "", 0),
      nodeFirst(on({ exclude: ["a:A"] }), "a:A", KEYS, "", 0),
      nodeFirst(on(), "c:Reborn VPN-2", KEYS, "", 0),
    ].map((a) => [a.status, a.body.code]);
    assert.deepStrictEqual(codes, [
      [400, "desync"],
      [400, "off"],
      [400, "latency"],
      [400, "unknown"],
      [400, "excluded"],
      [400, "skipped"],
    ]);
    assert.strictEqual(nodeFirst(undefined, "a:A", KEYS, "", 0).status, 404);
  });

  it("hides the target's check while switching, then passes or fails it", () => {
    const silent = nodeFirst(on(), "d:Office-2", KEYS, "a:A", 10_000).started;
    const fine = nodeFirst(on(), "b:Provider-1", KEYS, "a:A", 10_000).started;
    assert.strictEqual(switchCheck(fine, "a:A", 20_000), undefined);
    assert.strictEqual(switchCheck(fine, "b:Provider-1", 12_999), null);
    assert.deepStrictEqual(switchCheck(fine, "b:Provider-1", 15_000), {
      ok: true,
      handshakeMs: 41,
      firstByteMs: 88,
      at: 13,
      ageS: 2,
    });
    assert.deepStrictEqual(switchCheck(silent, "d:Office-2", 13_000), {
      ok: false,
      handshakeMs: null,
      firstByteMs: null,
      at: 13,
      ageS: 0,
      why: "no answer",
      code: "probe_timeout",
    });
  });
});
