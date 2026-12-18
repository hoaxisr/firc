import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

const { fallbackRefusal, keptFallback } = await import("../../dev/group-resolve");

const off = { tunnel: true, server: "", fallback: false };

describe("the mock's fallback refusal", () => {
  it("accepts fallback off on routing, dns and list groups", () => {
    assert.strictEqual(fallbackRefusal({ id: "a", interface: "nwg0", resolve: off }), null);
    assert.strictEqual(
      fallbackRefusal({ id: "a", interface: ["nwg0", "wg0"], resolve: off }),
      null,
    );
    assert.strictEqual(fallbackRefusal({ id: "a", interface: "dns", resolve: off }), null);
    assert.strictEqual(
      fallbackRefusal({ id: "a", interface: "nwg0", resolve: { ...off, fallback: true } }),
      null,
    );
  });
  it("refuses it on hosts, block, blackhole and tunnel-off groups", () => {
    const refused = {
      error: "resolve.fallback can be off only on a group with a group resolver",
      field: "resolve.fallback",
      group: "a",
    };
    for (const interfaceName of ["hosts", "block", "blackhole"]) {
      assert.deepStrictEqual(
        fallbackRefusal({ id: "a", interface: interfaceName, resolve: off }),
        refused,
      );
    }
    assert.deepStrictEqual(
      fallbackRefusal({ id: "a", interface: "nwg0", resolve: { ...off, tunnel: false } }),
      refused,
    );
  });
});

describe("the mock's saved fallback", () => {
  const saved = { id: "a", interface: "wg0", resolve: off };
  it("keeps a saved off when the request leaves the key out", () => {
    assert.deepStrictEqual(
      keptFallback({ id: "a", interface: "wg0", resolve: { tunnel: true, server: "" } }, saved),
      { tunnel: true, server: "", fallback: false },
    );
    assert.deepStrictEqual(
      keptFallback(
        { id: "a", interface: "dns", resolve: { tunnel: true, server: "9.9.9.9" } },
        {
          ...saved,
          interface: "dns",
        },
      ),
      { tunnel: true, server: "9.9.9.9", fallback: false },
    );
  });
  it("takes the request's value when it carries one", () => {
    assert.deepStrictEqual(
      keptFallback({ id: "a", interface: "wg0", resolve: { ...off, fallback: true } }, saved),
      { ...off, fallback: true },
    );
  });
  it("drops it on a group with no group resolver and leaves a new group without it", () => {
    assert.deepStrictEqual(
      keptFallback({ id: "a", interface: "hosts", resolve: { tunnel: true, server: "" } }, saved),
      { tunnel: true, server: "" },
    );
    assert.deepStrictEqual(
      keptFallback({ id: "a", interface: "wg0", resolve: { tunnel: false, server: "" } }, saved),
      { tunnel: false, server: "" },
    );
    assert.deepStrictEqual(
      keptFallback({ id: "a", interface: "wg0", resolve: { tunnel: true, server: "" } }, undefined),
      { tunnel: true, server: "" },
    );
  });
});
