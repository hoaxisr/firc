import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import {
  boxOf,
  edgeScroll,
  marqueeSelection,
  sameIds,
  touches,
  travelled,
} from "../../src/modules/groups/marquee.ts";
import { nextRulesEnable, rulesEnableState } from "../../src/modules/groups/rules-toggle.ts";

describe("the rubber band, as pure functions", () => {
  // Catches a band drawn up or left coming out inside out.
  it("builds the same box whichever way it is dragged", () => {
    const box = { left: 10, top: 20, right: 50, bottom: 80 };
    assert.deepStrictEqual(boxOf({ x: 10, y: 20 }, { x: 50, y: 80 }), box);
    assert.deepStrictEqual(boxOf({ x: 50, y: 80 }, { x: 10, y: 20 }), box);
    assert.deepStrictEqual(boxOf({ x: 50, y: 20 }, { x: 10, y: 80 }), box);
  });

  // Catches a band that must cover a whole card, or a hidden card (0×0) caught by a band over the corner.
  it("takes a card it touches at any part, and never a hidden one", () => {
    const card = { left: 100, top: 100, right: 400, bottom: 160 };
    assert.strictEqual(touches({ left: 0, top: 0, right: 120, bottom: 110 }, card), true);
    assert.strictEqual(touches({ left: 390, top: 150, right: 500, bottom: 500 }, card), true);
    assert.strictEqual(touches({ left: 0, top: 0, right: 99, bottom: 99 }, card), false);
    assert.strictEqual(touches({ left: 0, top: 170, right: 500, bottom: 300 }, card), false);
    assert.strictEqual(
      touches(
        { left: -10, top: -10, right: 10, bottom: 10 },
        { left: 0, top: 0, right: 0, bottom: 0 },
      ),
      false,
    );
  });

  // Catches a click with a hand tremor turning into a band.
  it("starts only after the pointer travels the threshold", () => {
    assert.strictEqual(travelled({ x: 0, y: 0 }, { x: 4, y: 4 }), false);
    assert.strictEqual(travelled({ x: 0, y: 0 }, { x: 5, y: 0 }), true);
    assert.strictEqual(travelled({ x: 0, y: 0 }, { x: 0, y: -6 }), true);
  });

  // Catches a plain band adding to the old selection, or a Ctrl band dropping it or doubling an id.
  it("replaces the selection without Ctrl and adds to it with Ctrl", () => {
    assert.deepStrictEqual(marqueeSelection(["a", "b"], ["c"], false), ["c"]);
    assert.deepStrictEqual(marqueeSelection(["a", "b"], ["b", "c"], true), ["a", "b", "c"]);
    assert.deepStrictEqual(marqueeSelection(["a"], [], true), ["a"]);
    assert.deepStrictEqual(marqueeSelection(["a"], [], false), []);
  });

  it("compares selections regardless of order", () => {
    assert.strictEqual(sameIds(["a", "b"], ["b", "a"]), true);
    assert.strictEqual(sameIds(["a"], ["a", "b"]), false);
    assert.strictEqual(sameIds(["a", "c"], ["a", "b"]), false);
  });

  // Catches the page scrolling while the pointer is in the middle, or the wrong way at an edge.
  it("scrolls only near the top or bottom edge, faster closer to it", () => {
    assert.strictEqual(edgeScroll(400, 800), 0);
    assert.ok(edgeScroll(10, 800) < 0);
    assert.ok(edgeScroll(0, 800) < edgeScroll(40, 800));
    assert.ok(edgeScroll(795, 800) > 0);
    assert.ok(edgeScroll(800, 800) > edgeScroll(760, 800));
  });
});

describe("the switch over a group's rules", () => {
  // Catches a mixed group read as on or off, or an empty group read as off.
  it("is on, off, mixed or absent", () => {
    assert.strictEqual(rulesEnableState([]), "none");
    assert.strictEqual(rulesEnableState([{ enable: true }, { enable: true }]), "on");
    assert.strictEqual(rulesEnableState([{ enable: false }, { enable: false }]), "off");
    assert.strictEqual(rulesEnableState([{ enable: true }, { enable: false }]), "mixed");
  });

  // Catches a click from the middle turning everything off.
  it("turns every rule on from mixed or off, and off from on", () => {
    assert.strictEqual(nextRulesEnable("mixed"), true);
    assert.strictEqual(nextRulesEnable("off"), true);
    assert.strictEqual(nextRulesEnable("on"), false);
  });
});
