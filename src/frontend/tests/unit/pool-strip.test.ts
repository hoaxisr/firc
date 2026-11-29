import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { change, columns, groupRows, levels } from "../../src/modules/groups/pool-strip.ts";

const at = (t: number, entries = 1) => ({ at: t, entries });

describe("pool strip", () => {
  // Catches a sample in the wrong slot, an older one winning its slot, or the newest or an older-than-a-day one mishandled.
  it("puts each sample in its half hour, the last one winning", () => {
    const got = columns([at(-1), at(0, 2), at(1799, 3), at(1800, 4), at(86400, 5)], 86400, 48);
    assert.strictEqual(got.length, 48);
    assert.deepStrictEqual(got[0], at(1799, 3));
    assert.deepStrictEqual(got[1], at(1800, 4));
    assert.deepStrictEqual(got[47], at(86400, 5));
    assert.strictEqual(got.filter(Boolean).length, 3);
  });
  // Catches a division by zero on a flat day, or an empty slot drawn as a value.
  it("scales the columns between the day's lowest and highest", () => {
    assert.deepStrictEqual(levels([at(0, 10), null, at(0, 20), at(0, 15)]), [1, 0, 6, 4]);
    assert.deepStrictEqual(levels([at(0, 7), at(0, 7)]), [3, 3]);
    assert.deepStrictEqual(levels([at(0, 0)]), [3]);
    assert.deepStrictEqual(levels([null, null]), [0, 0]);
  });
  // Catches a change claimed from one sample, or a short history called a day.
  it("says how the count changed and over what", () => {
    assert.strictEqual(change([at(0, 100)], 86400, 90), null);
    assert.deepStrictEqual(change([at(0, 100), at(300, 95)], 86400, 90), {
      value: -10,
      sinceStart: false,
    });
    assert.deepStrictEqual(change([at(80000, 100), at(80300, 95)], 86400, 120), {
      value: 20,
      sinceStart: true,
    });
  });
  // Catches a group shown by its bare id, or the bars out of order.
  it("lists known groups by count with a share of the largest", () => {
    const names = new Map([
      ["a", "A"],
      ["b", "B"],
    ]);
    const groups = [
      { id: "a", entries: 2 },
      { id: "x", entries: 9 },
      { id: "b", entries: 4 },
    ];
    assert.deepStrictEqual(groupRows(groups, names), [
      { id: "b", name: "B", entries: 4, share: 1 },
      { id: "a", name: "A", entries: 2, share: 0.5 },
    ]);
  });
});
