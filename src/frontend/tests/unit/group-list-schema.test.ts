import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";
import { array, parse } from "valibot";

import { groupsFromFile, toConfigPayload } from "../../src/modules/groups/groups-data";
import { GroupSchema } from "../../src/types";

const record = (over: Record<string, unknown> = {}) => ({
  id: "a1b2c3d4",
  name: "group",
  interface: "eth0",
  enable: true,
  rules: [],
  lists: [
    {
      id: "0a0a0a0a",
      url: "https://example.com/list.txt",
      rulesTotal: 3,
      lastUpdate: 1700000000,
      interval: 86400,
      sync: { state: "idle", error: "", lastCheck: 0 },
    },
  ],
  ...over,
});

describe("a group's list, from the daemon", () => {
  it("preserves download interfaces through config export and restore", () => {
    const parsed = parse(
      GroupSchema,
      record({
        lists: [
          { id: "0a0a0a0a", url: "https://a.example/l", downloadInterface: "tunvless0" },
          { id: "0b0b0b0b", url: "https://b.example/l", downloadInterface: "" },
          { id: "0c0c0c0c", url: "https://c.example/l" },
        ],
      }),
    );
    const [restored] = groupsFromFile("config.firc", JSON.stringify(toConfigPayload([parsed])));
    assert.deepStrictEqual(
      restored.lists.map((list) => list.downloadInterface),
      ["tunvless0", "", undefined],
    );
  });

  // Catches a fallback id drawn once at load, so every unusable id becomes the same one.
  it("gives two unusable ids two different ones", () => {
    const [first, second] = parse(array(GroupSchema), [
      record({ id: "nonsense" }),
      record({ id: "" }),
    ]);

    assert.match(first.id, /^[0-9a-f]{8}$/);
    assert.match(second.id, /^[0-9a-f]{8}$/);
    assert.notStrictEqual(first.id, second.id, "two records must not be handed the same id");
  });

  // Catches a list schema stricter than the daemon, refusing a config over one thin record.
  it("survives a list with no url", () => {
    const thin: Record<string, unknown> = record();
    delete ((thin.lists as Record<string, unknown>[])[0] as Record<string, unknown>).url;

    const [parsed] = parse(array(GroupSchema), [thin]);
    assert.strictEqual(parsed.lists[0].url, "");
    assert.strictEqual(parsed.id, "a1b2c3d4", "and the rest of it is untouched");
  });

  // GET /groups never sends a list's rules; the schema must keep only the count and sync state.
  it("keeps a list to its count, never its rules", () => {
    const [parsed] = parse(array(GroupSchema), [record()]);
    assert.strictEqual(parsed.lists[0].rulesTotal, 3);
    assert.deepStrictEqual(parsed.lists[0].sync, {
      state: "idle",
      error: "",
      lastCheck: 0,
      cachedAt: 0,
    });
    assert.strictEqual((parsed.lists[0] as any).rules, undefined);
  });

  // Catches a list being conjured from fallbacks for a group that has none.
  it("leaves a group with no lists as having none", () => {
    const thin: Record<string, unknown> = record();
    delete thin.lists;
    const [parsed] = parse(array(GroupSchema), [thin]);
    assert.deepStrictEqual(parsed.lists, []);
  });

  // Catches a fallback id drawn once at load, so two lists with no usable id collide.
  it("gives two lists with unusable ids two different ones", () => {
    const [parsed] = parse(array(GroupSchema), [
      record({
        lists: [
          { id: "x", url: "https://a.example/l" },
          { id: "", url: "https://b.example/l" },
        ],
      }),
    ]);
    assert.match(parsed.lists[0].id, /^[0-9a-f]{8}$/);
    assert.notStrictEqual(parsed.lists[0].id, parsed.lists[1].id);
  });

  // Catches the schema dropping a list's id, which every per-list key is built from.
  it("keeps a list's id", () => {
    const [parsed] = parse(array(GroupSchema), [record()]);
    assert.strictEqual(parsed.lists[0].id, "0a0a0a0a");
  });

  // Catches the schema stripping a group's device selector.
  it("keeps a group's device selector", () => {
    const [parsed] = parse(array(GroupSchema), [
      record({ devices: { allow: ["192.168.1.0/24"], deny: ["192.168.1.5"] } }),
    ]);
    assert.deepStrictEqual(parsed.devices, {
      allow: ["192.168.1.0/24"],
      deny: ["192.168.1.5"],
    });
  });
});
