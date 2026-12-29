import { deepStrictEqual } from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { groupsFromFile, withoutStale } from "../../src/modules/groups/groups-data.ts";
import type { Group } from "../../src/types.ts";

const FILE = JSON.stringify({
  groups: [
    {
      id: "a3509784",
      name: "Tests",
      color: "#4e405f",
      interface: "blackhole",
      enable: false,
      rules: [{ id: "37e03b4c", name: "1", type: "namespace", rule: "a.ru", enable: true }],
    },
    {
      id: "8442a01d",
      name: "Roblox",
      color: "#76384a",
      interface: "blackhole",
      enable: false,
      rules: [
        { id: "eb06efbc", name: "", type: "subnet", rule: "128.116.0.0/17", enable: true },
        { id: "51e6776c", name: "", type: "domain", rule: "roblox.com", enable: true },
      ],
    },
  ],
});

const sentOf = (groups: Group[]) => ({ groups: groups.map(withoutStale) });

describe("an imported config file", () => {
  // Catches a .mtrickle file kept in its own order, where the last group wins.
  it("turns a .mtrickle file's groups upside down", () => {
    const groups = groupsFromFile("export.mtrickle", FILE);
    deepStrictEqual(
      groups.map((g) => g.name),
      ["Roblox", "Tests"],
    );
    deepStrictEqual(
      groups[0].rules.map((r) => r.rule),
      ["128.116.0.0/17", "roblox.com"],
    );
    deepStrictEqual(
      groupsFromFile("EXPORT.MTRICKLE", FILE).map((g) => g.name),
      ["Roblox", "Tests"],
    );
  });

  // Catches firc's own file reversed too.
  it("keeps a .firc file's order", () => {
    deepStrictEqual(
      groupsFromFile("config.firc", FILE).map((g) => g.name),
      ["Tests", "Roblox"],
    );
  });
});

const VIA = JSON.stringify({
  groups: [
    {
      id: "c0ffee01",
      name: "Routed",
      color: "#4e405f",
      interface: "nwg0",
      enable: true,
      rules: [],
      lists: [
        { id: "0a0a0a0a", url: "https://example.com/r.txt", interval: 86400, fetchVia: "group" },
        { id: "0a0a0a0b", url: "https://example.com/t.txt", interval: 86400, fetchVia: "tunnel1" },
        { id: "0a0a0a0c", url: "https://example.com/o.txt", interval: 86400, viaGroup: true },
      ],
    },
    {
      id: "c0ffee02",
      name: "Blocked",
      color: "#76384a",
      interface: "block",
      enable: true,
      rules: [],
      lists: [
        { id: "0b0b0b0b", url: "https://example.com/b.txt", interval: 86400, fetchVia: "group" },
      ],
    },
  ],
});

describe("a list's fetch route across an export and a restore", () => {
  it("keeps a routed group's route and gives the WAN to a block group's and an old switch", () => {
    const exported = JSON.stringify(sentOf(groupsFromFile("config.firc", VIA)));
    const restored = groupsFromFile("config.firc", exported);
    deepStrictEqual(
      restored.map((g) => [g.name, g.lists?.map((l) => l.fetchVia)]),
      [
        ["Routed", ["group", "tunnel1", "wan"]],
        ["Blocked", ["wan"]],
      ],
    );
    deepStrictEqual(
      restored.flatMap((g) => g.lists ?? []).filter((l) => "viaGroup" in l),
      [],
    );
  });
});
