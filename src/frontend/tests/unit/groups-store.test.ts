import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import {
  cloneGroupsWithNewIds,
  prependGroups,
  prependRules,
  refusedListRows,
  restoreGroupRulesOrder,
  sortGroupRules,
  toConfigPayload,
} from "../../src/modules/groups/groups-data";
import type { Group, Rule } from "../../src/types";

const makeRule = (id: string, pattern = `${id}.example.com`): Rule => ({
  id,
  enable: true,
  rule: pattern,
  type: "domain",
});

const makeGroup = (id: string, rules: Rule[] = []): Group => ({
  id,
  name: `group-${id}`,
  interface: "all",
  enable: true,
  rules,
});

describe("Groups data API", () => {
  it("prepends groups in source order and updates open state", async () => {
    const target: Group[] = [];
    const openState: Record<string, boolean> = {};

    await prependGroups(target, openState, [makeGroup("g1"), makeGroup("g2")]);

    assert.deepStrictEqual(
      target.map((group) => group.id),
      ["g1", "g2"],
    );
    assert.strictEqual(openState.g1, true);
    assert.strictEqual(openState.g2, true);
  });

  it("prepends rules with stable order", async () => {
    const group = makeGroup("g1");
    const rules = [makeRule("r1"), makeRule("r2"), makeRule("r3")];

    await prependRules(group, rules);

    assert.deepStrictEqual(
      group.rules.map((rule) => rule.id),
      ["r1", "r2", "r3"],
    );
  });

  it("sorts and restores rule order", () => {
    const group = makeGroup("g1", [
      makeRule("r1", "beta.example.com"),
      makeRule("r2", "alpha.example.com"),
    ]);
    const initialOrder = group.rules.map((rule) => rule.id);

    sortGroupRules(group, "asc");
    assert.strictEqual(group.rules[0].rule, "alpha.example.com");

    const restored = restoreGroupRulesOrder(group, initialOrder);
    assert.strictEqual(restored, true);
    assert.deepStrictEqual(
      group.rules.map((rule) => rule.id),
      initialOrder,
    );
  });

  it("keeps rules added after sorting when restoring manual order", () => {
    const group = makeGroup("g1", [
      makeRule("r1", "beta.example.com"),
      makeRule("r2", "alpha.example.com"),
      makeRule("r3", "gamma.example.com"),
    ]);
    const initialOrder = group.rules.map((rule) => rule.id);

    sortGroupRules(group, "asc");
    group.rules.unshift(makeRule("r4", "delta.example.com"));
    sortGroupRules(group, "desc");

    const restored = restoreGroupRulesOrder(group, initialOrder);
    assert.strictEqual(restored, true);
    assert.deepStrictEqual(
      group.rules.map((rule) => rule.id),
      ["r1", "r2", "r3", "r4"],
    );
  });

  it("clones groups with fresh ids", async () => {
    const source = [makeGroup("g1", [makeRule("r1"), makeRule("r2")])];

    const cloned = await cloneGroupsWithNewIds(source);

    assert.strictEqual(cloned.length, 1);
    assert.notStrictEqual(cloned[0].id, "g1");
    assert.notStrictEqual(cloned[0].rules[0].id, "r1");
    assert.notStrictEqual(cloned[0].rules[1].id, "r2");
  });

  it("creates detached config payload", () => {
    const groups = [makeGroup("g1", [makeRule("r1")])];
    const payload = toConfigPayload(groups);

    payload.groups[0].name = "mutated";

    assert.strictEqual(groups[0].name, "group-g1");
  });

  // Catches a group moved off block still sending its answer (a field the daemon ignores there), or a block group losing it.
  it("sends a block answer only for a group on block", () => {
    const blocked = { ...makeGroup("g1", []), interface: "block", block: "nxdomain" as const };
    const moved = { ...makeGroup("g2", []), interface: "nwg0", block: "refused" as const };
    const payload = toConfigPayload([blocked, moved]);
    assert.strictEqual(payload.groups[0].block, "nxdomain");
    assert.strictEqual("block" in payload.groups[1], false);
    assert.strictEqual(moved.block, "refused");
  });

  it("sends resolve.fallback only for a group with a group resolver", () => {
    const resolve = { tunnel: true, server: "9.9.9.9", fallback: false };
    const dns = { ...makeGroup("g1", []), interface: "dns", resolve };
    const routed = { ...makeGroup("g2", []), interface: "nwg0", resolve };
    const hosts = { ...makeGroup("g3", []), interface: "hosts", resolve };
    const direct = {
      ...makeGroup("g4", []),
      interface: "nwg0",
      resolve: { ...resolve, tunnel: false },
    };
    const payload = toConfigPayload([dns, routed, hosts, direct]);
    assert.deepStrictEqual(payload.groups[0].resolve, resolve);
    assert.deepStrictEqual(payload.groups[1].resolve, resolve);
    assert.deepStrictEqual(payload.groups[2].resolve, { tunnel: true, server: "9.9.9.9" });
    assert.deepStrictEqual(payload.groups[3].resolve, { tunnel: false, server: "9.9.9.9" });
    assert.strictEqual(hosts.resolve.fallback, false);
  });

  it("puts a refusal on the rows of the tunnel it names, else on the missing rows", () => {
    const rows = [
      { key: "a", fetchVia: "t9" },
      { key: "b", fetchVia: "gone" },
      { key: "c", fetchVia: "wan" },
      { key: "d", fetchVia: "t9" },
    ];
    const missing = (row: { fetchVia: string }) => row.fetchVia === "gone";
    const named = 'group "My VPN" fetches a list through tunnel t9, which is not there';
    assert.deepStrictEqual(refusedListRows(named, rows, missing), ["a", "d"]);
    assert.deepStrictEqual(refusedListRows(named.replace("t9", "t8"), rows, missing), ["b"]);
    assert.deepStrictEqual(refusedListRows("use the tunnel id, not its device", rows, missing), [
      "b",
    ]);
  });

  it("turns a group route into the WAN and keeps a tunnel route on block or dns", () => {
    const lists = [
      { id: "l1", url: "https://a.example/l", interval: 3600, fetchVia: "group" },
      { id: "l2", url: "https://b.example/l", interval: 3600, fetchVia: "tunnel1" },
    ];
    const on = (id: string, iface: string | string[]) =>
      ({ ...makeGroup(id, []), interface: iface, cloudflare: true, lists }) as unknown as Group;
    const payload = toConfigPayload([
      on("g1", "block"),
      on("g2", ["dns"]),
      on("g3", ["block", "nwg0"]),
    ]);
    for (const g of payload.groups.slice(0, 2) as any[]) {
      assert.strictEqual("cloudflare" in g, false);
      assert.deepStrictEqual(g.lists, [
        { id: "l1", url: "https://a.example/l", interval: 3600, fetchVia: "wan" },
        { id: "l2", url: "https://b.example/l", interval: 3600, fetchVia: "tunnel1" },
      ]);
    }
    const kept = payload.groups[2] as any;
    assert.strictEqual(kept.cloudflare, true);
    assert.deepStrictEqual(
      kept.lists.map((l: any) => l.fetchVia),
      ["group", "tunnel1"],
    );
    assert.strictEqual(lists[0].fetchVia, "group");
  });
});
