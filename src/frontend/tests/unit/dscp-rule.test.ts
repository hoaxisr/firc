import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { Group, Rule } from "../../src/types";

const { lostByMove, ruleTypesFor, withoutStale } =
  await import("../../src/modules/groups/groups-data");
const { computeOverlaps } = await import("../../src/modules/groups/overlap");
const { ruleNote } = await import("../../src/modules/groups/exchange-rows");
const { detectRuleType } = await import("../../src/utils/detect-rule-type");
const { parseImportLine } = await import("../../src/utils/import-lines");
const { sortRules } = await import("../../src/utils/rule-sorter");
const { isValidDscp } = await import("../../src/utils/rule-validators");

const rule = (id: string, text: string, extra: Partial<Rule> = {}): Rule => ({
  id,
  enable: true,
  type: "dscp",
  rule: text,
  ...extra,
});

const group = (id: string, iface: string | string[], rules: Rule[]): Group => ({
  id,
  name: id,
  interface: iface,
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  cloudflare: false,
  lists: [],
  rules,
});

const same = (s: string) => s;

describe("a DSCP value", () => {
  it("is a whole number from 1 to 63 with nothing around it", () => {
    for (const good of ["1", "9", "10", "46", "59", "60", "63"]) {
      assert.strictEqual(isValidDscp(good), true, good);
    }
    for (const bad of ["", "0", "64", "100", "046", " 46", "46 ", "+46", "4.6", "0x2e", "EF"]) {
      assert.strictEqual(isValidDscp(bad), false, bad);
    }
  });

  it("is never guessed from pasted text", () => {
    assert.notStrictEqual(detectRuleType("46"), "dscp");
  });
});

describe("a DSCP rule in a group", () => {
  it("is offered by every group but block, dns and hosts ones", () => {
    const offered = (iface: string | string[]) =>
      ruleTypesFor({ interface: iface }, same).some((o) => o.value === "dscp");
    for (const iface of ["block", ["block"], "dns", "hosts"]) {
      assert.strictEqual(offered(iface), false, `${iface}`);
    }
    for (const iface of ["blackhole", "ppp0", ["nwg0", "ppp0"]]) {
      assert.strictEqual(offered(iface), true, `${iface}`);
    }
  });

  it("keeps its type in the menu of a group that refuses it", () => {
    const values = ruleTypesFor({ interface: "hosts" }, same, "dscp").map((o) => o.value);
    assert.deepStrictEqual(values, ["namespace", "wildcard", "regex", "domain", "dscp"]);
  });

  it("goes to the daemon without an answer and a strategy left from a domain", () => {
    const stale = rule("r", "46", { answer: "10.0.0.1", strategy: { tcp: "none" } });
    assert.deepStrictEqual(withoutStale(group("g", "nwg0", [stale])).rules, [rule("r", "46")]);
    assert.strictEqual(lostByMove([stale], { interface: "nwg0" }, { interface: "dns" }).rules, 0);
  });

  it("is shadowed by the same value of an earlier group and by no other value", () => {
    const marks = computeOverlaps([
      group("a", "nwg0", [rule("a1", "46")]),
      group("b", "ppp0", [rule("b1", "46"), rule("b2", "8")]),
    ]);
    assert.deepStrictEqual([...marks.keys()], ["b1"]);
    assert.strictEqual(marks.get("b1")?.kind, "shadowed");
    assert.strictEqual(marks.get("b1")?.groupId, "a");
  });
});

describe("DSCP rules in lists of rules", () => {
  it("come first and go by number, not by text", () => {
    const rules = [
      rule("d", "example.com", { type: "domain" }),
      rule("46", "46"),
      rule("s", "10.0.0.0/8", { type: "subnet" }),
      rule("8", "8"),
      rule("10", "10"),
    ];
    assert.deepStrictEqual(
      sortRules(rules).map((r) => r.id),
      ["8", "10", "46", "s", "d"],
    );
  });

  it("name their type in the export and import trees", () => {
    assert.strictEqual(
      ruleNote(rule("r", "46"), (key) => (key === "DSCP mark" ? "Метка DSCP" : key)),
      "Метка DSCP",
    );
  });

  it("are pasted only when the type is chosen, and take no answer", () => {
    assert.deepStrictEqual(parseImportLine(" 46 ", "dscp", "routed"), [
      { text: " 46 ", rule: "46", type: "dscp", isValid: true },
    ]);
    assert.deepStrictEqual(parseImportLine("64", "dscp", "routed"), [
      { text: "64", rule: "64", type: "INVALID", isValid: false, reason: "type" },
    ]);
    assert.deepStrictEqual(parseImportLine("10.0.0.1 46", "dscp", "routed"), [
      { text: "46", rule: "46", type: "dscp", isValid: true },
    ]);
  });
});
