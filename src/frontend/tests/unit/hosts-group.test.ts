import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { DnsEvent } from "../../src/data/events.svelte";

import ru from "../../src/locales/ru.json" with { type: "json" };
import type { Group, Rule } from "../../src/types";

const { groupChoices, isSynthetic, isSink, answersItself, HOSTS } =
  await import("../../src/data/iface-choices");
const { canBackup, toggleEntry, isHostsGroup } =
  await import("../../src/modules/groups/iface-list");
const { isValidAnswer } = await import("../../src/utils/rule-validators");
const { hostsLine, parseImportLine } = await import("../../src/utils/import-lines");
const { toConfigPayload } = await import("../../src/modules/groups/groups-data");
const { describeDnsTail } = await import("../../src/modules/logs/journal");
const { computeOverlaps } = await import("../../src/modules/groups/overlap");
const { liveTooltip } = await import("../../src/modules/groups/live-state");
const { resolverTag, submittedResolve, sharedResolve } =
  await import("../../src/modules/groups/resolve-choice");

const id = (s: string) => s;
const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;

describe("the hosts interface", () => {
  const list = [
    { id: "blackhole" },
    { id: "block" },
    { id: "dns" },
    { id: "hosts" },
    { id: "nwg0", role: "tunnel" as const },
    { id: "ppp0", role: "wan" as const },
  ];

  it("groupChoices puts hosts beside dns and out of the rest", () => {
    const choices = groupChoices(list, ["nwg0"]);
    assert.strictEqual(HOSTS, "hosts");
    assert.strictEqual(choices.hosts?.id, "hosts");
    assert.strictEqual(choices.dns?.id, "dns");
    assert.deepStrictEqual(
      choices.rest.map((i) => i.id),
      ["ppp0"],
    );
    assert.deepStrictEqual(
      choices.head.map((i) => i.id),
      ["nwg0"],
    );
  });

  it("is synthetic, answers itself, and is no sink", () => {
    assert.strictEqual(isSynthetic("hosts"), true);
    assert.strictEqual(isSink("hosts"), false);
    assert.strictEqual(answersItself("hosts"), true);
    assert.strictEqual(answersItself("block"), true);
    assert.strictEqual(answersItself("dns"), false);
    assert.strictEqual(answersItself("nwg0"), false);
  });

  it("takes no backup and is never a backup", () => {
    assert.strictEqual(canBackup(["wg0"], "hosts"), false);
    assert.strictEqual(canBackup(["hosts"], "wg0"), false);
    assert.deepStrictEqual(toggleEntry(["wg0"], "hosts"), ["wg0"]);
  });

  it("names a hosts group by its interface, a string or a list of one", () => {
    assert.strictEqual(isHostsGroup({ interface: "hosts" }), true);
    assert.strictEqual(isHostsGroup({ interface: ["hosts"] }), true);
    assert.strictEqual(isHostsGroup({ interface: "dns" }), false);
    assert.strictEqual(isHostsGroup({ interface: ["nwg0", "ppp0"] }), false);
    assert.strictEqual(isHostsGroup({ interface: ["hosts", "nwg0"] }), false);
  });
});

describe("answer validation", () => {
  it('accepts v4, v6, a name; refuses "a b"', () => {
    assert.strictEqual(isValidAnswer("192.168.1.10"), true);
    assert.strictEqual(isValidAnswer("fd00::10"), true);
    assert.strictEqual(isValidAnswer("::ffff:192.0.2.1"), true);
    assert.strictEqual(isValidAnswer("nas.example.com"), true);
    assert.strictEqual(isValidAnswer("NAS.lan."), true);
    assert.strictEqual(isValidAnswer("a b"), false);
  });

  it("refuses an empty answer, a space or tab at either end, and a broken name", () => {
    assert.strictEqual(isValidAnswer(""), false);
    assert.strictEqual(isValidAnswer(" 192.168.1.10"), false);
    assert.strictEqual(isValidAnswer("nas.lan\t"), false);
    assert.strictEqual(isValidAnswer("a..b"), false);
    assert.strictEqual(isValidAnswer(".lan"), false);
    assert.strictEqual(isValidAnswer("*.lan"), false);
    assert.strictEqual(isValidAnswer(`${"a".repeat(64)}.lan`), false);
  });

  it("refuses a name whose last label is all digits", () => {
    assert.strictEqual(isValidAnswer("192.168.1.010"), false);
    assert.strictEqual(isValidAnswer("10.0.0.1."), false);
    assert.strictEqual(isValidAnswer("host.123"), false);
    assert.strictEqual(isValidAnswer("7"), false);
    assert.strictEqual(isValidAnswer("999.999.999.999"), false);
    assert.strictEqual(isValidAnswer("1.lan"), true);
    assert.strictEqual(isValidAnswer("123.4a"), true);
    assert.strictEqual(isValidAnswer("a1"), true);
  });
});

describe("a hosts line", () => {
  it("reads the address and every name, a comment cut off", () => {
    assert.deepStrictEqual(hostsLine("192.168.1.10 nas.lan files.lan # home"), {
      answer: "192.168.1.10",
      names: ["nas.lan", "files.lan"],
    });
    assert.deepStrictEqual(hostsLine("  fd00::1\tv6.lan#x"), {
      answer: "fd00::1",
      names: ["v6.lan"],
    });
  });

  it("is no hosts line without a usable address first or without a name after it", () => {
    assert.strictEqual(hostsLine("1.2.3.4"), null);
    assert.strictEqual(hostsLine("1.2.3.4   # only a note"), null);
    assert.strictEqual(hostsLine("nas.lan 1.2.3.4"), null);
    assert.strictEqual(hostsLine("01.2.3.4 a.lan"), null);
    assert.strictEqual(hostsLine("256.1.1.1 a.lan"), null);
    assert.strictEqual(hostsLine("10.0.0.0/8 a.lan"), null);
  });
});

describe("hosts lines import as rules with answers", () => {
  it("one domain rule per name with the line's address, in a hosts group", () => {
    assert.deepStrictEqual(parseImportLine("192.168.1.10 nas.lan files.lan", "auto", true), [
      {
        text: "nas.lan",
        rule: "nas.lan",
        type: "domain",
        isValid: true,
        answer: "192.168.1.10",
      },
      {
        text: "files.lan",
        rule: "files.lan",
        type: "domain",
        isValid: true,
        answer: "192.168.1.10",
      },
    ]);
  });

  it("drops a bad name and keeps the good one", () => {
    const lines = parseImportLine("10.0.0.2 good.lan bad..lan", "auto", true);
    assert.deepStrictEqual(
      lines.map((l) => [l.rule, l.type, l.isValid, l.answer]),
      [
        ["good.lan", "domain", true, "10.0.0.2"],
        ["bad..lan", "INVALID", false, "10.0.0.2"],
      ],
    );
  });

  it("takes the chosen type for the names", () => {
    const [line] = parseImportLine("10.0.0.2 example.com", "namespace", true);
    assert.strictEqual(line.type, "namespace");
    assert.strictEqual(line.answer, "10.0.0.2");
  });

  it("refuses a line without an address, and a lone address, in a hosts group", () => {
    const [bare] = parseImportLine("nas.lan", "auto", true);
    assert.strictEqual(bare.isValid, false);
    assert.strictEqual(bare.type, "INVALID");
    const [lone] = parseImportLine("10.0.0.2", "auto", true);
    assert.strictEqual(lone.isValid, false);
    assert.strictEqual(lone.type, "INVALID");
  });

  it("gives the names without the address outside a hosts group", () => {
    assert.deepStrictEqual(parseImportLine("0.0.0.0 ads.example", "auto", false), [
      { text: "ads.example", rule: "ads.example", type: "domain", isValid: true },
    ]);
  });

  it("keeps a lone address a subnet guess outside a hosts group", () => {
    const [lone] = parseImportLine("10.0.0.2", "auto", false);
    assert.strictEqual(lone.type, "subnet");
    assert.strictEqual(lone.isValid, true);
    assert.strictEqual(lone.answer, undefined);
  });

  it("skips a comment line", () => {
    const [note] = parseImportLine("# 10.0.0.2 nas.lan", "auto", true);
    assert.strictEqual(note.isValid, false);
    assert.strictEqual(note.type, null);
  });
});

const group = (iface: string | string[], rules: Rule[], extra: Partial<Group> = {}): Group => ({
  id: "0a000001",
  name: "Home",
  interface: iface,
  enable: true,
  devices: { allow: [], deny: [] },
  rules,
  lists: [],
  resolve: { tunnel: true, server: "" },
  cloudflare: false,
  ...extra,
});

describe("a hosts group's save body", () => {
  it("keeps answers on a hosts group and drops them elsewhere", () => {
    const rule = {
      id: "0b000001",
      enable: true,
      rule: "nas.lan",
      type: "domain",
      answer: "10.0.0.2",
    };
    const [kept, moved] = toConfigPayload([
      group("hosts", [rule]),
      group("nwg0", [{ ...rule, id: "0b000002" }], { id: "0a000002" }),
    ]).groups;
    assert.strictEqual(kept.rules[0].answer, "10.0.0.2");
    assert.strictEqual("answer" in moved.rules[0], false);
    assert.strictEqual(moved.rules[0].rule, "nas.lan");
  });

  it("drops cloudflare and viaGroup on a hosts group", () => {
    const [g] = toConfigPayload([
      group("hosts", [], {
        cloudflare: true,
        lists: [
          {
            id: "0c000001",
            url: "https://example.com/hosts",
            interval: 86400,
            viaGroup: true,
            lastUpdate: 0,
            rulesTotal: 0,
            sync: { state: "idle", error: "", lastCheck: 0, cachedAt: 0 },
          },
        ],
      }),
    ]).groups;
    assert.strictEqual("cloudflare" in g, false);
    assert.strictEqual("viaGroup" in g.lists[0], false);
  });
});

describe("a hosts group's rules overlapping", () => {
  const rule = (rid: string, answer: string | undefined, text = "nas.lan"): Rule => ({
    id: rid,
    enable: true,
    rule: text,
    type: "domain",
    ...(answer ? { answer } : {}),
  });
  const og = (gid: string, rules: Rule[]) => ({
    id: gid,
    name: gid,
    enable: true,
    devices: { allow: [], deny: [] },
    rules,
  });

  it("two answers for one name in one group are no overlap", () => {
    const overlaps = computeOverlaps([og("g1", [rule("r1", "10.0.0.2"), rule("r2", "fd00::2")])]);
    assert.strictEqual(overlaps.size, 0);
  });

  it("the same answer twice in one group is", () => {
    const overlaps = computeOverlaps([og("g1", [rule("r1", "10.0.0.2"), rule("r2", "10.0.0.2")])]);
    assert.strictEqual(overlaps.get("r2")?.ruleId, "r1");
  });

  it("a later group's rule is shadowed whatever the answer", () => {
    const overlaps = computeOverlaps([
      og("g1", [rule("r1", "10.0.0.2")]),
      og("g2", [rule("r2", undefined)]),
    ]);
    assert.strictEqual(overlaps.get("r2")?.kind, "shadowed");
  });
});

const dns = (o: Partial<DnsEvent>): DnsEvent => ({
  seq: 1,
  at: 0,
  kind: "dns",
  client: "192.168.1.42",
  name: "nas.lan",
  qtype: "A",
  rcode: "NOERROR",
  decision: "hosts",
  resolver: "local",
  group: { id: "0a000001", name: "Home" },
  reals: [],
  ...o,
});

describe("the journal of hosts answers", () => {
  it("says own answer, in Russian too", () => {
    assert.strictEqual(describeDnsTail(dns({}), id), "A → Home · own answer");
    assert.strictEqual(describeDnsTail(dns({}), tr), "A → Home · свой ответ");
  });

  it("names the addresses when the event carries them", () => {
    assert.strictEqual(
      describeDnsTail(dns({ reals: ["10.0.0.2", "10.0.0.3"] }), id),
      "A → Home · own answer 10.0.0.2, 10.0.0.3",
    );
  });

  it("says a cname went to the common DNS, and its rcode", () => {
    assert.strictEqual(
      describeDnsTail(dns({ resolver: "upstream", rcode: "SERVFAIL" }), id),
      "A → Home · own answer, SERVFAIL · the alias was resolved by the common DNS",
    );
    assert.strictEqual(
      describeDnsTail(dns({ resolver: "upstream" }), tr),
      "A → Home · свой ответ · псевдоним разрешил общий DNS",
    );
  });

  it("says an HTTPS answer was stripped, with or without a group", () => {
    const cut = dns({ decision: "https-cut", qtype: "HTTPS", group: undefined });
    assert.strictEqual(describeDnsTail(cut, id), "HTTPS → HTTPS stripped");
    assert.strictEqual(describeDnsTail(cut, tr), "HTTPS → HTTPS вырезан");
    assert.strictEqual(
      describeDnsTail({ ...cut, group: { id: "g9", name: "Comss" } }, id),
      "HTTPS → Comss · HTTPS stripped",
    );
  });
});

describe("a hosts group's card", () => {
  it("says the daemon answers from the rules", () => {
    const tip = liveTooltip("live", { iface: "hosts" }, id, () => "");
    assert.deepStrictEqual(tip.lines, [
      "The daemon answers the group's names from its rules; nothing is routed.",
    ]);
  });

  it("tags its DNS as its own answers and keeps its resolve", () => {
    const g = group("hosts", [], { resolve: { tunnel: false, server: "9.9.9.9" } });
    assert.strictEqual(resolverTag(g, id), "DNS: own answers");
    assert.strictEqual(resolverTag(g, tr), "DNS: свои ответы");
    assert.strictEqual(resolverTag(g, id, true), "DNS: own answers");
    assert.deepStrictEqual(submittedResolve("hosts", g.resolve, "auto", ""), {
      tunnel: false,
      server: "9.9.9.9",
    });
    assert.deepStrictEqual(
      sharedResolve([g, group("nwg0", [], { resolve: { tunnel: true, server: "1.1.1.1" } })]),
      { tunnel: true, server: "1.1.1.1" },
    );
  });
});
