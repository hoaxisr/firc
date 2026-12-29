import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { DnsEvent } from "../../src/data/events.svelte";

import ru from "../../src/locales/ru.json" with { type: "json" };
import type { Group, Rule } from "../../src/types";

const { groupChoices, isSynthetic, isSink, answersItself, answerMode, takesAnswers, HOSTS } =
  await import("../../src/data/iface-choices");
const { canBackup, toggleEntry, isHostsGroup } =
  await import("../../src/modules/groups/iface-list");
const { isValidAnswer, isSinkAnswer } = await import("../../src/utils/rule-validators");
const { hostsLine, parseImportLine, reasonLabel } = await import("../../src/utils/import-lines");
const { lostByMove, withoutStale, withoutStaleAnswers } =
  await import("../../src/modules/groups/groups-data");
const { describeDnsTail } = await import("../../src/modules/logs/journal");
const { computeOverlaps } = await import("../../src/modules/groups/overlap");
const { liveTooltip } = await import("../../src/modules/groups/live-state");
const { resolverTag, submittedResolve, sharedResolve } =
  await import("../../src/modules/groups/resolve-choice");

const id = (s: string) => s;
const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;

const sentOf = (groups: Group[]) => ({ groups: groups.map(withoutStale) });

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

describe("which groups take answers", () => {
  it("a routing group or a hosts group does, a block, dns or blackhole group does not", () => {
    const cases: [string | string[], string][] = [
      ["hosts", "hosts"],
      [["hosts"], "hosts"],
      ["nwg0", "routed"],
      [["nwg0", "ppp0"], "routed"],
      ["ppp0", "routed"],
      ["block", "none"],
      ["dns", "none"],
      [["dns"], "none"],
      ["blackhole", "none"],
    ];
    assert.deepStrictEqual(
      cases.map(([iface]) => answerMode({ interface: iface })),
      cases.map(([, mode]) => mode),
    );
    assert.deepStrictEqual(
      cases.map(([iface]) => takesAnswers({ interface: iface })),
      cases.map(([, mode]) => mode !== "none"),
    );
  });

  it("a sink answer is 0.0.0.0, 127/8, ::, ::1 or their v4-mapped forms, never a name", () => {
    const sinks = [
      "0.0.0.0",
      "127.0.0.1",
      "127.255.1.2",
      "::",
      "::1",
      "0:0:0:0:0:0:0:1",
      "::ffff:0.0.0.0",
      "::ffff:127.0.0.1",
      "::FFFF:7f00:1",
    ];
    const real = [
      "10.8.0.5",
      "0.0.0.1",
      "126.255.255.255",
      "128.0.0.1",
      "::2",
      "fd00::1",
      "::ffff:0.0.0.1",
      "::ffff:10.0.0.1",
      "::fffe:127.0.0.1",
      "::ff:ffff:127.0.0.1",
      "::ff:127.0.0.1",
      "1::ffff:127.0.0.1",
      "localhost",
      "nas.home",
      "",
    ];
    assert.deepStrictEqual(
      sinks.filter((a) => !isSinkAnswer(a)),
      [],
    );
    assert.deepStrictEqual(
      real.filter((a) => isSinkAnswer(a)),
      [],
    );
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
    assert.deepStrictEqual(parseImportLine("192.168.1.10 nas.lan files.lan", "auto", "hosts"), [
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
    const lines = parseImportLine("10.0.0.2 good.lan bad..lan", "auto", "hosts");
    assert.deepStrictEqual(
      lines.map((l) => [l.rule, l.type, l.isValid, l.answer]),
      [
        ["good.lan", "domain", true, "10.0.0.2"],
        ["bad..lan", "INVALID", false, "10.0.0.2"],
      ],
    );
  });

  it("takes the chosen type for the names", () => {
    const [line] = parseImportLine("10.0.0.2 example.com", "namespace", "hosts");
    assert.strictEqual(line.type, "namespace");
    assert.strictEqual(line.answer, "10.0.0.2");
  });

  it("refuses a line without an address, and a lone address, in a hosts group", () => {
    const [bare] = parseImportLine("nas.lan", "auto", "hosts");
    assert.strictEqual(bare.isValid, false);
    assert.strictEqual(bare.type, "INVALID");
    const [lone] = parseImportLine("10.0.0.2", "auto", "hosts");
    assert.strictEqual(lone.isValid, false);
    assert.strictEqual(lone.type, "INVALID");
  });

  it("a sink line gives the names without the address in a routing group", () => {
    assert.deepStrictEqual(parseImportLine("0.0.0.0 ads.example", "auto", "routed"), [
      { text: "ads.example", rule: "ads.example", type: "domain", isValid: true },
    ]);
  });

  it("an import line keeps its address in a routing group", () => {
    assert.deepStrictEqual(parseImportLine("10.8.0.5 nas.home", "auto", "routed"), [
      { text: "nas.home", rule: "nas.home", type: "domain", isValid: true, answer: "10.8.0.5" },
    ]);
    assert.strictEqual(parseImportLine("fd00::5 nas.home", "auto", "routed")[0].answer, "fd00::5");
    for (const sink of ["127.0.0.1", "::", "::1", "::ffff:127.0.0.1"]) {
      assert.strictEqual(
        parseImportLine(`${sink} ads.example`, "auto", "routed")[0].answer,
        undefined,
      );
    }
  });

  it("an import line gives no answer in a block, dns or blackhole group", () => {
    assert.deepStrictEqual(parseImportLine("10.8.0.5 nas.home", "auto", "none"), [
      { text: "nas.home", rule: "nas.home", type: "domain", isValid: true },
    ]);
  });

  it("a subnet name of a hosts line takes no address in a routing group", () => {
    const [line] = parseImportLine("10.8.0.5 10.0.0.0/8", "subnet", "routed");
    assert.strictEqual(line.type, "subnet");
    assert.strictEqual(line.answer, undefined);
    const [six] = parseImportLine("fd00::5 fd00::/8", "subnet6", "routed");
    assert.strictEqual(six.type, "subnet6");
    assert.strictEqual(six.answer, undefined);
  });

  it("localhost import lines give no rule", () => {
    for (const mode of ["hosts", "routed", "none"] as const) {
      assert.deepStrictEqual(parseImportLine("127.0.0.1 localhost", "auto", mode), []);
      assert.deepStrictEqual(
        parseImportLine("::1 ip6-localhost ip6-loopback LocalHost.LocalDomain", "auto", mode),
        [],
      );
      assert.deepStrictEqual(
        parseImportLine("255.255.255.255 broadcasthost local", "auto", mode),
        [],
      );
    }
    assert.deepStrictEqual(
      parseImportLine("10.8.0.5 localhost nas.home localhosts", "auto", "routed").map(
        (l) => l.rule,
      ),
      ["nas.home", "localhosts"],
    );
  });

  it("ipv6 header import lines give no rule", () => {
    for (const mode of ["hosts", "routed", "none"] as const) {
      for (const line of [
        "ff00::0 ip6-localnet",
        "ff00::0 ip6-mcastprefix",
        "ff02::1 ip6-allnodes",
        "ff02::2 IP6-AllRouters",
        "ff02::3 ip6-allhosts",
      ]) {
        assert.deepStrictEqual(parseImportLine(line, "auto", mode), []);
      }
    }
    assert.deepStrictEqual(
      parseImportLine("ff02::3 ip6-allhosts nas6.home", "auto", "routed").map((l) => l.rule),
      ["nas6.home"],
    );
  });

  it("an invalid line names its reason", () => {
    const reason = (line: string, type: string, mode: "hosts" | "routed" | "none") =>
      parseImportLine(line, type, mode).map((l) => [l.type, l.reason]);
    assert.deepStrictEqual(reason("10.0.0.2 good.lan bad..lan", "auto", "hosts"), [
      ["domain", undefined],
      ["INVALID", "name"],
    ]);
    assert.deepStrictEqual(reason("10.0.0.2 *.lan", "namespace", "routed"), [["INVALID", "type"]]);
    assert.deepStrictEqual(reason("nas.lan", "auto", "hosts"), [["INVALID", "hosts"]]);
    assert.deepStrictEqual(reason("a..b", "auto", "routed"), [["INVALID", "unknown"]]);
    assert.deepStrictEqual(reason("a..b", "domain", "routed"), [["INVALID", "type"]]);
    assert.deepStrictEqual(reason("nas.lan", "auto", "routed"), [["namespace", undefined]]);
    assert.deepStrictEqual(reason("# note", "auto", "routed"), [[null, undefined]]);
  });

  it("a reason reads in English and in Russian", () => {
    const reasons = ["name", "type", "hosts", "unknown"] as const;
    assert.deepStrictEqual(
      reasons.map((r) => reasonLabel(r, id)),
      [
        "not a domain name",
        "does not fit the chosen type",
        "needs an address, then names",
        "not a domain name, address or pattern",
      ],
    );
    assert.deepStrictEqual(
      reasons.map((r) => reasonLabel(r, tr)),
      [
        "это не домен",
        "не подходит к выбранному типу",
        "нужны адрес и домены после него",
        "не домен, не адрес и не шаблон",
      ],
    );
  });

  it("keeps a lone address a subnet guess outside a hosts group", () => {
    const [lone] = parseImportLine("10.0.0.2", "auto", "routed");
    assert.strictEqual(lone.type, "subnet");
    assert.strictEqual(lone.isValid, true);
    assert.strictEqual(lone.answer, undefined);
  });

  it("skips a comment line", () => {
    const [note] = parseImportLine("# 10.0.0.2 nas.lan", "auto", "hosts");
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
  const rule = {
    id: "0b000001",
    enable: true,
    rule: "nas.home",
    type: "domain",
    answer: "10.8.0.5",
  };

  it("a routing group keeps its answers on save", () => {
    const [kept, wg, chain] = sentOf([
      group("hosts", [rule]),
      group("nwg0", [{ ...rule, id: "0b000002" }], { id: "0a000002" }),
      group(["nwg0", "ppp0"], [{ ...rule, id: "0b000003" }], { id: "0a000003" }),
    ]).groups;
    assert.strictEqual(kept.rules[0].answer, "10.8.0.5");
    assert.strictEqual(wg.rules[0].answer, "10.8.0.5");
    assert.strictEqual(chain.rules[0].answer, "10.8.0.5");
  });

  it("a group moved to block drops its answers", () => {
    const sent = sentOf(
      ["block", "dns", "blackhole", ["dns"]].map((iface, i) =>
        group(iface, [{ ...rule, id: `0b00001${i}` }], { id: `0a00001${i}` }),
      ),
    ).groups;
    assert.deepStrictEqual(
      sent.map((g) => ["answer" in g.rules[0], g.rules[0].rule]),
      [
        [false, "nas.home"],
        [false, "nas.home"],
        [false, "nas.home"],
        [false, "nas.home"],
      ],
    );
  });

  it("a move counts the rules that lose an answer or a strategy in the other group", () => {
    const strategy = { tcp: "golden:3" };
    const rules = [
      { type: "domain", answer: "10.8.0.5" },
      { type: "domain", strategy },
      { type: "namespace", answer: "10.8.0.5", strategy },
      { type: "domain" },
      { type: "subnet", answer: "10.8.0.5", strategy },
    ];
    const lost = (from: string, to: string | string[]) =>
      lostByMove(rules, { interface: from }, { interface: to });
    const none = { rules: 0, fields: [] };
    assert.deepStrictEqual(lost("nwg0", "block"), { rules: 3, fields: ["answer", "strategy"] });
    assert.deepStrictEqual(lost("nwg0", "dns"), { rules: 3, fields: ["answer", "strategy"] });
    assert.deepStrictEqual(lost("nwg0", "hosts"), { rules: 2, fields: ["strategy"] });
    assert.deepStrictEqual(lost("hosts", "block"), { rules: 2, fields: ["answer"] });
    assert.deepStrictEqual(lost("nwg0", ["nwg1", "nwg2"]), none);
    assert.deepStrictEqual(lost("block", "dns"), none);
  });

  it("a subnet rule loses its answer, a domain rule beside it keeps one", () => {
    const g = withoutStaleAnswers(
      group("nwg0", [
        { ...rule, id: "0b000021", rule: "10.0.0.0/8", type: "subnet" },
        { ...rule, id: "0b000022", rule: "fd00::/8", type: "subnet6" },
        { ...rule, id: "0b000023" },
      ]),
    );
    assert.deepStrictEqual(
      g.rules.map((r) => r.answer),
      [undefined, undefined, "10.8.0.5"],
    );
  });

  it("drops cloudflare and turns a group route into the WAN on a hosts group", () => {
    const [g] = sentOf([
      group("hosts", [], {
        cloudflare: true,
        lists: [
          {
            id: "0c000001",
            url: "https://example.com/hosts",
            interval: 86400,
            fetchVia: "group",
            lastUpdate: 0,
            rulesTotal: 0,
            sync: { state: "idle", error: "", lastCheck: 0, cachedAt: 0 },
          },
        ],
      }),
    ]).groups;
    assert.strictEqual("cloudflare" in g, false);
    assert.strictEqual(g.lists[0].fetchVia, "wan");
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

  it("overlap treats 2001:DB8::1 and 2001:db8:0::1 as one answer", () => {
    const overlaps = computeOverlaps([
      og("g1", [rule("r1", "2001:DB8::1"), rule("r2", "2001:db8:0::1"), rule("r3", "2001:db8::2")]),
    ]);
    assert.strictEqual(overlaps.get("r2")?.ruleId, "r1");
    assert.strictEqual(overlaps.has("r3"), false);
  });

  it("overlap treats a name answer with or without its trailing dot as one answer", () => {
    const overlaps = computeOverlaps([
      og("g1", [rule("r1", "nas.home."), rule("r2", "NAS.home"), rule("r3", "nas.home.lan")]),
    ]);
    assert.strictEqual(overlaps.get("r2")?.ruleId, "r1");
    assert.strictEqual(overlaps.has("r3"), false);
  });

  it("overlap treats a name answer in any case, and one v4 form, as one answer", () => {
    const overlaps = computeOverlaps([
      og("g1", [
        rule("r1", "NAS.Home"),
        rule("r2", "nas.home"),
        rule("r3", "10.8.0.5"),
        rule("r4", "::ffff:10.8.0.5"),
      ]),
    ]);
    assert.strictEqual(overlaps.get("r2")?.ruleId, "r1");
    assert.strictEqual(overlaps.has("r4"), false);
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
  fakes: [],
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
    assert.strictEqual(resolverTag({ ...g, interface: ["hosts"] }, id), "DNS: own answers");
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
