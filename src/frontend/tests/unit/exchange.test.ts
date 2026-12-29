import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import {
  groupKey,
  keptInterface,
  listKeyOf,
  mergeExchange,
  needsTarget,
  pick,
  readExchange,
  ruleKeyOf,
  strategyKey,
  worksOtherwise,
  writeExchange,
  type Exchange,
  type MergeWith,
} from "../../src/modules/groups/exchange.ts";
import { parseConfig, type Group } from "../../src/types.ts";

const group = (over: Record<string, unknown> = {}): Group =>
  parseConfig(
    JSON.stringify({
      groups: [
        {
          id: "00000001",
          name: "Video",
          interface: "nwg0",
          enable: true,
          devices: { allow: ["mac:aa:bb:cc:dd:ee:ff"], deny: [] },
          resolve: { tunnel: true, server: "10.8.0.1" },
          check: "https://example.com/ok",
          rules: [],
          lists: [],
          ...over,
        },
      ],
    }),
  ).groups[0];

const rule = (text: string, over: Record<string, unknown> = {}) => ({
  id: "0000000a",
  enable: true,
  type: "namespace",
  rule: text,
  ...over,
});

const list = (url: string, over: Record<string, unknown> = {}) => ({
  id: "0000000b",
  url,
  interval: 3600,
  fetchVia: "tunnel1",
  rulesTotal: 9,
  ...over,
});

const allOf = (groups: Group[], strategies: string[] = []) =>
  new Set([
    ...groups.flatMap((g, i) => [
      groupKey(i),
      ...g.rules.map((_, r) => ruleKeyOf(i, r)),
      ...g.lists.map((_, l) => listKeyOf(i, l)),
    ]),
    ...strategies.map(strategyKey),
  ]);

const written = (groups: Group[], full = false) =>
  JSON.parse(JSON.stringify(writeExchange(groups, allOf(groups), [], [], full))).groups;

const read = (value: unknown, name = "config.firc") => readExchange(name, JSON.stringify(value));

const texts = (g: { rules: { rule: string }[] }) => g.rules.map((r) => r.rule);

describe("picking parts of a file", () => {
  it("takes the group with its first child and lets it go with the last", () => {
    let picks = pick(new Set(), ["g1/r0", "g1/r2"], true);
    assert.deepStrictEqual([...picks].sort(), ["g1", "g1/r0", "g1/r2"]);
    picks = pick(picks, ["g1/r0"], false);
    assert.deepStrictEqual([...picks].sort(), ["g1", "g1/r2"]);
    assert.deepStrictEqual([...pick(picks, ["g1/r2"], false)], []);
  });

  it("does not take group 1 for group 11", () => {
    const picks = pick(new Set(["g1", "g1/r0", "g11", "g11/r0"]), ["g1/r0"], false);
    assert.deepStrictEqual([...picks].sort(), ["g11", "g11/r0"]);
  });

  it("lets a strategy whose name begins with g go alone", () => {
    assert.deepStrictEqual([...pick(new Set(["g0", "s:g"]), ["s:g"], false)], ["g0"]);
  });
});

describe("a written file", () => {
  it("names nothing of this router without the checkbox", () => {
    const [g] = written([
      group({
        rules: [rule("a.com", { autolist: "2026", comment: "why", enable: false })],
        lists: [list("https://x.com/1")],
        icon: "tv",
      }),
    ]);
    assert.deepStrictEqual(g, {
      name: "Video",
      interface: "",
      enable: true,
      cloudflare: false,
      icon: "tv",
      rules: [{ enable: false, type: "namespace", rule: "a.com", comment: "why" }],
      lists: [{ url: "https://x.com/1", interval: 3600 }],
    });
  });

  it("carries interface, devices, resolver, check and routes with the checkbox", () => {
    const [g] = written(
      [
        group({
          interface: ["nwg0", "nwg1"],
          rules: [rule("a.com", { autolist: "2026", autolistByDomain: true })],
          lists: [list("https://x.com/1")],
        }),
      ],
      true,
    );
    assert.deepStrictEqual(g, {
      name: "Video",
      interface: ["nwg0", "nwg1"],
      enable: true,
      devices: { allow: ["mac:aa:bb:cc:dd:ee:ff"], deny: [] },
      resolve: { tunnel: true, server: "10.8.0.1" },
      cloudflare: false,
      check: "https://example.com/ok",
      rules: [
        {
          enable: true,
          type: "namespace",
          rule: "a.com",
          autolist: "2026",
          autolistByDomain: true,
        },
      ],
      lists: [{ url: "https://x.com/1", interval: 3600, fetchVia: "tunnel1" }],
    });
  });

  for (const [kind, resolve] of [
    ["block", undefined],
    ["blackhole", undefined],
    ["hosts", undefined],
    ["dns", { tunnel: true, server: "https://dns.example/q" }],
  ] as const) {
    it(`keeps what makes a ${kind} group`, () => {
      const [g] = written([
        group({ interface: kind, resolve: { tunnel: true, server: "https://dns.example/q" } }),
      ]);
      assert.strictEqual(g.interface, kind);
      assert.deepStrictEqual(g.resolve, resolve);
      assert.strictEqual("devices" in g, false);
    });
  }

  it("holds the ticked rules, lists and groups only", () => {
    const groups = [
      group({
        rules: [rule("a.com"), rule("b.com"), rule("c.com")],
        lists: [list("https://x.com/1"), list("https://x.com/2")],
      }),
      group({ name: "Other", rules: [rule("d.com")] }),
    ];
    const file = writeExchange(groups, new Set(["g0", "g0/r0", "g0/r2", "g0/l1"]), [], [], false);
    const [g, ...more] = file.groups as Group[];
    assert.deepStrictEqual(texts(g), ["a.com", "c.com"]);
    assert.deepStrictEqual(
      g.lists.map((l) => l.url),
      ["https://x.com/2"],
    );
    assert.strictEqual(more.length, 0);
    assert.deepStrictEqual(Object.keys(file), ["groups"]);
  });

  it("cuts a pin to a strategy left behind and keeps the rest of the rule", () => {
    const groups = [
      group({
        rules: [
          rule("a.com", { strategy: { tcp: "user:left", quic: "quic:3" } }),
          rule("b.com", { strategy: { tcp: "user:left" } }),
          rule("c.com", { strategy: { tcp: "user:taken" } }),
          rule("d.com", { strategy: { tcp: "golden:5" } }),
        ],
      }),
    ];
    const own = ["left", "taken"].map((name) => ({ name, text: name, files: [`${name}.bin`] }));
    const decoys = ["left.bin", "taken.bin"].map((name) => ({ name, data: "AA==" }));
    const file = writeExchange(groups, allOf(groups, ["taken"]), own, decoys, false);
    assert.deepStrictEqual(
      (file.groups[0] as Group).rules.map((r) => r.strategy),
      [{ quic: "quic:3" }, undefined, { tcp: "user:taken" }, { tcp: "golden:5" }],
    );
    assert.deepStrictEqual(file.strategies, [own[1]]);
    assert.deepStrictEqual(file.files, [decoys[1]]);
  });

  for (const full of [false, true]) {
    it(`reads back as it was written${full ? " with interfaces" : ""}`, () => {
      const groups = [
        group({
          rules: [
            rule("a.com", { comment: "why" }),
            rule("1.2.3.0/24", { type: "subnet", proto: "tcp", ports: "443" }),
          ],
          lists: [list("https://x.com/1")],
        }),
        group({ name: "Ads", interface: "block", block: "nxdomain" }),
      ];
      const own = [{ name: "mine", text: "--lua-desync=x", files: ["own.bin"] }];
      const decoys = [{ name: "own.bin", data: "AAEC" }];
      const text = JSON.stringify(
        writeExchange(groups, allOf(groups, ["mine"]), own, decoys, full),
      );
      const back = readExchange("config.firc", text);
      assert.deepStrictEqual(
        back.groups.map((g) => [g.name, g.interface, g.full, g.block, texts(g)]),
        [
          ["Video", full ? "nwg0" : "", full, undefined, ["a.com", "1.2.3.0/24"]],
          ["Ads", "block", full, "nxdomain", []],
        ],
      );
      assert.strictEqual(back.groups[0].rules[1].ports, "443");
      assert.deepStrictEqual([back.strategies, back.files], [own, decoys]);
      assert.strictEqual(parseConfig(text).groups.length, 2);
    });
  }
});

describe("a read file", () => {
  it("takes the first strategy of a name and skips the broken ones", () => {
    const file = read({
      groups: [],
      strategies: [
        { name: "a", text: "one" },
        { name: "a", text: "two" },
        { name: "no-text" },
        { name: "Bad Name", text: "x" },
        { name: "__proto__", text: "x" },
        null,
        { name: "b", text: "x", files: ["f.bin", 5] },
      ],
      files: [
        { name: "f.bin", data: "AA==" },
        { name: "f.bin", data: "AQ==" },
        { name: "../f", data: "AA==" },
        { name: "empty", data: "" },
        { name: "odd", data: "*" },
        { name: "big", data: btoa("a".repeat(8193)) },
        { name: "g" },
        7,
      ],
    });
    assert.deepStrictEqual(file.strategies, [
      { name: "a", text: "one", files: [] },
      { name: "b", text: "x", files: ["f.bin"] },
    ]);
    assert.deepStrictEqual(file.files, [{ name: "f.bin", data: "AA==" }]);
  });

  it("has no strategies when they are not a list", () => {
    const file = read({ groups: [], strategies: { name: "a", text: "x" }, files: "f" });
    assert.deepStrictEqual([file.strategies, file.files], [[], []]);
  });

  it("drops blank rules and a list without an address", () => {
    const [g] = read({
      groups: [{ name: "A", interface: "", rules: [rule(" "), rule("a.com")], lists: [list("")] }],
    }).groups;
    assert.deepStrictEqual([texts(g), g.lists.length], [["a.com"], 0]);
  });

  it("is a full copy only by its devices, for the right group of an upside-down file", () => {
    const groups = [
      { name: "A", interface: "nwg0", devices: { allow: [], deny: [] }, rules: [] },
      { name: "B", interface: "nwg0", rules: [] },
    ];
    const told = (name: string) => read({ groups }, name).groups.map((g) => [g.name, g.full]);
    assert.deepStrictEqual(told("config.firc"), [
      ["A", true],
      ["B", false],
    ]);
    assert.deepStrictEqual(told("x.mtrickle"), [
      ["B", false],
      ["A", true],
    ]);
  });

  it("lets a group go without an interface", () => {
    assert.strictEqual(read({ groups: [{ name: "A", rules: [] }] }).groups[0].interface, "");
  });

  it("may hold strategies alone", () => {
    const strategies = [{ name: "a", text: "x" }];
    assert.deepStrictEqual(read({ strategies }).groups, []);
    assert.throws(() => read({ strategies: "a" }));
  });

  it("holds as many strategies and decoys as a router can", () => {
    const many = Array.from({ length: 70 }, (_, i) => ({ name: `s${i}`, text: "x", data: "AA==" }));
    const { strategies, files } = read({ groups: [], strategies: many, files: many });
    assert.deepStrictEqual([strategies.length, files.length], [64, 32]);
  });

  it("does not take the settings of a router from a group without devices", () => {
    const told = {
      name: "A",
      resolve: { tunnel: false, server: "10.0.0.1" },
      check: "https://x.com/ok",
      rules: [rule("a.com", { autolist: "tls" })],
    };
    const [routed, dns] = read({
      groups: [
        { ...told, interface: "nwg0" },
        { ...told, name: "B", interface: "dns" },
      ],
    }).groups;
    assert.deepStrictEqual(routed.resolve, { tunnel: true, server: "" });
    assert.strictEqual(routed.check, undefined);
    assert.strictEqual("autolist" in routed.rules[0], false);
    assert.strictEqual(dns.resolve.server, "10.0.0.1");
  });

  it("says each rule and list once and mends an odd interval", () => {
    const { groups } = read({
      groups: [
        {
          name: "A",
          rules: [rule("a.com"), rule("a.com", { comment: "again" })],
          lists: [list("https://x.com/1", { interval: -5 }), list(" https://x.com/1 ")],
        },
        { name: "B", rules: [rule("a.com")], lists: [list("https://x.com/1")] },
      ],
    });
    assert.deepStrictEqual(groups.map(texts), [["a.com"], ["a.com"]]);
    assert.deepStrictEqual(
      groups.map((g) => g.lists.map((l) => l.interval)),
      [[86400], []],
    );
  });
});

const HERE = {
  interfaces: new Set(["nwg0", "nwg1", "tunvless3"]),
  tunnels: new Set(["tunnel1"]),
  desync: new Set(["tunvless3"]),
};

const merge = (mine: Group[], file: Exchange, how: Partial<MergeWith> = {}) =>
  mergeExchange(mine, file, {
    picks: allOf(file.groups),
    modes: new Map(),
    target: "nwg1",
    pins: new Map(),
    canPin: () => true,
    here: HERE,
    ...how,
  });

const fileOf = (groups: Group[], full = false, strategies: Exchange["strategies"] = []) =>
  read({ ...writeExchange(groups, allOf(groups), [], [], full), strategies });

const replace = new Map([["00000002", "replace" as const]]);

describe("a new group of a file", () => {
  it("goes after mine to the chosen interface", () => {
    const mine = [group({ name: "Mine" })];
    const { groups, fresh, touched } = merge(mine, fileOf([group({ rules: [rule("a.com")] })]));
    assert.deepStrictEqual(
      groups.map((g) => [g.name, g.interface]),
      [
        ["Mine", "nwg0"],
        ["Video", "nwg1"],
      ],
    );
    assert.strictEqual(groups[0], mine[0]);
    assert.deepStrictEqual([fresh, touched], [[groups[1].id], []]);
    assert.strictEqual("full" in groups[1], false);
    assert.deepStrictEqual(groups[1].devices, { allow: [], deny: [] });
  });

  it("keeps the interfaces that are here", () => {
    const kept = (iface: string | string[]) => keptInterface({ interface: iface }, HERE);
    assert.strictEqual(kept("nwg0"), "nwg0");
    assert.strictEqual(kept(["gone", "nwg1"]), "nwg1");
    assert.deepStrictEqual(kept(["nwg1", "gone", "nwg0"]), ["nwg1", "nwg0"]);
    assert.strictEqual(kept(["gone"]), "");
    assert.strictEqual(kept(""), "");
    assert.strictEqual(kept("block"), "block");
    assert.strictEqual(kept(["nwg0", "nwg0"]), "nwg0");
    assert.strictEqual(kept(["nwg0", "block"]), "nwg0");
    assert.strictEqual(kept(["gone", "block"]), "");
  });

  it("leaves the devices, DNS and check of a router whose interfaces are not here", () => {
    const [here, gone] = ["nwg0", "gone"].map((iface) => {
      const file = fileOf(
        [group({ interface: iface, resolve: { tunnel: true, server: "10.8.0.1" } })],
        true,
      );
      return merge([], file).groups[0];
    });
    assert.deepStrictEqual(here.devices.allow, ["mac:aa:bb:cc:dd:ee:ff"]);
    assert.strictEqual(here.check, "https://example.com/ok");
    assert.deepStrictEqual(
      [gone.interface, gone.devices, gone.resolve, gone.check],
      ["nwg1", { allow: [], deny: [] }, { tunnel: true, server: "" }, undefined],
    );
  });

  it("falls back to the WAN for a list whose route is not here", () => {
    const lists = ["tunnel1", "tunnel9", "iface:nwg0", "iface:gone", "group", "wan"].map((via, i) =>
      list(`https://x.com/${i}`, { fetchVia: via }),
    );
    const { groups } = merge([], fileOf([group({ lists })], true));
    assert.deepStrictEqual(
      groups[0].lists.map((l) => l.fetchVia),
      ["tunnel1", "wan", "iface:nwg0", "wan", "group", "wan"],
    );
  });

  it("holds a rule told twice once, and one name with two answers twice", () => {
    const { groups } = merge(
      [],
      fileOf([
        group({
          interface: "hosts",
          rules: [
            rule("nas.lan", { type: "domain", answer: "10.0.0.2" }),
            rule("nas.lan", { type: "domain", answer: "fd00::2" }),
            rule("nas.lan", { type: "domain", answer: "10.0.0.2" }),
          ],
        }),
      ]),
    );
    assert.deepStrictEqual(
      groups[0].rules.map((r) => r.answer),
      ["10.0.0.2", "fd00::2"],
    );
    assert.strictEqual(new Set(groups[0].rules.map((r) => r.id)).size, 2);
  });
});

describe("a group of a file that I have", () => {
  const mine = () => [
    group({ name: "First" }),
    group({
      id: "00000002",
      name: "video ",
      rules: [rule("a.com", { comment: "mine", enable: false })],
      lists: [list("https://x.com/1", { fetchVia: "wan" })],
    }),
  ];
  const theirs = {
    interface: "nwg1",
    enable: false,
    devices: { allow: [], deny: [] },
    resolve: { tunnel: false, server: "" },
    check: "",
    icon: "tv",
    rules: [
      rule("b.com"),
      rule("a.com", { comment: "theirs" }),
      rule("10.0.0.0/8", { type: "subnet" }),
      rule("10.0.0.0/8", { type: "subnet", proto: "tcp", ports: "443" }),
    ],
    lists: [list("https://x.com/1"), list("https://x.com/2")],
  };

  it("gains what it lacks and nothing else, from a full file too", () => {
    const before = mine();
    const was = structuredClone(before);
    const { groups, fresh, touched } = merge(before, fileOf([group(theirs)], true));
    const [first, g] = groups;
    assert.deepStrictEqual(before, was);
    assert.strictEqual(first, before[0]);
    assert.deepStrictEqual(texts(g), ["a.com", "b.com", "10.0.0.0/8", "10.0.0.0/8"]);
    assert.strictEqual(g.rules[0], before[1].rules[0]);
    assert.strictEqual(g.lists[0], before[1].lists[0]);
    assert.strictEqual(g.lists[1].url, "https://x.com/2");
    const { rules: _r, lists: _l, ...rest } = g;
    const { rules: _wr, lists: _wl, ...wasRest } = was[1];
    assert.deepStrictEqual(rest, wasRest);
    assert.deepStrictEqual([fresh, touched], [[], [was[1].id]]);
  });

  it("stays the same object when it lacks nothing", () => {
    const before = mine();
    const { groups, touched } = merge(before, fileOf([group({ rules: [rule("a.com")] })]));
    assert.strictEqual(groups[1], before[1]);
    assert.deepStrictEqual(touched, []);
  });

  it("gives its rules and lists up when replaced, and nothing more", () => {
    const before = mine();
    const { groups } = merge(before, fileOf([group(theirs)]), { modes: replace });
    const g = groups[1];
    assert.deepStrictEqual(texts(g), ["b.com", "a.com", "10.0.0.0/8", "10.0.0.0/8"]);
    assert.strictEqual(g.rules[1].comment, "theirs");
    assert.strictEqual(g.lists[0], before[1].lists[0]);
    assert.deepStrictEqual(
      [g.id, g.name, g.interface, g.enable, g.devices, g.resolve, g.check, g.icon],
      [
        before[1].id,
        "video ",
        "nwg0",
        true,
        before[1].devices,
        before[1].resolve,
        "https://example.com/ok",
        undefined,
      ],
    );
  });

  it("is put back whole from a full file", () => {
    const { groups } = merge(mine(), fileOf([group(theirs)], true), { modes: replace });
    const g = groups[1];
    assert.deepStrictEqual(
      [g.name, g.interface, g.enable, g.devices, g.resolve, g.check, g.icon],
      [
        "video ",
        "nwg1",
        false,
        { allow: [], deny: [] },
        { tunnel: false, server: "" },
        undefined,
        "tv",
      ],
    );
  });

  it("keeps its interface, devices and DNS when the one told is not here", () => {
    const file = fileOf([group({ ...theirs, interface: "gone" })], true);
    const { groups } = merge(mine(), file, { modes: replace });
    const { rules, lists: _l, ...rest } = groups[1];
    const { rules: _wr, lists: _wl, ...was } = mine()[1];
    assert.deepStrictEqual(rest, was);
    assert.strictEqual(rules.length, 4);
  });

  it("meets one group of its name, the next of the file meets the next of mine", () => {
    const file = fileOf([
      group({ rules: [rule("b.com")] }),
      group({ name: "VIDEO", rules: [rule("b.com"), rule("c.com")] }),
    ]);
    assert.deepStrictEqual(merge(mine(), file).groups.map(texts), [
      [],
      ["a.com", "b.com"],
      ["b.com", "c.com"],
    ]);
    const twins = [...mine(), group({ id: "00000003" })];
    assert.deepStrictEqual(merge(twins, file, { modes: replace }).groups.map(texts), [
      [],
      ["b.com"],
      ["b.com", "c.com"],
    ]);
  });

  it("is a new one when mine went while the dialog was open", () => {
    const { groups } = merge([mine()[0]], fileOf([group(theirs)]), { modes: replace });
    assert.deepStrictEqual(
      groups.map((g) => [g.name, g.interface]),
      [
        ["First", "nwg0"],
        ["Video", "nwg1"],
      ],
    );
  });

  it("is not matched by its name alone when it does another thing", () => {
    const file = fileOf([group({ name: "Video", interface: "block", rules: [rule("b.com")] })]);
    const { groups, touched } = merge(mine(), file);
    assert.deepStrictEqual(
      groups.map((g) => [g.name, g.interface]),
      [
        ["First", "nwg0"],
        ["video ", "nwg0"],
        ["Video", "block"],
      ],
    );
    assert.deepStrictEqual(touched, []);
  });

  it("does not match two groups without a name", () => {
    const file = fileOf([group({ name: " ", rules: [rule("b.com")] })]);
    assert.strictEqual(merge([group({ name: "" })], file).groups.length, 2);
  });
});

describe("a namesake of a file's group", () => {
  it("works differently only when none of mine is of its kind", () => {
    const mine = [group({ interface: "block" }), group({ name: "Both", interface: "block" })];
    const all = [...mine, group({ name: "Both" })];
    assert.deepStrictEqual(
      ["video", "Both", "None", ""].map((name) => worksOtherwise(all, group({ name }))),
      [true, false, false, false],
    );
  });
});

describe("a list of a file", () => {
  const lists = (g: Group) => g.lists.map((l) => l.url);

  it("is not taken when another group has it, of mine or of the file", () => {
    const mine = [group({ name: "Mine", lists: [list("https://x.com/1 ")] })];
    const file = fileOf([
      group({ lists: ["1", "2", "2"].map((n) => list(`https://x.com/${n}`)) }),
      group({ name: "Next", lists: ["2", "3"].map((n) => list(`https://x.com/${n}`)) }),
    ]);
    assert.deepStrictEqual(merge(mine, file).groups.slice(1).map(lists), [
      ["https://x.com/2"],
      ["https://x.com/3"],
    ]);
  });

  it("is free for a new group once the group that had it is replaced", () => {
    const mine = [group({ id: "00000002", lists: [list("https://x.com/1")] })];
    const file = fileOf([
      group({ name: "New", lists: [list("https://x.com/1")] }),
      group({ rules: [rule("a.com")] }),
    ]);
    const { groups } = merge(mine, file, { modes: replace });
    assert.deepStrictEqual(groups.map(lists), [[], ["https://x.com/1"]]);
  });
});

describe("the interface to choose", () => {
  const needs = (g: Record<string, unknown>, full: boolean, mine: Group[] = []) => {
    const file = fileOf([group(g)], full);
    return needsTarget(mine, file, allOf(file.groups), HERE);
  };

  it("is asked for a ticked new routed group that brings none", () => {
    assert.strictEqual(needs({}, false), true);
    assert.strictEqual(needs({}, true), false);
    assert.strictEqual(needs({ interface: "gone" }, true), true);
    assert.strictEqual(needs({ interface: "block" }, false), false);
    assert.strictEqual(needs({}, false, [group()]), false);
    const file = fileOf([group()]);
    assert.strictEqual(needsTarget([], file, new Set(), HERE), false);
  });
});

describe("the pins of a file", () => {
  const pinned = (...ids: string[]) =>
    group({ rules: ids.map((tcp, i) => rule(`${i}.com`, { strategy: { tcp } })) });
  const carried = [{ name: "a", text: "x", files: [] }];
  const pinsIn = (g: Group) => g.rules.map((r) => r.strategy?.tcp);
  const raw = (g: Group, full: boolean) => ({
    ...read({ groups: [] }),
    groups: [{ ...g, interface: full ? "tunvless3" : "", full }],
    strategies: carried,
  });
  const target = "tunvless3";

  it("follow a strategy to its name here and fall off with one left behind", () => {
    const { groups, unpinned } = merge([], raw(pinned("user:a", "golden:5", "user:b"), false), {
      pins: new Map([["user:a", "user:a-2"]]),
      target,
    });
    assert.deepStrictEqual(pinsIn(groups[0]), ["user:a-2", "golden:5", undefined]);
    assert.strictEqual(unpinned, 1);
  });

  it("of a full copy stay with a strategy the file does not carry", () => {
    const { groups, unpinned } = merge([], raw(pinned("user:a", "user:b"), true), { target });
    assert.deepStrictEqual(pinsIn(groups[0]), [undefined, "user:b"]);
    assert.strictEqual(unpinned, 1);
  });

  it("fall off a strategy this router does not have for that protocol", () => {
    const g = group({
      rules: [
        rule("a.com", { strategy: { tcp: "golden:99", quic: "quic:3" } }),
        rule("b.com", { strategy: { tcp: "quic:3" } }),
      ],
    });
    const { groups, unpinned } = merge([], raw(g, false), {
      target,
      canPin: (id, proto) => id === "quic:3" && proto === "quic",
    });
    assert.deepStrictEqual(
      groups[0].rules.map((r) => r.strategy),
      [{ quic: "quic:3" }, undefined],
    );
    assert.strictEqual(unpinned, 2);
  });

  it("fall off outside a group with a desync tunnel", () => {
    const file = raw(pinned("golden:5"), false);
    const one = (iface: string | string[]) => merge([], file, { target: iface });
    assert.deepStrictEqual(pinsIn(one("nwg0").groups[0]), [undefined]);
    assert.strictEqual(one("nwg0").unpinned, 1);
    assert.deepStrictEqual(pinsIn(one(["nwg0", "tunvless3"]).groups[0]), ["golden:5"]);
    const mine = [group({ interface: "tunvless3" })];
    assert.deepStrictEqual(pinsIn(merge(mine, file, { target: "nwg0" }).groups[0]), ["golden:5"]);
  });
});
