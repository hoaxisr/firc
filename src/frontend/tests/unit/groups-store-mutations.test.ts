import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

type Rule = {
  id: string;
  enable: boolean;
  name: string;
  rule: string;
  type: string;
};

type Group = {
  id: string;
  name: string;
  interface: string;
  enable: boolean;
  rules: Rule[];
};

const createMemoryStorage = () => {
  const store = new Map<string, string>();

  return {
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
    removeItem(key: string) {
      store.delete(key);
    },
    clear() {
      store.clear();
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    get length() {
      return store.size;
    },
  };
};

const patchGlobal = (key: string, value: unknown) => {
  const original = Object.getOwnPropertyDescriptor(globalThis, key);
  Object.defineProperty(globalThis, key, {
    value,
    configurable: true,
    writable: true,
  });

  return () => {
    if (original) {
      Object.defineProperty(globalThis, key, original);
      return;
    }
    delete (globalThis as any)[key];
  };
};

const restoreLocalStorage = patchGlobal("localStorage", createMemoryStorage());
type ProcessLike = { env?: unknown };
const processObj = (globalThis as unknown as { process?: ProcessLike }).process;
const originalProcessEnvDescriptor = processObj
  ? Object.getOwnPropertyDescriptor(processObj, "env")
  : undefined;
if (processObj) {
  Object.defineProperty(processObj, "env", {
    value: { NODE_ENV: "test" },
    configurable: true,
    writable: true,
  });
}
const { GroupsStore, acceptedRegexes, invalidRulesByGroup, mergeOutside } =
  await import("../../src/modules/groups/groups.svelte");
const { answer, confirmation } = await import("../../src/utils/confirm.svelte");
if (processObj) {
  if (originalProcessEnvDescriptor) {
    Object.defineProperty(processObj, "env", originalProcessEnvDescriptor);
  } else {
    delete processObj.env;
  }
}
restoreLocalStorage();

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

const createStore = (groups: Group[] = []) => {
  const store = new GroupsStore();
  store.data.splice(0, store.data.length, ...structuredClone(groups));
  store.dataRevision = 0;
  store.dataLoaded = true;
  store.open_state = {};
  for (const group of store.data) {
    store.open_state[group.id] = false;
  }
  return store;
};

const groupIds = (store: InstanceType<typeof GroupsStore>) => store.data.map((group) => group.id);
const ruleIds = (store: InstanceType<typeof GroupsStore>, groupIndex: number) =>
  store.data[groupIndex]?.rules.map((rule) => rule.id) ?? [];

const withPatchedGlobal = async <T>(key: string, value: unknown, action: () => T | Promise<T>) => {
  const restore = patchGlobal(key, value);
  try {
    return await action();
  } finally {
    restore();
  }
};

describe("GroupsStore mutations and validation", () => {
  it("invalidRules names malformed rules and rules with only a comment or a protocol, not blank rows", () => {
    const groups = [
      makeGroup("g1", [makeRule("ok"), makeRule("empty", ""), makeRule("bad", "a..b")]),
      makeGroup("g2", [makeRule("fine")]),
      makeGroup("g3", [
        { ...makeRule("noted", ""), comment: "todo" },
        { ...makeRule("ported", ""), type: "subnet", proto: "tcp" },
      ]),
    ];
    assert.deepStrictEqual(
      [...invalidRulesByGroup(groups).entries()],
      [
        ["g1", ["bad"]],
        ["g3", ["noted", "ported"]],
      ],
    );
  });

  it("invalidRules asks a hosts group's rules for an answer and no subnet, a routing group's answer to be well formed", () => {
    const answered = (rid: string, answer: string | undefined, type = "domain") => ({
      ...makeRule(rid),
      type,
      ...(answer === undefined ? {} : { answer }),
    });
    const groups = [
      {
        ...makeGroup("h1", [
          answered("v4", "10.0.0.2"),
          answered("v6", "fd00::2"),
          answered("alias", "nas.example.com"),
          answered("none", undefined),
          answered("spaced", "a b"),
          { ...answered("net", "10.0.0.2"), rule: "10.0.0.0/8", type: "subnet" },
          { ...makeRule("blank", ""), answer: "10.0.0.2" },
        ]),
        interface: "hosts",
      },
      {
        ...makeGroup("h2", [answered("listed", undefined)]),
        interface: ["hosts"] as unknown as string,
      },
      makeGroup("g1", [answered("stale", "a b"), answered("plain", undefined)]),
      { ...makeGroup("b1", [answered("blocked", "a b")]), interface: "block" },
    ];
    assert.deepStrictEqual(
      [...invalidRulesByGroup(groups).entries()],
      [
        ["h1", ["none", "spaced", "net", "blank"]],
        ["h2", ["listed"]],
        ["g1", ["stale"]],
      ],
    );
  });

  it("a sink answer is invalid in a routing group but not in a hosts group", () => {
    const answered = (rid: string, answer: string, type = "domain", pattern = `${rid}.lan`) => ({
      ...makeRule(rid, pattern),
      type,
      answer,
    });
    const rules = () => [
      answered("zero", "0.0.0.0"),
      answered("loop", "127.0.0.53"),
      answered("v6", "::1"),
      answered("mapped", "::ffff:127.0.0.1"),
      answered("real", "10.8.0.5"),
      answered("alias", "localhost"),
      answered("net", "0.0.0.0", "subnet", "10.0.0.0/8"),
    ];
    const groups = [
      { ...makeGroup("wg", rules()), interface: "nwg0" },
      { ...makeGroup("chain", rules()), interface: ["nwg0", "ppp0"] as unknown as string },
      { ...makeGroup("h1", rules().slice(0, 6)), interface: "hosts" },
      { ...makeGroup("d1", rules()), interface: "dns" },
      { ...makeGroup("x1", rules()), interface: "blackhole" },
    ];
    assert.deepStrictEqual(
      [...invalidRulesByGroup(groups).entries()],
      [
        ["wg", ["zero", "loop", "v6", "mapped"]],
        ["chain", ["zero", "loop", "v6", "mapped"]],
      ],
    );
  });

  it("a DSCP rule is invalid in a block, dns or hosts group, on or off", () => {
    const marked = (iface: string | string[]) => ({
      ...makeGroup(String(iface), [
        { ...makeRule("on", "46"), type: "dscp" },
        { ...makeRule("off", "46"), type: "dscp", enable: false },
      ]),
      interface: iface as string,
    });
    const groups = ["block", "dns", "hosts", "blackhole", "ppp0", ["nwg0", "ppp0"]].map(marked);
    assert.deepStrictEqual(
      [...invalidRulesByGroup(groups).entries()],
      [
        ["block", ["on", "off"]],
        ["dns", ["on", "off"]],
        ["hosts", ["on", "off"]],
      ],
    );
  });

  it("a DSCP rule takes a number from 1 to 63 and no protocol", () => {
    const marked = (id: string, value: string, extra = {}) => ({
      ...makeRule(id, value),
      type: "dscp",
      ...extra,
    });
    const rules = [
      marked("last", "63"),
      marked("zero", "0"),
      marked("over", "64"),
      marked("proto", "46", { proto: "udp" }),
      marked("stale", "46", { answer: "not an answer" }),
    ];
    assert.deepStrictEqual(
      [...invalidRulesByGroup([{ ...makeGroup("g1", rules), interface: "nwg0" }]).entries()],
      [["g1", ["zero", "over", "proto"]]],
    );
  });

  it("a regex the daemon accepted stays valid until its text changes", () => {
    const pcre = (id: string, pattern: string): Rule => ({
      ...makeRule(id, pattern),
      type: "regex",
    });
    const saved = [makeGroup("g1", [pcre("named", "(?P<n>a)"), makeRule("dom", "(?|a|b)")])];
    const accepted = acceptedRegexes(saved);
    assert.deepStrictEqual([...accepted], ["(?P<n>a)"]);
    const now = [
      makeGroup("g1", [pcre("named", "(?P<n>a)"), pcre("branch", "(?|a|b)")]),
      makeGroup("g2", [pcre("copy", "(?P<n>a)")]),
    ];
    assert.deepStrictEqual(
      [...invalidRulesByGroup(now).entries()],
      [
        ["g1", ["named", "branch"]],
        ["g2", ["copy"]],
      ],
    );
    assert.deepStrictEqual([...invalidRulesByGroup(now, accepted).entries()], [["g1", ["branch"]]]);
  });

  it("markDataRevision increments revision counter", () => {
    const store = createStore();
    store.markDataRevision();
    store.markDataRevision();
    assert.strictEqual(store.dataRevision, 2);
  });

  // Catches a group added before the list arrives or after it failed, which the load or a save would then clobber.
  it("nothing is added while the list is not loaded or failed to load", async () => {
    const store = createStore();
    store.dataLoaded = false;
    await store.addGroup();
    store.applyExchange({ groups: [makeGroup("g1")], fresh: ["g1"], touched: [] });
    assert.strictEqual(store.data.length, 0);
    store.dataLoaded = true;
    store.fetchError = true;
    await store.addGroup();
    assert.strictEqual(store.data.length, 0);
  });

  // Catches the toolbar reading every group as open, or the open-all loop stopping short.
  it("anyShownOpen is true while one group is open and setShownOpen moves every group", async () => {
    const store = createStore([makeGroup("g1"), makeGroup("g2"), makeGroup("g3")]);
    assert.strictEqual(store.anyShownOpen, false);

    store.open_state.g2 = true;
    assert.strictEqual(store.anyShownOpen, true);

    await store.setShownOpen(false);
    assert.deepStrictEqual(store.open_state, { g1: false, g2: false, g3: false });
    assert.strictEqual(store.anyShownOpen, false);

    await store.setShownOpen(true);
    assert.deepStrictEqual(store.open_state, { g1: true, g2: true, g3: true });
  });

  // Catches opening all skipping the retry a single open gives a list whose page failed.
  it("setShownOpen(true) lets a failed list page load again", async () => {
    const store = createStore([
      { ...makeGroup("g1"), lists: [{ id: "0a0a0a0a", url: "https://l.example/x" }] } as Group,
    ]);
    store.lists.pageState["g1/0a0a0a0a"] = { failed: true } as any;

    await store.setShownOpen(true);

    assert.strictEqual(store.lists.pageState["g1/0a0a0a0a"].failed, false);
  });

  it("addGroup prepends group, adds default rule and opens it", async () => {
    const store = createStore([makeGroup("g1", [makeRule("r1")])]);

    await withPatchedGlobal("document", { querySelector: () => null }, async () => {
      await store.addGroup();
    });

    assert.strictEqual(store.data.length, 2);
    assert.strictEqual(store.data[0].rules.length, 1);
    assert.strictEqual(store.open_state[store.data[0].id], true);
    assert.deepStrictEqual(groupIds(store).slice(1), ["g1"]);
    assert.strictEqual(store.dataRevision, 2);
  });

  // Catches a declined dialog deleting, a dialog not naming the group and its rule count, or a delete of whatever moved into the index while it was open.
  it("deleteGroup asks, names the group, and removes the one it asked about", async () => {
    const store = createStore([makeGroup("g1", [makeRule("r1"), makeRule("r2")]), makeGroup("g2")]);
    store.open_state.g1 = true;
    store.open_state.g2 = true;

    const declined = store.deleteGroup(0);
    assert.strictEqual(confirmation.current?.title, "Delete group «group-g1»?");
    assert.match(confirmation.current?.message ?? "", /\b2 rules\b/);
    answer(false);
    await declined;
    assert.deepStrictEqual(groupIds(store), ["g1", "g2"]);
    assert.strictEqual(store.dataRevision, 0);

    const accepted = store.deleteGroup(0);
    store.changeGroupIndex(0, 1, "after");
    answer(true);
    await accepted;
    assert.deepStrictEqual(groupIds(store), ["g2"]);
    assert.strictEqual("g1" in store.open_state, false);
  });

  it("changeGroupIndex supports before/after and clamps target indexes", () => {
    const store = createStore([makeGroup("a"), makeGroup("b"), makeGroup("c")]);

    store.changeGroupIndex(0, 2, "before");
    assert.deepStrictEqual(groupIds(store), ["b", "a", "c"]);

    store.changeGroupIndex(0, 99, "after");
    assert.deepStrictEqual(groupIds(store), ["a", "c", "b"]);

    store.changeGroupIndex(0, 0, "before");
    assert.deepStrictEqual(groupIds(store), ["a", "c", "b"]);
    assert.strictEqual(store.dataRevision, 2);
  });

  it("handleGroupSlotDrop applies group reorder semantics", () => {
    const store = createStore([makeGroup("a"), makeGroup("b"), makeGroup("c")]);

    store.handleGroupSlotDrop(
      { group_id: "a", group_index: 0, name: "group-a", count: 0 },
      { group_index: 2, insert: "before" },
    );

    assert.deepStrictEqual(groupIds(store), ["b", "a", "c"]);
    assert.strictEqual(store.dataRevision, 1);
  });

  it("addRuleToGroup prepends and marks rules invalid for empty fields", async () => {
    const store = createStore([makeGroup("g1", [makeRule("r1")])]);

    await store.addRuleToGroup(0, makeRule("r2", ""), false);
    assert.deepStrictEqual(ruleIds(store, 0), ["r2", "r1"]);
    assert.strictEqual(store.dataRevision, 1);

    await store.addRuleToGroup(99, makeRule("r3"), false);
    assert.deepStrictEqual(ruleIds(store, 0), ["r2", "r1"]);
    assert.strictEqual(store.dataRevision, 1);
  });

  // Catches the block group pushed last (below the owner it must beat), saved, closed, or a routing one.
  it("createBlockGroup puts an unsaved block group first", async () => {
    const store = createStore();
    store.tracker.reset(structuredClone([makeGroup("g1", [makeRule("r1")])]) as any);
    assert.strictEqual(store.tracker.isDirty, false, "fixture: clean");

    const id = await store.createBlockGroup("Блокировка · Phone", {
      allow: ["mac:aa:00:00:00:00:03"],
      deny: [],
    });

    assert.deepStrictEqual(groupIds(store), [id, "g1"]);
    const created = store.data[0] as any;
    assert.strictEqual(created.name, "Блокировка · Phone");
    assert.strictEqual(created.interface, "block");
    assert.strictEqual(created.block, "null");
    assert.strictEqual(created.enable, true);
    assert.deepStrictEqual(created.devices, { allow: ["mac:aa:00:00:00:00:03"], deny: [] });
    assert.deepStrictEqual(created.rules, []);
    assert.strictEqual(store.open_state[id], true);
    assert.strictEqual(store.tracker.isDirtyWithin(store.data[0]), true);
    assert.strictEqual(store.tracker.isDirtyWithin(store.data[1]), false);
    assert.strictEqual(store.canSave, true);

    store.dataLoaded = false;
    assert.strictEqual(await store.createBlockGroup("x", { allow: [], deny: [] }), "");
    assert.strictEqual(store.data.length, 2);
  });

  const create = (store: InstanceType<typeof GroupsStore>, position?: "start" | "end") =>
    withPatchedGlobal("document", { querySelector: () => null }, () =>
      store.createGroupFromDialog(dialogPayload(position) as any),
    );

  const dialogPayload = (position?: "start" | "end") => ({
    name: "New",
    interface: "eth0",
    devices: { allow: [], deny: [] },
    resolve: { tunnel: false, server: "", fallback: true },
    cloudflare: false,
    ...(position ? { position } : {}),
  });

  it("createGroupFromDialog carries the check URL, and omits an empty one", async () => {
    const store = createStore([]);
    await withPatchedGlobal("document", { querySelector: () => null }, async () => {
      await store.createGroupFromDialog({ ...dialogPayload(), check: "https://a.example/" } as any);
      await store.createGroupFromDialog({ ...dialogPayload(), check: "" } as any);
    });
    const checks = store.data.map((g: any) => g.check);
    assert.deepStrictEqual(checks, ["https://a.example/", undefined]);
  });

  // Catches: createGroupFromDialog pushing last whatever the chosen position.
  it("a group created at the start is first", async () => {
    const store = createStore([makeGroup("g1"), makeGroup("g2")]);
    await create(store, "start");
    assert.strictEqual(store.data.length, 3);
    assert.strictEqual(store.data[0].name, "New");
    assert.deepStrictEqual(groupIds(store).slice(1), ["g1", "g2"]);
  });

  // Catches: the default or "end" moving the group to the front.
  it("a group created at the end is last", async () => {
    for (const position of ["end", undefined] as const) {
      const store = createStore([makeGroup("g1"), makeGroup("g2")]);
      await create(store, position);
      assert.strictEqual(store.data[2].name, "New");
      assert.deepStrictEqual(groupIds(store).slice(0, 2), ["g1", "g2"]);
    }
  });

  // Catches: a group added at the start being hidden by the active search.
  it("a group added at the start while searching stays visible", async () => {
    const store = createStore([makeGroup("g1")]);
    Object.defineProperty(store, "searchActive", { value: true });
    Object.defineProperty(store, "normalizedSearch", { value: "zzz" });
    const forced: string[] = [];
    const original = store.forceVisibleGroup.bind(store);
    store.forceVisibleGroup = (id: string) => {
      forced.push(id);
      original(id);
    };
    await create(store, "start");
    assert.deepStrictEqual(forced, [store.data[0].id]);
  });

  // Catches a second copy of a held name, or a disabled copy left off instead of switched on.
  it("blockName skips a name the group holds and switches a disabled one on", async () => {
    const store = createStore([
      makeGroup("g1", [makeRule("r1", "ya.ru"), { ...makeRule("r2", "vk.com"), enable: false }]),
    ]);
    await store.blockName("g1", "ya.ru");
    assert.deepStrictEqual(ruleIds(store, 0), ["r1", "r2"]);
    await store.blockName("g1", "vk.com");
    assert.deepStrictEqual(ruleIds(store, 0), ["r1", "r2"]);
    assert.strictEqual(store.data[0].rules[1].enable, true);
    assert.strictEqual(store.dataRevision, 1);
    await store.blockName("g1", "new.example");
    assert.deepStrictEqual(store.data[0].rules[0], {
      ...store.data[0].rules[0],
      rule: "new.example",
      type: "domain",
      enable: true,
    });
    assert.strictEqual(store.data[0].rules.length, 3);
    await store.blockName("nope", "x.example");
    assert.strictEqual(store.data[0].rules.length, 3);
  });

  it("deleteRuleFromGroup removes by index and keeps out-of-range behavior", () => {
    const store = createStore([makeGroup("g1", [makeRule("r1"), makeRule("r2"), makeRule("r3")])]);

    store.deleteRuleFromGroup(0, 1);
    assert.deepStrictEqual(ruleIds(store, 0), ["r1", "r3"]);
    assert.strictEqual(store.dataRevision, 1);

    store.deleteRuleFromGroup(0, 99);
    assert.deepStrictEqual(ruleIds(store, 0), ["r1", "r3"]);
    assert.strictEqual(store.dataRevision, 2);
  });

  it("changeRuleIndex reorders rules inside and across groups", () => {
    const store = createStore([
      makeGroup("g1", [makeRule("a"), makeRule("b"), makeRule("c")]),
      makeGroup("g2", [makeRule("d")]),
    ]);

    store.changeRuleIndex(0, 0, 0, 2, "c", "before");
    assert.deepStrictEqual(ruleIds(store, 0), ["b", "a", "c"]);

    store.changeRuleIndex(0, 0, 1, 0, "d", "after");
    assert.deepStrictEqual(ruleIds(store, 0), ["a", "c"]);
    assert.deepStrictEqual(ruleIds(store, 1), ["d", "b"]);
    assert.strictEqual(store.dataRevision, 2);
  });

  it("the duplicate menu counts only the copies that are on", () => {
    const off = (id: string) => ({ ...makeRule(id, "twin.example"), enable: false });
    const devices = { allow: [], deny: [] };
    const store = createStore([
      { ...makeGroup("g1", [makeRule("a", "twin.example"), off("b")]), devices },
      { ...makeGroup("g2", [makeRule("c", "twin.example")]), devices },
      { ...makeGroup("g3", [makeRule("d", "twin.example")]), devices, enable: false },
    ]);
    store.refreshDuplicateRuleIds();
    const menu = (id: string) =>
      store.getDuplicateConflictsForGroup(id).map((c: any) => [c.ruleId, c.totalRulesWithSameKey]);
    assert.deepStrictEqual(menu("g1"), []);
    assert.deepStrictEqual(menu("g2"), [
      ["a", 2],
      ["c", 2],
    ]);
    assert.deepStrictEqual(menu("g3"), []);
  });

  it("moveRules puts the chosen rules last in the target, in their order and unchanged", () => {
    const marked = { ...makeRule("d"), autolist: "x.d.example.com", answer: "10.0.0.1" };
    const store = createStore([
      makeGroup("g1", [makeRule("a"), makeRule("b"), makeRule("c"), marked]),
      makeGroup("g2", [makeRule("e")]),
    ]);

    assert.strictEqual(store.moveRules("g1", new Set(["d", "b", "gone"]), "g2"), 2);
    assert.deepStrictEqual(ruleIds(store, 0), ["a", "c"]);
    assert.deepStrictEqual(ruleIds(store, 1), ["e", "b", "d"]);
    assert.deepStrictEqual(structuredClone({ ...store.data[1].rules[2] }), marked);

    assert.strictEqual(store.moveRules("g1", new Set(["a"]), "nope"), 0);
    assert.strictEqual(store.moveRules("g1", new Set(["c"]), "g1"), 0);
    assert.strictEqual(store.moveRules("g1", new Set(["gone"]), "g2"), 0);
    assert.deepStrictEqual(ruleIds(store, 0), ["a", "c"]);
  });

  it("a rule kept in sight under a search stays in sight after moveRules", () => {
    const store = createStore([
      makeGroup("g1", [makeRule("a"), makeRule("b")]),
      makeGroup("g2", [makeRule("c")]),
    ]);
    Object.defineProperty(store, "normalizedSearch", { value: "nothing-matches" });
    store.forceVisibleRule("g1", "a");
    store.moveRules("g1", new Set(["a", "b"]), "g2");
    store.searchIndex = store.data.map((g: any) => ({
      id: g.id,
      nameLower: g.name,
      rules: g.rules.map((r: any) => ({ id: r.id, patternLower: r.rule, commentLower: "" })),
    }));
    store.searchIndexRevision = store.dataRevision;
    store.performSearch();
    assert.deepStrictEqual(structuredClone(store.visibleGroups), [
      { group_index: 1, ruleIndices: [1] },
    ]);
  });

  it("setRulesComment writes one cleaned comment to the chosen rules and an empty one clears", () => {
    const store = createStore([
      makeGroup("g1", [makeRule("a"), { ...makeRule("b"), comment: "old" } as Rule, makeRule("c")]),
    ]);
    const comments = () => store.data[0].rules.map((r: any) => r.comment);

    store.setRulesComment("g1", new Set(["a", "b"]), "  Meta\nCDN ");
    assert.deepStrictEqual(comments(), ["Meta CDN", "Meta CDN", undefined]);
    assert.strictEqual(store.dataRevision, 1);

    store.setRulesComment("g1", new Set(["b"]), "   ");
    assert.deepStrictEqual(comments(), ["Meta CDN", undefined, undefined]);
  });

  it("sortGroupRules and restoreGroupRulesOrder update order with return flags", () => {
    const store = createStore([
      makeGroup("g1", [makeRule("r1", "beta.example.com"), makeRule("r2", "alpha.example.com")]),
    ]);
    const initial = ruleIds(store, 0);

    const sorted = store.sortGroupRules(0, "asc");
    assert.strictEqual(sorted, true);
    assert.deepStrictEqual(ruleIds(store, 0), ["r2", "r1"]);

    const restored = store.restoreGroupRulesOrder(0, initial);
    assert.strictEqual(restored, true);
    assert.deepStrictEqual(ruleIds(store, 0), initial);

    const failed = store.restoreGroupRulesOrder(0, ["missing"]);
    assert.strictEqual(failed, false);
  });

  it("an import touches the merged groups and opens the new ones", () => {
    const store = createStore([makeGroup("kept"), makeGroup("mine", [makeRule("r1")])]);
    const [kept, mine] = JSON.parse(JSON.stringify(store.data)) as Group[];
    store.tracker.reset([kept, mine]);
    const merged = [kept, { ...mine, rules: [...mine.rules, makeRule("r2")] }];
    assert.strictEqual(store.tracker.isDirty, false);
    store.applyExchange({ groups: merged, fresh: [], touched: ["mine"] });
    assert.strictEqual(store.tracker.isDirty, true);
    assert.strictEqual(store.tracker.isDirtyWithin(store.data[0]), false);
    assert.strictEqual(store.tracker.isDirtyWithin(store.data[1]), true);
    store.applyExchange({ groups: [...merged, makeGroup("new")], fresh: ["new"], touched: [] });
    assert.deepStrictEqual(groupIds(store), ["kept", "mine", "new"]);
    assert.deepStrictEqual(ruleIds(store, 1), ["r1", "r2"]);
    assert.deepStrictEqual(store.open_state, { kept: false, mine: false, new: true });
    assert.strictEqual(store.dataRevision, 2);
  });

  it("addRulesToGroup prepends rules and no-ops for empty or invalid target", async () => {
    const store = createStore([makeGroup("g1", [makeRule("r1")])]);

    await store.addRulesToGroup(0, []);
    assert.deepStrictEqual(ruleIds(store, 0), ["r1"]);
    assert.strictEqual(store.dataRevision, 0);

    await store.addRulesToGroup(0, [makeRule("r2"), makeRule("r3")]);
    assert.deepStrictEqual(ruleIds(store, 0), ["r2", "r3", "r1"]);
    assert.strictEqual(store.dataRevision, 1);

    await store.addRulesToGroup(99, [makeRule("r4")]);
    assert.deepStrictEqual(ruleIds(store, 0), ["r2", "r3", "r1"]);
    assert.strictEqual(store.dataRevision, 1);
  });
});

describe("mergeOutside", () => {
  const r = (id: string, extra = {}) => ({ id, rule: id, type: "domain", enable: true, ...extra });
  const g = (id: string, rules: any[], extra = {}) =>
    ({ id, name: id, interface: "nwg0", enable: true, rules, ...extra }) as any;
  const merge = (current: any[], base: any[], daemon: any[]) =>
    mergeOutside(structuredClone(current), structuredClone(base), structuredClone(daemon));
  const ids = (groups: any[]) => groups.map((x) => [x.id, x.rules.map((y: any) => y.id)]);

  /* catches: a save putting back a rule the daemon added or removed since the load */
  it("rules: daemon additions and removals in, the operator's own kept", () => {
    const base = [g("a", [r("r1"), r("r2"), r("r3")])];
    const current = [g("a", [r("r1"), r("r3"), r("mine")])];
    const daemon = [g("a", [r("r1"), r("r2"), r("out")])];
    assert.deepStrictEqual(ids(merge(current, base, daemon)), [["a", ["r1", "mine", "out"]]]);
  });

  /* catches: an id-only merge switching an automatic-list rule back on and dropping its marker */
  it("a rule the daemon changed in place takes the daemon's fields the operator left alone", () => {
    const base = [g("a", [r("r1", { autolist: "h" }), r("r2")])];
    const current = [g("a", [r("r1", { autolist: "h" }), r("r2", { rule: "edited" })])];
    const daemon = [
      g("a", [r("r1", { autolist: "h", enable: false }), r("r2", { enable: false })]),
    ];
    const [a] = merge(current, base, daemon);
    assert.deepStrictEqual(a.rules[0], r("r1", { autolist: "h", enable: false }));
    assert.deepStrictEqual(a.rules[1], r("r2", { rule: "edited", enable: false }));
  });

  /* catches: a removed rule coming back, or an edited one lost, when the daemon deleted it */
  it("a rule the daemon deleted goes unless the operator changed it", () => {
    const base = [g("a", [r("r1"), r("r2")])];
    const current = [g("a", [r("r1"), r("r2", { rule: "edited" })])];
    const [a] = merge(current, base, [g("a", [])]);
    assert.deepStrictEqual(a.rules, [r("r2", { rule: "edited" })]);
  });

  /* catches: groups the daemon created or deleted overwritten, or the operator's choice undone */
  it("groups: born and lost on the daemon, created and deleted by the operator", () => {
    const base = [g("a", []), g("b", []), g("c", []), g("d", [])];
    const current = [g("a", []), g("c", [], { name: "renamed" }), g("d", []), g("new", [])];
    const daemon = [
      g("a", [], { live: true, liveReason: "x", active: "nwg0", interfaces: [] }),
      g("b", []),
      g("born", [r("x")], { live: true }),
    ];
    const out = merge(current, base, daemon);
    assert.deepStrictEqual(
      out.map((x: any) => x.id),
      ["a", "c", "new", "born"],
    );
    assert.strictEqual(out[1].name, "renamed");
    assert.ok(out.every((x: any) => !("live" in x) && !("interfaces" in x)));
  });

  /* catches: a list group another tab deleted put back because a sync changed its state here */
  it("a list group lost on the daemon goes although its sync state changed here", () => {
    const list = {
      id: "0a0a0a0a",
      url: "https://l/x.txt",
      interval: 86400,
      rulesTotal: 3,
      sync: { state: "idle" },
    };
    const base = [g("a", [], { lists: [list] })];
    const current = [
      g("a", [], { lists: [{ ...list, rulesTotal: 9, sync: { state: "fetching" } }] }),
    ];
    assert.deepStrictEqual(merge(current, base, []), []);
  });

  /* catches: group fields from the daemon ignored, or the operator's edit of a field lost */
  it("group fields: the daemon's where the operator left a field, the operator's where changed", () => {
    const base = [g("a", [], { name: "A", enable: true, devices: { allow: [], deny: [] } })];
    const current = [g("a", [], { name: "mine", enable: true, devices: { allow: [], deny: [] } })];
    const daemon = [
      g("a", [], { name: "theirs", enable: false, devices: { allow: ["x"], deny: [] } }),
    ];
    const [a] = merge(current, base, daemon);
    assert.strictEqual(a.name, "mine");
    assert.strictEqual(a.enable, false);
    assert.deepStrictEqual(a.devices, { allow: ["x"], deny: [] });
  });
});
