import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const { findIcons, qureUrl } = await import("../../src/modules/groups/group-icon.ts");
const { QURE_BASE, QURE_ICONS } = await import("../../src/modules/groups/qure-icons.ts");
const { cloneGroupWithNewIds, groupsFromFile, toConfigPayload } =
  await import("../../src/modules/groups/groups-data.ts");
const processObj = (globalThis as unknown as { process?: { env?: unknown } }).process;
const env = processObj ? Object.getOwnPropertyDescriptor(processObj, "env") : undefined;
if (processObj) {
  Object.defineProperty(processObj, "env", { value: { NODE_ENV: "test" }, configurable: true });
}
const memory = new Map<string, string>();
Object.defineProperty(globalThis, "localStorage", {
  value: {
    getItem: (k: string) => memory.get(k) ?? null,
    setItem: (k: string, v: string) => memory.set(k, v),
  },
  configurable: true,
});
const { iconOnlyChanges } = await import("../../src/modules/groups/groups.svelte");
if (processObj && env) Object.defineProperty(processObj, "env", env);

const g = (id: string, extra = {}) =>
  ({ id, name: id, interface: "nwg0", enable: true, rules: [], lists: [], ...extra }) as any;

describe("the icon catalog", () => {
  it("is pinned to one Qure commit", () => {
    assert.match(
      QURE_BASE,
      /^https:\/\/cdn\.jsdelivr\.net\/gh\/Koolson\/Qure@[0-9a-f]{40}\/IconSet\/Color\/$/,
    );
  });

  it("holds only names the daemon takes, each once", () => {
    assert.ok(QURE_ICONS.length > 300);
    for (const name of QURE_ICONS) assert.match(name, /^[A-Za-z0-9._+&!-]{1,64}$/);
    assert.strictEqual(new Set(QURE_ICONS).size, QURE_ICONS.length);
  });

  it("is searched without regard to case and gives escaped URLs", () => {
    assert.deepStrictEqual(findIcons("  yOuTuBe ").slice(0, 1), ["YouTube"]);
    assert.ok(findIcons("youtube music").includes("YouTube_Music"));
    assert.strictEqual(findIcons("").length, QURE_ICONS.length);
    assert.deepStrictEqual(findIcons("zzzz-none"), []);
    assert.strictEqual(qureUrl("iQIYI&bilibili"), `${QURE_BASE}iQIYI%26bilibili.png`);
  });
});

describe("a group's icon in the data", () => {
  it("travels through export, import and a copy; a bad one is dropped alone", () => {
    const exported = JSON.stringify(toConfigPayload([g("aaaaaaa0", { icon: "YouTube" })]));
    const [back] = groupsFromFile("config.firc", exported);
    assert.strictEqual(back.icon, "YouTube");
    assert.strictEqual(cloneGroupWithNewIds(back).icon, "YouTube");
    const bad = JSON.stringify({ groups: [g("aaaaaaa1", { icon: "../x.png" }), g("aaaaaaa2")] });
    const groups = groupsFromFile("config.firc", bad);
    assert.strictEqual(groups.length, 2);
    assert.strictEqual(groups[0].icon, undefined);
  });
});

describe("iconOnlyChanges", () => {
  it("names the icons to set when they are all that changed", () => {
    const daemon = [
      g("a", { icon: "Netflix", live: true, active: "nwg0" }),
      g("b"),
      g("c", { icon: "X" }),
    ];
    const body = [g("a", { icon: "YouTube" }), g("b", { icon: "Telegram" }), g("c")];
    assert.deepStrictEqual(
      [...(iconOnlyChanges(body, daemon) ?? [])],
      [
        ["a", "YouTube"],
        ["b", "Telegram"],
        ["c", undefined],
      ],
    );
  });

  it("is null when anything else differs or nothing does", () => {
    const daemon = [g("a"), g("b")];
    assert.strictEqual(
      iconOnlyChanges([g("a", { icon: "Y" }), g("b", { name: "x" })], daemon),
      null,
    );
    assert.strictEqual(iconOnlyChanges([g("b"), g("a", { icon: "Y" })], daemon), null);
    assert.strictEqual(iconOnlyChanges([g("a", { icon: "Y" })], daemon), null);
    assert.strictEqual(
      iconOnlyChanges(
        [g("a", { icon: "Y", lists: [{ id: "l1", url: "u", interval: 1 }] }), g("b")],
        daemon,
      ),
      null,
    );
    assert.strictEqual(iconOnlyChanges([g("a"), g("b")], daemon), null);
  });
});
