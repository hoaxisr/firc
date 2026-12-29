import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import generatedRegistry from "../../../../tools/icon-registry/v1.json" with { type: "json" };
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const { findIcons, iconUrl, parseIconRegistry, fetchIconRegistryText } =
  await import("../../src/modules/groups/group-icon.ts");
const { QURE_BASE, QURE_ICONS } = await import("../../src/modules/groups/qure-icons.ts");
const { cloneGroupWithNewIds, groupsFromFile, withoutStale } =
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

const sentOf = (groups: Group[]) => ({ groups: groups.map(withoutStale) });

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
    assert.deepStrictEqual(findIcons(QURE_ICONS, "  yOuTuBe ").slice(0, 1), ["YouTube"]);
    assert.ok(findIcons(QURE_ICONS, "youtube music").includes("YouTube_Music"));
    assert.strictEqual(findIcons(QURE_ICONS, "").length, QURE_ICONS.length);
    assert.deepStrictEqual(findIcons(QURE_ICONS, "zzzz-none"), []);
    assert.strictEqual(iconUrl("iQIYI&bilibili"), `${QURE_BASE}iQIYI%26bilibili.png`);
  });

  const ids = [
    "YouTube",
    "orz3.Color!YouTube",
    "blackmatrix7.qure!color!YouTube",
    "dashboard.svg!youtube",
    "simpleicons.youtube",
    "lucide.gamepad-2",
  ];

  it("searches all sources and keeps variants distinct", () => {
    assert.deepStrictEqual(findIcons(ids, "you tube"), ids.slice(0, 5));
    assert.deepStrictEqual(findIcons(ids, "GAMEPAD_2"), ["lucide.gamepad-2"]);
  });

  it("resolves stored ids without a registry and confines requests to pinned asset paths", () => {
    assert.match(iconUrl(ids[1])!, /Orz-3\/mini\/[0-9a-f]{40}\/Color\/YouTube\.png$/);
    assert.match(iconUrl(ids[2])!, /\/icon\/qure\/color\/YouTube\.png$/);
    assert.match(iconUrl(ids[3])!, /\/svg\/youtube\.svg$/);
    assert.match(iconUrl(ids[4])!, /\/icons\/youtube\.svg$/);
    assert.match(iconUrl(ids[5])!, /\/icons\/gamepad-2\.svg$/);
    for (const id of [
      "orz3.Color!..!test",
      "lucide.https://example.org/a",
      "lucide.a%2Fb",
      "orz3.Color!!x",
      "orz3." + "a".repeat(64),
    ]) {
      assert.strictEqual(iconUrl(id), undefined, id);
    }
  });

  it("accepts every generated icon and preserves the exact legacy Qure list", () => {
    const all = parseIconRegistry(generatedRegistry);
    assert.deepStrictEqual(all.slice(0, QURE_ICONS.length), QURE_ICONS);
    assert.ok(all.length > 10_000);
    assert.match(
      iconUrl("blackmatrix7.!7e61a32c175a7c07f754d6fc538909c2")!,
      /\/dark\/%EF%BC%8A0\.3\.png$/,
    );
  });

  it("bounds chunked responses and rejects invalid UTF-8 before JSON parsing", async () => {
    const realFetch = globalThis.fetch;
    try {
      globalThis.fetch = () => Promise.resolve(new Response(new Uint8Array(513)));
      await assert.rejects(
        fetchIconRegistryText("https://example.test/registry", 512),
        /too large/,
      );
      globalThis.fetch = () => Promise.resolve(new Response(new Uint8Array([0xff])));
      await assert.rejects(fetchIconRegistryText("https://example.test/registry", 512), TypeError);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("rejects malformed entries and duplicate IDs as one invalid registry", () => {
    assert.deepStrictEqual(parseIconRegistry(ids), ids);
    for (const invalid of [
      null,
      {},
      [17],
      [...ids, ids[1]],
      ["blackmatrix7.qure!..!test"],
      ["unknown.YouTube"],
    ]) {
      assert.throws(() => parseIconRegistry(invalid));
    }
  });
});

describe("a group's icon in the data", () => {
  it("travels through export, import and a copy; a bad one is dropped alone", () => {
    for (const icon of [
      "YouTube",
      "orz3.Color!Telegram",
      "blackmatrix7.qure!color!YouTube",
      "dashboard.svg!youtube",
      "simpleicons.youtube",
      "lucide.gamepad-2",
    ]) {
      const exported = JSON.stringify(sentOf([g("aaaaaaa0", { icon })]));
      const [back] = groupsFromFile("config.firc", exported);
      assert.strictEqual(back.icon, icon);
      assert.strictEqual(cloneGroupWithNewIds(back).icon, icon);
    }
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
