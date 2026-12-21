import { expect, test, type Page } from "@playwright/test";

import { GroupsPage } from "./pages/GroupsPage";
import { signedIn } from "./pages/session";

const NONE = {
  source: "none",
  servers: [],
  health: { window: 600, total: 0, fallbacks: 0, last: 0, reason: "", resting: false, since: 0 },
};

const IFACES = [
  { id: "blackhole" },
  { id: "block" },
  { id: "dns" },
  { id: "hosts" },
  { id: "nwg0", name: "WARP", role: "tunnel" },
  { id: "tunvless1", name: "tunvless1", role: "tunnel" },
];

const STRATEGIES = [
  { id: "none", kind: "none", name: "", text: "" },
  ...[1, 2, 3, 10].map((n) => ({ id: `golden:${n}`, kind: "golden", name: "", text: "fake" })),
  ...[1, 2].map((n) => ({ id: `silver:${n}`, kind: "silver", name: "", text: "fake" })),
  ...[1, 2, 24].map((n) => ({ id: `quic:${n}`, kind: "quic", name: "", text: "" })),
  { id: "user:mine", kind: "user", name: "mine", text: "--lua-desync=multisplit:pos=1" },
];

const group = (
  id: string,
  name: string,
  iface: string | string[],
  rules: unknown[],
  extra = {},
) => ({
  id,
  name,
  interface: iface,
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules,
  resolver: NONE,
  live: true,
  ...extra,
});

const rule = (id: string, text: string, type = "domain", extra = {}) => ({
  id,
  enable: true,
  rule: text,
  type,
  ...extra,
});

type Refusal = { error: string; field: string; group: string } | null;

async function setup(page: Page, groups: Record<string, unknown>[], refusal: Refusal = null) {
  const daemon = { groups, puts: [] as any[], refusal };
  await signedIn(page);
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: IFACES } }));
  await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
  await page.route(/\/tunnels(\?.*)?$/, (route) =>
    route.fulfill({
      json: {
        tunnels: [
          { id: "dsy", device: "tunvless1", desync: true, enable: true },
          { id: "vl", device: "tunvless0", desync: false, enable: true },
        ],
      },
    }),
  );
  await page.route(/\/strategies(\?.*)?$/, (route) =>
    route.fulfill({ json: { strategies: STRATEGIES } }),
  );
  await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules(\?.*)?$/, (route) =>
    route.fulfill({
      json: {
        total: 1,
        matched: 1,
        offset: 0,
        rules: [{ id: "0c000001", enable: true, rule: "listed.example", type: "domain" }],
      },
    }),
  );
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const body = request.postDataJSON();
      daemon.puts.push(body);
      if (daemon.refusal) {
        await route.fulfill({ status: 400, json: daemon.refusal });
        return;
      }
      daemon.groups = body.groups.map((g: any) => ({ ...g, resolver: NONE, live: true }));
      await route.fulfill({ json: { groups: daemon.groups } });
      return;
    }
    await route.fulfill({ json: { groups: daemon.groups } });
  });
  await page.goto("/");
  await expect(page.locator(".group")).toHaveCount(groups.length);
  const groupsPage = new GroupsPage(page);
  for (let i = 0; i < groups.length; i++) await groupsPage.expandGroup(i);
  return { daemon, groupsPage };
}

const DESYNC = () =>
  group("0a000001", "Desync", "tunvless1", [
    rule("0b000001", "a.example"),
    rule("0b000002", "10.0.0.0/8", "subnet"),
  ]);

const ruleOf = (page: Page, groupIndex: number, ruleIndex: number) =>
  page.locator(".group").nth(groupIndex).locator(".rule").nth(ruleIndex);

async function pick(page: Page, row: ReturnType<typeof ruleOf>, proto: string, value: string) {
  await row.locator(`[data-strategy-${proto}] [data-select-trigger]`).click();
  await page.locator(`[data-select-item][data-value="${value}"]`).click();
}

test.describe("A rule's desync strategy", () => {
  test("pinning Golden 3 sends tcp only, and QUIC back to Auto drops the key", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [DESYNC()]);
    const row = ruleOf(page, 0, 0);
    await expect(row.locator("[data-rule-strategy]")).toHaveText("Strategy: auto");
    await expect(row.locator("[data-rule-strategy-error]")).toHaveCount(0);
    await row.locator("[data-rule-strategy]").click();
    await pick(page, row, "tcp", "golden:3");
    await expect(row.locator("[data-rule-strategy]")).toHaveText("TCP: Golden #3");
    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    const first = daemon.puts[0].groups[0].rules[0];
    expect(first.strategy).toEqual({ tcp: "golden:3" });
    expect("quic" in first.strategy).toBe(false);

    await pick(page, row, "quic", "quic:24");
    await pick(page, row, "quic", "auto");
    await pick(page, row, "tcp", "none");
    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(2);
    expect(daemon.puts[1].groups[0].rules[0].strategy).toEqual({ tcp: "none" });
  });

  test("the lists are in numeric order, QUIC holds only none and its rows, search narrows", async ({
    page,
  }) => {
    await setup(page, [DESYNC()]);
    const row = ruleOf(page, 0, 0);
    await row.locator("[data-rule-strategy]").click();
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    const shown = () =>
      page
        .locator("[data-select-item]:not([hidden])")
        .evaluateAll((items) => items.map((i) => i.getAttribute("data-value")));
    expect(await shown()).toEqual([
      "auto",
      "none",
      "golden:1",
      "golden:2",
      "golden:3",
      "golden:10",
      "silver:1",
      "silver:2",
      "user:mine",
    ]);
    await expect(page.locator('[data-select-item][data-value="golden:10"]')).toContainText(
      "Golden #10",
    );
    await page.keyboard.press("Escape");
    await row.locator("[data-strategy-quic] [data-select-trigger]").click();
    expect(await shown()).toEqual(["auto", "none", "quic:1", "quic:2", "quic:24"]);
    await page.keyboard.press("Escape");
    await row.locator("[data-strategy-search]").fill("silver");
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    expect(await shown()).toEqual(["silver:1", "silver:2"]);
  });

  test("no picker on a subnet rule, a list rule, or a group with no desync tunnel", async ({
    page,
  }) => {
    await setup(page, [
      group(
        "0a000001",
        "Desync",
        "tunvless1",
        [rule("0b000001", "a.example"), rule("0b000002", "10.0.0.0/8", "subnet")],
        {
          lists: [
            {
              id: "0e000001",
              url: "https://lists.example/l.txt",
              interval: 86400,
              rulesTotal: 1,
              sync: { state: "idle", error: "", lastCheck: 0 },
            },
          ],
        },
      ),
      group("0a000002", "Plain", ["nwg0", "tunvless0"], [rule("0b000003", "b.example")]),
    ]);
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy]")).toBeVisible();
    await expect(ruleOf(page, 0, 1).locator("[data-rule-strategy]")).toHaveCount(0);
    await expect(page.locator(".list-rule")).toHaveCount(1);
    await expect(page.locator(".list-rule [data-rule-strategy]")).toHaveCount(0);
    await expect(ruleOf(page, 1, 0)).toBeVisible();
    await expect(ruleOf(page, 1, 0).locator("[data-rule-strategy]")).toHaveCount(0);
  });

  test("a pin that cannot play shows the daemon's reason on the rule", async ({ page }) => {
    await setup(page, [
      group("0a000001", "Desync", "tunvless1", [
        rule("0b000001", "a.example", "domain", {
          strategy: { tcp: "user:gone" },
          strategyError: "strategy user:gone does not exist",
        }),
      ]),
    ]);
    const row = ruleOf(page, 0, 0);
    await expect(row.locator("[data-rule-strategy]")).toHaveText("TCP: gone");
    await expect(row.locator("[data-rule-strategy-error]")).toHaveText(
      "strategy user:gone does not exist",
    );
  });

  test("the daemon's refusal of a pin shows under that rule", async ({ page }) => {
    const { groupsPage } = await setup(page, [DESYNC()], {
      error: "strategy user:mine does not exist",
      field: "rules[0].strategy",
      group: "0a000001",
    });
    const row = ruleOf(page, 0, 0);
    await row.locator("[data-rule-strategy]").click();
    await pick(page, row, "tcp", "user:mine");
    await groupsPage.save();
    await expect(row.locator("[data-rule-strategy-refusal]")).toHaveText(
      "strategy user:mine does not exist",
    );
    await expect(ruleOf(page, 0, 1).locator("[data-rule-strategy-refusal]")).toHaveCount(0);
  });
});
