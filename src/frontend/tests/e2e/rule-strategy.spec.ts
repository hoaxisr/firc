import { expect, test, type Page } from "@playwright/test";

import { MockStrategies } from "../../dev/strategies";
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

let strategyFailures = 0;

const STRATEGIES = [
  { id: "none", kind: "none", name: "", text: "" },
  ...[1, 2, 3, 10].map((n) => ({
    id: `golden:${n}`,
    kind: "golden",
    name: "",
    text: "fake",
    parts: [{ kind: "fake", arg: `site${n}.example` }],
  })),
  ...[1, 2].map((n) => ({ id: `silver:${n}`, kind: "silver", name: "", text: "fake" })),
  ...[1, 2, 24].map((n) => ({
    id: `quic:${n}`,
    kind: "quic",
    name: "",
    text: "",
    parts: [
      { kind: "fake", arg: "www.google.com" },
      { kind: "times", arg: String(n + 1) },
      { kind: "split", arg: "sni+1,endhost-1" },
    ],
  })),
  {
    id: "user:mine",
    kind: "user",
    proto: "tcp",
    name: "mine",
    text: "--lua-desync=multisplit:pos=1",
  },
  {
    id: "user:udp",
    kind: "user",
    proto: "quic",
    name: "udp",
    text: "--filter-udp=443 --lua-desync=udplen",
  },
  {
    id: "",
    kind: "user",
    name: "Bad Name",
    text: "",
    error: "not a strategy name",
    code: "name",
    arg: "Bad Name",
  },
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

async function setup(
  page: Page,
  groups: Record<string, unknown>[],
  refusal: Refusal = null,
  tunnelFailures = 0,
) {
  strategyFailures = 0;
  const daemon = { groups, puts: [] as any[], refusal, tunnelFailures };
  await signedIn(page);
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: IFACES } }));
  await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
  await page.route(/\/tunnels(\?.*)?$/, (route) =>
    daemon.tunnelFailures-- > 0
      ? route.fulfill({ status: 500, json: { error: "down" } })
      : route.fulfill({
          json: {
            tunnels: [
              { id: "dsy", device: "tunvless1", desync: true, enable: true },
              { id: "vl", device: "tunvless0", desync: false, enable: true },
            ],
          },
        }),
  );
  await page.route(/\/strategies(\?.*)?$/, (route) =>
    strategyFailures-- > 0
      ? route.fulfill({ status: 500, json: { error: "down" } })
      : route.fulfill({ json: { strategies: STRATEGIES, running: true } }),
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

  test("the picker lists a strategy added while the page was open once it is reopened", async ({
    page,
  }) => {
    await setup(page, [DESYNC()]);
    const row = ruleOf(page, 0, 0);
    await row.locator("[data-rule-strategy]").click();
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    await expect(page.locator('[data-select-item][data-value="user:late"]')).toHaveCount(0);
    await page.keyboard.press("Escape");
    STRATEGIES.push({ id: "user:late", kind: "user", name: "late", text: "--lua-desync=x" });
    try {
      await row.locator("[data-rule-strategy]").click();
      await row.locator("[data-rule-strategy]").click();
      await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
      await expect(page.locator('[data-select-item][data-value="user:late"]')).toHaveCount(1);
    } finally {
      STRATEGIES.pop();
    }
  });

  test("a failed refresh with rows loaded shows no load error and keeps the options", async ({
    page,
  }) => {
    await setup(page, [DESYNC()]);
    const row = ruleOf(page, 0, 0);
    const loaded = page.waitForResponse((r) => /\/strategies(\?.*)?$/.test(r.url()));
    await row.locator("[data-rule-strategy]").click();
    expect((await loaded).status()).toBe(200);
    await expect(row.locator("[data-strategy-tcp] [data-select-trigger]")).toBeEnabled();
    await row.locator("[data-rule-strategy]").click();
    strategyFailures = 1;
    const refused = page.waitForResponse((r) => /\/strategies(\?.*)?$/.test(r.url()));
    await row.locator("[data-rule-strategy]").click();
    expect((await refused).status()).toBe(500);
    await expect(row.locator("[data-rule-strategy-panel]")).toBeVisible();
    await expect(row.getByText("Could not load strategies")).toHaveCount(0);
    await expect(row.locator("[data-strategy-tcp] [data-select-trigger]")).toBeEnabled();
  });

  test("the lists are in numeric order, QUIC holds only what is for it, search narrows", async ({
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
      "file:Bad Name",
    ]);
    await expect(page.locator('[data-select-item][data-value="file:Bad Name"]')).toHaveAttribute(
      "data-disabled",
      "",
    );
    await expect(page.locator('[data-select-item][data-value="golden:10"]')).toContainText(
      "Golden #10",
    );
    await expect(page.locator('[data-select-item][data-value="golden:10"]')).toContainText(
      "fake hello of site10.example",
    );
    await page.keyboard.press("Escape");
    await row.locator("[data-strategy-quic] [data-select-trigger]").click();
    expect(await shown()).toEqual(["auto", "none", "quic:1", "quic:2", "quic:24", "user:udp"]);
    await page.keyboard.press("Escape");
    await row.locator("[data-strategy-search]").fill("silver");
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    expect(await shown()).toEqual(["auto", "none", "silver:1", "silver:2"]);
    await page.keyboard.press("Escape");
    await row.locator("[data-strategy-search]").fill("site3.example");
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    expect(await shown()).toEqual(["auto", "none", "golden:3"]);
  });

  test("the picker says in Russian why an own strategy cannot be used", async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    await setup(page, [DESYNC()]);
    const row = ruleOf(page, 0, 0);
    await row.locator("[data-rule-strategy]").click();
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    const bad = page.locator('[data-select-item][data-value="file:Bad Name"]');
    await expect(bad).toHaveAttribute("data-disabled", "");
    await expect(bad.locator("[data-value^='Имя не подходит']")).toHaveCount(1);
  });

  for (const width of [1100, 375, 320]) {
    test(`a QUIC choice has its second line and fits ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 760 });
      await page.addInitScript(() =>
        localStorage.setItem("locale", JSON.stringify({ value: "ru" })),
      );
      await setup(page, [DESYNC()]);
      const row = ruleOf(page, 0, 0);
      await row.locator("[data-rule-strategy]").click();
      await row.locator("[data-strategy-quic] [data-select-trigger]").click();
      const item = page.locator('[data-select-item][data-value="quic:1"]');
      await expect(item).toHaveText(
        /QUIC №1\s*поддельное приветствие www\.google\.com, 2 раза, разрез после первой буквы имени сайта и перед последней/,
      );
      const spill = await page.locator("[data-select-content]").evaluate((el) => {
        const box = el.getBoundingClientRect();
        return [el, ...el.querySelectorAll("*")]
          .filter((x) => {
            const { left, right } = x.getBoundingClientRect();
            return left < 0 || right > Math.min(window.innerWidth, box.right) + 0.5;
          })
          .map((x) => x.className || x.tagName);
      });
      expect(spill).toEqual([]);
      await item.click();
      await expect(row.locator("[data-rule-strategy]")).toHaveText("QUIC: QUIC №1");
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
      ).toBeLessThanOrEqual(0);
    });
  }

  test("a list opens with a far choice in sight and does not move the page", async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 560 });
    const names = ["a", "b", "c", "d", "e", "f"].map((x, i) =>
      rule(`0b00000${i}`, `${x}.example`, "domain", { strategy: { quic: "quic:23" } }),
    );
    await setup(page, [group("0a000001", "Desync", "tunvless1", names)]);
    const mock = new MockStrategies({ own: [], files: [], now: () => 1790000000 });
    await page.route(/\/strategies(\?.*)?$/, (route) =>
      route.fulfill({ json: mock.rows([], true) }),
    );
    const row = ruleOf(page, 0, 0);
    await row.locator("[data-rule-strategy]").click();
    const trigger = row.locator("[data-strategy-quic] [data-select-trigger]");
    await expect(trigger).toHaveText("QUIC #23");
    const list = page.locator("[data-select-content]");
    const item = (value: string) => page.locator(`[data-select-item][data-value="${value}"]`);
    const at = () => page.evaluate(() => [window.scrollY, document.body.scrollTop]);
    expect(
      await page.evaluate(() => document.documentElement.scrollHeight - window.innerHeight),
    ).toBeGreaterThan(100);
    await trigger.scrollIntoViewIfNeeded();
    const before = await at();

    await trigger.click();
    await expect(item("quic:23")).toBeInViewport({ ratio: 1 });
    await expect(item("quic:23")).toHaveAttribute("data-highlighted", "");
    expect(await at()).toEqual(before);
    await page.keyboard.press("ArrowDown");
    await expect(item("quic:24")).toHaveAttribute("data-highlighted", "");
    await expect(item("quic:24")).toBeInViewport({ ratio: 1 });
    await list.evaluate((el) => (el.scrollTop = 0));
    await page.waitForTimeout(300);
    expect(await list.evaluate((el) => el.scrollTop)).toBe(0);

    await item("quic:4").click();
    await expect(trigger).toHaveText("QUIC #4");
    await trigger.click();
    await expect(item("quic:4")).toBeInViewport({ ratio: 1 });
    expect(await list.evaluate((el) => el.scrollTop)).toBe(0);
    await page.keyboard.press("Escape");

    await row.locator("[data-strategy-search]").fill("reverse");
    await trigger.click();
    await expect(item("auto")).toBeInViewport({ ratio: 1 });
    await expect(item("quic:24")).toBeVisible();
    await expect(item("quic:23")).toHaveCount(0);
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

  test("a name pinned differently elsewhere and a pin the tunnel lacks show on their rules", async ({
    page,
  }) => {
    await setup(page, [
      group("0a000001", "Desync", "tunvless1", [
        rule("0b000001", "a.example", "domain", {
          strategyError:
            "name a.example is pinned differently by groups Desync and Other on tunvless1",
        }),
        rule("0b000002", "b.example", "domain", {
          strategy: { tcp: "user:mine" },
          strategyError: "strategy user:mine is not loaded in tunvless1",
        }),
      ]),
    ]);
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy]")).toHaveText("Strategy: auto");
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy-error]")).toHaveText(
      "name a.example is pinned differently by groups Desync and Other on tunvless1",
    );
    await expect(ruleOf(page, 0, 1).locator("[data-rule-strategy-error]")).toHaveText(
      "strategy user:mine is not loaded in tunvless1",
    );
  });

  test("a pin stays reachable off a desync tunnel but never in a block group", async ({ page }) => {
    await setup(page, [
      group("0a000001", "Moved", "nwg0", [
        rule("0b000001", "a.example", "domain", {
          strategy: { tcp: "none" },
          strategyError: "no desync tunnel in the group's interfaces",
        }),
      ]),
      group(
        "0a000002",
        "Ads",
        "block",
        [rule("0b000002", "b.example", "domain", { strategy: { tcp: "none" } })],
        { block: "null" },
      ),
    ]);
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy]")).toHaveText("TCP: none");
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy-error]")).toHaveText(
      "no desync tunnel in the group's interfaces",
    );
    await expect(ruleOf(page, 1, 0)).toBeVisible();
    await expect(ruleOf(page, 1, 0).locator("[data-rule-strategy]")).toHaveCount(0);
  });

  test("a failed tunnels fetch is asked again by the next rule row", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [DESYNC()], null, 1);
    await expect.poll(() => daemon.tunnelFailures).toBe(0);
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy]")).toHaveCount(0);
    await groupsPage.addRuleToGroup(0);
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy]")).toBeVisible();
  });

  test("the daemon's refusal of a pin shows under that rule", async ({ page }) => {
    const { groupsPage } = await setup(
      page,
      [group("0a000002", "First", "tunvless1", [rule("0b000009", "c.example")]), DESYNC()],
      {
        error: "strategy user:mine does not exist",
        field: "rules[0].strategy",
        group: "0a000001",
      },
    );
    await expect(ruleOf(page, 0, 0)).toBeVisible();
    const row = ruleOf(page, 1, 0);
    await row.locator("[data-rule-strategy]").click();
    await pick(page, row, "tcp", "user:mine");
    await groupsPage.save();
    await expect(row.locator("[data-rule-strategy-refusal]")).toHaveText(
      "strategy user:mine does not exist",
    );
    await expect(ruleOf(page, 1, 1).locator("[data-rule-strategy-refusal]")).toHaveCount(0);
    await expect(ruleOf(page, 0, 0).locator("[data-rule-strategy-refusal]")).toHaveCount(0);
  });
});
