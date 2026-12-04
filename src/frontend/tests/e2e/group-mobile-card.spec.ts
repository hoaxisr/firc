import { expect, test, type Locator, type Page } from "@playwright/test";

import { fixtureGroup, LIST, openGroups } from "./pages/groups-fixture";

const RESOLVER = {
  source: "group",
  servers: ["https://dns.google/dns-query"],
  health: { window: 600, total: 20, fallbacks: 3, last: 0, reason: "", resting: false, since: 0 },
};

const groups = () => [
  fixtureGroup("0f200001", "Slack"),
  fixtureGroup("0f200002", "Whatsapp", {
    lists: [{ ...LIST, rulesTotal: 2 }],
    resolver: RESOLVER,
  }),
  fixtureGroup("0f200003", "Long", { interface: "nwg9" }),
];

async function open(page: Page) {
  const daemon = await openGroups(page, groups());
  await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules/, (route) =>
    route.fulfill({
      json: {
        total: 2,
        matched: 2,
        offset: 0,
        rules: [{ id: "x1", enable: true, rule: "whatsapp.com", type: "namespace" }],
      },
    }),
  );
  return daemon;
}

const card = (page: Page, i: number) => page.locator(".group").nth(i);
const box = async (l: Locator) => (await l.boundingBox())!;
const midY = (b: { y: number; height: number }) => b.y + b.height / 2;

test.describe("The group card on a phone", () => {
  test.use({ viewport: { width: 390, height: 800 } });

  // Catches the switch left on the interface row, or the menu and expander off the interface row.
  test("switch top right; tags under the name; interface, menu and expander at the bottom", async ({
    page,
  }) => {
    await open(page);
    const c = card(page, 1);
    const cardBox = await box(c);
    const name = await box(c.locator("input.group-name"));
    const sw = await box(c.locator("button.enable-group"));
    const tags = await box(c.locator(".group-badges"));
    const iface = await box(c.locator(".iface-select [data-select-trigger]"));
    const dots = await box(c.locator("[data-dropdown-menu-trigger]").last());
    const expander = await box(c.locator("[data-collapsible-trigger]"));

    expect(Math.abs(midY(sw) - midY(name))).toBeLessThan(8);
    expect(cardBox.x + cardBox.width - (sw.x + sw.width)).toBeLessThan(20);
    expect(tags.y).toBeGreaterThan(name.y + name.height - 2);
    expect(iface.y).toBeGreaterThan(tags.y + tags.height - 2);
    expect(Math.abs(midY(dots) - midY(iface))).toBeLessThan(8);
    expect(Math.abs(midY(expander) - midY(iface))).toBeLessThan(8);
    expect(expander.x).toBeGreaterThan(dots.x);
    expect(dots.x).toBeGreaterThan(iface.x);
  });

  // Catches the list's sync button missing from the tag row, or a click there not asking for a sync.
  test("the list's sync button sits next to the list tag and syncs", async ({ page }) => {
    await open(page);
    let synced = 0;
    await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/sync$/, (route) => {
      synced++;
      return route.fulfill({ json: { lists: [] } });
    });
    await page.route(/\/sync\/events/, (route) =>
      route.fulfill({ status: 200, contentType: "text/event-stream", body: "" }),
    );
    const c = card(page, 1);
    const badge = await box(c.locator(".list-badge"));
    const button = c.locator(".group-badges .badge-sync");
    const sync = await box(button);
    expect(Math.abs(midY(sync) - midY(badge))).toBeLessThan(4);
    expect(sync.x).toBeGreaterThan(badge.x + badge.width - 1);
    await button.click();
    await expect.poll(() => synced).toBe(1);
  });

  // Catches the list details missing from a phone card while compact groups are off.
  test("the list details show on the card, open or not, in one tight block", async ({ page }) => {
    await open(page);
    const c = card(page, 1);
    const details = c.locator(".m-lists");
    await expect(details.locator(".list-url-input")).toBeVisible();
    await c.locator("[data-collapsible-trigger]").click();
    await expect(details.locator(".list-url-input")).toBeVisible();
    await expect(details.locator(".update-counts")).toContainText("2");
    await expect(details.locator(".own-count")).toContainText("1");
    await expect(details.locator(".list-interval")).toBeVisible();
    await expect(details.locator(".interval-label")).toHaveCount(0);
    const iface = await box(c.locator(".iface-select [data-select-trigger]"));
    expect(iface.y).toBeGreaterThan((await box(details)).y);
  });

  // Catches the compact setting ignored on a phone.
  test("compact groups keep the list details hidden on an open card", async ({ page }) => {
    await page.addInitScript(() =>
      localStorage.setItem("groups_view", JSON.stringify({ value: { compact: true } })),
    );
    await open(page);
    const c = card(page, 1);
    await c.locator("[data-collapsible-trigger]").click();
    await expect(c.locator(".group-rules")).toBeVisible();
    await expect(c.locator(".list-header")).toHaveCount(0);
  });

  // Catches a long interface name squeezed into a fixed width instead of the free row.
  test("a long interface name gets most of the row", async ({ page }) => {
    await open(page);
    const c = card(page, 2);
    const iface = await box(c.locator(".iface-select"));
    expect(iface.width).toBeGreaterThan((await box(c)).width * 0.55);
  });
});

for (const [width, locale] of [
  [320, "en"],
  [360, "ru"],
  [390, "ru"],
  [700, "en"],
] as const) {
  // Catches a tag, the name or the interface pushing the card wider than the screen.
  test(`no card overflows at ${width}px (${locale})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.addInitScript(
      (l) => localStorage.setItem("locale", JSON.stringify({ value: l })),
      locale,
    );
    await open(page);
    await card(page, 1).locator("[data-collapsible-trigger]").click();
    await expect(card(page, 1).locator(".m-lists")).toBeVisible();
    const wide = await page.evaluate(
      () =>
        [...document.querySelectorAll<HTMLElement>(".group-header")].filter(
          (h) => h.scrollWidth > h.clientWidth + 1,
        ).length,
    );
    expect(wide).toBe(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      width,
    );
  });
}

// Catches the desk card taking the phone layout, or losing its row of buttons.
test("above 700px the card keeps its desk layout", async ({ page }) => {
  await page.setViewportSize({ width: 701, height: 800 });
  await open(page);
  await expect(page.locator(".group-header.mobile")).toHaveCount(0);
  await expect(card(page, 0).getByRole("button", { name: "Group Settings" })).toBeVisible();
});

for (const width of [1280, 1024]) {
  // Catches the desk interface select too narrow for a name like "[AWG 3.1] Proton USA-East", or widened so far the buttons wrap.
  test(`at ${width}px a long interface name shows whole and the buttons stay on the card's row`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 800 });
    await openGroups(page, [
      fixtureGroup("0f200011", "Google", {
        interface: "nwg8",
        lists: [
          {
            ...LIST,
            rulesTotal: 941,
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-google.srs",
          },
        ],
        resolver: RESOLVER,
      }),
    ]);
    const c = card(page, 0);
    const value = c.locator(".iface-select .selected-value");
    await expect(value).toContainText("Proton USA-East");
    expect(await value.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    const left = await box(c.locator(".group-left"));
    const actions = await box(c.locator(".group-actions"));
    expect(actions.y).toBeLessThan(left.y + left.height);
    expect(actions.x).toBeGreaterThan(left.x + left.width - 1);
  });
}
