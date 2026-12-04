import { expect, test, type Page } from "@playwright/test";

import { fixtureGroup, LIST, openGroups } from "./pages/groups-fixture";

const RULES = [
  { id: "ra", enable: true, rule: "alpha.example.com", type: "domain" },
  { id: "rb", enable: false, rule: "beta.example.com", type: "domain" },
  { id: "rc", enable: true, rule: "gamma.example.com", type: "domain" },
];

const groups = () => [
  fixtureGroup("0d000001", "Mixed", { rules: RULES.map((r) => ({ ...r })) }),
  fixtureGroup("0d000002", "Other"),
];

const panel = (page: Page) => page.locator(".group").first();
const master = (page: Page) => panel(page).locator(".group-rules-header .rules-switch");
const ruleSwitches = (page: Page) => panel(page).locator(".rule [data-switch-root]");

async function search(page: Page, query: string) {
  await page
    .locator('[data-tabs-content][data-state="active"] .group-controls-search .search-container')
    .click();
  await page
    .locator('[data-tabs-content][data-state="active"] .group-controls-search .search-input')
    .fill(query);
}

async function expand(page: Page) {
  await panel(page).locator("[data-collapsible-trigger]").click();
  await expect(ruleSwitches(page)).toHaveCount(RULES.length);
}

const background = (page: Page, colour: string) =>
  expect(master(page)).toHaveCSS("background-color", colour);

const RED = "rgb(248, 81, 73)";
const GREEN = "rgb(63, 185, 80)";
const ORANGE = "rgb(253, 151, 31)";

test.describe("The switch over all of a group's rules", () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  // Catches a mixed group shown as on, a click from the middle turning rules off, or colours swapped.
  test("orange when mixed, green when all on, red when all off; the rows follow", async ({
    page,
  }) => {
    const daemon = await openGroups(page, groups());
    await expand(page);
    await expect(master(page)).toHaveAttribute("aria-checked", "mixed");
    await background(page, ORANGE);

    await master(page).click();
    await expect(master(page)).toHaveAttribute("aria-checked", "true");
    await background(page, GREEN);
    for (const s of await ruleSwitches(page).all())
      await expect(s).toHaveAttribute("aria-checked", "true");

    await master(page).click();
    await expect(master(page)).toHaveAttribute("aria-checked", "false");
    await background(page, RED);
    for (const s of await ruleSwitches(page).all())
      await expect(s).toHaveAttribute("aria-checked", "false");

    await ruleSwitches(page).nth(1).click();
    await expect(master(page)).toHaveAttribute("aria-checked", "mixed");

    await master(page).click();
    await page.locator("#save-changes").click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    const saved = daemon.puts[0].groups;
    expect(saved[0].rules.map((r: { enable: boolean }) => r.enable)).toEqual([true, true, true]);
    expect(saved[1].rules.map((r: { enable: boolean }) => r.enable)).toEqual([true]);
  });

  // Catches the switch turning on rules the search hides.
  test("under a search it covers only the rules shown", async ({ page }) => {
    await openGroups(page, groups());
    await expand(page);
    await search(page, "beta");
    await expect(panel(page).locator(".rule")).toHaveCount(1);
    await expect(master(page)).toHaveAttribute("aria-checked", "false");
    await master(page).click();
    await expect(master(page)).toHaveAttribute("aria-checked", "true");
    await search(page, "");
    await expect(ruleSwitches(page)).toHaveCount(3);
    await expect(master(page)).toHaveAttribute("aria-checked", "true");
    await master(page).click();
    await search(page, "alpha");
    await expect(panel(page).locator(".rule")).toHaveCount(1);
    await expect(master(page)).toHaveAttribute("aria-checked", "false");
  });

  for (const width of [1440, 900, 390]) {
    // Catches the header switch drifting off the column of the rules' switches.
    test(`sits right above the rules' switches at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await openGroups(page, groups());
      await expand(page);
      const head = (await master(page).boundingBox())!;
      const row = (await ruleSwitches(page).first().boundingBox())!;
      expect(Math.abs(head.x + head.width / 2 - (row.x + row.width / 2))).toBeLessThanOrEqual(1.5);
      expect(head.y + head.height).toBeLessThan(row.y);
    });
  }
});

const LIST_RULES = [
  { id: "l1", enable: true, rule: "whatsapp.com", type: "namespace" },
  { id: "l2", enable: false, rule: "whatsapp.net", type: "namespace" },
  { id: "l3", enable: true, rule: "31.13.24.0/21", type: "subnet" },
];

async function withList(page: Page, rulesTotal = LIST_RULES.length) {
  const patches: any[] = [];
  const daemon = await openGroups(page, [
    fixtureGroup("0d000003", "Listed", {
      rules: RULES.map((r) => ({ ...r })),
      lists: [{ ...LIST, rulesTotal }],
    }),
  ]);
  await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules/, async (route) => {
    const request = route.request();
    if (request.method() === "PATCH") {
      patches.push(request.postDataJSON());
      await route.fulfill({ json: { status: "ok" } });
      return;
    }
    const url = new URL(request.url());
    const offset = Number(url.searchParams.get("offset") ?? 0);
    const limit = Number(url.searchParams.get("limit") ?? 50);
    await route.fulfill({
      json: {
        total: rulesTotal,
        matched: rulesTotal,
        offset,
        rules: LIST_RULES.slice(offset, offset + limit),
      },
    });
  });
  return { daemon, patches };
}

const listMaster = (page: Page) => panel(page).locator(".list-rules-header .rules-switch");
const listSwitches = (page: Page) => panel(page).locator(".list-rule [data-switch-root]");

test.describe("The switch over all of a list's rules", () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  // Catches the list switch missing, touching the group's own rules, or its edits never reaching the daemon.
  test("a second switch covers only the list's rules and its edits are sent on Save", async ({
    page,
  }) => {
    const { daemon, patches } = await withList(page);
    await panel(page).locator("[data-collapsible-trigger]").click();
    await expect(listSwitches(page)).toHaveCount(LIST_RULES.length);
    await expect(listMaster(page)).toHaveAttribute("aria-checked", "mixed");
    await expect(listMaster(page)).toHaveCSS("background-color", ORANGE);
    await expect(master(page)).toHaveAttribute("aria-checked", "mixed");

    await listMaster(page).click();
    await expect(listMaster(page)).toHaveAttribute("aria-checked", "true");
    await expect(listMaster(page)).toHaveCSS("background-color", GREEN);
    for (const s of await listSwitches(page).all())
      await expect(s).toHaveAttribute("aria-checked", "true");
    await expect(master(page)).toHaveAttribute("aria-checked", "mixed");

    await listMaster(page).click();
    await expect(listMaster(page)).toHaveAttribute("aria-checked", "false");
    await expect(listMaster(page)).toHaveCSS("background-color", RED);

    await page.locator("#save-changes").click();
    await expect.poll(() => patches.length).toBe(1);
    expect(daemon.puts.length).toBe(1);
    expect(
      patches[0].rules.map((r: { id: string; enable: boolean }) => [r.id, r.enable]).sort(),
    ).toEqual([
      ["l1", false],
      ["l3", false],
    ]);
  });

  // Catches the header switch off the column of the list rows' switches.
  for (const width of [1440, 390]) {
    test(`sits right above the list rules' switches at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await withList(page);
      await panel(page).locator("[data-collapsible-trigger]").click();
      await expect(listSwitches(page)).toHaveCount(LIST_RULES.length);
      const head = (await listMaster(page).boundingBox())!;
      const row = (await listSwitches(page).first().boundingBox())!;
      expect(Math.abs(head.x + head.width / 2 - (row.x + row.width / 2))).toBeLessThanOrEqual(1.5);
      expect(head.y + head.height).toBeLessThan(row.y);
    });
  }

  // Catches a huge list read into the page whole, or a switch that pretends to work on it.
  test("a list too large to switch at once shows the switch disabled", async ({ page }) => {
    await withList(page, 20000);
    await panel(page).locator("[data-collapsible-trigger]").click();
    await expect(listMaster(page)).toBeDisabled();
    await expect(listMaster(page)).toHaveAttribute("aria-label", /too many rules/);
  });
});

test.describe("The list switch on a list longer than a page", () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  // Catches Save staying inactive when every edit the switch makes is off the shown page.
  test("edits only off the shown page still enable Save and reach the daemon", async ({ page }) => {
    const OFF = new Set([70, 101, 118]);
    const rules = Array.from({ length: 120 }, (_, i) => ({
      id: `b${String(i).padStart(3, "0")}`,
      enable: !OFF.has(i),
      rule: `host${i}.example.com`,
      type: "domain",
    }));
    const patches: any[] = [];
    await openGroups(page, [
      fixtureGroup("0d000004", "Big", { lists: [{ ...LIST, rulesTotal: rules.length }] }),
    ]);
    await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules/, async (route) => {
      const request = route.request();
      if (request.method() === "PATCH") {
        patches.push(request.postDataJSON());
        await route.fulfill({ json: { status: "ok" } });
        return;
      }
      const url = new URL(request.url());
      const offset = Number(url.searchParams.get("offset") ?? 0);
      const limit = Number(url.searchParams.get("limit") ?? 50);
      await route.fulfill({
        json: {
          total: rules.length,
          matched: rules.length,
          offset,
          rules: rules.slice(offset, offset + limit),
        },
      });
    });
    const save = page.locator("#save-changes");
    await panel(page).locator("[data-collapsible-trigger]").click();
    await expect(listSwitches(page)).toHaveCount(50);
    await expect(listMaster(page)).toHaveAttribute("aria-checked", "mixed");
    await expect(save).toHaveClass(/inactive/);

    await listMaster(page).click();
    await expect(listMaster(page)).toHaveAttribute("aria-checked", "true");
    await expect(save).not.toHaveClass(/inactive/);

    await save.click();
    await expect.poll(() => patches.length).toBe(1);
    expect(
      patches[0].rules.map((r: { id: string; enable: boolean }) => [r.id, r.enable]).sort(),
    ).toEqual([
      ["b070", true],
      ["b101", true],
      ["b118", true],
    ]);
    await expect(save).toHaveClass(/inactive/);
  });
});
