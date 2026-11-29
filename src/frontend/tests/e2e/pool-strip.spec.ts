import { expect, test, type Page } from "@playwright/test";

import { signedIn } from "./pages/session";
import { answer, openSettings } from "./pages/settings";

const now = 1_795_900_000;
const POOL = {
  entries: 1284,
  limit: 65536,
  blocks: 9,
  blocksTotal: 511,
  now,
  samples: [
    { at: now - 7200, entries: 1000 },
    { at: now - 3600, entries: 1100 },
    { at: now, entries: 1284 },
  ],
  groups: [
    { id: "1", entries: 400 },
    { id: "2", entries: 884 },
  ],
};

async function groups(page: Page, status = 200, json = POOL) {
  await signedIn(page);
  await page.route("**/groups?with_rules=true", (r) =>
    r.fulfill({
      json: {
        groups: [
          { id: "1", name: "Alpha", rules: [], enable: true, interface: "" },
          { id: "2", name: "Beta", rules: [], enable: true, interface: "" },
        ],
      },
    }),
  );
  await page.route("**/interfaces", (r) => r.fulfill({ json: { interfaces: [] } }));
  await page.route("**/system/pool", (r) => r.fulfill({ status, json }));
  await page.goto("/");
}

const strip = (page: Page) => page.locator(".pool-strip");

// Catches the strip missing, a count from the wrong field, or the change left out.
test("the strip shows the pool against its limits", async ({ page }) => {
  await groups(page);
  await expect(strip(page)).toContainText("1,284");
  await expect(strip(page)).toContainText("65,536");
  await expect(strip(page)).toContainText("9 / 511");
  await expect(strip(page)).toContainText("+284");
  await expect(strip(page)).toContainText("since start");
  await expect(page.locator(".pool-column")).toHaveCount(48);
});

// Catches a phone drawing the desk's columns, or the page scrolling sideways.
test("a phone draws hourly columns", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await groups(page);
  await expect(page.locator(".pool-column")).toHaveCount(24);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
});

// Catches no tip on hover, a tip with another column's count, or one left behind.
test("a hovered column says its time and count", async ({ page }) => {
  await groups(page);
  const tip = page.locator(".pool-tip");
  await expect(tip).toHaveCount(0);
  await page.locator(".pool-column").nth(47).hover();
  await expect(tip).toContainText("1,284");
  await expect(tip).toContainText(/\d\d:\d\d/);
  const field = (await page.locator(".pool-graph").boundingBox())!;
  const box = (await tip.boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(field.x + field.width + 0.5);
  await page.mouse.move(0, 0);
  await expect(tip).toHaveCount(0);
});

// Catches the list open by default, its order lost, or its state forgotten on reload.
test("the group list opens on the button and stays open", async ({ page }) => {
  await groups(page);
  const rows = page.locator(".pool-group");
  const button = page.getByRole("button", { name: "Groups in the pool" });
  await expect(button).toHaveAttribute("aria-expanded", "false");
  await expect(rows).toHaveCount(0);
  await button.click();
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("Beta");
  await expect(rows.nth(0)).toContainText("884");
  await page.reload();
  await expect(rows).toHaveCount(2);
});

// Catches an empty card or a toast when the daemon cannot answer.
test("a failing answer draws nothing and says nothing", async ({ page }) => {
  const asked = page.waitForResponse("**/system/pool");
  await groups(page, 500);
  await asked;
  await expect(page.locator(".group-wrapper")).toHaveCount(2);
  await expect(strip(page)).toHaveCount(0);
  await expect(page.locator("[data-sonner-toast], .toast")).toHaveCount(0);
});

// Catches a switch that changes nothing, forgets itself, counts as an unsaved setting or leaves the poll running.
test("settings switch the graph and the strip off in this browser", async ({ page }) => {
  let asked = 0;
  await page.route("**/system/pool", (r) => {
    asked++;
    return r.fulfill({ json: POOL });
  });
  await openSettings(page, (r) => r.fulfill({ json: answer() }));
  const tab = (name: string) => page.getByRole("tab", { name }).click();
  const section = page.locator('[data-section="browser"]');
  const stripSwitch = section.getByRole("switch", { name: "Pool strip", exact: true });
  const graphSwitch = section.getByRole("switch", { name: "Graph on the pool strip" });

  await graphSwitch.click();
  await expect(graphSwitch).toHaveAttribute("aria-checked", "false");
  await expect(page.getByRole("button", { name: "Save", exact: true })).toHaveClass(/inactive/);
  await tab("Groups");
  await expect(strip(page)).toBeVisible();
  await expect(page.locator(".pool-graph")).toHaveCount(0);
  expect(asked).toBeGreaterThan(0);

  await tab("Settings");
  await stripSwitch.click();
  await expect(graphSwitch).toBeDisabled();
  await page.reload();
  asked = 0;
  await tab("Settings");
  await expect(stripSwitch).toHaveAttribute("aria-checked", "false");
  await tab("Groups");
  await expect(page.locator(".groups-page")).toBeVisible();
  await expect(strip(page)).toHaveCount(0);
  expect(asked).toBe(0);
});

for (const [width, locale] of [
  [320, "en"],
  [360, "ru"],
  [580, "ru"],
] as const) {
  // Catches the head row spilling out of the card, or pushing the page sideways, with large counts.
  test(`large counts stay inside the card at ${width} px in ${locale}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.addInitScript((l) => {
      localStorage.setItem("locale", JSON.stringify({ value: l }));
    }, locale);
    await groups(page, 200, {
      ...POOL,
      entries: 65536,
      blocks: 511,
      samples: [
        { at: now - 3600, entries: 1 },
        { at: now, entries: 65536 },
      ],
    });
    await expect(strip(page)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      width,
    );
    const card = (await strip(page).boundingBox())!;
    for (const part of await strip(page).locator(".head > *, .head .toggle").all()) {
      const box = await part.boundingBox();
      if (box) expect(box.x + box.width).toBeLessThanOrEqual(card.x + card.width);
    }
  });
}

// Catches a tip drawn over the column it describes, or pushed out of the field by moving aside.
test("the tip stands beside its column and inside the field", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await groups(page, 200, {
    ...POOL,
    samples: Array.from({ length: 288 }, (_, i) => ({ at: now - (287 - i) * 300, entries: i })),
  });
  const field = (await page.locator(".pool-graph").boundingBox())!;
  for (const i of [0, 11, 12, 23]) {
    const column = page.locator(".pool-column").nth(i);
    await column.hover();
    const tip = (await page.locator(".pool-tip").boundingBox())!;
    const bar = (await column.boundingBox())!;
    expect(tip.x >= bar.x + bar.width || tip.x + tip.width <= bar.x).toBe(true);
    expect(tip.x).toBeGreaterThanOrEqual(field.x);
    expect(tip.x + tip.width).toBeLessThanOrEqual(field.x + field.width);
  }
});
