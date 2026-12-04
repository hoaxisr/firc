import { expect, test, type Page } from "@playwright/test";

import { fixtureGroup, LIST } from "./pages/groups-fixture";
import { answer, openSettings } from "./pages/settings";

const GROUPS = [
  fixtureGroup("0e000001", "Listed", { lists: [LIST] }),
  fixtureGroup("0e000002", "Plain"),
];

const tab = (page: Page, name: string) => page.getByRole("tab", { name }).click();
const compactSwitch = (page: Page) =>
  page.locator('[data-section="browser"]').getByRole("switch", { name: "Compact groups" });
const listed = (page: Page) => page.locator(".group").first();

async function withListedGroups(page: Page) {
  /* A reload on the /groups page path is the page itself, not the API. */
  await page.route(/\/groups(\?.*)?$/, (r) =>
    r.request().resourceType() === "document"
      ? r.fallback()
      : r.fulfill({ json: { groups: GROUPS } }),
  );
  await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules/, (r) =>
    r.fulfill({ json: { total: 2, matched: 2, offset: 0, rules: [] } }),
  );
}

// Catches the setting hiding nothing, hiding the list badge too, counting as a daemon setting, or forgetting itself.
test("compact groups hide the list details on the Groups page only", async ({ page }) => {
  await openSettings(page, (r) => r.fulfill({ json: answer() }));
  await withListedGroups(page);
  await page.goto("/");
  await tab(page, "Groups");
  await expect(listed(page).locator(".list-header")).toBeVisible();
  await expect(listed(page).locator(".lists-line")).toBeVisible();

  await tab(page, "Settings");
  await expect(compactSwitch(page)).toHaveAttribute("aria-checked", "false");
  await compactSwitch(page).click();
  await expect(compactSwitch(page)).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("button", { name: "Save", exact: true })).toHaveClass(/inactive/);

  await tab(page, "Groups");
  await expect(listed(page).locator(".list-badge")).toBeVisible();
  await expect(listed(page).locator(".list-header")).toHaveCount(0);
  await expect(listed(page).locator(".lists-line")).toHaveCount(0);
  await expect(listed(page).locator(".list-interval")).toHaveCount(0);

  await listed(page).getByRole("button", { name: "Group Settings" }).click();
  await expect(page.getByRole("dialog")).toContainText("blocked.txt");
  await page.keyboard.press("Escape");

  await page.goto("/");
  await tab(page, "Groups");
  await expect(page.locator(".group")).toHaveCount(GROUPS.length);
  await expect(listed(page).locator(".list-header")).toHaveCount(0);
  expect(await page.evaluate(() => localStorage.getItem("groups_view"))).toBe(
    JSON.stringify({ value: { compact: true } }),
  );

  await tab(page, "Settings");
  await compactSwitch(page).click();
  await tab(page, "Groups");
  await expect(listed(page).locator(".list-header")).toBeVisible();
});

// Catches a stored value from another build (or garbage) breaking the page instead of falling back.
test("an unknown stored value falls back to the full view", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("groups_view", "not json"));
  await openSettings(page, (r) => r.fulfill({ json: answer() }));
  await withListedGroups(page);
  await page.goto("/");
  await tab(page, "Groups");
  await expect(listed(page).locator(".list-header")).toBeVisible();
});
