import { expect, test, type Page } from "@playwright/test";

import { centerOf, glide, mousePointer, touchPointer, type Point } from "./pages/drag";
import { fixtureGroup, openGroups } from "./pages/groups-fixture";

const NAMES = ["Speedtest", "Unavailable", "Insta", "Telegram", "Work"];
const groups = () => NAMES.map((name, i) => fixtureGroup(`0c00000${i + 1}`, name));

const card = (page: Page, index: number) => page.locator(".group").nth(index);
const selectedNames = (page: Page) =>
  page
    .locator(".group.selected input.group-name")
    .evaluateAll((inputs) => inputs.map((i) => (i as HTMLInputElement).value));

/* A point in the empty margin left of the list, level with a card. */
async function marginBeside(page: Page, index: number, dy = 10): Promise<Point> {
  const box = (await card(page, index).boundingBox())!;
  return { x: box.x - 40, y: box.y + dy };
}

async function insideCard(page: Page, index: number, dy = 10): Promise<Point> {
  const box = (await card(page, index).boundingBox())!;
  return { x: box.x + 60, y: box.y + dy };
}

async function band(page: Page, from: Point, to: Point, modifier?: "Control") {
  const pointer = mousePointer(page);
  if (modifier) await page.keyboard.down(modifier);
  await pointer.down(from);
  await glide(page, pointer, to);
  await expect(page.locator(".marquee")).toBeVisible();
  await pointer.up();
  if (modifier) await page.keyboard.up(modifier);
  await expect(page.locator(".marquee")).toHaveCount(0);
}

test.describe("Rubber-band selection of groups", () => {
  test.use({ viewport: { width: 1440, height: 900 } });

  // Catches a band that needs a whole card inside it, or one that misses a card it only grazes.
  test("a band from the margin selects every group it touches", async ({ page }) => {
    await openGroups(page, groups());
    await band(page, await marginBeside(page, 0), await insideCard(page, 2));
    expect(await selectedNames(page)).toEqual(["Speedtest", "Unavailable", "Insta"]);
    await expect(page.getByRole("region", { name: "Selected groups" })).toBeVisible();
  });

  // Catches the focusable tab panel around the page counting as a control, so no band starts on a card.
  test("a band may start on an empty part of a card and selects no text", async ({ page }) => {
    await openGroups(page, groups());
    const header = (await card(page, 1).locator(".group-header").boundingBox())!;
    const from = { x: header.x + header.width * 0.42, y: header.y + 6 };
    await band(page, from, await insideCard(page, 3));
    expect(await selectedNames(page)).toEqual(["Unavailable", "Insta", "Telegram"]);
    expect(await page.evaluate(() => getSelection()?.toString())).toBe("");
  });

  // Catches a band that stops at the window edge instead of scrolling on to the groups below.
  test("a band scrolls the page at the bottom edge", async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 420 });
    await openGroups(page, groups());
    const pointer = mousePointer(page);
    await pointer.down(await marginBeside(page, 0));
    await glide(page, pointer, { x: 600, y: 415 });
    await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(100);
    await expect.poll(() => page.locator(".group.selected").count()).toBeGreaterThan(3);
    await pointer.up();
    await expect(page.locator(".marquee")).toHaveCount(0);
  });

  // Catches Ctrl dropping the old selection, a plain band adding to it, or a number click not combining.
  test("Ctrl adds a band to the selection, a number click toggles, a plain band replaces", async ({
    page,
  }) => {
    await openGroups(page, groups());
    await band(page, await marginBeside(page, 0), await insideCard(page, 1));
    await band(page, await marginBeside(page, 3), await insideCard(page, 4), "Control");
    expect(await selectedNames(page)).toEqual(["Speedtest", "Unavailable", "Telegram", "Work"]);

    await card(page, 1).locator(".place-number").click();
    await card(page, 2)
      .locator(".group-header")
      .click({ modifiers: ["Control"], position: { x: 300, y: 4 } });
    expect(await selectedNames(page)).toEqual(["Speedtest", "Insta", "Telegram", "Work"]);

    await band(page, await marginBeside(page, 2), await insideCard(page, 2, 20));
    expect(await selectedNames(page)).toEqual(["Insta"]);
  });

  // Catches a band started on a header with Ctrl being taken as a click, or the release toggling the header.
  test("a Ctrl band may start on a header, and its release clicks nothing", async ({ page }) => {
    await openGroups(page, groups());
    const trigger = card(page, 2).locator("[data-collapsible-trigger]");
    const open = await trigger.getAttribute("data-state");
    await band(page, await insideCard(page, 0), await centerOf(trigger), "Control");
    expect(await selectedNames(page)).toEqual(["Speedtest", "Unavailable", "Insta"]);
    await expect(trigger).toHaveAttribute("data-state", open!);
  });

  // Catches Escape leaving the band's selection behind instead of the one before it.
  test("Escape during a band puts the selection back", async ({ page }) => {
    await openGroups(page, groups());
    await card(page, 4).locator(".place-number").click();
    const pointer = mousePointer(page);
    await pointer.down(await marginBeside(page, 0));
    await glide(page, pointer, await insideCard(page, 2));
    expect(await selectedNames(page)).toEqual(["Speedtest", "Unavailable", "Insta"]);
    await page.keyboard.press("Escape");
    await expect(page.locator(".marquee")).toHaveCount(0);
    await pointer.up();
    expect(await selectedNames(page)).toEqual(["Work"]);
  });

  // Catches a click on empty space clearing the selection, or a drag in the name field drawing a band.
  test("a plain click and a drag inside a text field draw no band", async ({ page }) => {
    await openGroups(page, groups());
    await card(page, 1).locator(".place-number").click();
    const margin = await marginBeside(page, 3);
    await page.mouse.click(margin.x, margin.y);
    expect(await selectedNames(page)).toEqual(["Unavailable"]);

    const name = card(page, 3).locator("input.group-name");
    const box = (await name.boundingBox())!;
    const pointer = mousePointer(page);
    await pointer.down({ x: box.x + 5, y: box.y + box.height / 2 });
    await glide(page, pointer, await insideCard(page, 4));
    await expect(page.locator(".marquee")).toHaveCount(0);
    await pointer.up();
    expect(await selectedNames(page)).toEqual(["Unavailable"]);
  });
});

test.describe("Rubber-band selection on a touch screen", () => {
  test.use({ viewport: { width: 390, height: 800 }, hasTouch: true, isMobile: true });

  // Catches a finger swipe drawing a band instead of scrolling; a tap on the number still toggles.
  test("a swipe draws no band and the number still toggles", async ({ page }) => {
    await openGroups(page, groups());
    await card(page, 1).locator(".place-number").tap();
    await card(page, 2).locator(".place-number").tap();
    await expect(page.locator(".group.selected")).toHaveCount(2);
    expect(await selectedNames(page)).toEqual(["Unavailable", "Insta"]);

    const finger = await touchPointer(page);
    const from = await insideCard(page, 3, 4);
    await finger.down(from);
    await finger.move({ x: from.x + 10, y: from.y - 60 });
    await finger.move({ x: from.x + 20, y: from.y - 120 });
    await expect(page.locator(".marquee")).toHaveCount(0);
    await finger.up();
    expect(await selectedNames(page)).toEqual(["Unavailable", "Insta"]);
  });
});
