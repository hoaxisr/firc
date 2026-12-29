import { expect, test, type Page } from "@playwright/test";

import { centerOf, dragTo, touchPointer } from "./pages/drag";
import { fixtureGroup, openGroups } from "./pages/groups-fixture";

const rule = (pattern: string, extra: Record<string, unknown> = {}) => ({
  id: `r-${pattern}`,
  enable: true,
  rule: pattern,
  type: "domain",
  ...extra,
});

const ALPHA = fixtureGroup("0a000001", "Alpha", {
  rules: [
    rule("a0.example"),
    rule("a1.example", { comment: "old" }),
    rule("b2.example"),
    rule("a3.example"),
  ],
});
const BETA = fixtureGroup("0a000002", "Beta", { rules: [rule("z0.example")] });

const card = (page: Page, id: string) => page.locator(`.group[data-uuid="${id}"]`);
const expand = (page: Page, id: string) =>
  card(page, id).locator("[data-collapsible-trigger]").click();
const grip = (page: Page, pattern: string) => page.locator(`.rule[data-uuid="r-${pattern}"] .grip`);
const menuItem = (page: Page, name: string) => page.getByRole("menuitem", { name });
const dialog = (page: Page) => page.getByRole("dialog", { name: "Rules of the group Alpha" });
const box = (page: Page, pattern: string) => dialog(page).getByRole("checkbox", { name: pattern });
const patterns = (page: Page, id: string) =>
  card(page, id)
    .locator(".rule .pattern-input")
    .evaluateAll((els) => els.map((el) => (el as HTMLInputElement).value));

async function moveTo(page: Page, name: string) {
  await dialog(page).getByRole("button", { name: "Move to…" }).click();
  await page.getByRole("option", { name }).click();
}

test("the grip's menu moves the clicked rule to the end of another group", async ({ page }) => {
  const daemon = await openGroups(page, [ALPHA, BETA]);
  await expand(page, "0a000001");
  await grip(page, "a1.example").click();
  await menuItem(page, "Move to a group…").click();

  await expect(box(page, "a1.example")).toBeChecked();
  await expect(box(page, "a0.example")).not.toBeChecked();
  await moveTo(page, "Beta");

  await expect(dialog(page)).toBeHidden();
  await expect
    .poll(() => patterns(page, "0a000001"))
    .toEqual(["a0.example", "b2.example", "a3.example"]);
  await expect(card(page, "0a000002").locator(".live-status")).toHaveAttribute(
    "data-kind",
    "unsaved",
  );
  expect(daemon.puts).toHaveLength(0);
  await page.locator("#save-changes").click();
  await expect.poll(() => daemon.puts.length).toBe(1);
  expect(daemon.puts[0].groups[1].rules.map((r: any) => r.rule)).toEqual([
    "z0.example",
    "a1.example",
  ]);
});

const GAMMA = fixtureGroup("0a000003", "Gamma", { interface: "block", rules: [] });
const RICH = fixtureGroup("0a000001", "Alpha", {
  rules: [
    rule("a0.example", { answer: "10.8.0.5" }),
    rule("a1.example", { strategy: { tcp: "golden:3" } }),
    rule("b2.example"),
    rule("a3.example", { answer: "10.8.0.6" }),
  ],
});

test("a move into a group that holds less says what goes, from the dialog and by a drag", async ({
  page,
}) => {
  await openGroups(page, [RICH, GAMMA, BETA]);
  await expand(page, "0a000001");
  await grip(page, "a0.example").click();
  await menuItem(page, "Select several…").click();
  await dialog(page).getByRole("searchbox").fill("example");
  for (const name of ["a0.example", "a1.example", "b2.example"]) {
    await dialog(page).getByText(name, { exact: true }).click();
  }
  await moveTo(page, "Gamma");
  await expect(page.getByText("Moved to «Gamma»: 3")).toBeVisible();
  await expect(
    page.getByText("On save «Gamma» drops from the moved rules (2): answer, strategy"),
  ).toBeVisible();
  await expect(card(page, "0a000001").locator(".rule")).toHaveCount(1);
  await grip(page, "a3.example").hover();

  await dragTo(
    page,
    grip(page, "a3.example"),
    card(page, "0a000003").locator(".group-header"),
    "after",
  );
  await expect(
    page.getByText("On save «Gamma» drops from the moved rules (1): answer"),
  ).toBeVisible();
});

test("a move that loses nothing gives no warning", async ({ page }) => {
  await openGroups(page, [RICH, BETA]);
  await expand(page, "0a000001");
  await grip(page, "a0.example").click();
  await menuItem(page, "Move to a group…").click();
  await moveTo(page, "Beta");
  await expect(page.getByText("Moved to «Beta»: 1")).toBeVisible();
  await expect(page.getByText("On save")).toHaveCount(0);
});

test("different comments are not wiped by Enter, only on purpose", async ({ page }) => {
  await openGroups(page, [ALPHA, BETA]);
  await expand(page, "0a000001");
  const chooseAll = async () => {
    await grip(page, "a0.example").click();
    await menuItem(page, "Select several…").click();
    await dialog(page).getByText("Select all shown").click();
    await dialog(page).getByRole("button", { name: "Comment…" }).click();
  };
  const field = dialog(page).getByRole("textbox", { name: "Comment" });
  const apply = dialog(page).getByRole("button", { name: "Apply" });
  const old = page.locator('.rule[data-uuid="r-a1.example"] .rule-comment');

  await chooseAll();
  await expect(field).toBeFocused();
  await expect(field).toHaveAttribute("placeholder", "The comments differ");
  await expect(apply).toBeDisabled();
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toBeVisible();
  await expect(old).toHaveAttribute("aria-label", "Comment: old");
  await field.fill("x");
  await expect(apply).toBeEnabled();
  await page.keyboard.press("Escape");
  await expect(field).toHaveCount(0);
  await dialog(page).getByRole("button", { name: "Comment…" }).click();

  await dialog(page).getByRole("button", { name: "Remove comments" }).click();
  await expect(dialog(page)).toBeHidden();
  await expect(old).toHaveAttribute("aria-label", "Comment");
});

test("Escape in the comment step goes back to the list, then closes", async ({ page }) => {
  await openGroups(page, [ALPHA, BETA]);
  await expand(page, "0a000001");
  await grip(page, "a1.example").click();
  await menuItem(page, "Move to a group…").click();
  const comment = dialog(page).getByRole("button", { name: "Comment…" });
  for (const leave of ["Escape", "Cancel"]) {
    await comment.click();
    await dialog(page).getByRole("textbox", { name: "Comment" }).fill("new");
    if (leave === "Escape") await page.keyboard.press("Escape");
    else await dialog(page).getByRole("button", { name: "Cancel" }).click();
    await expect(comment).toBeFocused();
    await expect(box(page, "a1.example")).toBeChecked();
  }
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toBeHidden();
  await expect(page.locator('.rule[data-uuid="r-a1.example"] .rule-comment')).toHaveAttribute(
    "aria-label",
    "Comment: old",
  );
});

test("a second click on the grip closes its menu, a drag opens none", async ({ page }) => {
  await openGroups(page, [ALPHA, BETA]);
  await expand(page, "0a000001");
  const handle = grip(page, "a0.example");
  const at = await centerOf(handle);
  await page.mouse.click(at.x, at.y);
  await expect(page.getByRole("menu")).toBeFocused();
  await expect(page.locator("body")).toHaveCSS("pointer-events", "none");
  await page.mouse.click(at.x, at.y);
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(page.locator("body")).not.toHaveCSS("pointer-events", "none");

  await dragTo(page, handle, page.locator('.rule[data-uuid="r-b2.example"]'), "after");
  await expect
    .poll(() => patterns(page, "0a000001"))
    .toEqual(["a1.example", "b2.example", "a0.example", "a3.example"]);
  await expect(page.getByRole("menu")).toHaveCount(0);
});

test("the menu and the dialog work from the keyboard and give the focus back", async ({ page }) => {
  await openGroups(page, [ALPHA, BETA]);
  await expand(page, "0a000001");
  await grip(page, "a0.example").focus();
  await page.keyboard.press("Enter");
  await expect(menuItem(page, "Move to a group…")).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");

  await expect(dialog(page).locator("input[type=checkbox]:checked")).toHaveCount(0);
  await expect(dialog(page).getByRole("searchbox")).toBeFocused();
  await expect(dialog(page).getByRole("button", { name: "Move to…" })).toBeDisabled();
  await expect(dialog(page).getByRole("button", { name: "Comment…" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toBeHidden();
  await expect(grip(page, "a0.example")).toBeFocused();
});

test("the rules a search shows get one comment, an empty one clears it", async ({ page }) => {
  await openGroups(page, [ALPHA, BETA]);
  await expand(page, "0a000001");
  const comments = () =>
    card(page, "0a000001")
      .locator(".rule .rule-comment")
      .evaluateAll((els) => els.map((el) => el.getAttribute("aria-label")));
  const all = dialog(page).getByRole("checkbox", { name: "Select all shown" });

  await grip(page, "b2.example").click();
  await menuItem(page, "Select several…").click();
  await dialog(page).getByRole("searchbox").fill("a3");
  await expect(dialog(page).locator(".rule-pick")).toHaveCount(1);
  await dialog(page).getByRole("searchbox").fill("old");
  await expect(dialog(page).locator(".rule-pick")).toHaveCount(1);
  await dialog(page).getByText("Select all shown").click();
  await dialog(page).getByRole("searchbox").fill("a0");
  await expect(all).not.toBeChecked();
  await dialog(page).getByText("Select all shown").click();
  await expect(dialog(page).getByRole("status")).toHaveText("Selected: 2");
  await dialog(page).getByRole("button", { name: "Comment…" }).click();
  await dialog(page).getByRole("textbox", { name: "Comment" }).fill("Meta CDN");
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toBeHidden();
  await expect
    .poll(comments)
    .toEqual(["Comment: Meta CDN", "Comment: Meta CDN", "Comment", "Comment"]);

  await grip(page, "a0.example").click();
  await menuItem(page, "Select several…").click();
  await dialog(page).getByText("Select all shown").click();
  await dialog(page).getByRole("button", { name: "Comment…" }).click();
  await dialog(page).getByRole("textbox", { name: "Comment" }).fill("x");
  await dialog(page).getByRole("textbox", { name: "Comment" }).fill("");
  await dialog(page).getByRole("button", { name: "Apply" }).click();
  await expect.poll(comments).toEqual(["Comment", "Comment", "Comment", "Comment"]);
});

test("with one group there is nowhere to move", async ({ page }) => {
  await openGroups(page, [ALPHA]);
  await expand(page, "0a000001");
  await grip(page, "a0.example").click();
  await menuItem(page, "Move to a group…").click();
  await expect(box(page, "a0.example")).toBeChecked();
  await expect(dialog(page).getByRole("button", { name: "Move to…" })).toBeDisabled();
  await expect(dialog(page).getByRole("button", { name: "Comment…" })).toBeEnabled();
});

test.describe("on a phone", () => {
  test.use({ hasTouch: true, isMobile: true, viewport: { width: 320, height: 640 } });

  test("a tap on the grip opens the menu, a touch drag does not", async ({ page, browserName }) => {
    test.skip(browserName !== "chromium", "CDP touch input is Chromium-only");
    await openGroups(page, [ALPHA, BETA]);
    await expand(page, "0a000001");
    const pointer = await touchPointer(page);
    const target = page.locator('.rule[data-uuid="r-a1.example"]');
    await dragTo(page, grip(page, "a0.example"), target, "after", pointer);
    await expect
      .poll(async () => (await patterns(page, "0a000001")).slice(0, 2))
      .toEqual(["a1.example", "a0.example"]);
    await expect(page.getByRole("menu")).toHaveCount(0);

    await pointer.down(await centerOf(grip(page, "a0.example")));
    await pointer.up();
    await expect(page.getByRole("menu")).toBeVisible();
  });

  test("2000 rules: the dialog stays inside the screen and moves them all", async ({ page }) => {
    test.setTimeout(60_000);
    const many = Array.from({ length: 2000 }, (_, i) =>
      rule(`${"long-name-".repeat(5)}${String(i).padStart(4, "0")}.example`),
    );
    const daemon = await openGroups(page, [{ ...ALPHA, rules: many }, BETA]);
    await expand(page, "0a000001");
    await page.locator(".rule .grip").first().tap();
    await menuItem(page, "Select several…").tap();
    const inside = async () => {
      expect(
        await dialog(page).evaluate((el) =>
          [el, ...el.querySelectorAll(".actions button, input[type=search], .all")].every((e) => {
            const r = e.getBoundingClientRect();
            return r.left >= 0 && r.right <= 320 && r.top >= 0 && r.bottom <= 640;
          }),
        ),
      ).toBe(true);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
    };
    await expect(dialog(page)).toBeFocused();
    await inside();
    await dialog(page).getByText("Select all shown").tap();
    await expect(dialog(page).getByRole("status")).toHaveText("Selected: 2000");
    await dialog(page).getByRole("button", { name: "Comment…" }).tap();
    await inside();
    await dialog(page).getByRole("button", { name: "Cancel" }).tap();
    await moveTo(page, "Beta");
    await expect(dialog(page)).toBeHidden({ timeout: 5000 });
    await page.locator("#save-changes").click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].groups.map((g: any) => g.rules.length)).toEqual([0, 2001]);
    expect(daemon.puts[0].groups[1].rules.slice(1).map((r: any) => r.id)).toEqual(
      many.map((r) => r.id),
    );
  });
});
