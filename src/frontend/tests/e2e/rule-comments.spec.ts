import { expect, test, type Page } from "@playwright/test";

import { GroupsPage } from "./pages/GroupsPage";
import { signedIn } from "./pages/session";

type Rule = { id: string; type: string; rule: string; enable: boolean; comment?: string };

const group = (id: string, name: string, rules: Rule[]) => ({
  id,
  name,
  interface: "wg0",
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules,
  live: true,
});

const rule = (id: string, pattern: string, comment?: string): Rule => ({
  id,
  type: "domain",
  rule: pattern,
  enable: true,
  ...(comment === undefined ? {} : { comment }),
});

async function setup(page: Page, groups: ReturnType<typeof group>[]) {
  const daemon = { groups: structuredClone(groups), puts: [] as any[] };
  await signedIn(page);
  await page.route("**/interfaces", (route) =>
    route.fulfill({ json: { interfaces: [{ id: "wg0" }] } }),
  );
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const body = request.postDataJSON();
      daemon.puts.push(body);
      daemon.groups = body.groups.map((g: any) => ({ ...g, live: true }));
      await route.fulfill({ json: { groups: daemon.groups } });
      return;
    }
    const withRules = request.url().includes("with_rules=true");
    await route.fulfill({
      json: { groups: daemon.groups.map(({ rules, ...g }) => (withRules ? { ...g, rules } : g)) },
    });
  });
  const groupsPage = new GroupsPage(page);
  await groupsPage.goto();
  return { daemon, groupsPage };
}

const icon = (page: Page, ruleIndex = 0) =>
  page.locator(".group-wrapper").first().locator(".rule").nth(ruleIndex).locator(".rule-comment");
const editor = (page: Page) => page.locator(".rule-comment-editor");
const status = (page: Page) => page.locator(".group .live-status").first();

const TEXT = 'Meta "CDN" \\ #1: Европа';

test.describe("A rule's comment", () => {
  // Catches the editor not opening, Enter not saving, the icon not turning accent, no tooltip, no unsaved mark, the PUT lacking it, or a reload losing it.
  test("added through the icon, saved and kept across a reload", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [
      group("0a000001", "Meta", [rule("0b000001", "a.example.com")]),
    ]);
    await groupsPage.expandGroup(0);

    await expect(icon(page)).toHaveAttribute("aria-label", "Comment");
    await expect(icon(page)).not.toHaveClass(/\bset\b/);
    await icon(page).click();
    const input = editor(page).locator(".rule-comment-input");
    await expect(input).toBeFocused();
    await input.fill(TEXT);
    await input.press("Enter");

    await expect(editor(page)).toBeHidden();
    await expect(icon(page)).toHaveClass(/\bset\b/);
    await expect(icon(page)).toHaveAttribute("aria-label", `Comment: ${TEXT}`);
    await expect(status(page)).toHaveAttribute("data-kind", "unsaved");
    await page.mouse.move(0, 0);
    await icon(page).hover();
    await expect(page.getByRole("tooltip")).toHaveText(TEXT);

    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].groups[0].rules[0].comment).toBe(TEXT);

    await page.reload();
    await expect(groupsPage.addGroupButton).not.toHaveClass(/inactive/);
    await groupsPage.expandGroup(0);
    await expect(icon(page)).toHaveAttribute("aria-label", `Comment: ${TEXT}`);
    await expect(icon(page)).toHaveClass(/\bset\b/);
  });

  // Catches Esc keeping the draft, or focus not coming back to the icon.
  test("Esc cancels the edit", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com", "kept")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    const input = editor(page).locator(".rule-comment-input");
    await expect(input).toHaveValue("kept");
    await input.fill("changed");
    await input.press("Escape");

    await expect(editor(page)).toBeHidden();
    await expect(icon(page)).toBeFocused();
    await expect(icon(page)).toHaveAttribute("aria-label", "Comment: kept");
    await expect(status(page)).toHaveAttribute("data-kind", "live");
  });

  // Catches clearing written as "" rather than none: the group stays unsaved.
  test("a comment added and cleared leaves the group clean", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    await editor(page).locator(".rule-comment-input").fill("x");
    await editor(page).locator(".rule-comment-input").press("Enter");
    await expect(status(page)).toHaveAttribute("data-kind", "unsaved");

    await icon(page).click();
    await editor(page).locator(".rule-comment-input").fill("  ");
    await editor(page).locator(".rule-comment-input").press("Enter");
    await expect(icon(page)).not.toHaveClass(/\bset\b/);
    await expect(status(page)).toHaveAttribute("data-kind", "live");
  });

  // Catches a cleared comment sent as "" or kept in the PUT.
  test("clearing a saved comment sends the rule without one", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com", "old")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    await editor(page).locator(".rule-comment-input").fill("");
    await editor(page).locator(".rule-comment-input").press("Enter");
    await expect(icon(page)).toHaveAttribute("aria-label", "Comment");

    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect("comment" in daemon.puts[0].groups[0].rules[0]).toBe(false);
  });

  // Catches a click outside the editor dropping the draft, so Save sends the group without it.
  test("a click on Save outside the editor keeps the typed comment", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    await editor(page).locator(".rule-comment-input").fill("typed");
    await groupsPage.save();

    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].groups[0].rules[0].comment).toBe("typed");
    await expect(editor(page)).toBeHidden();
  });

  // Catches a stored comment rewritten by opening and confirming it (inner spaces collapsed).
  test("a stored comment confirmed unchanged leaves the group clean", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com", "a  b")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    await expect(editor(page).locator(".rule-comment-input")).toHaveValue("a  b");
    await editor(page).locator(".rule-comment-input").press("Enter");
    await expect(editor(page)).toBeHidden();
    await expect(icon(page)).toHaveAttribute("aria-label", "Comment: a  b");
    await expect(status(page)).toHaveAttribute("data-kind", "live");
  });

  // Catches Enter that only ends an IME composition closing the editor.
  test("Enter during a composition does not save", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    const input = editor(page).locator(".rule-comment-input");
    await input.fill("にほん");
    await input.dispatchEvent("keydown", { key: "Enter", isComposing: true, bubbles: true });
    await expect(editor(page)).toBeVisible();
    await expect(input).toBeFocused();
    await input.press("Enter");
    await expect(editor(page)).toBeHidden();
    await expect(icon(page)).toHaveAttribute("aria-label", "Comment: にほん");
  });

  // Catches a comment over 256 bytes let through, or the hint shown before anything was cut.
  test("cuts a long comment to 256 bytes and says so", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).click();
    const hint = editor(page).getByText("Up to 256 bytes");
    await expect(hint).toHaveCount(0);
    await editor(page).locator(".rule-comment-input").fill("я".repeat(130));
    await expect(editor(page).locator(".rule-comment-input")).toHaveValue("я".repeat(128));
    await expect(hint).toBeVisible();
    await expect(hint).toHaveAttribute("role", "status");
    const described = await editor(page)
      .locator(".rule-comment-input")
      .getAttribute("aria-describedby");
    expect(described).toBeTruthy();
    await expect(page.locator(`#${described}`)).toHaveText("Up to 256 bytes");
  });

  // Catches the comment left out of the search index.
  test("a search finds a rule by its comment", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "First", [
        rule("0b000001", "a.example.com", "Meta CDN"),
        rule("0b000002", "b.example.com"),
      ]),
      group("0a000002", "Second", [rule("0b000003", "c.example.com", "other")]),
    ]);

    await groupsPage.search("Meta");
    await expect(page.locator(".group-wrapper:visible")).toHaveCount(1);
    const rows = page.locator(".group-wrapper:visible .rule");
    await expect(rows).toHaveCount(1);
    await expect(rows.locator(".pattern-input")).toHaveValue("a.example.com");
    await expect(rows.locator(".rule-comment")).toHaveAttribute("data-search-match", "true");
  });

  // Catches an edit that leaves the search index stale, so a comment just typed is not found.
  test("a search finds a comment typed after an earlier search", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "First", [
        rule("0b000001", "a.example.com"),
        rule("0b000002", "b.example.com"),
      ]),
    ]);
    await groupsPage.expandGroup(0);

    await groupsPage.search("zeta");
    await expect(page.locator(".group-wrapper:visible")).toHaveCount(0);
    await groupsPage.search("");
    await expect(page.locator(".group-wrapper:visible .rule")).toHaveCount(2);

    await icon(page, 1).click();
    await editor(page).locator(".rule-comment-input").fill("Zeta");
    await editor(page).locator(".rule-comment-input").press("Enter");

    await groupsPage.search("zeta");
    const rows = page.locator(".group-wrapper:visible .rule");
    await expect(rows).toHaveCount(1);
    await expect(rows.locator(".pattern-input")).toHaveValue("b.example.com");
  });
});

test.describe("A rule's comment on a phone", () => {
  test.use({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });

  // Catches an icon a tap cannot open, or an editor wider than the screen.
  test("a tap opens the editor", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com", "Meta: CDN")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).tap();
    await expect(editor(page).locator(".rule-comment-input")).toHaveValue("Meta: CDN");
    const box = await editor(page).boundingBox();
    expect(box!.x).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width).toBeLessThanOrEqual(390);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      390,
    );
  });

  // Catches a tap outside the editor dropping what was typed.
  test("a tap outside the editor keeps the typed comment", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com")]),
    ]);
    await groupsPage.expandGroup(0);

    await icon(page).tap();
    await expect(editor(page).locator(".rule-comment-input")).toBeFocused();
    await page.keyboard.type("on the go");
    await page.locator(".group-header input.group-name").first().tap();
    await expect(icon(page)).toHaveAttribute("aria-label", "Comment: on the go");
    await expect(status(page)).toHaveAttribute("data-kind", "unsaved");
  });
});

// Catches the editor as one line that scrolls, so a long comment shows only its tail.
test("a long comment is shown whole in its editor on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const long = "Через туннель: видео и картинки CDN, проверено вручную 26.10, не трогать без нужды";
  const { groupsPage } = await setup(page, [
    group("0a000001", "Meta", [rule("0b000001", "a.example.com", long)]),
  ]);
  await groupsPage.expandGroup(0);
  await icon(page).click();
  const input = editor(page).locator(".rule-comment-input");
  await expect(input).toHaveValue(long);
  const m = await input.evaluate((el) => ({
    sw: el.scrollWidth,
    cw: el.clientWidth,
    sh: el.scrollHeight,
    ch: el.clientHeight,
  }));
  expect(m.sw).toBeLessThanOrEqual(m.cw);
  expect(m.sh).toBeLessThanOrEqual(m.ch);
});

const LONG = "Через туннель: видео и картинки CDN, проверено вручную 26.10, не трогать без нужды";
const rowAt = (page: Page, index: number) =>
  page.locator(".group-wrapper").first().locator(".rule").nth(index);
const heightOf = async (page: Page, index: number) =>
  (await rowAt(page, index).boundingBox())!.height;

test.describe("The comment line of a rule", () => {
  for (const width of [1280, 390, 320]) {
    test(`at ${width} it adds one cut line under the pattern and only where a comment is`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: 844 });
      const { groupsPage } = await setup(page, [
        group("0a000001", "Meta", [
          rule("0b000001", "a.example.com", LONG.repeat(2)),
          rule("0b000002", "b.example.com"),
          rule("0b000003", "c.example.com", "CDN"),
        ]),
      ]);
      await groupsPage.expandGroup(0);

      await expect(icon(page, 0)).toHaveText(LONG.repeat(2));
      await expect(icon(page, 2)).toHaveText("CDN");
      await expect(icon(page, 1)).toHaveText("");
      await expect(icon(page, 1).locator("svg")).toBeVisible();
      await expect(rowAt(page, 0).locator(".rule-comment svg")).toHaveCount(0);

      const plain = await heightOf(page, 1);
      const short = await heightOf(page, 2);
      expect(await heightOf(page, 0)).toBeCloseTo(short, 0);
      expect(short - plain).toBeGreaterThan(8);
      expect(short - plain).toBeLessThan(28);

      const line = (await icon(page, 0).boundingBox())!;
      const pattern = (await rowAt(page, 0).locator(".pattern-input").boundingBox())!;
      expect(line.y).toBeGreaterThanOrEqual(pattern.y + pattern.height - 1);
      for (const index of [0, 2]) {
        const text = (await icon(page, index).locator(".rule-comment-text").boundingBox())!;
        expect(Math.abs(text.x - pattern.x)).toBeLessThan(2);
      }
      expect(line.x + line.width).toBeLessThanOrEqual(width);
      expect(
        await icon(page, 0)
          .locator(".rule-comment-text")
          .evaluate((el) => el.scrollWidth > el.clientWidth),
      ).toBe(true);
    });
  }

  test("a click on it opens the editor and Esc gives the focus back", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [rule("0b000001", "a.example.com", "kept")]),
    ]);
    await groupsPage.expandGroup(0);
    await page.getByText("kept", { exact: true }).click();
    await expect(editor(page).locator(".rule-comment-input")).toHaveValue("kept");
    await page.keyboard.press("Escape");
    await expect(icon(page)).toBeFocused();
    await expect(icon(page)).toHaveText("kept");
  });

  test("the row keeps its look while the editor is open", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [
        rule("0b000001", "a.example.com"),
        rule("0b000002", "b.example.com", "old"),
      ]),
    ]);
    await groupsPage.expandGroup(0);
    const input = editor(page).locator(".rule-comment-input");

    const plain = await heightOf(page, 0);
    await icon(page, 0).click();
    await input.fill("new");
    expect(await heightOf(page, 0)).toBe(plain);
    await input.press("Enter");
    await expect(icon(page, 0)).toHaveText("new");
    await expect(icon(page, 0)).toBeFocused();

    const tall = await heightOf(page, 1);
    await icon(page, 1).click();
    await input.fill("");
    expect(await heightOf(page, 1)).toBe(tall);
    await input.press("Enter");
    await expect(icon(page, 1).locator("svg")).toBeVisible();
    expect(await heightOf(page, 1)).toBe(plain);
  });

  test("on a phone the line leaves room for the duplicate mark", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const { groupsPage } = await setup(page, [
      group("0a000001", "G", [
        rule("0b000001", "a.example.com"),
        rule("0b000002", "a.example.com", LONG),
      ]),
    ]);
    await groupsPage.expandGroup(0);
    const mark = rowAt(page, 1).locator(".duplicate-indicator");
    await expect(mark).toBeVisible();
    const line = (await icon(page, 1).boundingBox())!;
    expect(line.x + line.width).toBeLessThanOrEqual((await mark.boundingBox())!.x + 0.5);
  });
});
