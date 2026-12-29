import { expect, test, type Page } from "@playwright/test";

import { fixtureGroup, LIST, openGroups } from "./pages/groups-fixture";

const LONG = "a-very-long-name.of-some-service.edge.example-cdn-provider.com";
const RULES = [
  ["r1", "domain", "a.example.com"],
  ["r2", "namespace", "example.com"],
  ["r3", "wildcard", "*.example.com"],
  ["r4", "subnet", "10.0.0.0/8"],
  ["r5", "domain", LONG],
].map(([id, type, rule]) => ({ id, type, rule, enable: true }));

async function setup(page: Page, own = RULES, listed = RULES, iface = "wg0") {
  await openGroups(page, [
    fixtureGroup("0a000001", "Alpha", { rules: own, lists: [LIST], interface: iface }),
  ]);
  await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules/, (route) =>
    route.fulfill({
      json: {
        total: listed.length,
        matched: listed.length,
        offset: 0,
        rules: listed.map((rule) => ({ ...rule, id: `l${rule.id}` })),
      },
    }),
  );
  await page.locator("[data-collapsible-trigger]").click();
  await expect(page.locator(".list-rule")).toHaveCount(listed.length);
}

const links = (page: Page, row: string) =>
  page.locator(row).evaluateAll((rows) =>
    rows.map((r) => {
      const a = r.querySelector("a");
      return a && [a.href, a.target, a.rel, a.getAttribute("aria-label")].join(" ");
    }),
  );

test("a rule that names a site links to it, in hand and list rows", async ({ page }) => {
  await setup(page);
  const link = (name: string) =>
    `https://${name}/ _blank noopener noreferrer Open ${name} in a new tab`;
  const want = [link("a.example.com"), link("example.com"), null, null, link(LONG)];
  expect(await links(page, ".rule")).toEqual(want);
  expect(await links(page, ".list-rule")).toEqual(want);

  const first = page.locator(".rule").first();
  await first.locator(".pattern-input").fill("b.example.com");
  await expect(first.getByRole("link")).toHaveAttribute("href", "https://b.example.com/");
  await first.locator(".pattern-input").fill("b.example.com/x");
  await expect(first.getByRole("link")).toHaveCount(0);
});

test("a name the browser refuses as an address leaves the page alive", async ({ page }) => {
  const odd = ["a.0x1", "0x7f.0x1"].map((rule, i) => ({ ...RULES[0], id: `o${i}`, rule }));
  await setup(page, odd, odd);
  await expect(page.locator(".rule")).toHaveCount(2);
  await expect(page.locator(".rule, .list-rule").getByRole("link")).toHaveCount(0);
});

test("a block group links to no site", async ({ page }) => {
  await setup(page, RULES, RULES, "block");
  await expect(page.locator(".rule")).toHaveCount(5);
  await expect(page.locator(".rule, .list-rule").getByRole("link")).toHaveCount(0);
});

test("with a mouse the link shows on the row's hover and focus", async ({ page }) => {
  await setup(page);
  for (const row of [page.locator(".rule").first(), page.locator(".list-rule").first()]) {
    const link = row.getByRole("link");
    await page.mouse.move(0, 0);
    await expect(link).toHaveCSS("opacity", "0");
    await row.hover();
    await expect(link).not.toHaveCSS("opacity", "0");
    await page.mouse.move(0, 0);
    await expect(link).toHaveCSS("opacity", "0");
    await link.focus();
    await expect(link).not.toHaveCSS("opacity", "0");
    await link.blur();
  }
});

test.describe("on a phone", () => {
  test.use({ hasTouch: true, isMobile: true, viewport: { width: 360, height: 800 } });

  test("the link is always there and leaves the pattern its width", async ({ page }) => {
    await setup(page, [...RULES.slice(0, 4), { ...RULES[4], type: "namespace" }]);
    for (const [row, text] of [
      [page.locator(".rule").nth(4), ".pattern-input"],
      [page.locator(".list-rule").nth(4), ".pattern-value"],
    ] as const) {
      const link = row.getByRole("link");
      await expect(link).not.toHaveCSS("opacity", "0");
      const [a, name, whole] = await Promise.all([
        link.boundingBox(),
        row.locator(text).boundingBox(),
        row.boundingBox(),
      ]);
      expect(name!.width).toBeGreaterThan(whole!.width * 0.5);
      expect(a!.x).toBeGreaterThanOrEqual(name!.x + name!.width - 0.5);
      expect(a!.x + a!.width).toBeLessThanOrEqual(whole!.x + whole!.width);
      expect(Math.abs(a!.y + a!.height / 2 - (name!.y + name!.height / 2))).toBeLessThan(2);
    }
  });

  for (const locale of ["ru", "en"]) {
    for (const width of [390, 320]) {
      test(`at ${width} ${locale} the duplicate mark of a list rule does not grow its row`, async ({
        page,
      }) => {
        await page.setViewportSize({ width, height: 800 });
        await page.addInitScript(
          (value) => localStorage.setItem("locale", JSON.stringify({ value })),
          locale,
        );
        await setup(page, [RULES[1], RULES[2], RULES[4]]);
        const box = async (row: number, inside = ".list-rule-row") =>
          (await page.locator(".list-rule").nth(row).locator(inside).boundingBox())!;
        const mid = (b: { y: number; height: number }) => b.y + b.height / 2;
        await expect(page.locator(".list-rule .duplicate-indicator")).toHaveCount(3);

        const plain = (await box(0)).height;
        for (const [row, left] of [
          [1, ".site-link"],
          [2, ".pattern-value"],
          [4, ".site-link"],
        ] as const) {
          expect((await box(row)).height).toBeCloseTo(plain, 0);
          const mark = await box(row, ".duplicate-indicator");
          const before = await box(row, left);
          const text = await box(row, ".pattern-value");
          expect(mark.width).toBeGreaterThan(16);
          expect(Math.abs(mid(mark) - mid(text))).toBeLessThan(2);
          expect(mark.x).toBeGreaterThanOrEqual(before.x + before.width - 0.5);
          expect(mark.x + mark.width).toBeLessThanOrEqual((await box(row, "[role=switch]")).x);
          expect(text.width).toBeGreaterThan(100);
        }
      });
    }
  }
});
