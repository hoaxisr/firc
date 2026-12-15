import { expect, test, type Page } from "@playwright/test";

import { signedIn } from "./pages/session";

const SINCE = new Date(2026, 9, 14, 18, 28).getTime() / 1000;

const STATES = [
  { name: "wg0", state: "dead", since: SINCE, error: "timed out" },
  { name: "nwg0", state: "alive", since: SINCE - 600, error: "" },
];

const base = {
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules: [],
  live: true,
};

const listed = (extra: Record<string, unknown> = {}) => ({
  ...base,
  id: "0a000011",
  name: "Backup",
  interface: ["wg0", "nwg0"],
  active: "nwg0",
  interfaces: STATES,
  ...extra,
});

const plain = (extra: Record<string, unknown> = {}) => ({
  ...base,
  id: "0a000012",
  name: "Plain",
  interface: "wg0",
  ...extra,
});

async function setup(page: Page, groups: Record<string, unknown>[], locale = "en") {
  const daemon = { groups, puts: [] as any[], moveUps: [] as string[] };
  await signedIn(page);
  await page.addInitScript(
    (l) => localStorage.setItem("locale", JSON.stringify({ value: l })),
    locale,
  );
  await page.route("**/interfaces", (route) =>
    route.fulfill({
      json: {
        interfaces: [
          { id: "blackhole" },
          { id: "wg0", name: "WireGuard Interface", role: "tunnel" },
          { id: "nwg0", role: "tunnel" },
          { id: "nwg3", role: "tunnel" },
          { id: "nwg1", role: "tunnel" },
          { id: "nwg2", role: "tunnel" },
        ],
      },
    }),
  );
  await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
  await page.route(/\/move-up$/, async (route) => {
    daemon.moveUps.push(new URL(route.request().url()).pathname);
    await route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const body = request.postDataJSON();
      daemon.puts.push(body);
      await route.fulfill({
        json: { groups: body.groups.map((g: any) => ({ ...g, live: true })) },
      });
      return;
    }
    await route.fulfill({ json: { groups: daemon.groups } });
  });
  await page.goto("/");
  await expect(page.locator(".group")).toHaveCount(groups.length);
  return daemon;
}

const picker = (page: Page) => page.locator(".group .iface-select").first();
const closedValue = (page: Page) => picker(page).locator(".selected-value");
const content = (page: Page) => page.locator("[data-select-content]");
const row = (page: Page, id: string) => page.locator(`[data-select-item][data-value="${id}"]`);
const circle = (page: Page, id: string) => page.locator(`[data-circle="${id}"]`);
const footer = (page: Page) => content(page).locator(".iface-footer");
const amber = (page: Page) => picker(page).locator(".iface-amber");

async function openPicker(page: Page) {
  await picker(page).locator("[data-select-trigger]").click();
  await expect(content(page)).toBeVisible();
}

async function save(page: Page, daemon: { puts: any[] }, count: number) {
  await page.locator("#save-changes").click();
  await expect.poll(() => daemon.puts.length).toBe(count);
  return daemon.puts[count - 1].groups[0].interface;
}

test.describe("The interface picker in the card", () => {
  // Catches an empty circle drawn only on the hovered or highlighted row.
  test("an empty circle shows on a row nobody points at", async ({ page }) => {
    await setup(page, [plain()]);
    await openPicker(page);
    await expect(row(page, "nwg2")).not.toHaveAttribute("data-highlighted", "");
    await expect(circle(page, "nwg2")).toHaveCSS("border-top-color", "rgb(106, 109, 133)");
  });

  test("a plain group offers a circle on every row but blackhole, and a row click adds it", async ({
    page,
  }) => {
    const daemon = await setup(page, [plain()]);
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
    await expect(amber(page)).toHaveCount(0);
    await openPicker(page);
    await expect(circle(page, "blackhole")).toHaveCount(0);
    for (const id of ["wg0", "nwg0", "nwg3", "nwg1", "nwg2"])
      await expect(row(page, id).locator(`[data-circle="${id}"]`)).toHaveCount(1);
    await expect(circle(page, "wg0")).toHaveText("1");
    await expect(circle(page, "nwg0")).toHaveText("");
    await expect(footer(page)).toHaveText("1 — first, 2–4 — backups in order");
    await expect(content(page).locator(".iface-keys")).toHaveCount(0);
    await row(page, "nwg0").locator(".option-label").click();
    await expect(circle(page, "nwg0")).toHaveText("2");
    await expect(content(page)).toBeVisible();
    await row(page, "nwg2").locator(".option-label").click();
    await expect(circle(page, "nwg2")).toHaveText("3");
    await row(page, "nwg0").locator(".option-label").click();
    await expect(circle(page, "nwg0")).toHaveText("");
    await expect(circle(page, "nwg2")).toHaveText("2");
    await page.keyboard.press("Escape");
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
    expect(await save(page, daemon, 1)).toEqual(["wg0", "nwg2"]);
    expect(daemon.moveUps).toEqual([]);
  });

  test("a row click on the only entry keeps it and the picker open", async ({ page }) => {
    const daemon = await setup(page, [plain()]);
    await openPicker(page);
    await row(page, "wg0").locator(".option-label").click();
    await expect(circle(page, "wg0")).toHaveText("1");
    await expect(content(page)).toBeVisible();
    await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
    expect(daemon.puts).toEqual([]);
  });

  test("a row click on a free row of a full list changes nothing", async ({ page }) => {
    await setup(page, [listed({ interface: ["wg0", "nwg0", "nwg3", "nwg1"], active: "wg0" })]);
    await openPicker(page);
    await row(page, "nwg2").locator(".option-label").click();
    await expect(content(page)).toBeVisible();
    await expect(circle(page, "nwg1")).toHaveText("4");
    await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
  });

  test("Block replaces a list and closes the picker", async ({ page }) => {
    const daemon = await setup(page, [listed()]);
    await openPicker(page);
    await row(page, "blackhole").locator(".option-label").click();
    await expect(content(page)).toBeHidden();
    expect(await save(page, daemon, 1)).toBe("blackhole");
  });

  test("a row click in a blackhole group picks the interface alone and closes", async ({
    page,
  }) => {
    const daemon = await setup(page, [plain({ interface: "blackhole" })]);
    await openPicker(page);
    await row(page, "nwg0").locator(".option-label").click();
    await expect(content(page)).toBeHidden();
    expect(await save(page, daemon, 1)).toBe("nwg0");
  });

  test("the daemon's active entry is tagged in a saved list", async ({ page }) => {
    await setup(page, [listed()], "ru");
    await openPicker(page);
    await expect(row(page, "nwg0").locator(".option-tag")).toHaveText("активен");
    await expect(row(page, "wg0").locator(".option-tag")).toHaveCount(0);
    await row(page, "nwg3").locator(".option-label").click();
    await expect(row(page, "nwg0").locator(".option-tag")).toHaveCount(0);
  });

  test("a single interface carries no active tag", async ({ page }) => {
    await setup(page, [plain({ active: "wg0" })]);
    await openPicker(page);
    await expect(content(page).locator(".option-tag")).toHaveCount(0);
  });

  test("a circle adds a backup without closing, and a second click leaves the group clean", async ({
    page,
  }) => {
    const daemon = await setup(page, [plain()]);
    await openPicker(page);
    await circle(page, "nwg0").click();
    await expect(circle(page, "nwg0")).toHaveText("2");
    await expect(content(page)).toBeVisible();
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
    await expect(page.locator(".group .live-status")).toHaveAttribute("data-kind", "unsaved");
    await expect(page.locator("#save-changes")).not.toHaveClass(/inactive/);
    await circle(page, "nwg0").click();
    await expect(circle(page, "nwg0")).toHaveText("");
    await expect(content(page)).toBeVisible();
    await expect(page.locator(".group .live-status")).toHaveAttribute("data-kind", "live");
    await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
    await circle(page, "nwg3").click();
    await circle(page, "nwg0").click();
    await expect(circle(page, "nwg3")).toHaveText("2");
    await expect(circle(page, "nwg0")).toHaveText("3");
    await page.keyboard.press("Escape");
    expect(await save(page, daemon, 1)).toEqual(["wg0", "nwg3", "nwg0"]);
    expect(daemon.moveUps).toEqual([]);
  });

  test("a list group loads clean and shows the active entry with the amber dot", async ({
    page,
  }) => {
    await setup(page, [listed()], "ru");
    await expect(page.locator(".group .live-status")).toHaveAttribute("data-kind", "live");
    await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
    await expect(closedValue(page)).toHaveText("nwg0");
    await amber(page).hover();
    await expect(page.getByRole("tooltip")).toHaveText(
      "Работает резервный nwg0 · основной wg0 не работает с 18:28",
    );
  });

  test("the amber dot names the backup to a screen reader and opens its tooltip on focus", async ({
    page,
  }) => {
    await setup(page, [listed()], "ru");
    const text = "Работает резервный nwg0 · основной wg0 не работает с 18:28";
    await expect(amber(page)).toHaveAttribute("aria-label", text);
    await amber(page).focus();
    await expect(page.getByRole("tooltip")).toHaveText(text);
  });

  test("a plain group's picker opened by keyboard keeps its interface on Enter", async ({
    page,
  }) => {
    const daemon = await setup(page, [plain({ interface: "nwg0" })]);
    await picker(page).locator("[data-select-trigger]").focus();
    await page.keyboard.press("Enter");
    await expect(content(page)).toBeVisible();
    await expect(row(page, "nwg0")).toHaveAttribute("aria-selected", "true");
    await expect(row(page, "nwg0")).toHaveAttribute("data-highlighted", "");
    await page.keyboard.press("Enter");
    await expect(content(page)).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(content(page)).toBeHidden();
    await expect(closedValue(page)).toHaveText("nwg0");
    await expect(page.locator(".group .live-status")).toHaveAttribute("data-kind", "live");
    await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
    expect(daemon.puts).toEqual([]);
  });

  test("Enter on a list's highlighted entry removes it and keeps the picker open", async ({
    page,
  }) => {
    const daemon = await setup(page, [listed()]);
    await picker(page).locator("[data-select-trigger]").focus();
    await page.keyboard.press("Enter");
    await expect(content(page)).toBeVisible();
    await expect(row(page, "wg0")).toHaveAttribute("data-highlighted", "");
    await page.keyboard.press("Enter");
    await expect(content(page)).toBeVisible();
    await expect(circle(page, "wg0")).toHaveText("");
    await expect(circle(page, "nwg0")).toHaveText("1");
    await page.keyboard.press("Escape");
    expect(await save(page, daemon, 1)).toBe("nwg0");
  });

  test("Enter acts on its own picker, not on another one's highlighted row", async ({ page }) => {
    await setup(page, [plain(), plain({ id: "0a000013", name: "Other", interface: "nwg3" })]);
    await page.evaluate(() => {
      const stray = document.createElement("div");
      stray.setAttribute("data-select-content", "");
      stray.innerHTML = '<div data-select-item data-highlighted data-value="nwg1"></div>';
      document.body.prepend(stray);
    });
    await picker(page).locator("[data-select-trigger]").click();
    await row(page, "nwg0").hover();
    await expect(row(page, "nwg0")).toHaveAttribute("data-highlighted", "");
    await page.keyboard.press("Enter");
    await expect(circle(page, "nwg0")).toHaveText("2");
    await expect(circle(page, "nwg1")).toHaveText("");
  });

  test("an active backup with a name shows the name over its id", async ({ page }) => {
    await setup(page, [
      listed({
        interface: ["nwg0", "wg0"],
        active: "wg0",
        interfaces: [
          { name: "nwg0", state: "dead", since: SINCE, error: "timed out" },
          { name: "wg0", state: "alive", since: SINCE - 600, error: "" },
        ],
      }),
    ]);
    await expect(amber(page)).toHaveCount(1);
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
    await expect(picker(page).locator(".selected-description")).toHaveText("wg0");
  });

  test("a list group on its first entry shows no amber dot", async ({ page }) => {
    await setup(page, [listed({ active: "wg0" })]);
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
    await expect(picker(page).locator(".selected-description")).toHaveText("wg0");
    await expect(amber(page)).toHaveCount(0);
  });

  test("an unsaved list shows its own first entry, not the daemon's", async ({ page }) => {
    await setup(page, [listed({ active: "wg0" })]);
    await openPicker(page);
    await circle(page, "wg0").click();
    await expect(circle(page, "nwg0")).toHaveText("1");
    await expect(closedValue(page)).toHaveText("nwg0");
    await circle(page, "nwg3").click();
    await page.keyboard.press("Escape");
    await expect(closedValue(page)).toHaveText("nwg0");
    await expect(amber(page)).toHaveCount(0);
  });

  test("an unsaved list on a backup hides the amber dot", async ({ page }) => {
    await setup(page, [listed()]);
    await expect(amber(page)).toHaveCount(1);
    await openPicker(page);
    await circle(page, "nwg3").click();
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
    await expect(amber(page)).toHaveCount(0);
  });

  test("a list group with every entry down shows no amber dot", async ({ page }) => {
    await setup(page, [listed({ live: false, liveReason: "no-interface" })]);
    await expect(page.locator(".group .live-status")).toHaveAttribute("data-kind", "no-interface");
    await expect(closedValue(page)).toHaveText("nwg0");
    await expect(amber(page)).toHaveCount(0);
  });

  test("the rows keep their states while the list is unsaved", async ({ page }) => {
    await setup(page, [listed()]);
    await openPicker(page);
    await circle(page, "nwg3").click();
    await expect(circle(page, "nwg3")).toHaveText("3");
    await expect(row(page, "wg0").locator(".iface-dot")).toHaveAttribute("data-state", "dead");
    await expect(row(page, "nwg0").locator(".iface-dot")).toHaveAttribute("data-state", "alive");
  });

  test("the circle of a list's first entry removes it and keeps the list open", async ({
    page,
  }) => {
    const daemon = await setup(page, [listed()]);
    await openPicker(page);
    await circle(page, "wg0").click();
    await expect(circle(page, "wg0")).toHaveText("");
    await expect(circle(page, "nwg0")).toHaveText("1");
    await expect(content(page)).toBeVisible();
    await page.keyboard.press("Escape");
    expect(await save(page, daemon, 1)).toBe("nwg0");
  });

  test("each row shows its interface's state", async ({ page }) => {
    await setup(page, [listed()]);
    await openPicker(page);
    await expect(row(page, "wg0").locator(".iface-dot")).toHaveAttribute("data-state", "dead");
    await expect(row(page, "nwg0").locator(".iface-dot")).toHaveAttribute("data-state", "alive");
    await expect(row(page, "nwg3").locator(".iface-dot")).toHaveAttribute("data-state", "unknown");
  });

  test("a row click on a list's first entry removes it", async ({ page }) => {
    const daemon = await setup(page, [listed()]);
    await openPicker(page);
    await row(page, "wg0").locator(".option-label").click();
    await expect(content(page)).toBeVisible();
    await expect(circle(page, "nwg0")).toHaveText("1");
    await page.keyboard.press("Escape");
    expect(await save(page, daemon, 1)).toBe("nwg0");
    expect(daemon.moveUps).toEqual([]);
  });

  test("a full list offers no circle on a free row", async ({ page }) => {
    await setup(page, [listed({ interface: ["wg0", "nwg0", "nwg3", "nwg1"], active: "wg0" })]);
    await openPicker(page);
    await expect(circle(page, "nwg1")).toHaveText("4");
    await expect(circle(page, "nwg2")).toHaveCount(0);
    await expect(footer(page)).toBeVisible();
  });

  test("a blackhole group offers no circle and no footer", async ({ page }) => {
    await setup(page, [plain({ interface: "blackhole" })]);
    await openPicker(page);
    await expect(content(page).locator("[data-circle]")).toHaveCount(0);
    await expect(footer(page)).toHaveCount(0);
  });

  test("an active entry gone from the router shows greyed", async ({ page }) => {
    await setup(page, [listed({ interface: ["gone0", "nwg0"], active: "gone0" })]);
    await expect(closedValue(page)).toHaveText("gone0");
    await expect(picker(page)).toHaveClass(/missing/);
  });

  // Catches an active interface outside both the list and the router shown as present.
  test("an active entry outside the list shows greyed", async ({ page }) => {
    await setup(page, [listed({ interface: ["nwg0", "wg0"], active: "gone9" })]);
    await expect(closedValue(page)).toHaveText("gone9");
    await expect(picker(page)).toHaveClass(/missing/);
  });

  // Catches an entry the router lacks left out of the picker, so it can be neither seen nor removed.
  test("a backup gone from the router is a row whose circle removes it", async ({ page }) => {
    await setup(page, [listed({ interface: ["nwg0", "gone0"] })]);
    await openPicker(page);
    await expect(circle(page, "gone0")).toHaveText("2");
    await circle(page, "gone0").click();
    await expect(row(page, "gone0")).toHaveCount(0);
  });

  // Catches an entry the router lacks drawn like a present one, or a present one struck through.
  test("an entry the router lacks is struck through", async ({ page }) => {
    await setup(page, [listed({ interface: ["nwg0", "gone0"], active: undefined })]);
    await openPicker(page);
    await expect(row(page, "gone0").locator(".option-label")).toHaveClass(/gone/);
    await expect(row(page, "nwg0").locator(".option-label")).not.toHaveClass(/gone/);
    await expect(row(page, "nwg0").locator(".option-remove")).toHaveCount(0);
    await expect(row(page, "gone0").locator(".option-tag")).toHaveText("not on the router");
    await expect(row(page, "nwg0").locator(".option-tag")).toHaveCount(0);
  });

  // Catches Enter after the bin choosing the removed row, which would leave it the group's only entry.
  test("Enter after the bin keeps the list", async ({ page }) => {
    await setup(page, [listed({ interface: ["nwg0", "gone0", "gone1"] })]);
    await openPicker(page);
    const bin = row(page, "gone0").locator(".option-remove");
    await bin.hover();
    await bin.click();
    await expect(row(page, "gone0")).toHaveCount(0);
    await page.keyboard.press("Enter");
    await expect(closedValue(page)).not.toHaveText(/gone0/);
  });

  // Catches the bin withheld from a list of two, the case an imported config leaves most.
  test("the bin works in a list of two", async ({ page }) => {
    await setup(page, [listed({ interface: ["nwg0", "gone0"] })]);
    await openPicker(page);
    await row(page, "gone0").locator(".option-remove").click();
    await expect(row(page, "gone0")).toHaveCount(0);
    await expect(circle(page, "nwg0")).toHaveText("1");
  });

  // Catches the bin missing or choosing the row instead of removing it, the first entry included.
  test("the bin of an entry the router lacks removes it, even the first", async ({ page }) => {
    await setup(page, [listed({ interface: ["gone0", "nwg0", "gone1"], active: "nwg0" })]);
    await openPicker(page);
    await row(page, "gone0").locator(".option-remove").click();
    await expect(row(page, "gone0")).toHaveCount(0);
    await expect(circle(page, "nwg0")).toHaveText("1");
    await expect(circle(page, "gone1")).toHaveText("2");
    await expect(content(page)).toBeVisible();
  });

  // Catches a bin on the only entry, which would leave the group with none.
  test("the only entry has no bin", async ({ page }) => {
    await setup(page, [plain({ interface: "gone0" })]);
    await openPicker(page);
    await expect(row(page, "gone0")).toBeVisible();
    await expect(row(page, "gone0").locator(".option-remove")).toHaveCount(0);
  });

  test("Enter toggles the highlighted row and keeps the picker open", async ({ page }) => {
    await setup(page, [plain()]);
    await openPicker(page);
    await expect(row(page, "nwg0")).toHaveAttribute(
      "aria-description",
      "Enter — add to the list or remove",
    );
    await row(page, "nwg0").hover();
    await expect(row(page, "nwg0")).toHaveAttribute("data-highlighted", "");
    await page.keyboard.press("Enter");
    await expect(circle(page, "nwg0")).toHaveText("2");
    await expect(content(page)).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(circle(page, "nwg0")).toHaveText("");
    await expect(content(page)).toBeVisible();
  });
});

test.describe("The interface picker by touch", () => {
  test.use({ hasTouch: true });

  // Catches a tapped bin choosing the row or closing the picker instead of removing the entry.
  test("a tapped bin removes an entry the router lacks", async ({ page }) => {
    await setup(page, [listed({ interface: ["nwg0", "gone0", "gone1"] })]);
    await openPicker(page);
    await row(page, "gone0").locator(".option-remove").tap();
    await expect(row(page, "gone0")).toHaveCount(0);
    await expect(circle(page, "gone1")).toHaveText("2");
    await expect(content(page)).toBeVisible();
  });

  test("a tapped circle adds a backup and the picker stays open", async ({ page }) => {
    await setup(page, [plain()]);
    await openPicker(page);
    await circle(page, "nwg0").tap();
    await expect(circle(page, "nwg0")).toHaveText("2");
    await expect(content(page)).toBeVisible();
    await expect(closedValue(page)).toHaveText("WireGuard Interface");
  });

  test("a tapped circle of a list's first entry removes it and keeps the list open", async ({
    page,
  }) => {
    const daemon = await setup(page, [listed()]);
    await openPicker(page);
    await circle(page, "wg0").tap();
    await expect(circle(page, "wg0")).toHaveText("");
    await expect(circle(page, "nwg0")).toHaveText("1");
    await expect(content(page)).toBeVisible();
    await page.keyboard.press("Escape");
    expect(await save(page, daemon, 1)).toBe("nwg0");
  });

  test("a tap on a list's first entry removes it and keeps the picker open", async ({ page }) => {
    const daemon = await setup(page, [listed()]);
    await openPicker(page);
    await row(page, "wg0").locator(".option-label").tap();
    await expect(content(page)).toBeVisible();
    await expect(circle(page, "nwg0")).toHaveText("1");
    await page.keyboard.press("Escape");
    expect(await save(page, daemon, 1)).toBe("nwg0");
  });

  test("a tapped row adds it to the list", async ({ page }) => {
    await setup(page, [plain()]);
    await openPicker(page);
    await row(page, "nwg0").locator(".option-label").tap();
    await expect(circle(page, "nwg0")).toHaveText("2");
    await expect(content(page)).toBeVisible();
  });
});

test.describe("The interface picker in the group dialog", () => {
  const chain = () => listed({ interface: ["wg0", "nwg0", "nwg3"] });
  const field = (page: Page) => page.getByRole("dialog").locator(".interface-select");

  test("keeps Name and Interface side by side and shows the saved chain", async ({ page }) => {
    await setup(page, [chain()]);
    await page.getByRole("button", { name: "Group Settings" }).click();
    const name = await page.locator("#gd-name").boundingBox();
    const iface = await field(page).boundingBox();
    expect(Math.abs(name!.y - iface!.y)).toBeLessThan(4);
    expect(iface!.x).toBeGreaterThan(name!.x + name!.width);
    await expect(field(page).locator(".selected-value")).toHaveText("wg0 → nwg0 → nwg3");
    await expect(field(page).locator(".selected-value [title]")).toHaveAttribute(
      "title",
      "wg0 → nwg0 → nwg3",
    );
  });

  test("the dialog shows the daemon's states on its rows", async ({ page }) => {
    await setup(page, [chain()]);
    await page.getByRole("button", { name: "Group Settings" }).click();
    await field(page).locator("[data-select-trigger]").click();
    await expect(row(page, "wg0").locator(".iface-dot")).toHaveAttribute("data-state", "dead");
    await expect(row(page, "nwg0").locator(".iface-dot")).toHaveAttribute("data-state", "alive");
  });

  test("a circle in the dialog edits the list, and one entry saves as a string", async ({
    page,
  }) => {
    const daemon = await setup(page, [chain()]);
    const dialog = page.getByRole("dialog");
    await page.getByRole("button", { name: "Group Settings" }).click();
    await field(page).locator("[data-select-trigger]").click();
    await circle(page, "nwg3").click();
    await expect(content(page)).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(content(page)).toBeHidden();
    await expect(field(page).locator(".selected-value")).toHaveText("wg0 → nwg0");
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(dialog).toBeHidden();
    expect(await save(page, daemon, 1)).toEqual(["wg0", "nwg0"]);

    await page.getByRole("button", { name: "Group Settings" }).click();
    await field(page).locator("[data-select-trigger]").click();
    await circle(page, "nwg0").click();
    await page.keyboard.press("Escape");
    await expect(field(page).locator(".selected-value")).toHaveText("WireGuard Interface");
    await expect(field(page).locator(".selected-description")).toHaveText("wg0");
    await dialog.getByRole("button", { name: "Save" }).click();
    await expect(dialog).toBeHidden();
    expect(await save(page, daemon, 2)).toBe("wg0");
    expect(daemon.moveUps).toEqual([]);
  });
});

test.describe("The check state per entry", () => {
  const withCheck = (checks: Record<string, string>, iface: string | string[], extra = {}) =>
    listed({
      id: "0a000021",
      interface: iface,
      check: "https://chatgpt.com/",
      interfaces: (Array.isArray(iface) ? iface : [iface]).map((name) => ({
        name,
        state: "alive",
        since: SINCE,
        error: "",
        check: checks[name],
      })),
      ...extra,
    });

  const tag = (page: Page, id: string) => row(page, id).locator("[data-check]");

  test("a blocked entry gets a red tag, an open one none", async ({ page }) => {
    await setup(page, [withCheck({ wg0: "blocked", nwg0: "opens" }, ["wg0", "nwg0"])]);
    await openPicker(page);
    await expect(tag(page, "wg0")).toHaveText("Closed");
    await expect(tag(page, "wg0")).toHaveAttribute("data-tone", "red");
    await expect(tag(page, "nwg0")).toHaveCount(0);
    await expect(row(page, "nwg0").locator(".iface-dot")).toHaveAttribute(
      "title",
      "Opens through this interface",
    );
  });

  test("unknown is a grey question mark and unchecked a grey dash with a tooltip", async ({
    page,
  }) => {
    await setup(page, [withCheck({ wg0: "unknown", nwg0: "unchecked" }, ["wg0", "nwg0"])]);
    await openPicker(page);
    await expect(tag(page, "wg0")).toHaveText("?");
    await expect(tag(page, "wg0")).toHaveAttribute("data-tone", "grey");
    await expect(tag(page, "nwg0")).toHaveText("—");
    await expect(tag(page, "nwg0")).toHaveAttribute("title", "Not checked");
  });

  test("a single entry shows its badge and no chain or backup note", async ({ page }) => {
    await setup(page, [withCheck({ wg0: "blocked" }, "wg0", { active: "wg0" })]);
    await expect(closedValue(page)).toContainText("WireGuard Interface");
    await expect(picker(page).locator(".iface-chain")).toHaveCount(0);
    await expect(amber(page)).toHaveCount(0);
    await openPicker(page);
    await expect(tag(page, "wg0")).toHaveText("Closed");
    await expect(tag(page, "nwg0")).toHaveCount(0);
  });

  test("the closed card shows the active entry's badge, and nothing for one that opens", async ({
    page,
  }) => {
    await setup(page, [
      withCheck({ wg0: "blocked" }, "wg0", { active: "wg0" }),
      withCheck({ wg0: "opens", nwg0: "unknown" }, ["wg0", "nwg0"], {
        id: "0a000022",
        active: "nwg0",
      }),
      withCheck({ wg0: "opens", nwg0: "blocked" }, ["wg0", "nwg0"], {
        id: "0a000023",
        active: "wg0",
      }),
    ]);
    const closedTag = (i: number) =>
      page.locator(".group .iface-select").nth(i).locator(".selected-value [data-check]");
    await expect(closedTag(0)).toHaveText("Closed");
    await expect(closedTag(0)).toHaveAttribute("data-tone", "red");
    await expect(closedTag(0)).toHaveAttribute("title", "Blocked through this interface");
    await expect(closedTag(1)).toHaveText("?");
    await expect(closedTag(2)).toHaveCount(0);
  });

  test("a card on a backup keeps its amber dot beside the badge", async ({ page }) => {
    await setup(page, [withCheck({ wg0: "blocked", nwg0: "blocked" }, ["wg0", "nwg0"])]);
    await expect(closedValue(page).locator("[data-check]")).toHaveText("Closed");
    await expect(amber(page)).toHaveCount(1);
  });

  test("the tag reads Закрыт in Russian", async ({ page }) => {
    await setup(page, [withCheck({ wg0: "blocked", nwg0: "opens" }, ["wg0", "nwg0"])], "ru");
    await openPicker(page);
    await expect(tag(page, "wg0")).toHaveText("Закрыт");
  });
});
