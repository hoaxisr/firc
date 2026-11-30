import { expect, test, type Page } from "@playwright/test";

import { GroupsPage } from "./pages/GroupsPage";
import { signedIn } from "./pages/session";

/* 1x1 PNG: no test reaches the real CDN */
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64",
);
const CDN = "https://cdn.jsdelivr.net/**";

type Seed = { id: string; name: string; icon?: string };

async function open(page: Page, seed: Seed[], cdn: "up" | "down" = "up") {
  await signedIn(page);
  await page.route(CDN, (route) =>
    cdn === "up"
      ? route.fulfill({ body: PNG, contentType: "image/png" })
      : route.abort("internetdisconnected"),
  );
  const groups = () =>
    seed.map((g) => ({ ...g, interface: "eth0", enable: true, rules: [], lists: [] }));
  await page.route("**/groups?with_rules=true", (route) =>
    route.fulfill({ json: { groups: groups() } }),
  );
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
  await new GroupsPage(page).goto();
  await expect(page.locator("input.group-name")).toHaveCount(seed.length);
}

const slot = (page: Page, i: number) => page.locator(".group-header .group-icon").nth(i);

async function iconPicker(page: Page) {
  await page.getByRole("button", { name: "Choose a group icon" }).click();
  return page.getByRole("dialog", { name: "Group icon" });
}

// Catches: an icon not chosen, not saved with the group, or still sent once reset.
test("an icon is picked, saved with a new group, and reset", async ({ page }) => {
  await open(page, []);
  const bodies: any[] = [];
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    bodies.push(route.request().postDataJSON());
    await route.fulfill({ json: { groups: bodies.at(-1).groups } });
  });

  await page.locator('[data-value="Add Group"] button').click();
  const dialog = page.getByRole("dialog", { name: "New Group" });
  await dialog.locator("#gd-name").fill("Video");
  const picker = await iconPicker(page);
  await picker.getByPlaceholder("Search icons...").fill("yOuTuBe");
  await expect(picker.getByRole("button", { name: "YouTube", exact: true })).toBeVisible();
  await expect(picker.getByRole("button", { name: "Netflix", exact: true })).toHaveCount(0);
  await picker.getByRole("button", { name: "YouTube", exact: true }).click();
  await expect(picker.getByRole("button", { name: "YouTube", exact: true })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await picker.getByRole("button", { name: "Done" }).click();
  await expect(picker).toBeHidden();
  await expect(dialog.getByRole("button", { name: "Group icon: YouTube" })).toBeVisible();
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
  await expect(slot(page, 0).locator("img")).toHaveAttribute("src", /\/YouTube\.png$/);
  /* the router's address is no business of the CDN's */
  await expect(slot(page, 0).locator("img")).toHaveAttribute("referrerpolicy", "no-referrer");

  await page.locator("#save-changes").click();
  await expect(page.getByText("Saved")).toBeVisible();
  expect(bodies.at(-1).groups[0].icon).toBe("YouTube");

  await page.getByRole("button", { name: "Group Settings" }).first().click();
  await page.getByRole("button", { name: "Group icon: YouTube" }).click();
  const again = page.getByRole("dialog", { name: "Group icon" });
  await again.getByRole("button", { name: "No icon" }).click();
  await again.getByRole("button", { name: "Done" }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(slot(page, 0).locator("img")).toHaveCount(0);
});

// Catches: a cancelled pick that still changes the group.
test("cancel leaves the icon as it was", async ({ page }) => {
  await open(page, [{ id: "aaaaaaa0", name: "Video", icon: "Netflix" }]);
  await page.getByRole("button", { name: "Group Settings" }).first().click();
  await page.getByRole("button", { name: "Group icon: Netflix" }).click();
  const picker = page.getByRole("dialog", { name: "Group icon" });
  await picker.getByRole("button", { name: "YouTube", exact: true }).click();
  await picker.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Group icon: Netflix" })).toBeVisible();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
});

// Catches: an icon-only change sent as a PUT of every group, which takes them all down and up.
test("an icon-only change is saved without a PUT of all groups", async ({ page }) => {
  const seed: Seed[] = [
    { id: "aaaaaaa0", name: "Video" },
    { id: "aaaaaaa1", name: "Chat", icon: "Telegram" },
  ];
  await open(page, seed);
  const calls: { url: string; body: any }[] = [];
  await page.route(/\/groups(\/[0-9a-f]{8}\/icon)?(\?.*)?$/, async (route) => {
    const req = route.request();
    if (req.method() !== "PUT") return route.fallback();
    calls.push({ url: req.url(), body: req.postDataJSON() });
    await route.fulfill({ json: {} });
  });

  await page.getByRole("button", { name: "Group Settings" }).first().click();
  const picker = await iconPicker(page);
  await picker.getByRole("button", { name: "YouTube", exact: true }).click();
  await picker.getByRole("button", { name: "Done" }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.locator("#save-changes").click();
  await expect(page.getByText("Saved")).toBeVisible();

  expect(calls).toEqual([
    {
      url: expect.stringMatching(/\/groups\/aaaaaaa0\/icon\?save=true$/),
      body: { icon: "YouTube" },
    },
  ]);
  await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
});

async function resetIcon(page: Page, card: number, was: string) {
  await page.getByRole("button", { name: "Group Settings" }).nth(card).click();
  await page.getByRole("button", { name: `Group icon: ${was}` }).click();
  const picker = page.getByRole("dialog", { name: "Group icon" });
  await picker.getByRole("button", { name: "No icon" }).click();
  await picker.getByRole("button", { name: "Done" }).click();
}

// Catches: several icon changes saved partly, or saved to disk before the last one lands.
test("several icon changes are all set, the last one saving", async ({ page }) => {
  await open(page, [
    { id: "aaaaaaa0", name: "Video" },
    { id: "aaaaaaa1", name: "Chat", icon: "Telegram" },
  ]);
  const calls: { url: string; body: any }[] = [];
  await page.route(/\/groups(\/[0-9a-f]{8}\/icon)?(\?.*)?$/, async (route) => {
    const req = route.request();
    if (req.method() !== "PUT") return route.fallback();
    calls.push({ url: req.url(), body: req.postDataJSON() });
    await route.fulfill({ json: {} });
  });

  await page.getByRole("button", { name: "Group Settings" }).first().click();
  const picker = await iconPicker(page);
  await picker.getByRole("button", { name: "YouTube", exact: true }).click();
  await picker.getByRole("button", { name: "Done" }).click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await resetIcon(page, 1, "Telegram");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.locator("#save-changes").click();
  await expect(page.getByText("Saved")).toBeVisible();

  expect(calls).toEqual([
    { url: expect.stringMatching(/\/groups\/aaaaaaa0\/icon$/), body: { icon: "YouTube" } },
    { url: expect.stringMatching(/\/groups\/aaaaaaa1\/icon\?save=true$/), body: { icon: null } },
  ]);
});

// Catches: a reset riding a full PUT without the key, which the daemon reads as "keep the icon".
test("an icon reset with another change sends icon null", async ({ page }) => {
  await open(page, [{ id: "aaaaaaa0", name: "Chat", icon: "Telegram" }]);
  let body: any = null;
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    if (route.request().method() !== "PUT") return route.fallback();
    body = route.request().postDataJSON();
    await route.fulfill({ json: { groups: body.groups } });
  });

  await resetIcon(page, 0, "Telegram");
  await page.getByRole("dialog", { name: "Group Settings" }).locator("#gd-name").fill("Messages");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.locator("#save-changes").click();
  await expect(page.getByText("Saved")).toBeVisible();

  expect(body.groups[0].name).toBe("Messages");
  expect(body.groups[0]).toHaveProperty("icon", null);
});

// Catches: a CDN out of reach showing a broken-image glyph or letting the name move.
test("with the CDN out of reach the slot stays empty and in place", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 });
  await open(
    page,
    [
      { id: "aaaaaaa0", name: "Video", icon: "YouTube" },
      { id: "aaaaaaa1", name: "Plain" },
    ],
    "down",
  );
  await expect(slot(page, 0).locator("img")).toHaveCount(0);
  const boxes = await page
    .locator(".group-header .group-icon")
    .evaluateAll((els) => els.map((el) => el.getBoundingClientRect().width));
  expect(boxes).toEqual([22, 22]);
  const names = await page
    .locator("input.group-name")
    .evaluateAll((els) => els.map((el) => el.getBoundingClientRect().left));
  expect(names[0]).toBe(names[1]);
});

for (const [label, width] of [
  ["desktop", 1280],
  ["phone", 360],
] as const) {
  // Catches: a group with an icon pushing its name off the line the others start on, or a taller card.
  test(`names line up with and without an icon on a ${label}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await open(page, [
      { id: "aaaaaaa0", name: "Video", icon: "YouTube" },
      { id: "aaaaaaa1", name: "Plain" },
      { id: "aaaaaaa2", name: "Chat", icon: "Telegram" },
    ]);
    await expect(slot(page, 0).locator("img")).toBeVisible();
    const lefts = await page
      .locator("input.group-name")
      .evaluateAll((els) => els.map((el) => Math.round(el.getBoundingClientRect().left)));
    expect(new Set(lefts).size).toBe(1);
    const heights = await page
      .locator(".group-header")
      .evaluateAll((els) => els.map((el) => Math.round(el.getBoundingClientRect().height)));
    expect(new Set(heights).size).toBe(1);
    const order = await page
      .locator(".group-left")
      .first()
      .evaluate((left) => Array.from(left.children).map((el) => el.className.split(" ")[0]));
    expect(order.indexOf("group-icon")).toBe(order.indexOf("group-name-wrap") - 1);
  });
}
