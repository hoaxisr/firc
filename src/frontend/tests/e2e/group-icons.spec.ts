import { readFile } from "node:fs/promises";
import { expect, test, type Page, type Request } from "@playwright/test";

import { GroupsPage } from "./pages/GroupsPage";
import { signedIn } from "./pages/session";

const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64",
);
const CDN = "https://cdn.jsdelivr.net/**";

const RAW = "https://raw.githubusercontent.com/**";
const REGISTRY = "https://raw.githubusercontent.com/hoaxisr/firc/main/tools/icon-registry/v1.json";

const icons = [
  ["YouTube", "YouTube"],
  ["orz3.Color!Telegram", "Telegram"],
  ["blackmatrix7.qure!color!YouTube", "YouTube"],
  ["dashboard.svg!youtube", "YouTube"],
  ["simpleicons.youtube", "YouTube"],
  ["lucide.gamepad-2", "Gamepad_2"],
] as const;

type Seed = { id: string; name: string; icon?: string };

async function open(page: Page, seed: Seed[], cdn: "up" | "down" | "qure-down" = "up") {
  await signedIn(page);
  for (const host of [CDN, RAW])
    await page.route(host, (route) =>
      cdn === "down" || (cdn === "qure-down" && host === CDN)
        ? route.abort("internetdisconnected")
        : route.fulfill({ body: PNG, contentType: "image/png" }),
    );
  await page.route(REGISTRY, (route) =>
    cdn === "down"
      ? route.abort("internetdisconnected")
      : route.fulfill({ json: icons.map(([id]) => id) }),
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

test("the search field has focus when the picker opens", async ({ page }) => {
  await open(page, [{ id: "g1", name: "Video" }]);
  await page.getByRole("button", { name: "Group Settings" }).first().click();
  const picker = await iconPicker(page);
  await expect(picker.getByRole("searchbox", { name: "Search icons..." })).toBeFocused();
});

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
  await picker.getByPlaceholder("Search icons...").fill("YouTube");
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

test("cancel leaves the icon as it was", async ({ page }) => {
  await open(page, [{ id: "aaaaaaa0", name: "Video", icon: "Netflix" }]);
  await page.getByRole("button", { name: "Group Settings" }).first().click();
  await page.getByRole("button", { name: "Group icon: Netflix" }).click();
  const picker = page.getByRole("dialog", { name: "Group icon" });
  await picker.getByPlaceholder("Search icons...").fill("YouTube");
  await picker.getByRole("button", { name: "YouTube", exact: true }).click();
  await picker.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Group icon: Netflix" })).toBeVisible();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
});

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
  await picker.getByPlaceholder("Search icons...").fill("YouTube");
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
  await picker.getByPlaceholder("Search icons...").fill("YouTube");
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
      .locator(".group-left, .m-top")
      .first()
      .evaluate((left) => Array.from(left.children).map((el) => el.className.split(" ")[0]));
    const nameSlot = order.includes("group-name-wrap") ? "group-name-wrap" : "m-name";
    expect(order.indexOf("group-icon")).toBe(order.indexOf(nameSlot) - 1);
  });
}

for (const [id, query] of icons.slice(1)) {
  test(`picks and saves ${id} via the icon-only route`, async ({ page }) => {
    await open(page, [{ id: "aaaaaaa0", name: "Video" }]);
    let requests = 0;
    let body: unknown;
    await page.route("**/groups/aaaaaaa0/icon?save=true", (route) => {
      requests++;
      body = route.request().postDataJSON();
      return route.fulfill({ json: {} });
    });
    await page.getByRole("button", { name: "Group Settings" }).click();
    const picker = await iconPicker(page);
    await picker.getByPlaceholder("Search icons...").fill(query);
    await picker.getByRole("button", { name: id, exact: true }).click();
    await picker.getByRole("button", { name: "Done" }).click();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(slot(page, 0).locator("img")).toHaveAttribute(
      "src",
      /^https:\/\/raw\.githubusercontent\.com\//,
    );
    await page.locator("#save-changes").click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(body).toEqual({ icon: id });
    expect(requests).toBe(1);
  });
}

test("a saved icon works before the picker opens and the large registry is loaded once", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 900 });
  const registryRequests: Request[] = [];
  const assetRequests: Request[] = [];
  page.on("request", (req) => {
    if (req.url() === REGISTRY) registryRequests.push(req);
    else if (req.url().startsWith("https://raw.githubusercontent.com/")) assetRequests.push(req);
  });
  await open(page, [{ id: "aaaaaaa0", name: "Games", icon: "lucide.gamepad-2" }]);
  await page.route(REGISTRY, (route) =>
    route.fulfill({
      json: Array.from({ length: 5000 }, (_, i) => `lucide.item-${i}`),
    }),
  );
  await expect(slot(page, 0).locator("img")).toBeVisible();
  expect(registryRequests).toHaveLength(0);

  await page.locator(".m-bottom [data-dropdown-menu-trigger]").click();
  await page.getByRole("button", { name: "Group Settings" }).click();
  const chooser = page.getByRole("button", { name: "Group icon: lucide.gamepad-2" });
  await chooser.click();
  const picker = page.getByRole("dialog", { name: "Group icon" });
  const grid = picker.getByRole("group", { name: "Icons" });
  await expect(grid.getByRole("button", { name: "lucide.item-0", exact: true })).toBeVisible();
  await expect(grid.getByRole("button")).toHaveCount(36);
  expect(assetRequests.length).toBeLessThan(42);
  await picker.getByTitle("Next Page").click();
  await expect(grid.getByRole("button", { name: "lucide.item-36", exact: true })).toBeVisible();
  await expect(grid.getByRole("button")).toHaveCount(36);
  await picker.getByPlaceholder("Search icons...").fill("ITEM_4999");
  await expect(grid.getByRole("button", { name: "lucide.item-4999", exact: true })).toBeVisible();
  await picker.getByRole("button", { name: "Cancel" }).click();
  await chooser.click();
  await expect(grid.getByRole("button", { name: "lucide.item-0", exact: true })).toBeVisible();
  expect(registryRequests).toHaveLength(1);
  const registryHeaders = await registryRequests[0].allHeaders();
  expect(registryHeaders.origin).toBe("null");
  expect(registryHeaders.referer).toBeUndefined();
  expect(registryHeaders.cookie).toBeUndefined();
  expect(assetRequests.length).toBeGreaterThan(0);
  for (const asset of assetRequests) {
    const headers = await asset.allHeaders();
    expect(headers.origin).toBeUndefined();
    expect(headers.referer).toBeUndefined();
  }
});

for (const outage of ["registry", "invalid index", "jsDelivr", "all CDNs"]) {
  test(`can change and clear an icon after failure of ${outage}`, async ({ page }) => {
    const previous = outage === "jsDelivr" ? "YouTube" : "lucide.gamepad-2";
    const next = outage === "jsDelivr" ? "lucide.gamepad-2" : "YouTube";
    await open(
      page,
      [{ id: "aaaaaaa0", name: "Games", icon: previous }],
      outage === "all CDNs" ? "down" : outage === "jsDelivr" ? "qure-down" : "up",
    );
    if (outage === "jsDelivr") await expect(slot(page, 0).locator("img")).toHaveCount(0);
    if (outage === "registry" || outage === "invalid index") {
      await page.route(REGISTRY, (route) =>
        outage === "registry"
          ? route.abort()
          : route.fulfill({ json: ["lucide...!x", "https://example.com/image.svg"] }),
      );
    }
    await page.getByRole("button", { name: "Group Settings" }).click();
    await page.getByRole("button", { name: `Group icon: ${previous}` }).click();
    const picker = page.getByRole("dialog", { name: "Group icon" });
    if (outage !== "jsDelivr") {
      await expect(picker.getByRole("status")).toHaveText("Extended icon catalog unavailable");
    }
    await picker
      .getByPlaceholder("Search icons...")
      .fill(outage === "jsDelivr" ? "Gamepad 2" : "YouTube");
    await picker.getByRole("button", { name: next, exact: true }).click();
    await picker.getByRole("button", { name: "Done" }).click();
    await expect(page.getByRole("button", { name: `Group icon: ${next}` })).toBeVisible();
    await page.getByRole("button", { name: `Group icon: ${next}` }).click();
    await picker.getByRole("button", { name: "No icon" }).click();
    await picker.getByRole("button", { name: "Done" }).click();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(slot(page, 0).locator("img")).toHaveCount(0);
  });
}

test("an imported copy keeps its extended icon when exported", async ({ page }) => {
  const icon = "blackmatrix7.qure!color!YouTube";
  await open(page, []);
  const chooser = page.waitForEvent("filechooser");
  await page.getByRole("button", { name: "Import Config" }).click();
  await (
    await chooser
  ).setFiles({
    name: "config.firc",
    mimeType: "application/json",
    buffer: Buffer.from(
      JSON.stringify({
        groups: [
          {
            id: "aaaaaaa0",
            name: "Imported Video",
            icon,
            enable: true,
            interface: "eth0",
            rules: [],
          },
        ],
      }),
    ),
  });
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "All", exact: true }).click();
  await dialog.getByRole("button", { name: "Import", exact: true }).click();
  await expect(slot(page, 0).locator("img")).toHaveAttribute(
    "src",
    /\/icon\/qure\/color\/YouTube\.png$/,
  );
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export Config" }).click();
  const [{ id, icon: exportedIcon }] = JSON.parse(
    await readFile((await (await download).path())!, "utf8"),
  ).groups;
  expect(id).not.toBe("aaaaaaa0");
  expect(exportedIcon).toBe(icon);
});
