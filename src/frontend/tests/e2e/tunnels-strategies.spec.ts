import { expect, test, type Page } from "@playwright/test";

import { answerConfirm } from "./pages/confirm";
import { stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const SILVER_TEXT =
  "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=multisplit:pos=2";

type Row = Record<string, unknown>;

const BUILTIN: Row[] = [
  { id: "none", kind: "none", name: "", text: "" },
  ...[10, 2, 1].map((n) => ({ id: `golden:${n}`, kind: "golden", name: "", text: `g${n}` })),
  ...[1, 2].map((n) => ({ id: `silver:${n}`, kind: "silver", name: "", text: `s${n}` })),
  ...[2, 1].map((n) => ({ id: `quic:${n}`, kind: "quic", name: "", text: "" })),
];

const OWN: Row[] = [
  {
    id: "user:pinned",
    kind: "user",
    name: "pinned",
    text: "--lua-desync=multisplit:pos=1",
    note: "--qnum=200 ignored",
  },
  {
    id: "user:broken",
    kind: "user",
    name: "broken",
    text: "x",
    error: "stage 1: fake without blob=",
  },
  { id: "", kind: "user", name: "Bad Name", text: "", error: "not a strategy name" },
];

type Seen = {
  rows: Row[];
  posts: Row[];
  deletes: string[];
  gets: number;
  failGets: number;
  gone: string;
};

async function strategyDaemon(page: Page): Promise<Seen> {
  const seen: Seen = {
    rows: [...BUILTIN, ...OWN],
    posts: [],
    deletes: [],
    gets: 0,
    failGets: 0,
    gone: "",
  };
  await page.route(/\/strategies(\/[^/]+)?(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      seen.gets++;
      if (seen.failGets-- > 0) return route.fulfill({ status: 500, json: { error: "down" } });
      return route.fulfill({ json: { strategies: seen.rows } });
    }
    if (request.method() === "POST") {
      const body = request.postDataJSON();
      seen.posts.push(body);
      if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(body.name)) {
        return route.fulfill({
          status: 400,
          json: { error: "name must match ^[a-z0-9][a-z0-9_-]{0,31}$" },
        });
      }
      if (body.text === SILVER_TEXT) {
        return route.fulfill({ status: 409, json: { error: "same strategy as silver:2" } });
      }
      if (seen.rows.some((r) => r.name === body.name)) {
        return route.fulfill({
          status: 409,
          json: { error: `a strategy already exists: ${body.name}` },
        });
      }
      seen.rows.push({
        id: `user:${body.name}`,
        kind: "user",
        name: body.name,
        text: body.text,
        note: "--user ignored",
      });
      return route.fulfill({ status: 201, json: { id: `user:${body.name}` } });
    }
    const path = new URL(request.url()).pathname;
    const name = decodeURIComponent(path.slice(path.lastIndexOf("/") + 1));
    seen.deletes.push(path.slice(path.lastIndexOf("/") + 1));
    if (name === seen.gone) {
      seen.rows = seen.rows.filter((r) => r.name !== name);
      return route.fulfill({ status: 404, json: { error: `no strategy named ${name}` } });
    }
    if (name === "pinned") {
      return route.fulfill({
        status: 409,
        json: { error: "strategy pinned is pinned by groups Streaming, Games" },
      });
    }
    seen.rows = seen.rows.filter((r) => r.name !== name);
    return route.fulfill({ status: 204, body: "" });
  });
  return seen;
}

const GROUP = {
  id: "0a000001",
  name: "Streaming",
  interface: "tunvless1",
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules: [{ id: "0b000001", enable: true, rule: "a.example", type: "domain" }],
  resolver: { source: "none", servers: [], health: {} },
  live: true,
};

async function setup(page: Page, options: { locale?: string; desync?: boolean } = {}) {
  const seen = await strategyDaemon(page);
  if (options.locale) {
    await page.addInitScript((value) => {
      localStorage.setItem("locale", JSON.stringify({ value }));
    }, options.locale);
  }
  await stubDaemon(page, {
    tunnels: [tunnel("dsy", "tunvless1", { desync: options.desync ?? true })],
    states: [],
    groups: [GROUP],
  });
  const tunnels = new TunnelsPage(page);
  if (options.locale === "ru") {
    await page.goto("/");
    await tunnels.tab("Туннели").click();
  } else {
    await tunnels.open();
  }
  const section = page.locator("[data-strategies]");
  if (options.desync !== false) await expect(section).toBeVisible();
  return { seen, tunnels, section };
}

test.describe("Desync strategies section", () => {
  test("lists golden, silver and quic in numeric order and own rows with note and error", async ({
    page,
  }) => {
    const { section } = await setup(page);
    const ids = (kind: string) =>
      section
        .locator(`[data-strategies-group="${kind}"] [data-strategy-row]`)
        .evaluateAll((rows) => rows.map((r) => r.getAttribute("data-strategy-row")));
    expect(await ids("golden")).toEqual(["golden:1", "golden:2", "golden:10"]);
    expect(await ids("silver")).toEqual(["silver:1", "silver:2"]);
    expect(await ids("quic")).toEqual(["quic:1", "quic:2"]);
    await expect(section.locator('[data-strategies-group="golden"] summary')).toContainText(
      "Golden",
    );
    await expect(section.locator('[data-strategies-group="golden"] summary')).toContainText("3");
    const own = section.locator('[data-strategies-group="own"] [data-strategy-row]');
    await expect(own).toHaveCount(3);
    await expect(own.nth(0)).toContainText("pinned");
    await expect(own.nth(0)).toContainText("--qnum=200 ignored");
    await expect(own.nth(1).locator("[data-strategy-error]")).toHaveText(
      "stage 1: fake without blob=",
    );
    await expect(own.nth(2)).toContainText("Bad Name");
    await expect(own.nth(2).locator("[data-strategy-error]")).toHaveText("not a strategy name");
  });

  test("an added strategy is listed with its note and offered by the rule picker without a reload", async ({
    page,
  }) => {
    const { seen, tunnels, section } = await setup(page);
    await section.getByLabel("Strategy name").fill("mine");
    await section.getByLabel("Strategy text").fill("--lua-desync=multisplit:pos=2");
    await section.getByRole("button", { name: "Add", exact: true }).click();
    const added = section.locator('[data-strategies-group="own"] [data-strategy-row="user:mine"]');
    await expect(added).toContainText("--user ignored");
    expect(seen.posts).toEqual([{ name: "mine", text: "--lua-desync=multisplit:pos=2" }]);
    await expect(section.getByLabel("Strategy name")).toHaveValue("");
    await expect(section.getByLabel("Strategy text")).toHaveValue("");

    await tunnels.tab("Groups").click();
    await page.locator(".group").first().locator("[data-collapsible-trigger]").click();
    const row = page.locator(".group").first().locator(".rule").first();
    await row.locator("[data-rule-strategy]").click();
    await row.locator("[data-strategy-tcp] [data-select-trigger]").click();
    await expect(page.locator('[data-select-item][data-value="user:mine"]')).toHaveCount(1);
  });

  test("a strategy file added behind the UI shows within a poll and a failed poll keeps the rows", async ({
    page,
  }) => {
    const { seen, section } = await setup(page);
    const own = section.locator('[data-strategies-group="own"] [data-strategy-row]');
    await expect(own).toHaveCount(3);
    seen.rows.push({ id: "user:dropped", kind: "user", name: "dropped", text: "--lua-desync=x" });
    await expect(own).toHaveCount(4, { timeout: 6000 });
    await expect(section.locator('[data-strategy-row="user:dropped"]')).toBeVisible();
    seen.failGets = 2;
    const before = seen.gets;
    await expect.poll(() => seen.gets, { timeout: 6000 }).toBeGreaterThan(before + 1);
    await expect(own).toHaveCount(4);
  });

  test("a strategy note is yellow and an error is red", async ({ page }) => {
    const { section } = await setup(page);
    const color = (selector: string) =>
      section
        .locator(selector)
        .first()
        .evaluate((el) => getComputedStyle(el).color);
    const yellow = await page.evaluate(() => {
      const probe = document.createElement("i");
      probe.style.color = "var(--yellow)";
      document.body.append(probe);
      const value = getComputedStyle(probe).color;
      probe.remove();
      return value;
    });
    const red = await page.evaluate(() => {
      const probe = document.createElement("i");
      probe.style.color = "var(--red)";
      document.body.append(probe);
      const value = getComputedStyle(probe).color;
      probe.remove();
      return value;
    });
    expect(await color("[data-strategy-note]")).toBe(yellow);
    expect(await color("[data-strategy-error]")).toBe(red);
  });

  test("a 400 shows the daemon's text under the form and keeps what was typed", async ({
    page,
  }) => {
    const { seen, section } = await setup(page);
    await section.getByLabel("Strategy name").fill("Bad_Name");
    await section.getByLabel("Strategy text").fill("--lua-desync=fake");
    await section.getByRole("button", { name: "Add", exact: true }).click();
    await expect(section.locator("[data-strategy-add-error]")).toHaveText(
      "name must match ^[a-z0-9][a-z0-9_-]{0,31}$",
    );
    await expect(section.getByLabel("Strategy name")).toHaveValue("Bad_Name");
    await expect(section.getByLabel("Strategy text")).toHaveValue("--lua-desync=fake");
    expect(seen.posts.length).toBe(1);
    await section.getByLabel("Strategy name").fill("pinned");
    await section.getByRole("button", { name: "Add", exact: true }).click();
    await expect(section.locator("[data-strategy-add-error]")).toHaveText(
      "a strategy already exists: pinned",
    );
  });

  test("deleting a pinned strategy shows the 409 naming the groups and keeps the row", async ({
    page,
  }) => {
    const { seen, section } = await setup(page);
    const row = section.locator('[data-strategies-group="own"] [data-strategy-row="user:pinned"]');
    await row.getByRole("button", { name: "Delete" }).click();
    await answerConfirm(page, true);
    await expect(row.locator("[data-strategy-delete-error]")).toHaveText(
      "strategy pinned is pinned by groups Streaming, Games",
    );
    await expect(row).toHaveCount(1);
    expect(seen.deletes).toEqual(["pinned"]);
  });

  test("a free strategy and a nameless file are deleted by file name", async ({ page }) => {
    const { seen, section } = await setup(page);
    const own = section.locator('[data-strategies-group="own"] [data-strategy-row]');
    await own.nth(1).getByRole("button", { name: "Delete" }).click();
    await answerConfirm(page, true);
    await expect(own).toHaveCount(2);
    await own.nth(1).getByRole("button", { name: "Delete" }).click();
    await answerConfirm(page, true);
    await expect(own).toHaveCount(1);
    expect(seen.deletes).toEqual(["broken", "Bad%20Name"]);
  });

  test("the section asks for the list again when the tab is opened", async ({ page }) => {
    const { seen, tunnels } = await setup(page);
    const before = seen.gets;
    await tunnels.tab("Groups").click();
    await tunnels.tab("Tunnels").click();
    await expect.poll(() => seen.gets).toBeGreaterThan(before);
  });

  test("the first open of the tab asks for the list once", async ({ page }) => {
    const { seen, section } = await setup(page);
    await expect(section.locator('[data-strategy-row="user:pinned"]')).toBeVisible();
    await page.waitForTimeout(500);
    expect(seen.gets).toBe(1);
  });

  test("the delete confirm names the strategy and the restart, and cancel sends nothing", async ({
    page,
  }) => {
    const { seen, section } = await setup(page);
    const row = section.locator('[data-strategy-row="user:broken"]');
    await row.getByRole("button", { name: "Delete" }).click();
    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toContainText("Delete strategy broken?");
    await expect(dialog).toContainText("running desync tunnels restart");
    await answerConfirm(page, false);
    await expect(row).toHaveCount(1);
    expect(seen.deletes).toEqual([]);
  });

  test("the add form says that adding restarts running desync tunnels", async ({ page }) => {
    const { section } = await setup(page);
    await expect(section.locator("form [data-strategy-add-hint]")).toHaveText(
      "Adding a strategy restarts running desync tunnels.",
    );
  });

  test("the RU add form says that adding restarts running desync tunnels", async ({ page }) => {
    const { section } = await setup(page, { locale: "ru" });
    await expect(section.locator("form [data-strategy-add-hint]")).toHaveText(
      "Добавление стратегии перезапускает работающие туннели с десинком.",
    );
  });

  test("the RU UI translates the pinned and already-exists refusals", async ({ page }) => {
    const { section } = await setup(page, { locale: "ru" });
    const row = section.locator('[data-strategy-row="user:pinned"]');
    await row.getByRole("button", { name: "Удалить" }).click();
    await answerConfirm(page, true);
    await expect(row.locator("[data-strategy-delete-error]")).toHaveText(
      "Стратегия pinned закреплена за группами Streaming, Games",
    );
    await section.getByLabel("Имя стратегии").fill("pinned");
    await section.getByLabel("Текст стратегии").fill("--lua-desync=multisplit:pos=1");
    await section.getByRole("button", { name: "Добавить", exact: true }).click();
    await expect(section.locator("[data-strategy-add-error]")).toHaveText(
      "Стратегия уже есть: pinned",
    );
  });

  test("an add whose reload fails says the list could not be loaded", async ({ page }) => {
    const { seen, section } = await setup(page);
    seen.failGets = 1;
    await section.getByLabel("Strategy name").fill("mine");
    await section.getByLabel("Strategy text").fill("--lua-desync=multisplit:pos=2");
    await section.getByRole("button", { name: "Add", exact: true }).click();
    await expect(section.locator("[data-strategy-add-error]")).toHaveText(
      "Could not load strategies",
    );
    expect(seen.posts.length).toBe(1);
  });

  test("a delete whose reload fails says the list could not be loaded", async ({ page }) => {
    const { seen, section } = await setup(page);
    seen.failGets = 1;
    const row = section.locator('[data-strategy-row="user:broken"]');
    await row.getByRole("button", { name: "Delete" }).click();
    await answerConfirm(page, true);
    await expect(row.locator("[data-strategy-delete-error]")).toHaveText(
      "Could not load strategies",
    );
  });

  test("a delete answered 404 drops the stale row", async ({ page }) => {
    const { seen, section } = await setup(page);
    seen.gone = "broken";
    const row = section.locator('[data-strategy-row="user:broken"]');
    await row.getByRole("button", { name: "Delete" }).click();
    await answerConfirm(page, true);
    await expect(row).toHaveCount(0);
    await expect(section.locator("[data-strategy-delete-error]")).toHaveCount(0);
  });

  test("no section when no tunnel is a desync tunnel", async ({ page }) => {
    await setup(page, { desync: false });
    await expect(page.locator("[data-tunnel]").first()).toBeVisible();
    await expect(page.locator("[data-strategies]")).toHaveCount(0);
  });

  test("no strategies are polled while no tunnel is a desync tunnel", async ({ page }) => {
    let polls = 0;
    page.on("request", (request) => {
      if (/\/tunnels\/state(\?.*)?$/.test(request.url())) polls++;
    });
    const { seen } = await setup(page, { desync: false });
    await expect(page.locator("[data-tunnel]").first()).toBeVisible();
    await expect.poll(() => polls, { timeout: 10000 }).toBeGreaterThanOrEqual(2);
    expect(seen.gets).toBe(0);
  });

  test("pasting a built-in silver strategy shows the 409 and lists nothing", async ({ page }) => {
    const { seen, section } = await setup(page);
    await section.getByLabel("Strategy name").fill("copy");
    await section.getByLabel("Strategy text").fill(SILVER_TEXT);
    await section.getByRole("button", { name: "Add", exact: true }).click();
    await expect(section.locator("[data-strategy-add-error]")).toHaveText(
      "same strategy as silver:2",
    );
    await expect(section.locator('[data-strategy-row="user:copy"]')).toHaveCount(0);
    expect(seen.posts.length).toBe(1);
  });
});
