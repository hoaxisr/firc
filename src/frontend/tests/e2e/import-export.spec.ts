import { readFile } from "node:fs/promises";
import { expect, test, type Locator, type Page } from "@playwright/test";

import { MockStrategies, type MockOwn } from "../../dev/strategies";
import { fixtureGroup, openGroups } from "./pages/groups-fixture";
import { spill } from "./pages/StrategiesPage";

const CUT = "--lua-desync=multisplit:pos=1";
const OTHER = "--lua-desync=multisplit:pos=2";
const DECOY = "--lua-desync=fake:blob=hello.bin:tcp_md5";
const BLOB = Buffer.from("a decoy").toString("base64");
const MINE = "https://lists.example.com/mine.txt";

const rule = (id: string, text: string, extra = {}) => ({
  id,
  enable: true,
  type: "domain",
  rule: text,
  ...extra,
});

const list = (id: string, url: string) => ({
  id,
  url,
  interval: 86400,
  fetchVia: "wan",
  lastUpdate: 0,
  rulesTotal: 0,
  sync: { state: "idle", error: "", lastCheck: 0 },
});

type Options = {
  groups?: ReturnType<typeof fixtureGroup>[];
  own?: MockOwn[];
  files?: { name: string; size: number; at: number; data?: string }[];
};

async function setup(page: Page, options: Options = {}) {
  const mock = new MockStrategies({
    own: options.own ?? [],
    files: options.files ?? [],
    now: () => 1790000000,
    tunnels: () => [{ id: "dsy", enable: true, desync: true }] as any,
  });
  const daemon = { mock, down: false, refuse: null as object | null, posts: [] as any[] };
  await page.route(/\/tunnels$/, (route) =>
    route.fulfill({
      json: { tunnels: [{ id: "dsy", device: "nwg9", desync: true, enable: true }] },
    }),
  );
  await page.route(/\/(strategies|strategy-files)(\/.*)?$/, (route) => {
    if (daemon.down) return route.abort();
    const request = route.request();
    const path = request.url().replace(/^.*\/api\/v1/, "");
    const body = request.postDataJSON();
    const name = decodeURIComponent(path.split("/").at(-1)!);
    const answer = () => {
      if (path === "/strategies/parse") return mock.parse(body.text);
      if (path === "/strategy-files") return { status: 200, body: mock.listFiles() };
      if (path.startsWith("/strategy-files/")) {
        return request.method() === "GET" ? mock.readFile(name) : mock.putFile(name, body.data);
      }
      if (request.method() === "GET") return { status: 200, body: mock.rows([], true) };
      daemon.posts.push(body);
      return daemon.refuse ? { status: 409, body: daemon.refuse } : mock.add(body.strategies);
    };
    const { status, body: json } = answer();
    return status === 204
      ? route.fulfill({ status, body: "" })
      : route.fulfill({ status, json: json ?? {} });
  });
  const saved = await openGroups(page, options.groups ?? []);
  const dialog = page.locator('[role="dialog"][data-state="open"]');
  return {
    daemon,
    dialog,
    puts: saved.puts,
    box: (text: string) => dialog.locator("label").filter({ hasText: text }).getByRole("checkbox"),
    row: (text: string) => dialog.locator("label").filter({ hasText: text }),
    unfold: (name: string) =>
      dialog.getByRole("button", { name: `What is in the group ${name}` }).click(),
    openExport: () => page.getByRole("button", { name: "Export Config" }).click(),
    async openImport(body: unknown) {
      await page
        .locator('input[type="file"]')
        .first()
        .setInputFiles({
          name: "config.firc",
          mimeType: "application/json",
          buffer: Buffer.from(JSON.stringify(body)),
        });
      await expect(dialog).toBeVisible();
    },
    async save() {
      await page.locator("#save-changes").click();
      await expect.poll(() => saved.puts.length).toBe(1);
      return saved.puts[0].groups as any[];
    },
  };
}

async function written(page: Page, dialog: Locator) {
  const download = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export to a file" }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe("config.firc");
  await expect(dialog).toBeHidden();
  return JSON.parse(await readFile((await file.path())!, "utf8"));
}

const importButton = (dialog: Locator) =>
  dialog.getByRole("button", { name: "Import", exact: true });

const video = (lists = [list("0c000001", MINE)]) =>
  fixtureGroup("0a000001", "Video", {
    interface: ["nwg9", "wg0"],
    devices: { allow: ["mac:00:00:5e:00:53:01"], deny: [] },
    rules: [
      rule("0b000001", "one.example"),
      rule("0b000002", "two.example", { strategy: { tcp: "user:mine" } }),
    ],
    lists,
  });

const news = () =>
  fixtureGroup("0a000002", "News", { rules: [rule("0b000003", "news.example")], lists: [] });

test.describe("Export", () => {
  const options = () => ({
    groups: [video(), news()],
    own: [
      { name: "mine", text: DECOY },
      { name: "spare", text: OTHER },
    ],
    files: [{ name: "hello.bin", size: 7, at: 1, data: BLOB }],
  });

  test("writes only what is ticked, without interfaces and devices", async ({ page }) => {
    const ui = await setup(page, options());
    await ui.openExport();
    await expect(ui.box("spare")).toBeChecked();
    await ui.box("News").uncheck({ force: true });
    await ui.box("spare").uncheck({ force: true });
    await ui.unfold("Video");
    await ui.box("one.example").uncheck({ force: true });
    await expect(ui.box("Video").first()).toHaveJSProperty("indeterminate", true);
    const file = await written(page, ui.dialog);
    expect(file.groups).toHaveLength(1);
    const [group] = file.groups;
    expect(group).toMatchObject({ name: "Video", interface: "" });
    expect(group).not.toHaveProperty("devices");
    expect(group.rules.map((r: any) => [r.rule, r.strategy])).toEqual([
      ["two.example", { tcp: "user:mine" }],
    ]);
    expect(group.lists).toEqual([{ url: MINE, interval: 86400 }]);
    expect(file.strategies).toEqual([{ name: "mine", text: DECOY, files: ["hello.bin"] }]);
    expect(file.files).toEqual([{ name: "hello.bin", data: BLOB }]);
  });

  test("ticks the strategy of a rule with the rule and says when it stays", async ({ page }) => {
    const ui = await setup(page, options());
    await ui.openExport();
    const mine = ui.dialog.locator("[data-strategies] label").filter({ hasText: "mine" });
    await expect(mine).toContainText("used in Video");
    await ui.unfold("Video");
    await mine.getByRole("checkbox").uncheck({ force: true });
    await expect(ui.row("two.example")).toContainText("goes without its strategy");
    await ui.box("two.example").uncheck({ force: true });
    await ui.box("two.example").check({ force: true });
    await expect(mine.getByRole("checkbox")).toBeChecked();
    await expect(ui.row("two.example")).not.toContainText("goes without");
  });

  test("adds interfaces and devices when asked", async ({ page }) => {
    const ui = await setup(page, options());
    await ui.openExport();
    await ui.box("With interfaces and devices").check({ force: true });
    const [group] = (await written(page, ui.dialog)).groups;
    expect(group.interface).toEqual(["nwg9", "wg0"]);
    expect(group.devices).toEqual({ allow: ["mac:00:00:5e:00:53:01"], deny: [] });
  });

  test("goes on without strategies that cannot be read", async ({ page }) => {
    const ui = await setup(page, options());
    ui.daemon.down = true;
    await ui.openExport();
    await expect(ui.dialog.getByRole("alert")).toContainText("could not be read");
    const file = await written(page, ui.dialog);
    expect(file.groups).toHaveLength(2);
    expect(file.groups[0].rules[1]).not.toHaveProperty("strategy");
    expect(file).not.toHaveProperty("strategies");
  });

  test("has nothing to write with nothing ticked", async ({ page }) => {
    const ui = await setup(page, options());
    await ui.openExport();
    await expect(ui.box("spare")).toBeChecked();
    await ui.dialog.getByRole("button", { name: "Untick all" }).click();
    await expect(ui.dialog.getByRole("button", { name: "Export to a file" })).toBeDisabled();
    await ui.dialog.getByRole("button", { name: "Tick all" }).click();
    await expect(ui.dialog.getByRole("button", { name: "Export to a file" })).toBeEnabled();
  });
});

test.describe("Import", () => {
  const file = (extra = {}) => ({
    groups: [
      {
        name: "Video",
        interface: "",
        enable: true,
        cloudflare: false,
        rules: [
          { enable: true, type: "domain", rule: "one.example" },
          { enable: true, type: "domain", rule: "three.example", strategy: { tcp: "user:mine" } },
        ],
        lists: [{ url: MINE, interval: 86400 }],
      },
      {
        name: "Music",
        interface: "",
        enable: true,
        cloudflare: false,
        rules: [{ enable: true, type: "domain", rule: "music.example" }],
        lists: [],
      },
    ],
    strategies: [{ name: "mine", text: CUT, files: [] }],
    ...extra,
  });

  test("adds to my group what it lacks and opens the new one", async ({ page }) => {
    const ui = await setup(page, {
      groups: [video()],
      own: [{ name: "mine", text: OTHER }],
    });
    await ui.openImport(file());
    await expect(ui.row("Video").first()).toContainText("you have it, new here: 1");
    await expect(ui.row("Music")).toContainText("new here");
    await expect(ui.dialog.locator("[data-strategies] label")).toContainText("mine-2");
    await ui.unfold("Video");
    await expect(ui.row("one.example")).toContainText("already there");
    await expect(ui.box("one.example")).toBeDisabled();
    await expect(ui.box("lists.example.com/mine.txt")).toBeDisabled();
    await expect(importButton(ui.dialog)).toBeDisabled();
    await expect(ui.dialog.getByText("Choose where the new groups go")).toBeVisible();
    await expect(ui.dialog.locator("[data-select-trigger]")).toContainText("Choose an interface");
    await ui.dialog.locator("[data-select-trigger]").click();
    await page.locator('[data-select-item][data-value="wg0"]').click();
    await page.keyboard.press("Escape");
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    expect(ui.daemon.posts).toEqual([{ strategies: [{ name: "mine-2", text: CUT }] }]);
    const [mine, music] = await ui.save();
    expect(mine.interface).toEqual(["nwg9", "wg0"]);
    expect(mine.rules.map((r: any) => [r.rule, r.strategy])).toEqual([
      ["one.example", undefined],
      ["two.example", { tcp: "user:mine" }],
      ["three.example", { tcp: "user:mine-2" }],
    ]);
    expect(mine.lists.map((l: any) => l.id)).toEqual(["0c000001"]);
    expect(music).toMatchObject({ name: "Music", interface: "wg0" });
    expect(music.rules.map((r: any) => r.rule)).toEqual(["music.example"]);
  });

  test("puts the file in place of my rules when asked", async ({ page }) => {
    const ui = await setup(page, { groups: [video()], own: [{ name: "mine", text: CUT }] });
    await ui.openImport(file());
    await ui.box("Music").uncheck({ force: true });
    await ui.unfold("Video");
    await ui.box("three.example").uncheck({ force: true });
    await ui.dialog.getByRole("button", { name: "Replace mine" }).click();
    await expect(ui.box("one.example")).toBeChecked();
    await expect(ui.box("three.example")).not.toBeChecked();
    await ui.box("three.example").check({ force: true });
    await expect(ui.row("Video").first()).toContainText("will be replaced");
    await expect(ui.dialog.locator("[data-strategies] label")).toContainText("already there");
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    const groups = await ui.save();
    expect(groups).toHaveLength(1);
    expect(groups[0].id).toBe("0a000001");
    expect(groups[0].devices.allow).toEqual(["mac:00:00:5e:00:53:01"]);
    expect(groups[0].rules.map((r: any) => [r.rule, r.strategy])).toEqual([
      ["one.example", undefined],
      ["three.example", { tcp: "user:mine" }],
    ]);
    expect(groups[0].lists.map((l: any) => l.id)).toEqual(["0c000001"]);
    expect(ui.daemon.posts).toEqual([]);
  });

  test("keeps the dialog and my groups when the strategies are refused", async ({ page }) => {
    const ui = await setup(page, { groups: [video()] });
    await ui.openImport(file());
    await ui.box("Music").uncheck({ force: true });
    ui.daemon.refuse = { error: "1 over the limit of 64", code: "room", arg: "1", name: "mine" };
    await importButton(ui.dialog).click();
    await expect(ui.dialog.getByRole("alert")).toContainText("mine:");
    await expect(page.locator("#save-changes")).toHaveClass(/inactive/);
    ui.daemon.refuse = null;
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    const [mine] = await ui.save();
    expect(mine.rules.at(-1).strategy).toEqual({ tcp: "user:mine" });
  });

  test("uploads the file a strategy names before the strategy", async ({ page }) => {
    const ui = await setup(page);
    await ui.openImport({
      groups: [],
      strategies: [{ name: "decoy", text: DECOY, files: ["hello.bin"] }],
      files: [{ name: "hello.bin", data: BLOB }],
    });
    await expect(ui.row("decoy")).toContainText("together with hello.bin");
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    expect(ui.daemon.posts).toEqual([{ strategies: [{ name: "decoy", text: DECOY }] }]);
    expect(ui.daemon.mock.readFile("hello.bin")).toEqual({ status: 200, body: { data: BLOB } });
    await expect(page.getByText("Strategies added: 1")).toBeVisible();
  });

  test("takes a full file of this router without asking for an interface", async ({ page }) => {
    const ui = await setup(page);
    await ui.openImport({ groups: [video(), news()] });
    await expect(ui.dialog.getByText("Send new groups to")).toBeHidden();
    await expect(ui.dialog.getByText("Rules that lose their strategy: 1")).toBeVisible();
    await expect(ui.dialog.getByText("devices and DNS of the group come")).toHaveCount(1);
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    const groups = await ui.save();
    expect(groups.map((g) => [g.name, g.interface])).toEqual([
      ["Video", ["nwg9", "wg0"]],
      ["News", "wg0"],
    ]);
    expect(groups[0].id).not.toBe("0a000001");
    expect(groups[0].rules[1]).not.toHaveProperty("strategy");
  });

  test("drops the devices of a router whose interfaces are not here", async ({ page }) => {
    const ui = await setup(page);
    await ui.openImport({ groups: [{ ...news(), interface: "gone0", devices: video().devices }] });
    await expect(ui.dialog.getByText("its devices and DNS are not taken")).toBeVisible();
    await ui.dialog.locator("[data-select-trigger]").click();
    await page.locator('[data-select-item][data-value="wg0"]').click();
    await page.keyboard.press("Escape");
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    const [group] = await ui.save();
    expect(group.devices).toEqual({ allow: [], deny: [] });
  });

  test("shows a long group by parts and takes all of it", async ({ page }) => {
    const ui = await setup(page);
    const rules = Array.from({ length: 450 }, (_, i) => rule("", `s${i}.example`));
    await ui.openImport({ groups: [{ ...news(), rules }] });
    const rows = ui.dialog.locator("[data-groups] .items label");
    await ui.unfold("News");
    await expect(rows).toHaveCount(200);
    await ui.dialog.getByRole("button", { name: "Show 200 more" }).click();
    await ui.dialog.getByRole("button", { name: "Show 50 more" }).click();
    await expect(rows).toHaveCount(450);
    await ui.box("s449.example").uncheck({ force: true });
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    const [group] = await ui.save();
    expect(group.rules).toHaveLength(449);
  });

  test("lets the groups go when the strategies cannot be read", async ({ page }) => {
    const ui = await setup(page, { groups: [video()] });
    ui.daemon.down = true;
    await ui.openImport(file());
    await expect(ui.dialog.getByRole("alert")).toContainText("The groups can go without them");
    await ui.box("Music").uncheck({ force: true });
    await importButton(ui.dialog).click();
    await expect(ui.dialog).toBeHidden();
    const [mine] = await ui.save();
    expect(mine.rules).toHaveLength(3);
    expect(mine.rules[2]).not.toHaveProperty("strategy");
  });
});

for (const locale of ["en", "ru"]) {
  test(`both dialogs fit a phone, ${locale}`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.addInitScript((value) => {
      localStorage.setItem("locale", JSON.stringify({ value }));
    }, locale);
    const long = "https://lists.example.com/" + "a".repeat(120) + ".txt";
    const ui = await setup(page, {
      groups: [
        video([list("0c000001", long)]),
        fixtureGroup("0a000003", "w".repeat(60), { lists: [] }),
      ],
      own: [{ name: "a".repeat(32), text: CUT }],
    });
    const fold = ui.dialog.locator("[data-groups] button[aria-expanded]");
    await page
      .getByRole("button", { name: /^(Export Config|Экспорт)/ })
      .first()
      .click();
    await fold.first().click();
    await expect(ui.dialog.locator("[data-strategies] label")).toBeVisible();
    expect(await spill(page)).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await ui.openImport({
      groups: [{ ...video(), name: "Other", lists: [{ url: long, interval: 86400 }] }, video()],
      strategies: [{ name: "a".repeat(32), text: OTHER, files: [] }],
    });
    await fold.first().click();
    await ui.dialog.locator("[aria-pressed]").last().click();
    expect(await spill(page)).toEqual([]);
  });
}
