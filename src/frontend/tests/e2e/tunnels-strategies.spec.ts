import { expect, test, type Locator, type Page } from "@playwright/test";

import { answerConfirm } from "./pages/confirm";
import { dragTo, hover, pick, touchPointer } from "./pages/drag";
import { state, stubDaemon, tunnel, TunnelsPage, unfoldStrategies } from "./pages/TunnelsPage";

type Row = Record<string, any>;

const FAKE = { kind: "fake", arg: "vk.com" };
const CUT = { kind: "split", arg: "1,midsld" };

const BUILTIN: Row[] = [
  { id: "none", kind: "none", name: "", text: "", parts: [] },
  ...[10, 2, 1].map((n) => ({
    id: `golden:${n}`,
    kind: "golden",
    name: "",
    text: `fake:g${n}`,
    parts: [FAKE],
  })),
  ...[1, 2].map((n) => ({
    id: `silver:${n}`,
    kind: "silver",
    name: "",
    text: `s${n}`,
    parts: [CUT],
  })),
  { id: "quic:2", kind: "quic", name: "", text: "", parts: [] },
  {
    id: "quic:1",
    kind: "quic",
    name: "",
    text: "",
    parts: [
      { kind: "noise", arg: "4,4" },
      { kind: "split", arg: "sni+1,endhost-1" },
    ],
  },
];

const own = (name: string, extra: Row = {}): Row => ({
  id: `user:${name}`,
  kind: "user",
  name,
  text: "--lua-desync=multisplit:pos=1,midsld",
  parts: [CUT],
  stats: { tried: 0, won: 0, names: [] },
  ...extra,
});

const OWN: Row[] = [
  own("opener", {
    text: "--qnum=200 --lua-desync=multisplit:pos=1,midsld",
    notes: [
      { code: "badsum", arg: "" },
      { code: "ignored", arg: "--qnum" },
      { code: "more", arg: "2" },
    ],
    stats: { tried: 6, won: 5, names: ["a.ru", "b.ru", "c.ru", "d.ru"] },
  }),
  own("pinned", { groups: ["Streaming", "Games"] }),
  own("loser", { stats: { tried: 4, won: 0, names: [] } }),
  own("fresh"),
  own("needy", {
    text: "--lua-desync=fake:blob=my.bin",
    parts: [],
    error: "needs the file my.bin",
    code: "file",
    arg: "my.bin",
  }),
  {
    id: "",
    kind: "user",
    name: "Bad Name",
    text: "",
    error: "not a strategy name",
    code: "name",
    arg: "Bad Name",
  },
];

type Seen = {
  rows: Row[];
  files: Row[];
  running: boolean;
  posts: Row[];
  deletes: string[];
  puts: { name: string; data: string }[];
  fileDeletes: string[];
  gets: number;
  failGets: number;
  gone: string;
  failFiles: number;
  refuse: { status: number; json: Row } | null;
  beforeDelete: ((name: string) => void) | null;
  order: { above: string[]; below: string[] } | undefined;
  orders: Row[];
  refuseOrder: Row | null;
  holdOrder: Promise<void> | null;
};

const inUse = (names: string[]) => ({
  status: 409,
  json: { error: "in use", code: "used", arg: names.join(", "), usedBy: names },
});

async function strategyDaemon(page: Page, init: Partial<Seen>): Promise<Seen> {
  const seen: Seen = {
    rows: [...BUILTIN, ...OWN],
    files: [],
    running: true,
    posts: [],
    deletes: [],
    puts: [],
    fileDeletes: [],
    gets: 0,
    failGets: 0,
    failFiles: 0,
    gone: "",
    refuse: null,
    beforeDelete: null,
    order: undefined,
    orders: [],
    refuseOrder: null,
    holdOrder: null,
    ...init,
  };
  const last = (url: string) => new URL(url).pathname.split("/").at(-1) ?? "";
  await page.route(/\/strategies(\/[^/]+)?(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      seen.gets++;
      if (seen.failGets-- > 0) return route.fulfill({ status: 500, json: { error: "down" } });
      const order = seen.order ? { order: seen.order } : {};
      return route.fulfill({ json: { strategies: seen.rows, running: seen.running, ...order } });
    }
    if (request.method() === "PUT" && last(request.url()) === "order") {
      const body = request.postDataJSON();
      seen.orders.push(body);
      await seen.holdOrder;
      if (seen.refuseOrder) return route.fulfill({ status: 400, json: seen.refuseOrder });
      seen.order = body.above.length || body.below.length ? body : undefined;
      return route.fulfill({ status: 204, body: "" });
    }
    if (request.method() === "POST") {
      const body = request.postDataJSON();
      seen.posts.push(body);
      if (seen.refuse) return route.fulfill(seen.refuse);
      seen.rows = [...seen.rows, ...body.strategies.map((s: Row) => own(s.name, s))];
      return route.fulfill({
        status: 201,
        json: { added: body.strategies.map((s: Row) => ({ id: `user:${s.name}` })) },
      });
    }
    const name = decodeURIComponent(last(request.url()));
    seen.deletes.push(last(request.url()));
    seen.beforeDelete?.(name);
    const groups = seen.rows.find((r) => r.name === name)?.groups ?? [];
    if (groups.length > 0) {
      return route.fulfill({
        status: 409,
        json: { error: "pinned", code: "used", arg: groups.join(", ") },
      });
    }
    if (name === seen.gone) {
      return route.fulfill({ status: 404, json: { error: `no strategy named ${name}` } });
    }
    seen.rows = seen.rows.filter((r) => r.name !== name);
    return route.fulfill({ status: 204, body: "" });
  });
  await page.route(/\/strategy-files(\/[^/]+)?(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      if (seen.failFiles-- > 0) return route.fulfill({ status: 500, json: { error: "down" } });
      return route.fulfill({ json: { files: seen.files } });
    }
    const name = decodeURIComponent(last(request.url()));
    if (request.method() === "PUT") {
      seen.puts.push({ name, data: request.postDataJSON().data });
      if (seen.refuse) return route.fulfill(seen.refuse);
      seen.files = [...seen.files, { name, size: 3, at: 1790000000, usedBy: ["needy"] }];
      seen.rows = seen.rows.map((r) =>
        r.arg === name || r.notes?.some((n: Row) => n.arg === name)
          ? own(r.name, { text: r.text })
          : r,
      );
      return route.fulfill({ status: 204, body: "" });
    }
    seen.fileDeletes.push(name);
    seen.beforeDelete?.(name);
    const usedBy = seen.files.find((f) => f.name === name)?.usedBy ?? [];
    if (usedBy.length > 0) return route.fulfill(inUse(usedBy));
    if (name === seen.gone) {
      return route.fulfill({ status: 404, json: { error: `no file named ${name}` } });
    }
    seen.files = seen.files.filter((f) => f.name !== name);
    return route.fulfill({ status: 204, body: "" });
  });
  return seen;
}

type Options = {
  locale?: string;
  phone?: boolean;
  desync?: boolean;
  folded?: boolean;
  seen?: Partial<Seen>;
};

async function setup(page: Page, options: Options = {}) {
  const seen = await strategyDaemon(page, options.seen ?? {});
  if (options.locale) {
    await page.addInitScript((value) => {
      localStorage.setItem("locale", JSON.stringify({ value }));
    }, options.locale);
  }
  if (!options.folded) await unfoldStrategies(page);
  await stubDaemon(page, {
    tunnels: [tunnel("dsy", "tunvless1", { desync: options.desync ?? true })],
    states: [],
    groups: [
      {
        id: "0a000001",
        name: "Streaming",
        interface: "tunvless1",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { tunnel: true, server: "" },
        rules: [{ id: "0b000001", enable: true, rule: "a.example", type: "domain" }],
        resolver: { source: "none", servers: [], health: {} },
        live: true,
      },
    ],
  });
  const tunnels = new TunnelsPage(page);
  if (options.locale === "ru") {
    await page.goto("/");
    if (options.phone) await page.getByRole("button", { name: "Open menu" }).click();
    await tunnels.tab("Туннели").click();
  } else {
    await tunnels.open();
  }
  const section = page.locator("[data-strategies]");
  if (options.desync !== false) await expect(section).toBeVisible();
  const rows = section.locator("[data-strategies-own] > [data-strategy-row]");
  const row = (name: string) =>
    section.locator(`[data-strategies-own] [data-strategy-row="user:${name}"]`);
  const statusOf = (name: string) => row(name).locator("[data-strategy-status]");
  const dotOf = (name: string) => row(name).locator("[data-strategy-dot]");
  return { seen, tunnels, section, rows, row, statusOf, dotOf };
}

async function pickFile(page: Page, button: Locator, buffer = Buffer.from([0xff, 0, 0x16])) {
  const chooser = page.waitForEvent("filechooser");
  await button.click();
  await (
    await chooser
  ).setFiles({ name: "whatever.dat", mimeType: "application/octet-stream", buffer });
}

async function twoPolls(seen: Seen) {
  const before = seen.gets;
  await expect.poll(() => seen.gets, { timeout: 8000 }).toBeGreaterThan(before + 2);
}

const spareFile = (name: string, usedBy: string[] = []) => ({
  name,
  size: 517,
  at: 1790000000,
  usedBy,
});

const stopPolls = (page: Page) =>
  page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });

test.describe("The strategies block", () => {
  test("each own strategy says in Russian what it did, with a dot of the same meaning", async ({
    page,
  }) => {
    const { section, rows, statusOf, dotOf } = await setup(page, { locale: "ru" });
    await expect(section.getByRole("heading", { name: "Стратегии обхода" })).toBeVisible();
    await expect(section).toContainText(
      "Туннель пробует новые ваши стратегии первыми и запоминает, что сработало",
    );
    await expect(rows).toHaveCount(6);
    const lines: [string, string, string][] = [
      ["opener", "good", "Открывает: a.ru, b.ru, c.ru и ещё 2"],
      [
        "pinned",
        "idle",
        "Закреплена в группах «Streaming», «Games», результаты по закреплённым не считаются",
      ],
      ["loser", "bad", "Пробовалась на 4 сайтах, ни один не открылся"],
      ["fresh", "idle", "За последние сутки не пробовалась"],
      ["needy", "warn", "Нужен файл my.bin"],
    ];
    for (const [name, tone, text] of lines) {
      await expect(statusOf(name)).toHaveText(text);
      await expect(dotOf(name)).toHaveAttribute("data-strategy-dot", tone);
    }
    await expect(rows.first()).toContainText("Bad Name");
    await expect(rows.first()).toContainText("Имя не подходит");
  });

  test("the dots differ in colour, and the idle one is hollow", async ({ page }) => {
    const { dotOf } = await setup(page);
    const looks = [];
    for (const name of ["opener", "loser", "needy", "fresh"]) {
      looks.push(
        await dotOf(name).evaluate((el) => {
          const css = getComputedStyle(el);
          return `${css.backgroundColor} ${css.borderTopWidth}`;
        }),
      );
    }
    expect(new Set(looks).size).toBe(4);
    expect(looks[3]).toBe("rgba(0, 0, 0, 0) 2px");
  });

  test("with no desync tunnel running a row says where its results come from", async ({ page }) => {
    const { statusOf, seen } = await setup(page, { seen: { running: false } });
    await expect(statusOf("opener")).toHaveText("Results show while the tunnel is on");
    await expect(statusOf("needy")).toHaveText("Needs the file my.bin");
    seen.running = true;
    await expect(statusOf("opener")).toHaveText("Opens: a.ru, b.ru, c.ru and 2 more", {
      timeout: 6000,
    });
  });

  test("a row opens by keyboard to its text, notes, words and latest sites", async ({ page }) => {
    const { row } = await setup(page);
    const opener = row("opener");
    const toggle = opener.getByRole("button", { name: "opener", exact: true });
    await expect(opener.locator("[data-strategy-more]")).toHaveCount(0);
    await toggle.focus();
    await page.keyboard.press("Enter");
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    const more = opener.locator("[data-strategy-more]");
    await expect(more.locator("pre")).toHaveText("--qnum=200 --lua-desync=multisplit:pos=1,midsld");
    await expect(more).toContainText("Notes:");
    await expect(more.getByRole("listitem")).toHaveText([
      "Some large sites take the fake data for real and may not open",
      "--qnum is not used",
      "and 2 more",
    ]);
    await expect(more).toContainText("cut at the beginning and in the site name");
    await expect(more).toContainText("Latest sites: a.ru, b.ru, c.ru, d.ru and 1 more");
    await page.keyboard.press("Enter");
    await expect(more).toHaveCount(0);
  });

  test("an open row stays open when the list is polled", async ({ page }) => {
    const { row, seen } = await setup(page);
    await row("opener").getByRole("button", { name: "opener", exact: true }).click();
    const before = seen.gets;
    await expect.poll(() => seen.gets, { timeout: 8000 }).toBeGreaterThan(before + 1);
    await expect(row("opener").locator("[data-strategy-more]")).toBeVisible();
  });

  test("a click on a button of a row does not open the row", async ({ page }) => {
    const { row } = await setup(page);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    await answerConfirm(page, false);
    await expect(row("fresh").locator("[data-strategy-more]")).toHaveCount(0);
  });

  test("built-ins are two folded lines, each opened by itself", async ({ page }) => {
    const { section } = await setup(page, { locale: "ru" });
    const sites = section.getByRole("button", { name: "Встроенные для сайтов: 5" });
    const quic = section.getByRole("button", { name: "Встроенные для QUIC: 2" });
    await expect(sites).toHaveAttribute("aria-expanded", "false");
    await expect(quic).toHaveAttribute("aria-expanded", "false");
    const rows = section.locator("[data-strategies-builtin] [data-strategy-row]");
    const ids = () =>
      rows.evaluateAll((all) => all.map((r) => r.getAttribute("data-strategy-row")));
    expect(await ids()).toEqual([]);
    await quic.click();
    await expect(quic).toHaveAttribute("aria-expanded", "true");
    await expect(sites).toHaveAttribute("aria-expanded", "false");
    expect(await ids()).toEqual(["quic:1", "quic:2"]);
    await expect(rows.nth(0)).toContainText(
      "по 4 мусорных пакета перед каждым из первых 4, разрез после первой буквы домена и перед последней",
    );
    await expect(rows.nth(1)).toHaveText("QUIC №2");
    await quic.click();
    await sites.click();
    expect(await ids()).toEqual(["golden:1", "golden:2", "golden:10", "silver:1", "silver:2"]);
    await expect(rows.nth(0).locator("summary")).toContainText("Golden №1");
    await expect(rows.nth(0).locator("summary")).toContainText("поддельное приветствие vk.com");
    await expect(rows.nth(0).locator("pre")).toBeHidden();
    await rows.nth(0).locator("summary").click();
    await expect(rows.nth(0).locator("pre")).toHaveText("fake:g1");
  });

  for (const phone of [false, true]) {
    test(`every line of the block starts at one edge${phone ? " on a phone" : ""}`, async ({
      page,
    }) => {
      if (phone) await page.setViewportSize({ width: 375, height: 760 });
      const files = [{ name: "my.bin", size: 517, at: 1790000000, usedBy: [] }];
      const { section, row } = await setup(page, { locale: "ru", phone, seen: { files } });
      for (const name of [/^Встроенные для сайтов/, /^Встроенные для QUIC/, /^Файлы/, /^opener$/]) {
        await section.getByRole("button", { name }).click();
      }
      const golden = section.locator('[data-strategy-row="golden:1"]');
      const told = section.locator('[data-strategy-row="quic:1"]');
      const bare = section.locator('[data-strategy-row="quic:2"]');
      await golden.locator("summary").click();
      const left = (target: Locator) =>
        target.evaluate((el) => {
          const range = document.createRange();
          range.selectNodeContents(
            [...el.childNodes].find((x) => x.nodeType === 3 && x.textContent?.trim())!,
          );
          return Math.round(range.getBoundingClientRect().left);
        });
      const edge = await left(row("opener").getByText("opener", { exact: true }));
      for (const line of [
        section.getByText(/^\s*Встроенные для QUIC/),
        golden.getByText("Golden №1"),
        told.getByText("QUIC №1"),
        bare.getByText("QUIC №2"),
        section.getByText("my.bin", { exact: true }),
      ]) {
        expect(Math.abs((await left(line)) - edge)).toBeLessThanOrEqual(1);
      }
      const box = async (target: Locator) => (await target.boundingBox())!;
      expect(Math.abs((await box(golden.locator("pre"))).x - edge)).toBeLessThanOrEqual(1);
      const about = golden.getByText("поддельное приветствие vk.com");
      const other = told.getByText(/^по 4 мусорных/);
      expect(await left(other)).toBe(await left(about));
      const name = await box(told.getByText("QUIC №1"));
      const below = (await box(other)).y >= name.y + name.height - 1;
      expect(below).toBe(phone);
      for (const row of [told, bare]) {
        await expect(row.locator("svg, summary, button")).toHaveCount(0);
      }
    });
  }

  test("no own strategies: one sentence, the add button and the built-ins", async ({ page }) => {
    const { section, rows } = await setup(page, { locale: "ru", seen: { rows: BUILTIN } });
    await expect(section.locator("[data-strategies-empty]")).toContainText(
      "Нашли стратегию в чате",
    );
    await expect(rows).toHaveCount(0);
    await expect(section.getByRole("button", { name: "Добавить", exact: true })).toBeVisible();
    await expect(section.getByRole("button", { name: /^Встроенные для сайтов/ })).toBeVisible();
    await expect(section.getByRole("button", { name: /^Файлы/ })).toHaveCount(0);
  });

  test("deleting asks first and says what it does, and cancel sends nothing", async ({ page }) => {
    const { seen, row } = await setup(page);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toContainText("Delete strategy fresh?");
    await expect(dialog).toContainText("running desync tunnels restart");
    await answerConfirm(page, false);
    await expect(row("fresh")).toHaveCount(1);
    expect(seen.deletes).toEqual([]);
  });

  test("after a delete the focus goes to the next row, then the last one, then to Add", async ({
    page,
  }) => {
    const { seen, section, rows, row } = await setup(page, {
      seen: { rows: [...BUILTIN, ...OWN.slice(3)] },
    });
    const del = (name: string) =>
      section.getByRole("button", { name: `Delete the strategy ${name}` });
    await expect(rows).toHaveCount(3);
    await del("fresh").click();
    await answerConfirm(page, true);
    await expect(rows).toHaveCount(2);
    await expect(del("needy")).toBeFocused();
    await del("Bad Name").click();
    await answerConfirm(page, true);
    await expect(rows).toHaveCount(1);
    await expect(del("needy")).toBeFocused();
    await page.keyboard.press("Enter");
    await answerConfirm(page, true);
    await expect(row("needy")).toHaveCount(0);
    await expect(section.getByRole("button", { name: "Add", exact: true })).toBeFocused();
    await expect(section.getByRole("status")).toHaveText("Deleted: needy");
    expect(seen.deletes).toEqual(["fresh", "Bad%20Name", "needy"]);
  });

  test("after a file delete the focus goes to the next file, then to Add without a scroll", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 900, height: 400 });
    const files = [spareFile("one.bin"), spareFile("two.bin")];
    const { section } = await setup(page, { seen: { files } });
    await section.getByRole("button", { name: "Files: 2" }).click();
    const del = (name: string) => section.getByRole("button", { name: `Delete the file ${name}` });
    await del("one.bin").click();
    await answerConfirm(page, true);
    await expect(del("one.bin")).toHaveCount(0);
    await expect(del("two.bin")).toBeFocused();
    await del("two.bin").click();
    await answerConfirm(page, true);
    const add = section.getByRole("button", { name: "Add", exact: true });
    await expect(add).toBeFocused();
    await expect(add).not.toBeInViewport();
  });

  for (const refused of [true, false]) {
    test(`where a tap does not focus a button, ${refused ? "a refused" : "an accepted"} delete moves neither the page nor the focus`, async ({
      page,
    }) => {
      await page.setViewportSize({ width: 360, height: 500 });
      await page.addInitScript(() => {
        document.addEventListener("mousedown", (event) => event.preventDefault(), true);
      });
      const extra = Array.from({ length: 12 }, (_, i) => own(`x-${i}`));
      const target = own("target", refused ? { groups: ["DPI"] } : {});
      const { seen, row } = await setup(page, {
        locale: "ru",
        phone: true,
        seen: { rows: [...BUILTIN, ...extra, target, own("after")] },
      });
      await row("target").getByRole("button", { name: "Удалить стратегию target" }).click();
      await answerConfirm(page, true);
      if (refused) await expect(row("target").getByRole("alert")).toBeInViewport();
      else await expect(row("target")).toHaveCount(0);
      await expect(row("after")).toBeInViewport();
      await twoPolls(seen);
      expect(await page.evaluate(() => document.activeElement?.tagName)).toBe("BODY");
      await expect(row("after")).toBeInViewport();
    });
  }

  test("a pinned strategy is not deleted and the refusal names the groups", async ({ page }) => {
    const { seen, row } = await setup(page, { locale: "ru" });
    await row("pinned").getByRole("button", { name: "Удалить стратегию pinned" }).click();
    await answerConfirm(page, true);
    await expect(row("pinned").getByRole("alert")).toHaveText(
      "Стратегия закреплена, сначала уберите её из правил групп: Streaming, Games",
    );
    expect(seen.deletes).toEqual(["pinned"]);
    await twoPolls(seen);
    await expect(row("pinned").getByRole("alert")).toHaveCount(1);
  });

  test("a refusal goes away when its pin does", async ({ page }) => {
    const { seen, section, row, statusOf } = await setup(page);
    await row("pinned").getByRole("button", { name: "Delete the strategy pinned" }).click();
    await answerConfirm(page, true);
    await expect(row("pinned").getByRole("alert")).toHaveCount(1);
    seen.rows = seen.rows.map((r) => (r.name === "pinned" ? own("pinned") : r));
    await expect(statusOf("pinned")).toHaveText("Not tried in the last 24 hours", {
      timeout: 6000,
    });
    await expect(section.getByRole("alert")).toHaveCount(0);
    seen.rows = seen.rows.map((r) =>
      r.name === "pinned" ? own("pinned", { groups: ["Streaming", "Games"] }) : r,
    );
    await expect(statusOf("pinned")).toContainText("Pinned in the groups", { timeout: 6000 });
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("a refusal stays when the row learns of its pin only then", async ({ page }) => {
    const { seen, row, statusOf } = await setup(page, {
      seen: {
        beforeDelete: () => {
          seen.rows = seen.rows.map((r) =>
            r.name === "fresh" ? own("fresh", { groups: ["Games"] }) : r,
          );
        },
      },
    });
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    await answerConfirm(page, true);
    await expect(row("fresh").getByRole("alert")).toContainText("Games");
    await expect(statusOf("fresh")).toContainText("Pinned in the group “Games”");
    await twoPolls(seen);
    await expect(row("fresh").getByRole("alert")).toContainText("Games");
  });

  test("a refusal is gone when the tab is opened again", async ({ page }) => {
    const { tunnels, section, row } = await setup(page);
    await row("pinned").getByRole("button", { name: "Delete the strategy pinned" }).click();
    await answerConfirm(page, true);
    await expect(row("pinned").getByRole("alert")).toHaveCount(1);
    await tunnels.tab("Groups").click();
    await tunnels.tab("Tunnels").click();
    await expect(row("pinned")).toBeVisible();
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("a delete answered 404 loads the list itself, without a poll, and shows no error", async ({
    page,
  }) => {
    const { seen, tunnels, section, row } = await setup(page, {
      seen: {
        gone: "loser",
        beforeDelete: () => {
          seen.rows = seen.rows.filter((r) => r.name !== "loser");
        },
      },
    });
    await tunnels.setVisibility("hidden");
    await row("loser").getByRole("button", { name: "Delete the strategy loser" }).click();
    await answerConfirm(page, true);
    await expect(row("loser")).toHaveCount(0);
    await expect(section.getByRole("alert")).toHaveCount(0);
    expect(seen.deletes).toEqual(["loser"]);
  });

  test("a file the router does not find by its name stays with an error that tells what to do", async ({
    page,
  }) => {
    const name = "te\uFFFDst.bin";
    const { seen, section } = await setup(page, {
      locale: "ru",
      seen: { files: [spareFile(name)], gone: name },
    });
    await section.getByRole("button", { name: "Файлы: 1" }).click();
    const file = section.locator("[data-strategy-file]");
    await file.getByRole("button", { name: "Удалить" }).click();
    await answerConfirm(page, true);
    await expect(file.getByRole("alert")).toHaveText(
      "Роутер не нашёл файл по этому имени. Удалите его на роутере вручную, из папки /opt/etc/firc/blobs",
    );
    await expect(section.getByRole("status")).toHaveText("");
    expect(seen.fileDeletes).toEqual([name]);
    await twoPolls(seen);
    await expect(file.getByRole("alert")).toBeVisible();
  });

  test("names that look the same in the browser are rows of their own, and the block works", async ({
    page,
  }) => {
    const name = "\uFFFD".repeat(4);
    const twin = { id: "", kind: "user", name, text: "", error: "no", code: "name", arg: name };
    const { section, rows, row } = await setup(page, {
      seen: {
        rows: [...BUILTIN, own("fresh"), twin, twin, own("last")],
        files: [spareFile("one.bin"), spareFile(`${name}.bin`), spareFile(`${name}.bin`)],
        gone: `${name}.bin`,
      },
    });
    await expect(rows).toHaveCount(4);
    await section.getByRole("button", { name: "Files: 3" }).click();
    const files = section.locator("[data-strategy-file]");
    await expect(files).toHaveCount(3);
    await files.nth(2).getByRole("button", { name: "Delete" }).click();
    await answerConfirm(page, true);
    await expect(files.nth(2).getByRole("alert")).toContainText("by hand");
    await expect(section.getByRole("alert")).toHaveCount(1);
    await rows.nth(1).getByRole("button", { name, exact: true }).click();
    await expect(section.locator("[data-strategy-more]")).toHaveCount(1);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    await answerConfirm(page, true);
    await expect(rows).toHaveCount(3);
    await expect(rows.nth(0).locator("[data-strategy-more]")).toHaveCount(0);
    await expect(rows.nth(1).locator("[data-strategy-more]")).toBeVisible();
    await files.nth(0).getByRole("button", { name: "Delete the file one.bin" }).click();
    await answerConfirm(page, true);
    await expect(files).toHaveCount(2);
  });

  test("a strategy the router does not find by its name stays with an error too", async ({
    page,
  }) => {
    const { section, row } = await setup(page, { seen: { gone: "loser" } });
    await row("loser").getByRole("button", { name: "Delete the strategy loser" }).click();
    await answerConfirm(page, true);
    await expect(row("loser").getByRole("alert")).toHaveText(
      "The router did not find a file by this name. Remove it on the router by hand, from the folder /opt/etc/firc/strategies",
    );
    await expect(section.getByRole("status")).toHaveText("");
  });

  test("a file deleted elsewhere counts as deleted, and so does one whose list did not load", async ({
    page,
  }) => {
    const { seen, section } = await setup(page, {
      seen: {
        files: [spareFile("one.bin"), spareFile("two.bin")],
        gone: "one.bin",
        beforeDelete: (name) => {
          if (name === "one.bin") seen.files = [spareFile("two.bin")];
          else seen.failFiles = 1;
        },
      },
    });
    await section.getByRole("button", { name: "Files: 2" }).click();
    await section.getByRole("button", { name: "Delete the file one.bin" }).click();
    await answerConfirm(page, true);
    await expect(section.getByRole("status")).toHaveText("Deleted: one.bin");
    await expect(section.getByRole("alert")).toHaveCount(0);
    seen.gone = "two.bin";
    await section.getByRole("button", { name: "Delete the file two.bin" }).click();
    await answerConfirm(page, true);
    await expect(section.getByRole("status")).toHaveText("Deleted: two.bin");
    await expect(section.locator('[data-strategy-file="two.bin"] [role=alert]')).toHaveCount(0);
  });

  test("a delete whose reload fails says so until a poll succeeds", async ({ page }) => {
    const { seen, section, row } = await setup(page);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    seen.failGets = 1000;
    await answerConfirm(page, true);
    await expect(section.getByRole("alert")).toContainText("Could not load strategies");
    seen.failGets = 0;
    await expect(row("fresh")).toHaveCount(0, { timeout: 6000 });
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("an upload whose reload fails leaves no message once a poll succeeds", async ({ page }) => {
    const { seen, section, row, statusOf } = await setup(page);
    await expect(row("needy")).toBeVisible();
    seen.failGets = 1000;
    await pickFile(page, row("needy").getByRole("button", { name: "Upload the file my.bin" }));
    await expect(section.getByRole("alert")).toContainText("Could not load strategies");
    await expect(section.getByRole("status")).toHaveText("");
    seen.failGets = 0;
    await expect(statusOf("needy")).toHaveText("Not tried in the last 24 hours", { timeout: 6000 });
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("a file delete whose reload fails says so at the files and is repaired by a poll", async ({
    page,
  }) => {
    const { seen, section } = await setup(page, { seen: { files: [spareFile("spare.bin")] } });
    await section.getByRole("button", { name: "Files: 1" }).click();
    seen.failFiles = 1000;
    await section.getByRole("button", { name: "Delete the file spare.bin" }).click();
    await answerConfirm(page, true);
    await expect(section.getByRole("alert")).toContainText("Could not load files");
    seen.failFiles = 0;
    await expect(section.locator('[data-strategy-file="spare.bin"]')).toHaveCount(0, {
      timeout: 6000,
    });
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("files that did not load at first are asked for again by the polls", async ({ page }) => {
    const { section } = await setup(page, {
      seen: { files: [spareFile("spare.bin")], failFiles: 1 },
    });
    await expect(section.getByRole("button", { name: "Files: 1" })).toBeVisible({ timeout: 6000 });
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("a file change made elsewhere shows while the files are unfolded", async ({ page }) => {
    const { seen, section } = await setup(page, { seen: { files: [spareFile("spare.bin")] } });
    await section.getByRole("button", { name: "Files: 1" }).click();
    await expect(section.locator('[data-strategy-file="spare.bin"]')).toContainText("Not used");
    seen.files = [spareFile("spare.bin", ["opener"]), spareFile("more.bin")];
    await expect(section.getByRole("button", { name: "Files: 2" })).toBeVisible({ timeout: 6000 });
    await expect(section.locator('[data-strategy-file="spare.bin"]')).toContainText(
      "Needed by: opener",
    );
  });

  test("a file refused because somebody just used it names its users in the row too", async ({
    page,
  }) => {
    const { seen, tunnels, section } = await setup(page, {
      seen: {
        files: [spareFile("spare.bin")],
        beforeDelete: () => {
          seen.files = [spareFile("spare.bin", ["opener"])];
        },
      },
    });
    await section.getByRole("button", { name: "Files: 1" }).click();
    const file = section.locator('[data-strategy-file="spare.bin"]');
    await expect(file).toContainText("Not used");
    await tunnels.setVisibility("hidden");
    await file.getByRole("button", { name: "Delete the file spare.bin" }).click();
    await answerConfirm(page, true);
    await expect(file.getByRole("alert")).toHaveText(
      "First delete the strategies that need the file: opener",
    );
    await expect(file).toContainText("Needed by: opener");
    await expect(file).not.toContainText("Not used");
  });

  test("an upload the router refuses is worded at the row and keeps the button", async ({
    page,
  }) => {
    const { seen, row, statusOf } = await setup(page, {
      locale: "ru",
      seen: { refuse: { status: 409, json: { error: "full", code: "files_full", arg: "32" } } },
    });
    const upload = row("needy").getByRole("button", { name: "Загрузить файл my.bin" });
    await pickFile(page, upload);
    await expect(row("needy").getByRole("alert")).toHaveText("Можно хранить не больше 32 файлов");
    await expect(statusOf("needy")).toHaveText("Нужен файл my.bin");
    await expect(upload).toBeFocused();
    expect(seen.puts).toHaveLength(1);
  });

  test("the restart after an upload is told beside its button, not on hover", async ({ page }) => {
    const { row } = await setup(page, { locale: "ru" });
    const text = "После загрузки работающие туннели с десинком перезапустятся";
    await expect(row("needy").getByText(text)).toBeVisible();
    await expect(row("fresh").getByText(text)).toHaveCount(0);
    await expect(
      row("needy").getByRole("button", { name: "Загрузить файл my.bin" }),
    ).toHaveAccessibleDescription(text);
  });

  test("the button of a row carries its status for a screen reader", async ({ page }) => {
    const { row } = await setup(page);
    await expect(
      row("loser").getByRole("button", { name: "loser", exact: true }),
    ).toHaveAccessibleDescription("Tried on 4 sites, none opened");
  });

  test("after an upload the focus is on the row and its new status is announced", async ({
    page,
  }) => {
    const { seen, section, row, statusOf } = await setup(page);
    await expect(section.getByRole("status")).toHaveText("");
    await pickFile(page, row("needy").getByRole("button", { name: "Upload the file my.bin" }));
    await expect(statusOf("needy")).toHaveText("Not tried in the last 24 hours");
    await expect(row("needy").getByRole("button", { name: "needy", exact: true })).toBeFocused();
    const said = "needy: Not tried in the last 24 hours";
    await expect(section.getByRole("status")).toHaveText(said);
    await section.getByRole("status").evaluate((el) => {
      (window as any).spoken = [];
      new MutationObserver(() => (window as any).spoken.push(el.textContent)).observe(el, {
        subtree: true,
        childList: true,
        characterData: true,
      });
    });
    seen.rows = seen.rows.map((r) =>
      r.name === "needy" ? own("needy", { stats: { tried: 1, won: 1, names: ["a.ru"] } }) : r,
    );
    await expect(statusOf("needy")).toHaveText("Opens: a.ru", { timeout: 6000 });
    await expect(section.getByRole("status")).toHaveText("", { timeout: 9000 });
    await twoPolls(seen);
    expect(await page.evaluate(() => (window as any).spoken)).toEqual([""]);
  });

  test("the spoken line is gone when the tab is opened again", async ({ page }) => {
    const { tunnels, section, row } = await setup(page);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    await answerConfirm(page, true);
    await expect(section.getByRole("status")).toHaveText("Deleted: fresh");
    await tunnels.tab("Groups").click();
    await tunnels.tab("Tunnels").click();
    await expect(section.getByRole("status")).toHaveText("", { timeout: 1000 });
  });

  test("a row that goes only with a later poll still passes the focus on", async ({ page }) => {
    const { seen, section, row } = await setup(page);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    seen.failGets = 1;
    await answerConfirm(page, true);
    await expect(section.getByRole("alert")).toContainText("Could not load strategies");
    await expect(row("fresh")).toHaveCount(0, { timeout: 6000 });
    await expect(section.getByRole("button", { name: "Delete the strategy loser" })).toBeFocused();
  });

  test("a row that goes with a later poll takes no focus from where the user went", async ({
    page,
  }) => {
    const { seen, section, row } = await setup(page);
    await row("fresh").getByRole("button", { name: "Delete the strategy fresh" }).click();
    seen.failGets = 1000;
    await answerConfirm(page, true);
    await expect(section.getByRole("alert")).toContainText("Could not load strategies");
    const toggle = row("opener").getByRole("button", { name: "opener", exact: true });
    await toggle.focus();
    seen.failGets = 0;
    await expect(row("fresh")).toHaveCount(0, { timeout: 6000 });
    await expect(toggle).toBeFocused();
  });

  test("after a retry that loads the list the focus goes to the first row", async ({ page }) => {
    const { seen, section, rows } = await setup(page, { seen: { failGets: 1000 } });
    const retry = section.getByRole("button", { name: "Try again" });
    await retry.focus();
    seen.failGets = 0;
    await page.keyboard.press("Enter");
    await expect(rows.first()).toContainText("Bad Name");
    await expect(rows.first().locator(".toggle")).toBeFocused();
  });

  test("one lost poll moves nothing, two in a row say the list is not loaded", async ({ page }) => {
    const { seen, section, rows } = await setup(page);
    await expect(rows).toHaveCount(6);
    const fold = section.getByRole("button", { name: /^Built-in for sites/ });
    await page.waitForTimeout(300);
    const top = async () => (await fold.boundingBox())!.y;
    const before = await top();
    await page.evaluate(() => {
      (window as any).alerts = 0;
      new MutationObserver(() => {
        (window as any).alerts += document.querySelectorAll(
          "[data-strategies] [role=alert]",
        ).length;
      }).observe(document.querySelector("[data-strategies]")!, { subtree: true, childList: true });
    });
    seen.failGets = 1;
    await twoPolls(seen);
    expect(await page.evaluate(() => (window as any).alerts)).toBe(0);
    expect(await top()).toBe(before);
    seen.failGets = 1000;
    await expect(section.getByRole("alert")).toContainText("Could not load strategies", {
      timeout: 8000,
    });
    seen.failGets = 0;
    await expect(section.getByRole("alert")).toHaveCount(0, { timeout: 6000 });
  });

  test("a row whose file is gone offers an upload and is usable after it", async ({ page }) => {
    const { seen, section, row, statusOf, dotOf } = await setup(page, { locale: "ru" });
    await expect(section.getByRole("button", { name: /^Файлы/ })).toHaveCount(0);
    await expect(row("fresh").getByRole("button", { name: /^Загрузить/ })).toHaveCount(0);
    await pickFile(page, row("needy").getByRole("button", { name: "Загрузить файл my.bin" }));
    await expect(statusOf("needy")).toHaveText("За последние сутки не пробовалась");
    await expect(dotOf("needy")).toHaveAttribute("data-strategy-dot", "idle");
    await expect(row("needy").getByRole("button", { name: /^Загрузить/ })).toHaveCount(0);
    expect(seen.puts).toEqual([{ name: "my.bin", data: "/wAW" }]);
    await expect(section.getByRole("button", { name: "Файлы: 1" })).toBeVisible();
  });

  test("a row that plays without its optional file offers the upload as no fault", async ({
    page,
  }) => {
    const poor = own("poor", {
      notes: [
        { code: "badsum", arg: "" },
        { code: "zero_blob", arg: "extra.bin" },
      ],
      stats: { tried: 2, won: 1, names: ["a.ru"] },
    });
    const { seen, row, statusOf, dotOf } = await setup(page, {
      locale: "ru",
      seen: { rows: [...BUILTIN, ...OWN, poor] },
    });
    const missing = row("poor").getByText("Файла extra.bin нет, вместо него отправляются нули");
    await expect(missing).toBeVisible();
    await expect(statusOf("poor")).toHaveText("Открывает: a.ru");
    await expect(dotOf("poor")).toHaveAttribute("data-strategy-dot", "good");
    await expect(row("poor").locator(".warn, .main-act")).toHaveCount(0);
    await expect(row("poor").getByRole("button", { name: /^Проверить/ })).toBeVisible();
    await row("poor").getByRole("button", { name: "poor", exact: true }).click();
    await expect(row("poor").locator("[data-strategy-more]")).toContainText("Примечание: ");
    await expect(missing).toHaveCount(1);
    const upload = row("poor").getByRole("button", { name: "Загрузить файл extra.bin" });
    await expect(upload).toHaveAccessibleDescription(
      "После загрузки работающие туннели с десинком перезапустятся",
    );
    await pickFile(page, upload);
    await expect(upload).toHaveCount(0);
    await expect(missing).toHaveCount(0);
    await expect(row("poor").getByRole("button", { name: "poor", exact: true })).toBeFocused();
    expect(seen.puts).toEqual([{ name: "extra.bin", data: "/wAW" }]);
  });

  test("a file of a wrong size is refused at the row without a request, until the row is usable", async ({
    page,
  }) => {
    const { seen, section, row, statusOf } = await setup(page, { locale: "ru" });
    const upload = row("needy").getByRole("button", { name: "Загрузить файл my.bin" });
    await pickFile(page, upload, Buffer.alloc(8193));
    await expect(row("needy").getByRole("alert")).toHaveText(
      "Размер файла должен быть от 1 до 8192 байт",
    );
    expect(seen.puts).toEqual([]);
    seen.rows = seen.rows.map((r) => (r.name === "needy" ? own("needy") : r));
    await expect(statusOf("needy")).toHaveText("За последние сутки не пробовалась", {
      timeout: 6000,
    });
    await expect(section.getByRole("alert")).toHaveCount(0);
  });

  test("uploaded files are listed under a fold, and one in use names its strategies", async ({
    page,
  }) => {
    const files = [
      { name: "used.bin", size: 517, at: 1790000000, usedBy: ["opener", "loser"] },
      { name: "spare.bin", size: 1390, at: 1790000000, usedBy: [] },
    ];
    const { seen, section } = await setup(page, { locale: "ru", seen: { files } });
    await expect(section.locator("[data-strategies-files]")).toHaveCount(0);
    await section.getByRole("button", { name: "Файлы: 2" }).click();
    const used = section.locator('[data-strategy-file="used.bin"]');
    await expect(used).toContainText("517 Б, загружен 21.09.2026");
    await expect(used).toContainText("Нужен стратегиям: opener, loser");
    await used.getByRole("button", { name: "Удалить файл used.bin" }).click();
    await answerConfirm(page, true);
    await expect(used.getByRole("alert")).toHaveText(
      "Сначала удалите стратегии, которым нужен этот файл: opener, loser",
    );
    const spare = section.locator('[data-strategy-file="spare.bin"]');
    await expect(spare).toContainText("Не используется");
    await spare.getByRole("button", { name: "Удалить файл spare.bin" }).click();
    await answerConfirm(page, true);
    await expect(spare).toHaveCount(0);
    await expect(used.getByRole("alert")).toHaveCount(0);
    expect(seen.fileDeletes).toEqual(["used.bin", "spare.bin"]);
  });

  test("a strategy added behind the UI shows within a poll and a failed poll keeps the rows", async ({
    page,
  }) => {
    const { seen, rows, row } = await setup(page);
    await expect(rows).toHaveCount(6);
    seen.rows = [...seen.rows, own("dropped")];
    await expect(row("dropped")).toBeVisible({ timeout: 6000 });
    seen.failGets = 2;
    const before = seen.gets;
    await expect.poll(() => seen.gets, { timeout: 6000 }).toBeGreaterThan(before + 1);
    await expect(rows).toHaveCount(7);
  });

  test("a list that never loaded says so and is asked again by the button", async ({ page }) => {
    const { seen, section, rows } = await setup(page, { seen: { failGets: 1000 } });
    await expect(section.getByRole("alert")).toContainText("Could not load strategies");
    await stopPolls(page);
    seen.failGets = 0;
    await section.getByRole("button", { name: "Try again" }).click();
    await expect(rows).toHaveCount(6);
  });

  test("the first open of the tab asks for the list once, and the next open asks again", async ({
    page,
  }) => {
    const { seen, tunnels, rows } = await setup(page);
    await expect(rows).toHaveCount(6);
    await page.waitForTimeout(500);
    expect(seen.gets).toBe(1);
    await tunnels.tab("Groups").click();
    await tunnels.tab("Tunnels").click();
    await expect.poll(() => seen.gets).toBeGreaterThan(1);
  });

  test("the memory card says what a remembered strategy does", async ({ page }) => {
    const { tunnels } = await setup(page);
    const row = (key: string, strategy: string, wins: number) => ({
      key,
      strategy,
      wins,
      losses: 1,
      at: 1790000000,
      proto: "tcp",
      closed: false,
    });
    await page.route("**/tunnels/state", (route) =>
      route.fulfill({ json: { tunnels: [state("dsy", "tunvless1", { desyncKeys: 2 })] } }),
    );
    await page.route(/\/tunnels\/[^/]+\/desync(\?.*)?$/, (route) =>
      route.fulfill({ json: { keys: [row("a.ru", "golden:2", 3), row("b.ru", "golden:1", 0)] } }),
    );
    await tunnels.card("dsy").getByRole("button", { name: "Expand", exact: true }).click();
    const cell = (key: string) =>
      tunnels.card("dsy").locator(`[data-desync-row="${key}"] [data-desync-verdict]`);
    await expect(cell("a.ru")).toHaveText("Golden #2fake hello of vk.com");
    await expect(cell("b.ru")).toHaveText("did not open");
  });

  test("the block fits 320 px with everything unfolded", async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 700 });
    const files = [
      { name: "a".repeat(60) + ".bin", size: 517, at: 1790000000, usedBy: ["opener"] },
    ];
    const { section, rows } = await setup(page, {
      locale: "ru",
      phone: true,
      seen: { files, rows: [...BUILTIN, ...OWN, own("x".repeat(32))] },
    });
    await expect(rows).toHaveCount(7);
    for (const name of [
      /^Встроенные для сайтов/,
      /^Встроенные для QUIC/,
      /^Файлы/,
      /^opener$/,
      /^Bad Name$/,
    ]) {
      await section.getByRole("button", { name }).click();
    }
    const spill = await section.evaluate((el) => {
      const right = el.getBoundingClientRect().right + 0.5;
      return [...el.querySelectorAll("*")]
        .filter((x) => x.getBoundingClientRect().right > right || x.scrollWidth > x.clientWidth + 1)
        .filter((x) => getComputedStyle(x).display !== "inline")
        .map((x) => x.className || x.tagName);
    });
    expect(spill).toEqual([]);
  });

  test("the block is folded at first, tells its counts and remembers being opened", async ({
    page,
  }) => {
    const { tunnels, section, rows } = await setup(page, { folded: true });
    const fold = section.getByRole("button", { name: "Bypass strategies", exact: true });
    const about = section.locator("[data-strategies-about]");
    await expect(about).toHaveText("Yours: 6 · built-in: 7");
    await expect(fold).toHaveAttribute("aria-expanded", "false");
    await expect(rows).toHaveCount(0);
    await expect(section.getByRole("button", { name: /^Built-in/ })).toHaveCount(0);
    await fold.focus();
    await page.keyboard.press("Enter");
    await expect(fold).toHaveAttribute("aria-expanded", "true");
    await expect(rows).toHaveCount(6);
    await expect(fold).toBeFocused();
    await expect(about).toHaveText(
      "The tunnel tries your new strategies first and remembers what worked",
    );
    const body = await fold.getAttribute("aria-controls");
    await expect(page.locator(`#${body}`).locator("[data-strategies-own]")).toHaveCount(1);
    await tunnels.open();
    await expect(rows).toHaveCount(6);
    await fold.click();
    await expect(rows).toHaveCount(0);
    await tunnels.open();
    await expect(about).toHaveText("Yours: 6 · built-in: 7");
    await expect(rows).toHaveCount(0);
  });

  test("the folded block counts in Russian", async ({ page }) => {
    const { section } = await setup(page, { folded: true, locale: "ru" });
    await expect(section.locator("[data-strategies-about]")).toHaveText("Ваших: 6 · встроенных: 7");
  });

  test("a folded block still says its list did not load and asks again", async ({ page }) => {
    const { seen, section, rows } = await setup(page, { folded: true, seen: { failGets: 1000 } });
    await expect(section.getByRole("alert")).toContainText("Could not load strategies");
    await stopPolls(page);
    seen.failGets = 0;
    const retry = section.getByRole("button", { name: "Try again" });
    await retry.focus();
    await page.keyboard.press("Enter");
    await expect(section.getByRole("alert")).toHaveCount(0);
    await expect(section.locator("[data-strategies-about]")).toHaveText("Yours: 6 · built-in: 7");
    await expect(section.locator("[data-strategies-add]")).toBeFocused();
    await expect(rows).toHaveCount(0);
  });

  test("files are not asked for by the polls while the block is folded", async ({ page }) => {
    const files = [spareFile("spare.bin")];
    const { seen, section } = await setup(page, { seen: { files } });
    await section.getByRole("button", { name: /^Files/ }).click();
    await expect(section.locator("[data-strategies-files]")).toBeVisible();
    let asked = 0;
    page.on("request", (request) => {
      if (/\/strategy-files$/.test(request.url())) asked++;
    });
    await expect.poll(() => asked, { timeout: 8000 }).toBeGreaterThan(0);
    await section.locator("[data-strategies-fold]").click();
    await twoPolls(seen);
    const before = asked;
    await twoPolls(seen);
    expect(asked).toBe(before);
  });

  test("no block and no polling while no tunnel is a desync tunnel", async ({ page }) => {
    let polls = 0;
    page.on("request", (request) => {
      if (/\/tunnels\/state(\?.*)?$/.test(request.url())) polls++;
    });
    const { seen } = await setup(page, { desync: false });
    await expect(page.locator("[data-tunnel]").first()).toBeVisible();
    await expect(page.locator("[data-strategies]")).toHaveCount(0);
    await expect.poll(() => polls, { timeout: 10000 }).toBeGreaterThanOrEqual(2);
    expect(seen.gets).toBe(0);
  });
});

test.describe("The order of own strategies", () => {
  test.use({ viewport: { width: 1280, height: 1400 } });

  const items = (section: Locator) =>
    section
      .locator("[data-strategies-own] > li")
      .evaluateAll((all) =>
        all.map((li) =>
          li.hasAttribute("data-strategies-builtins")
            ? "*"
            : (li.getAttribute("data-strategy-row") ?? "").replace(/^(user|file):/, ""),
        ),
      );
  const grip = (section: Locator, name: string) => section.locator(`[data-order-grip="${name}"]`);
  const builtins = (section: Locator) => section.locator("[data-strategies-builtins]");
  const AUTO = "Туннель пробует новые ваши стратегии первыми и запоминает, что сработало";
  const PLACED =
    "Для нового домена туннель пробует их сверху вниз. Что сработало, запоминает и дальше берёт сразу";

  test("without a saved order own strategies stand by name above the built-in row", async ({
    page,
  }) => {
    const { section } = await setup(page, { locale: "ru" });
    expect(await items(section)).toEqual([
      "Bad Name",
      "fresh",
      "loser",
      "needy",
      "opener",
      "pinned",
      "*",
    ]);
    await expect(section.locator("[data-strategies-about]")).toHaveText(AUTO);
    await expect(section.locator("[data-order-auto]")).toHaveCount(0);
    await expect(builtins(section)).toContainText("Встроенные стратегии: 7");
    await expect(builtins(section)).not.toContainText("Стратегии ниже");
    await expect(section.locator("[data-order-grip]")).toHaveCount(6);
    await expect(grip(section, "opener")).toHaveAccessibleName("Переместить opener");
    await expect(grip(section, "opener")).toHaveAccessibleDescription("Перетащите или нажмите ↑ ↓");
    await expect(
      builtins(section).getByRole("button", { name: "Встроенные для сайтов: 5" }),
    ).toBeVisible();
  });

  test("a drop below the built-in row shows at once, saves, and the automatic order undoes it", async ({
    page,
  }) => {
    let release = () => {};
    const { section, seen } = await setup(page, {
      locale: "ru",
      seen: { holdOrder: new Promise<void>((resolve) => (release = resolve)) },
    });
    await dragTo(page, grip(section, "opener"), builtins(section), "after");
    await expect
      .poll(() => items(section))
      .toEqual(["Bad Name", "fresh", "loser", "needy", "pinned", "*", "opener"]);
    await expect.poll(() => seen.orders.length).toBe(1);
    expect(seen.orders[0]).toEqual({
      above: ["fresh", "loser", "needy", "pinned"],
      below: ["opener"],
    });
    await expect(section.getByRole("status")).toHaveText("opener: место 6 из 6, после встроенных");
    await expect(builtins(section)).toContainText(
      "Стратегии ниже пробуются, только если встроенные не открыли домен",
    );
    release();
    await expect(section.locator("[data-strategies-about]")).toHaveText(PLACED);
    const auto = section.getByRole("button", { name: "Вернуть автоматический порядок" });
    await auto.click();
    await expect.poll(() => seen.orders.at(-1)).toEqual({ above: [], below: [] });
    await expect(section.locator("[data-strategies-about]")).toHaveText(AUTO);
    expect(await items(section)).toEqual([
      "Bad Name",
      "fresh",
      "loser",
      "needy",
      "opener",
      "pinned",
      "*",
    ]);
    await expect(auto).toHaveCount(0);
    await expect(builtins(section)).not.toContainText("Стратегии ниже");
    await expect(grip(section, "Bad Name")).toHaveCount(0);
    await expect(grip(section, "fresh")).toBeFocused();
  });

  test("a saved order comes from the router and a reload during a drop keeps the new one", async ({
    page,
  }) => {
    let release = () => {};
    const { section, seen } = await setup(page, {
      seen: {
        order: { above: ["pinned"], below: ["opener", "fresh", "loser", "needy"] },
        holdOrder: new Promise<void>((resolve) => (release = resolve)),
      },
    });
    expect(await items(section)).toEqual([
      "Bad Name",
      "pinned",
      "*",
      "opener",
      "fresh",
      "loser",
      "needy",
    ]);
    await expect(section.locator("[data-strategies-about]")).toHaveText(
      "For a new domain the tunnel tries them from top to bottom. It remembers what worked and uses it right away after that",
    );
    await dragTo(
      page,
      grip(section, "needy"),
      section.locator('[data-strategy-row="user:pinned"]'),
      "before",
    );
    const placed = ["Bad Name", "needy", "pinned", "*", "opener", "fresh", "loser"];
    await expect.poll(() => items(section)).toEqual(placed);
    await twoPolls(seen);
    expect(await items(section)).toEqual(placed);
    release();
    await expect
      .poll(() => seen.order)
      .toEqual({
        above: ["needy", "pinned"],
        below: ["opener", "fresh", "loser"],
      });
    await twoPolls(seen);
    expect(await items(section)).toEqual(placed);
  });

  test("a refused order goes back to the saved one and says why", async ({ page }) => {
    const { section, seen } = await setup(page, {
      locale: "ru",
      seen: {
        order: { above: ["pinned"], below: ["opener", "fresh", "loser", "needy"] },
        refuseOrder: { error: "no strategy named loser", code: "unknown", arg: "loser" },
      },
    });
    const before = await items(section);
    await dragTo(page, grip(section, "loser"), builtins(section), "before");
    await expect.poll(() => seen.orders.length).toBe(1);
    await expect(section.locator("[data-order-refused]")).toHaveText(
      "Порядок не сохранён. На роутере нет стратегии loser: её удалили",
    );
    await expect(section.locator("[data-order-refused]")).toHaveAttribute("role", "alert");
    expect(await items(section)).toEqual(before);
    await page.getByRole("tab", { name: "Группы" }).click();
    await page.getByRole("tab", { name: "Туннели" }).click();
    await expect(section.locator("[data-order-refused]")).toHaveCount(0);
    seen.refuseOrder = null;
    await dragTo(page, grip(section, "loser"), builtins(section), "before");
    await expect(section.locator("[data-order-refused]")).toHaveCount(0);
  });

  test("arrows on a grip move the row, keep the focus and tell the new place", async ({ page }) => {
    const { section, seen } = await setup(page);
    const pinned = grip(section, "pinned");
    await pinned.focus();
    await page.keyboard.press("ArrowDown");
    await expect
      .poll(() => items(section))
      .toEqual(["Bad Name", "fresh", "loser", "needy", "opener", "*", "pinned"]);
    await expect(pinned).toBeFocused();
    await expect(section.getByRole("status")).toHaveText(
      "pinned: place 6 of 6, after the built-in ones",
    );
    await expect
      .poll(() => seen.orders.at(-1))
      .toEqual({
        above: ["fresh", "loser", "needy", "opener"],
        below: ["pinned"],
      });
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowUp");
    await page.keyboard.press("ArrowUp");
    await expect
      .poll(() => items(section))
      .toEqual(["Bad Name", "fresh", "loser", "needy", "pinned", "opener", "*"]);
    await expect(pinned).toBeFocused();
    await expect(section.getByRole("status")).toHaveText(
      "pinned: place 4 of 6, before the built-in ones",
    );
    await grip(section, "*").focus();
    await page.keyboard.press("ArrowUp");
    await expect(grip(section, "*")).toBeFocused();
    await expect(section.getByRole("status")).toHaveText("Built-in strategies: place 5 of 6");
    await expect
      .poll(() => seen.orders.at(-1))
      .toEqual({
        above: ["fresh", "loser", "needy", "pinned"],
        below: ["opener"],
      });
  });

  test("a row with a name the router refuses is no place to move to and starts no order", async ({
    page,
  }) => {
    const { section, seen } = await setup(page);
    await grip(section, "fresh").focus();
    await page.keyboard.press("ArrowUp");
    await expect(grip(section, "fresh")).toBeFocused();
    await dragTo(
      page,
      grip(section, "loser"),
      section.locator('[data-strategy-row="file:Bad Name"]'),
      "before",
    );
    await expect(page.locator(".dnd-slot")).toHaveCount(0);
    await twoPolls(seen);
    expect(seen.orders).toEqual([]);
    expect(await items(section)).toEqual([
      "Bad Name",
      "fresh",
      "loser",
      "needy",
      "opener",
      "pinned",
      "*",
    ]);
    await grip(section, "fresh").focus();
    await page.keyboard.press("ArrowDown");
    await expect
      .poll(() => seen.orders)
      .toEqual([{ above: ["loser", "fresh", "needy", "opener", "pinned"], below: [] }]);
    await expect(section.getByRole("status")).toHaveText(
      "fresh: place 2 of 6, before the built-in ones",
    );
  });

  test("a strategy with a window part says it slows the connection", async ({ page }) => {
    const wide = own("wide", { parts: [{ kind: "window", arg: "1" }] });
    const { statusOf } = await setup(page, {
      locale: "ru",
      seen: { rows: [...BUILTIN, wide, own("fresh")] },
    });
    await expect(statusOf("wide")).toHaveText(
      "За последние сутки не пробовалась. Замедляет соединение",
    );
    await expect(statusOf("fresh")).toHaveText("За последние сутки не пробовалась");
  });

  test("with no own strategies there is nothing about order", async ({ page }) => {
    const { section } = await setup(page, { locale: "ru", seen: { rows: [...BUILTIN] } });
    await expect(section.locator("[data-strategies-empty]")).toBeVisible();
    await expect(section.locator("[data-order-grip]")).toHaveCount(0);
    await expect(section.locator("[data-strategies-builtins]")).toHaveCount(0);
    await expect(section).not.toContainText("Встроенные стратегии");
    await expect(section).not.toContainText("ниже");
    await expect(section.getByRole("button", { name: "Встроенные для сайтов: 5" })).toBeVisible();
  });
});

test.describe("The order of own strategies by touch", () => {
  test.skip(({ browserName }) => browserName !== "chromium", "CDP touch input is Chromium-only");
  test.use({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });

  test("the built-in row moves to the top by a touch drag on its grip", async ({ page }) => {
    const { section, seen } = await setup(page, {
      locale: "ru",
      phone: true,
      seen: { rows: [...BUILTIN, own("alpha"), own("beta")] },
    });
    const pointer = await touchPointer(page);
    await pick(page, pointer, section.locator('[data-order-grip="*"]'));
    await hover(page, pointer, section.locator('[data-strategy-row="user:alpha"]'), "before");
    await pointer.up();
    await expect.poll(() => seen.orders.at(-1)).toEqual({ above: [], below: ["alpha", "beta"] });
    await twoPolls(seen);
    await expect
      .poll(() =>
        section
          .locator("[data-strategies-own] > li")
          .first()
          .evaluate((li) => li.hasAttribute("data-strategies-builtins")),
      )
      .toBe(true);
  });
});
