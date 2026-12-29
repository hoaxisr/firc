import { expect, test, type Locator, type Page } from "@playwright/test";

import { MockStrategies } from "../../dev/strategies";
import { answerConfirm } from "./pages/confirm";
import { setup } from "./pages/StrategiesPage";
import {
  state,
  stubDaemon,
  tunnel,
  TunnelsPage,
  unfoldStrategies,
  type Daemon,
} from "./pages/TunnelsPage";

const AT = Math.floor(Date.parse("2026-06-01T12:00:00Z") / 1000);

const ROWS = [
  {
    key: "youtube.com",
    strategy: "golden:7",
    wins: 14,
    losses: 1,
    at: AT - 3600,
    proto: "tcp",
    closed: false,
  },
  {
    key: "discord.com",
    strategy: "none",
    wins: 5,
    losses: 0,
    at: AT - 600,
    proto: "tcp",
    closed: false,
  },
];

const desyncTunnel = (id: string, device: string, extra: Record<string, unknown> = {}) =>
  tunnel(id, device, { desync: true, ...extra });

type Memory = {
  rows: Record<string, unknown>[];
  whole: Record<string, unknown>[] | null;
  wholes: number;
  refuse: { status: number; error: string } | null;
  forgets: Record<string, unknown>[];
  groups?: { id: string; name: string; keys: string[] }[];
  full?: true;
  gets: number;
  clears: number;
};

async function memory(page: Page, rows: Record<string, unknown>[] = ROWS): Promise<Memory> {
  const seen: Memory = {
    rows,
    whole: null,
    wholes: 0,
    refuse: null,
    forgets: [],
    gets: 0,
    clears: 0,
  };
  const refusal = () =>
    seen.refuse && { status: seen.refuse.status, json: { error: seen.refuse.error } };
  await page.route(/\/tunnels\/[^/]+\/desync$/, (route) => {
    seen.gets++;
    return route.fulfill({ json: { keys: seen.rows, groups: seen.groups, full: seen.full } });
  });
  await page.route(/\/tunnels\/[^/]+\/desync\?all=1$/, (route) => {
    seen.wholes++;
    return route.fulfill(
      refusal() ?? { json: { keys: seen.whole ?? seen.rows, groups: seen.groups } },
    );
  });
  await page.route(/\/tunnels\/[^/]+\/desync\/forget$/, (route) => {
    const { key, proto } = route.request().postDataJSON();
    seen.forgets.push({ key, proto });
    const refused = refusal();
    if (refused) return route.fulfill(refused);
    const kept = (r: Record<string, unknown>) => r.key !== key || r.proto !== proto;
    seen.rows = seen.rows.filter(kept);
    seen.whole = seen.whole?.filter(kept) ?? null;
    return route.fulfill({ status: 204, body: "" });
  });
  await page.route(/\/tunnels\/[^/]+\/desync\/clear$/, (route) => {
    seen.clears++;
    seen.rows = [];
    return route.fulfill({ status: 204, body: "" });
  });
  return seen;
}

async function open(page: Page, id: string) {
  const tunnels = new TunnelsPage(page);
  await tunnels.open();
  await tunnels.card(id).getByRole("button", { name: "Expand", exact: true }).click();
  await tunnels.stillAfterAnimation(id);
  return tunnels;
}

const section = (tunnels: TunnelsPage, id: string, name: string) =>
  tunnels.card(id).locator("section.sec", { hasText: name });

test.describe("Desync tunnels", () => {
  test("add desync tunnel creates a nodeless card and saves it as desync", async ({ page }) => {
    const daemon = await stubDaemon(page, { tunnels: [], states: [] });
    await memory(page);
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await page
      .locator('[data-tabs-content][data-state="active"]')
      .getByRole("button", { name: "Add desync tunnel", exact: true })
      .click();
    const card = tunnels.card("tunnel1");
    await expect(card).toBeVisible();
    await expect(card.locator("[data-desync-badge]")).toHaveText("desync");
    await expect(card.getByRole("textbox", { name: "Device number" })).toHaveValue("0");
    await card.getByRole("textbox", { name: "Description" }).fill("YouTube");
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    const saved = daemon.puts[0].tunnels[0];
    expect(saved.desync).toBe(true);
    expect(saved.sources).toEqual([]);
    expect(saved.inbounds).toEqual([]);
    expect(saved.device).toBe("tunvless0");
  });

  test("add tunnel still adds an ordinary tunnel", async ({ page }) => {
    const daemon = await stubDaemon(page, { tunnels: [], states: [] });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.addTunnel();
    await expect(tunnels.card("tunnel1").locator("[data-desync-badge]")).toHaveCount(0);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].desync).toBe(false);
  });

  test("desync card hides sources, nodes, failover, inbounds and node buttons", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0"), tunnel("a", "tunvless1")],
      states: [state("d", "tunvless0", { desyncKeys: 2 }), state("a", "tunvless1")],
    });
    await memory(page);
    const tunnels = await open(page, "d");
    for (const name of ["Sources", "Nodes", "Failover", "Inbound ports"]) {
      await expect(section(tunnels, "d", name)).toHaveCount(0);
    }
    await expect(section(tunnels, "d", "Strategy memory")).toBeVisible();
    await expect(
      tunnels.card("d").getByRole("button", { name: "Refresh subscriptions" }),
    ).toHaveCount(0);
    await expect(tunnels.card("d").getByRole("button", { name: "Restart" })).toBeVisible();
    await expect(
      tunnels.card("a").getByRole("button", { name: "Refresh subscriptions" }),
    ).toHaveCount(1);
  });

  test("desync card head shows status and key count", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [
        desyncTunnel("d", "tunvless0"),
        desyncTunnel("e", "tunvless1"),
        desyncTunnel("f", "tunvless2"),
      ],
      states: [
        state("d", "tunvless0", { desyncKeys: 3 }),
        state("e", "tunvless1", { desyncKeys: 1 }),
        state("f", "tunvless2", { status: "off", desyncKeys: 0 }),
      ],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await expect(tunnels.card("d")).toContainText("Running");
    await expect(tunnels.card("d").locator("[data-desync-keys]")).toHaveText("3 names remembered");
    await expect(tunnels.card("e").locator("[data-desync-keys]")).toHaveText("1 name remembered");
    await expect(tunnels.card("f")).toContainText("Off");
    await expect(tunnels.card("f").locator("[data-desync-keys]")).toHaveText("0 names remembered");
  });

  const row = (key: string, strategy: string, wins: number, losses: number, extra = {}) => ({
    key,
    strategy,
    wins,
    losses,
    at: AT - 60,
    proto: "tcp",
    closed: false,
    ...extra,
  });

  async function openRows(page: Page, rows: Record<string, unknown>[]) {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: rows.length })],
    });
    await memory(page, rows);
    const tunnels = await open(page, "d");
    return tunnels.card("d").locator("[data-desync-row]");
  }

  test("card shows QUIC and TCP rows of one name", async ({ page }) => {
    const rows = await openRows(page, [
      row("youtube.com", "quic:3", 6, 2, { proto: "quic" }),
      row("youtube.com", "golden:7", 14, 1),
    ]);
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(0)).toHaveAttribute("data-desync-proto", "quic");
    await expect(rows.nth(0).locator("[data-desync-quic]")).toHaveText("QUIC");
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveText("QUIC #3");
    await expect(rows.nth(0)).toContainText("6");
    await expect(rows.nth(1)).toHaveAttribute("data-desync-proto", "tcp");
    await expect(rows.nth(1).locator("[data-desync-quic]")).toHaveCount(0);
    await expect(rows.nth(1).locator("[data-desync-verdict]")).toHaveText("Golden #7");
    await expect(rows.nth(1)).toContainText("14");
  });

  test("strategy memory rows fit a phone in Russian", async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    await page.setViewportSize({ width: 360, height: 740 });
    const list = [
      row("scontent-fallback.cdninstagram.com", "none", 12345, 67890, {
        proto: "quic",
        via: "fallback",
        learning: true,
      }),
      row("i.instagram.com", "none", 2, 0, { via: "fallback", learning: true }),
      row("test-gateway.instagram.com", "none", 4, 31),
    ];
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: list.length })],
    });
    await memory(page, list);
    await page.goto("/");
    await page.getByRole("button", { name: "Open menu" }).click();
    await page.getByRole("tab", { name: "Туннели" }).click();
    const tunnels = new TunnelsPage(page);
    await tunnels.card("d").getByRole("button", { name: "Развернуть", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    const rows = tunnels.card("d").locator("[data-desync-row]");
    await expect(rows).toHaveCount(3);
    for (let i = 0; i < 3; i++) {
      const r = rows.nth(i);
      for (const cell of await r.locator("td").all()) {
        const right = await cell.evaluate(
          (el) =>
            el.getBoundingClientRect().right <=
            el.closest("section")!.getBoundingClientRect().right + 0.5,
        );
        expect(right).toBe(true);
      }
    }
    await expect(rows.nth(0)).toContainText("12345");
    await expect(rows.nth(0)).toContainText("67890");
  });

  for (const width of [1100, 901, 900, 720, 701, 700, 375, 320]) {
    test(`nothing in a desync tunnel or its strategies scrolls sideways at ${width} px`, async ({
      page,
    }) => {
      await page.addInitScript(() =>
        localStorage.setItem("locale", JSON.stringify({ value: "ru" })),
      );
      await unfoldStrategies(page);
      await page.setViewportSize({ width, height: 900 });
      const long = `${"a".repeat(52)}.example`;
      const mine = "x".repeat(32);
      const quic = { proto: "quic" };
      const list = [
        row("youtube.com", "golden:34", 12345, 67890),
        row(long, `user:${mine}`, 14, 1, quic),
        row(`b${long}`, "golden:34", 99999, 99999),
        row(`c${long}`, "quic:23", 6, 2, quic),
        row(`d${long}`, "none", 0, 25, { ...quic, via: "fallback", learning: true }),
        row(`e${long}`, "none", 0, 25, { ...quic, closed: true }),
        row("other.example", "quic:20", 1, 0, quic),
      ];
      await stubDaemon(page, {
        tunnels: [
          desyncTunnel("d", "opkgtun12", {
            description: "d".repeat(64),
            desyncFallback: "a",
            routerPolicies: true,
          }),
          tunnel("a", "tunvless1", { description: "w".repeat(64) }),
        ],
        states: [
          state("d", "opkgtun12", {
            desyncKeys: list.length,
            fallback: { target: "a", up: false },
          }),
          state("a", "tunvless1"),
        ],
      });
      const seen = await memory(page, list);
      seen.groups = [
        { id: "000000a1", name: "g".repeat(64), keys: list.slice(0, 6).map((r) => r.key) },
        { id: "000000a2", name: "Other", keys: ["other.example"] },
      ];
      const mock = new MockStrategies({
        own: [
          {
            name: mine,
            text: `--lua-desync=fake:blob=tls_clienthello_www_google_com:tcp_md5 --lua-desync=multisplit:pos=1,host+1,midsld,endhost-1,1220`,
            stats: { tried: 12, won: 12, names: [long, `b${long}`, `c${long}`] },
          },
        ],
        files: [{ name: `${"f".repeat(60)}.bin`, size: 517, at: 1790000000 }],
        now: () => 1790000000,
      });
      await page.route(/\/strategies(\?.*)?$/, (route) =>
        route.fulfill({ json: mock.rows([], true) }),
      );
      await page.route(/\/strategy-files(\?.*)?$/, (route) =>
        route.fulfill({ json: mock.listFiles() }),
      );
      await page.goto("/");
      const menu = page.getByRole("button", { name: "Open menu" });
      if (await menu.isVisible()) await menu.click();
      await page.getByRole("tab", { name: "Туннели" }).click();
      const tunnels = new TunnelsPage(page);
      const card = tunnels.card("d");
      await card.getByRole("button", { name: "Развернуть", exact: true }).click();
      await tunnels.stillAfterAnimation("d");
      await page.addStyleTag({ content: "* { transition: none !important; }" });
      await expect(card.locator(".group-toggle")).toHaveCount(2);
      for (const fold of await card.locator(".group-toggle").all()) await fold.click();
      const block = page.locator("[data-strategies]");
      for (const name of [/^Встроенные для сайтов/, /^Встроенные для QUIC/, /^Файлы/, mine]) {
        await block.getByRole("button", { name }).first().click();
      }
      await block.locator('[data-strategy-row="golden:34"] summary').click();
      const rows = card.locator("[data-desync-row]");
      await expect(rows).toHaveCount(list.length);
      await expect(rows.nth(1).locator(".how")).toContainText("поддельное приветствие");
      const wide = await page.evaluate(() =>
        [
          document.documentElement,
          ...document.querySelectorAll("[data-tunnel=d], [data-strategies]"),
        ]
          .flatMap((root) => [root, ...(root.matches("html") ? [] : root.querySelectorAll("*"))])
          .filter((el) => el.clientWidth > 0 && !el.closest("input, .said, .unseen"))
          .filter((el) => el.scrollWidth > el.clientWidth)
          .map((el) => `${el.tagName}.${el.className} ${el.scrollWidth} > ${el.clientWidth}`),
      );
      expect(wide).toEqual([]);
      const lines = (cell: string) =>
        rows
          .nth(0)
          .locator(cell)
          .evaluateAll((all) =>
            all.map((el) => {
              const text = document.createRange();
              text.selectNodeContents(el);
              return new Set([...text.getClientRects()].map((box) => Math.round(box.top))).size;
            }),
          );
      expect(await lines(".key, .num, .ago")).toEqual([1, 1, 1, 1]);
    });
  }

  test("strategy memory folds routing groups independently and keeps the open group across polls", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 3 })],
    });
    const seen = await memory(page, [
      row("youtube.com", "golden:7", 14, 1),
      row("discord.com", "none", 0, 25, { via: "fallback", learning: true }),
      row("old.example", "golden:2", 1, 0),
    ]);
    seen.groups = [
      { id: "000000a1", name: "YouTube", keys: ["youtube.com"] },
      { id: "000000a2", name: "Discord", keys: ["discord.com"] },
    ];
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const first = card.locator('[data-desync-group="000000a1"]');
    const second = card.locator('[data-desync-group="000000a2"]');
    const other = card.locator('[data-desync-group=""]');
    await expect(first.locator(".group-toggle")).toContainText("YouTube");
    await expect(second.locator(".group-toggle")).toContainText("Discord");
    await expect(card.locator("[data-desync-row]")).toHaveCount(0);
    await first.locator(".group-toggle").click();
    await expect(first.locator("[data-desync-verdict]")).toHaveText("Golden #7");
    await second.locator(".group-toggle").click();
    await expect(second.locator("[data-desync-verdict]")).toHaveText("learning, via fallback");
    await first.locator(".group-toggle").click();
    await expect(first.locator("[data-desync-row]")).toHaveCount(0);
    seen.rows[1] = row("discord.com", "golden:4", 1, 0);
    await expect(second.locator("[data-desync-verdict]")).toHaveText("Golden #4");
    await expect(first.locator(".group-toggle")).toHaveAttribute("aria-expanded", "false");
    await other.locator(".group-toggle").click();
    await expect(other.locator("[data-desync-row]")).toContainText("old.example");
  });

  test("strategy memory sorts by a column and flips on a second click", async ({ page }) => {
    const rows = await openRows(page, [
      row("b.example", "golden:7", 5, 0),
      row("c.example", "golden:2", 9, 1),
      row("a.example", "golden:3", 1, 4),
    ]);
    const memorySection = page.locator("[data-desync-memory]");
    const worked = memorySection.getByRole("button", { name: "Worked", exact: true });
    const keys = () =>
      rows.evaluateAll((els) => els.map((el) => el.getAttribute("data-desync-row")));
    expect(await keys()).toEqual(["b.example", "c.example", "a.example"]);
    await worked.click();
    await expect.poll(keys).toEqual(["a.example", "b.example", "c.example"]);
    await expect(memorySection.locator("th[aria-sort]")).toHaveAttribute("aria-sort", "ascending");
    await worked.click();
    await expect.poll(keys).toEqual(["c.example", "b.example", "a.example"]);
    await expect(memorySection.locator("th[aria-sort]")).toHaveAttribute("aria-sort", "descending");
    await memorySection.getByRole("button", { name: "Name", exact: true }).click();
    await expect.poll(keys).toEqual(["a.example", "b.example", "c.example"]);
  });

  test("closed row says via TCP", async ({ page }) => {
    const rows = await openRows(page, [
      row("rutracker.org", "none", 0, 25, { proto: "quic", closed: true }),
    ]);
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveText("closed, via TCP");
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveClass(/\boff\b/);
    await expect(rows.nth(0).locator("[data-desync-quic]")).toHaveText("QUIC");
    await expect(rows.nth(0)).toContainText("25");
  });

  test("row without a win says did not open", async ({ page }) => {
    const rows = await openRows(page, [
      row("a.example", "golden:30", 0, 4),
      row("b.example", "none", 0, 2),
      row("c.example", "none", 3, 0),
    ]);
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveText("did not open");
    await expect(rows.nth(1).locator("[data-desync-verdict]")).toHaveText("did not open");
    await expect(rows.nth(2).locator("[data-desync-verdict]")).toHaveText("none");
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveClass(/\boff\b/);
    await expect(rows.nth(1).locator("[data-desync-verdict]")).toHaveClass(/\boff\b/);
    await expect(rows.nth(2).locator("[data-desync-verdict]")).not.toHaveClass(/\boff\b/);
  });

  test("desync card shows the memory table and polls while open", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    expect(seen.gets).toBe(0);
    await tunnels.card("d").getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    const rows = tunnels.card("d").locator("[data-desync-row]");
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(0)).toContainText("youtube.com");
    await expect(rows.nth(0)).toContainText("Golden #7");
    await expect(rows.nth(0)).toContainText("14");
    await expect(rows.nth(0)).toContainText("1 h ago");
    await expect(rows.nth(1)).toContainText("none");
    await expect(rows.nth(1)).toContainText("10 min ago");

    const before = seen.gets;
    seen.rows = [
      ...ROWS,
      {
        key: "instagram.com",
        strategy: "golden:45",
        wins: 1,
        losses: 2,
        at: AT,
        proto: "tcp",
        closed: false,
      },
    ];
    await page.clock.runFor(2100);
    await expect(rows).toHaveCount(3);
    await expect(rows.nth(2)).toContainText("Golden #45");
    expect(seen.gets).toBeGreaterThan(before);

    await tunnels.card("d").getByRole("button", { name: "Collapse", exact: true }).click();
    await page.clock.runFor(1000);
    await expect(rows).toHaveCount(0);
    const stopped = seen.gets;
    await page.clock.runFor(5000);
    expect(seen.gets).toBe(stopped);
  });

  test("the memory poll stops on another tab and resumes on return", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.card("d").getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    await expect(tunnels.card("d").locator("[data-desync-row]")).toHaveCount(2);
    await tunnels.tab("Groups").click();
    await page.clock.runFor(1000);
    const away = seen.gets;
    await page.clock.runFor(6500);
    expect(seen.gets).toBe(away);
    await tunnels.tab("Tunnels").click();
    await page.clock.runFor(2500);
    await expect.poll(() => seen.gets).toBeGreaterThan(away);
  });

  test("a poll that fails shows a stale marker until the next one answers", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    let failing = false;
    await page.route(/\/tunnels\/[^/]+\/desync$/, (route) => {
      seen.gets++;
      return failing
        ? route.fulfill({ status: 500, json: { error: "x" } })
        : route.fulfill({ json: { keys: seen.rows } });
    });
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.card("d").getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    const rows = tunnels.card("d").locator("[data-desync-row]");
    const stale = tunnels.card("d").locator("[data-desync-stale]");
    await expect(rows).toHaveCount(2);
    await expect(stale).toHaveCount(0);
    failing = true;
    await page.clock.runFor(2100);
    await expect(stale).toHaveText("Could not refresh");
    await expect(rows).toHaveCount(2);
    failing = false;
    await page.clock.runFor(2100);
    await expect(stale).toHaveCount(0);
  });

  test("reopening after a failed poll shows no stale marker before the first answer", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    let mode: "ok" | "fail" | "hold" = "ok";
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    await page.route(/\/tunnels\/[^/]+\/desync$/, async (route) => {
      seen.gets++;
      if (mode === "fail") return route.fulfill({ status: 500, json: { error: "x" } });
      if (mode === "hold") await gate;
      return route.fulfill({ json: { keys: seen.rows } });
    });
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const card = tunnels.card("d");
    const stale = card.locator("[data-desync-stale]");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    mode = "fail";
    await page.clock.runFor(2100);
    await expect(stale).toBeVisible();
    await card.getByRole("button", { name: "Collapse", exact: true }).click();
    await page.clock.runFor(1000);
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    mode = "hold";
    const before = seen.gets;
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    await expect.poll(() => seen.gets).toBeGreaterThan(before);
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await expect(stale).toHaveCount(0);
    release();
  });

  test("a poll for a tunnel that stopped being desync empties the table", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    let gone = false;
    await page.route(/\/tunnels\/[^/]+\/desync$/, (route) => {
      seen.gets++;
      return gone
        ? route.fulfill({ status: 409, json: { error: "not a desync tunnel" } })
        : route.fulfill({ json: { keys: seen.rows } });
    });
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.card("d").getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    const rows = tunnels.card("d").locator("[data-desync-row]");
    await expect(rows).toHaveCount(2);
    gone = true;
    await page.clock.runFor(2100);
    await expect(rows).toHaveCount(0);
    await expect(tunnels.card("d").locator("[data-desync-stale]")).toBeVisible();
  });

  for (const status of [404, 409]) {
    test(`clear on a tunnel that is no longer desync says so (${status})`, async ({ page }) => {
      await stubDaemon(page, {
        tunnels: [desyncTunnel("d", "tunvless0")],
        states: [state("d", "tunvless0", { desyncKeys: 2 })],
      });
      const seen = await memory(page);
      await page.route(/\/tunnels\/[^/]+\/desync\/clear$/, (route) => {
        seen.clears++;
        return route.fulfill({ status, json: { error: "not a desync tunnel" } });
      });
      const tunnels = await open(page, "d");
      await expect(tunnels.card("d").locator("[data-desync-row]")).toHaveCount(2);
      await tunnels.card("d").getByRole("button", { name: "Clear the memory" }).click();
      await answerConfirm(page, true);
      await expect.poll(() => seen.clears).toBe(1);
      await expect(page.getByText("This tunnel is no longer a desync tunnel")).toBeVisible();
    });
  }

  test("desync memory shows nothing learned for an empty answer", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 0 })],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    await expect(tunnels.card("d").locator("[data-desync-empty]")).toHaveText(
      "Nothing learned yet",
    );
    const clear = tunnels.card("d").getByRole("button", { name: "Clear the memory" });
    await expect(clear).not.toHaveClass(/inactive/);
  });

  test("clear stays usable with nothing shown: a saved file may still exist", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { enable: false })],
      states: [state("d", "tunvless0", { status: "off", desyncKeys: 0 })],
    });
    const seen = await memory(page, []);
    const tunnels = await open(page, "d");
    await expect(tunnels.card("d").locator("[data-desync-empty]")).toBeVisible();
    await tunnels.card("d").getByRole("button", { name: "Clear the memory" }).click();
    await answerConfirm(page, true);
    await expect.poll(() => seen.clears).toBe(1);
  });

  test("clear memory asks first and empties the table", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    const tunnels = await open(page, "d");
    const rows = tunnels.card("d").locator("[data-desync-row]");
    await expect(rows).toHaveCount(2);
    const clear = tunnels.card("d").getByRole("button", { name: "Clear the memory" });

    await clear.click();
    expect(await answerConfirm(page, false)).toBe("Clear the memory of tunvless0?");
    expect(seen.clears).toBe(0);
    await expect(rows).toHaveCount(2);

    await clear.click();
    await answerConfirm(page, true);
    await expect.poll(() => seen.clears).toBe(1);
    await expect(rows).toHaveCount(0);
    await expect(tunnels.card("d").locator("[data-desync-empty]")).toBeVisible();
  });

  for (const [error, text] of [
    [
      "the tunnel is starting or stopping, try again",
      "The tunnel is starting or stopping, try again",
    ],
    ["tunnels are not running", "Tunnels are not running, try again later"],
  ]) {
    test(`clear memory answered 503 keeps the rows and says why: ${error}`, async ({ page }) => {
      await stubDaemon(page, {
        tunnels: [desyncTunnel("d", "tunvless0")],
        states: [state("d", "tunvless0", { desyncKeys: 2 })],
      });
      const seen = await memory(page);
      await page.route(/\/tunnels\/[^/]+\/desync\/clear$/, (route) => {
        seen.clears++;
        return route.fulfill({ status: 503, json: { error } });
      });
      const tunnels = await open(page, "d");
      const rows = tunnels.card("d").locator("[data-desync-row]");
      await expect(rows).toHaveCount(2);
      await tunnels.card("d").getByRole("button", { name: "Clear the memory" }).click();
      await answerConfirm(page, true);
      await expect.poll(() => seen.clears).toBe(1);
      await expect(page.getByText(text)).toBeVisible();
      await expect(rows).toHaveCount(2);
    });
  }

  test("desync advanced keeps uplink, hides node settings, shows tcpOff", async ({ page }) => {
    await stubDaemon(page, {
      interfaces: ["wg0"],
      tunnels: [
        desyncTunnel("d", "tunvless0", { uplink: { kind: "iface", ref: "wg0" } }),
        tunnel("a", "tunvless1"),
      ],
      states: [
        state("d", "tunvless0", { desyncKeys: 0, tcpOff: "kernel" }),
        state("a", "tunvless1"),
      ],
    });
    await memory(page);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    await expect(card.getByRole("button", { name: "Way out to the internet" })).toContainText(
      "wg0",
    );
    for (const name of [
      "Connect timeout",
      "Certificate check",
      "ClientHello fingerprint",
      "Own CA",
    ]) {
      await expect(card.getByText(name, { exact: true })).toHaveCount(0);
    }
    await expect(card.getByText("TCP through the kernel", { exact: true })).toBeVisible();
    await expect(card.getByRole("switch", { name: "TCP through the kernel" })).toHaveCount(0);
    await expect(card).toContainText(
      "a name it cannot open is refused, so the browser falls back to TCP",
    );
    await expect(card).not.toContainText("UDP and IPv6 go through the TUN");
    await expect(card).toContainText(
      "Not working now: the kernel lacks REDIRECT or addrtype, TCP goes through the TUN",
    );
  });

  test("desync advanced shows the port and the slow segments", async ({ page }) => {
    await stubDaemon(page, {
      interfaces: ["wg0", "br1"],
      names: { br1: "Guests" },
      roles: { br1: "lan" },
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 0, tcpPort: 3600, tcpSkipped: ["br1"] })],
    });
    await memory(page);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    await expect(card).toContainText("Now: tunvless listens on port 3600");
    await expect(card).toContainText("Not used for: Guests (access list denies)");
  });

  test("an ordinary tunnel with kernel TCP off shows no kernel notes", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0")],
      states: [state("a", "tunvless0", { tcpPort: 3600, tcpOff: "kernel" })],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await tunnels.more("a");
    await expect(
      tunnels.card("a").getByRole("switch", { name: "TCP through the kernel" }),
    ).toBeVisible();
    await expect(tunnels.card("a")).not.toContainText("Not working now");
    await expect(tunnels.card("a")).not.toContainText("tunvless listens on port");
  });

  test("desync uplink offers no tunnel: choices and no one offers a desync tunnel", async ({
    page,
  }) => {
    await stubDaemon(page, {
      interfaces: ["wg0", "tunvless0", "tunvless1", "tunvless2"],
      tunnels: [desyncTunnel("d", "tunvless0"), tunnel("b", "tunvless1"), tunnel("c", "tunvless2")],
      states: [],
    });
    await memory(page);
    const tunnels = await open(page, "d");
    const item = (value: string) => page.locator(`[data-select-item][data-value="${value}"]`);
    await tunnels.card("d").getByRole("button", { name: "Way out to the internet" }).click();
    await expect(item("auto")).toBeVisible();
    await expect(item("iface:wg0")).toBeVisible();
    await expect(page.locator('[data-select-item][data-value^="tunnel:"]')).toHaveCount(0);
    await page.keyboard.press("Escape");

    await tunnels.expand("b");
    await tunnels.card("b").getByRole("button", { name: "Way out to the internet" }).click();
    await expect(item("tunnel:c")).toBeVisible();
    await expect(item("tunnel:d")).toHaveCount(0);
  });

  test("the card speaks Russian", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    await memory(page);
    const tunnels = new TunnelsPage(page);
    await page.goto("/");
    await page.getByRole("tab", { name: "Туннели" }).click();
    await tunnels.card("d").getByRole("button", { name: "Развернуть", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    await expect(tunnels.card("d")).toContainText("Память стратегий");
    await expect(tunnels.card("d")).toContainText("Golden №7");
    await expect(tunnels.card("d")).toContainText("запомнено доменов: 2");
    await expect(tunnels.card("d")).toContainText("1 ч назад");
  });
});

const groupBase = {
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules: [],
  live: true,
};

async function groupsPage(
  page: Page,
  interfaces: (string | string[])[],
  tunnels: Record<string, unknown>[],
) {
  await stubDaemon(page, {
    interfaces: ["tunvless0", "tunvless1", "tunvless2", "wg0"],
    tunnels,
    groups: interfaces.map((iface, i) => ({
      ...groupBase,
      id: `0a00001${i}`,
      name: `G${i}`,
      interface: iface,
    })) as Daemon["groups"],
  });
  await page.goto("/");
  await expect(page.locator(".group")).toHaveCount(interfaces.length);
}

async function openGroup(page: Page, n: number) {
  await page.getByRole("button", { name: "Group Settings" }).nth(n).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  return dialog;
}

test.describe("Desync hints in the group dialog", () => {
  const TUNNELS = [
    desyncTunnel("d", "tunvless0"),
    tunnel("v", "tunvless1"),
    tunnel("w", "tunvless2"),
  ];

  test("group dialog shows the DoH default for a desync interface and not for VLESS", async ({
    page,
  }) => {
    await groupsPage(page, ["tunvless0", "tunvless1"], TUNNELS);
    const hint = (dialog: ReturnType<Page["getByRole"]>) =>
      dialog.locator("[data-desync-doh-hint]");
    const first = await openGroup(page, 0);
    await expect(first.locator(".dns-effective")).toHaveText(
      "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
    );
    await expect(hint(first)).toBeVisible();
    await expect(hint(first)).toContainText(
      "asked of the default DoH (https://1.1.1.1/dns-query, https://8.8.8.8/dns-query) through the tunnel unless you set a server of your own",
    );
    await expect(hint(first)).toContainText("may return the provider's block page");
    await first.getByRole("button", { name: "DNS", exact: true }).click();
    await page.getByRole("option", { name: "Through the tunnel — own server" }).click();
    await expect(first.locator("#gd-dns-server")).toHaveAttribute(
      "placeholder",
      "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
    );
    await page.keyboard.press("Escape");
    await expect(first).toBeHidden();
    const second = await openGroup(page, 1);
    await expect(second.locator("#gd-dns")).toBeVisible();
    await expect(second.locator(".dns-effective")).not.toContainText("dns-query");
    await expect(hint(second)).toHaveCount(0);
    await second.getByRole("button", { name: "DNS", exact: true }).click();
    await page.getByRole("option", { name: "Through the tunnel — own server" }).click();
    await expect(second.locator("#gd-dns-server")).toHaveAttribute(
      "placeholder",
      "9.9.9.9, 1.1.1.1",
    );
  });

  test("the DoH hint stays when the group's DNS does not go through the tunnel", async ({
    page,
  }) => {
    await groupsPage(page, ["tunvless0"], TUNNELS);
    const dialog = await openGroup(page, 0);
    await expect(dialog.locator("[data-desync-doh-hint]")).toBeVisible();
    await dialog.getByRole("button", { name: "DNS", exact: true }).click();
    await page.getByRole("option", { name: "Not through the tunnel" }).click();
    await expect(dialog.locator("[data-desync-doh-hint]")).toHaveText(
      "The group's names go to the common DNS, not to the default DoH: the provider's resolver may answer blocked names with its block page.",
    );
  });

  test("the Cloudflare switch says it is ignored for a desync tunnel", async ({ page }) => {
    await groupsPage(page, ["tunvless0", "tunvless1", ["tunvless1", "tunvless0"]], TUNNELS);
    const first = await openGroup(page, 0);
    await expect(first.locator("[data-desync-cf-hint]")).toHaveText(
      "Ignored while the group goes through a desync tunnel",
    );
    await page.keyboard.press("Escape");
    await expect(first).toBeHidden();
    const second = await openGroup(page, 1);
    await expect(second.locator('[aria-label="One Cloudflare address"]')).toBeVisible();
    await expect(second.locator("[data-desync-cf-hint]")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(second).toBeHidden();
    const third = await openGroup(page, 2);
    await expect(third.locator("[data-desync-cf-hint]")).toBeVisible();
  });

  test("the DoH hint is not shown when the group's own DNS is already DoH", async ({ page }) => {
    await groupsPage(page, ["tunvless0", "tunvless0", "tunvless0"], TUNNELS);
    await page.unroute("**/groups?with_rules=true");
    const own = (server: string) => ({ tunnel: true, server });
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({
        json: {
          groups: [
            {
              ...groupBase,
              id: "0a000010",
              name: "G0",
              interface: "tunvless0",
              resolve: own("https://dns.example/dns-query"),
            },
            {
              ...groupBase,
              id: "0a000011",
              name: "G1",
              interface: "tunvless0",
              resolve: own("9.9.9.9"),
            },
            {
              ...groupBase,
              id: "0a000012",
              name: "G2",
              interface: "tunvless0",
              resolve: own("https://dns.example/dns-query, 9.9.9.9"),
            },
          ],
        },
      }),
    );
    await page.reload();
    await expect(page.locator(".group")).toHaveCount(3);
    const hint = (d: Awaited<ReturnType<typeof openGroup>>) => d.locator("[data-desync-doh-hint]");
    const g0 = await openGroup(page, 0);
    await expect(g0.locator("#gd-dns-server")).toHaveValue("https://dns.example/dns-query");
    await expect(hint(g0)).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(g0).toBeHidden();
    const g1 = await openGroup(page, 1);
    await expect(g1.locator("#gd-dns-server")).toHaveValue("9.9.9.9");
    await expect(hint(g1)).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(g1).toBeHidden();
    const g2 = await openGroup(page, 2);
    await expect(g2.locator("#gd-dns-server")).toHaveValue(/9\.9\.9\.9/);
    await expect(hint(g2)).toBeVisible();
  });

  test("an idle DoH default says so instead of the firmware line", async ({ page }) => {
    await groupsPage(page, ["tunvless0", ["tunvless1", "tunvless0"]], TUNNELS);
    await page.unroute("**/groups?with_rules=true");
    const idle = { source: "desync-default", servers: [], health: {} };
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({
        json: {
          groups: [
            {
              ...groupBase,
              id: "0a000010",
              name: "G0",
              interface: "tunvless0",
              enable: false,
              resolver: idle,
            },
            {
              ...groupBase,
              id: "0a000011",
              name: "G1",
              interface: ["tunvless1", "tunvless0"],
              active: "tunvless0",
              resolver: idle,
            },
          ],
        },
      }),
    );
    await page.reload();
    await expect(page.locator(".group")).toHaveCount(2);
    const line = "the DoH default is not in use right now — common upstream";
    const g0 = await openGroup(page, 0);
    await expect(g0.locator(".dns-effective")).toHaveText(line);
    await page.keyboard.press("Escape");
    await expect(g0).toBeHidden();
    const g1 = await openGroup(page, 1);
    await expect(g1.locator(".dns-effective")).toHaveText(line);
  });

  test("interface list hints a desync entry belongs last", async ({ page }) => {
    await groupsPage(
      page,
      [
        ["tunvless0", "tunvless1"],
        ["tunvless1", "tunvless0"],
        "tunvless0",
        ["tunvless1", "tunvless0", "tunvless2"],
      ],
      TUNNELS,
    );
    const first = await openGroup(page, 0);
    await expect(first.locator("[data-desync-order-hint]")).toContainText("Put it last");
    await page.keyboard.press("Escape");
    await expect(first).toBeHidden();
    const second = await openGroup(page, 1);
    await expect(second.locator("#gd-dns")).toBeVisible();
    await expect(second.locator("[data-desync-order-hint]")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(second).toBeHidden();
    const third = await openGroup(page, 2);
    await expect(third.locator("#gd-dns")).toBeVisible();
    await expect(third.locator("[data-desync-order-hint]")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(third).toBeHidden();
    const fourth = await openGroup(page, 3);
    await expect(fourth.locator("[data-desync-order-hint]")).toContainText("Put it last");
  });

  test("the hints speak Russian", async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    await groupsPage(page, [["tunvless0", "tunvless1"]], TUNNELS);
    await page.getByRole("button", { name: "Настройки группы" }).first().click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator("[data-desync-doh-hint]")).toContainText(
      "DoH по умолчанию (https://1.1.1.1/dns-query, https://8.8.8.8/dns-query)",
    );
    await expect(dialog.locator("[data-desync-order-hint]")).toContainText("последним");
    await expect(dialog.locator("[data-desync-cf-hint]")).toContainText("десинк-туннель");
  });
});

test.describe("Desync fallback", () => {
  const fallbackRow = (key: string, extra: Record<string, unknown> = {}) => ({
    key,
    strategy: "none",
    wins: 0,
    losses: 0,
    at: AT - 60,
    proto: "tcp",
    closed: false,
    via: "fallback",
    learning: true,
    retryAt: 0,
    ...extra,
  });

  test("desync card picks a fallback and saves desyncFallback", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [
        desyncTunnel("d", "tunvless0"),
        desyncTunnel("e", "tunvless1"),
        tunnel("v", "tunvless2"),
      ],
      states: [
        state("d", "tunvless0", { desyncKeys: 0 }),
        state("e", "tunvless1", { desyncKeys: 0 }),
        state("v", "tunvless2"),
      ],
      interfaces: ["wg0", "ppp0", "eth3", "tunvless2"],
      roles: { ppp0: "wan", eth3: "wan" },
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    const item = (value: string) => page.locator(`[data-select-item][data-value="${value}"]`);
    await tunnels.card("d").getByRole("button", { name: "Fallback", exact: true }).click();
    await expect(item("")).toContainText("None");
    await expect(item("v")).toBeVisible();
    await expect(item("e")).toHaveCount(0);
    await expect(item("d")).toHaveCount(0);
    await expect(item("iface:ppp0")).toBeVisible();
    await expect(item("iface:tunvless2")).toHaveCount(0);
    await item("v").click();
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    const saved = daemon.puts[0].tunnels;
    expect(saved.find((tn: any) => tn.id === "d").desyncFallback).toBe("v");
    expect(saved.find((tn: any) => tn.id === "v").desyncFallback).toBeUndefined();

    await tunnels.card("d").getByRole("button", { name: "Fallback", exact: true }).click();
    await item("").click();
    await tunnels.save.click();
    await expect(page.getByText("Saved").first()).toBeVisible();
    expect(daemon.puts[1].tunnels.find((tn: any) => tn.id === "d").desyncFallback).toBeUndefined();
  });

  test("fallback row shows learning, then the strategy", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { desyncFallback: "v" }), tunnel("v", "tunvless1")],
      states: [
        state("d", "tunvless0", { desyncKeys: 1, fallback: { target: "v", up: true } }),
        state("v", "tunvless1"),
      ],
    });
    const seen = await memory(page, [fallbackRow("a.example")]);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.card("d").getByRole("button", { name: "Expand", exact: true }).click();
    await page.clock.runFor(1000);
    const verdict = tunnels.card("d").locator("[data-desync-verdict]");
    await expect(verdict).toHaveText("learning, via fallback");
    await expect(verdict.locator("[data-desync-via]")).toHaveAttribute(
      "data-desync-via",
      "learning",
    );
    seen.rows = [
      fallbackRow("a.example", {
        via: "desync",
        learning: false,
        strategy: "golden:7",
        wins: 1,
        at: AT,
      }),
    ];
    await page.clock.runFor(2100);
    await expect(verdict).toHaveText("Golden #7");
    await expect(verdict.locator("[data-desync-via]")).toHaveCount(0);
  });

  test("no strategy row keeps retryAt out of the text", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { desyncFallback: "v" }), tunnel("v", "tunvless1")],
      states: [
        state("d", "tunvless0", { desyncKeys: 2, fallback: { target: "v", up: true } }),
        state("v", "tunvless1"),
      ],
    });
    await memory(page, [
      fallbackRow("a.example", { learning: false, retryAt: AT + 4321 }),
      {
        key: "b.example",
        strategy: "none",
        wins: 0,
        losses: 2,
        at: AT - 60,
        proto: "tcp",
        closed: false,
      },
    ]);
    const tunnels = await open(page, "d");
    const rows = tunnels.card("d").locator("[data-desync-row]");
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveText("no strategy");
    await expect(rows.nth(0).locator("[data-desync-via]")).toHaveAttribute(
      "data-desync-via",
      "none",
    );
    await expect(rows.nth(0)).not.toContainText(String(AT + 4321));
    await expect(rows.nth(1).locator("[data-desync-verdict]")).toHaveText("did not open");
    await expect(rows.nth(1).locator("[data-desync-via]")).toHaveCount(0);
  });

  test("fallback line shows up and down", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [
        desyncTunnel("d", "tunvless0", { desyncFallback: "v" }),
        desyncTunnel("e", "tunvless1", { desyncFallback: "iface:ppp0" }),
        desyncTunnel("f", "tunvless2"),
        tunnel("v", "tunvless3"),
      ],
      states: [
        state("d", "tunvless0", { fallback: { target: "v", up: true } }),
        state("e", "tunvless1", { fallback: { target: "iface:ppp0", up: false } }),
        state("f", "tunvless2"),
        state("v", "tunvless3"),
      ],
      interfaces: ["wg0", "ppp0"],
      roles: { ppp0: "wan" },
      names: { ppp0: "Broadband connection" },
    });
    await memory(page, []);
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    for (const id of ["d", "e", "f"]) {
      await tunnels.card(id).getByRole("button", { name: "Expand", exact: true }).click();
      await tunnels.stillAfterAnimation(id);
    }
    const line = (id: string) => tunnels.card(id).locator("[data-desync-fallback-state]");
    await expect(line("d")).toHaveText("Fallback: tunvless3 — up");
    await expect(line("e")).toHaveText("Fallback: Broadband connection — down");
    await expect(line("e")).not.toContainText("iface:");
    await expect(
      tunnels.card("d").getByRole("button", { name: "Fallback", exact: true }),
    ).toHaveText("tunvless3");
    await expect(
      tunnels.card("e").getByRole("button", { name: "Fallback", exact: true }),
    ).toContainText("Broadband connection");
    await expect(line("f")).toHaveCount(0);
    const trigger = (id: string) =>
      tunnels.card(id).getByRole("button", { name: "Fallback", exact: true });
    await expect(line("d")).toHaveAttribute("id", "desync-fallback-state-d");
    await expect(trigger("d")).toHaveAttribute("aria-describedby", "desync-fallback-state-d");
    await expect(trigger("f")).not.toHaveAttribute("aria-describedby");
  });

  test("the fallback speaks Russian", async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { desyncFallback: "v" }), tunnel("v", "tunvless1")],
      states: [
        state("d", "tunvless0", { desyncKeys: 2, fallback: { target: "v", up: false } }),
        state("v", "tunvless1"),
      ],
    });
    await memory(page, [fallbackRow("a.example"), fallbackRow("b.example", { learning: false })]);
    const tunnels = new TunnelsPage(page);
    await page.goto("/");
    await page.getByRole("tab", { name: "Туннели" }).click();
    await tunnels.card("d").getByRole("button", { name: "Развернуть", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    const card = tunnels.card("d");
    await expect(card.locator("[data-desync-fallback-state]")).toHaveText(
      "Запасной путь: tunvless1 — не работает",
    );
    const verdicts = card.locator("[data-desync-verdict]");
    await expect(verdicts.nth(0)).toHaveText("изучается, через запасной путь");
    await expect(verdicts.nth(1)).toHaveText("нет стратегии");
    await expect(card.getByRole("button", { name: "Запасной путь", exact: true })).toBeVisible();
  });
});

test.describe("Domains without a strategy", () => {
  const known = (key: string, extra: Record<string, unknown> = {}) => ({
    key,
    strategy: "golden:7",
    wins: 3,
    losses: 1,
    at: AT - 600,
    proto: "tcp",
    closed: false,
    ...extra,
  });
  const lost = (key: string, extra: Record<string, unknown> = {}) =>
    known(key, { strategy: "none", wins: 0, losses: 4, ...extra });
  const away = { via: "fallback", learning: false, retryAt: AT + 1200 };
  const many = (n: number, extra: Record<string, unknown> = {}) =>
    Array.from({ length: n }, (_, i) => lost(`n${i}.example`, extra));

  type Setup = NonNullable<Parameters<typeof setup>[1]> & {
    groups?: Memory["groups"];
    card?: string;
  };

  async function start(page: Page, rows: Record<string, unknown>[], options: Setup = {}) {
    const { groups, card: id = "d", ...rest } = options;
    const seen = await memory(page, rows);
    seen.groups = groups;
    const ui = await setup(page, {
      steps: 0,
      tunnels: [desyncTunnel("d", "tunvless0")],
      ...rest,
    });
    const tunnels = new TunnelsPage(page);
    const card = tunnels.card(id);
    await card.getByRole("button", { name: /^(Expand|Развернуть)$/ }).click();
    await tunnels.stillAfterAnimation(id);
    return {
      ...ui,
      seen,
      card,
      line: card.locator("[data-desync-lost]"),
      find: card.locator("[data-desync-find]"),
      group: (key: string) => card.locator(`[data-desync-group="${key}"]`),
      site: ui.dialog.locator("input.site"),
      radio: (name: string | RegExp) => ui.dialog.getByRole("radio", { name }),
    };
  }

  test("a group tells its number folded and has the line when it is open", async ({ page }) => {
    const rows = [
      ...many(12, away),
      known("won.example"),
      lost("quiet.example", { ...away, learning: true }),
      lost("alone.example", away),
    ];
    const ui = await start(page, rows, {
      locale: "ru",
      groups: [
        { id: "a1", name: "YouTube", keys: rows.slice(0, 14).map((r) => r.key) },
        { id: "a2", name: "Discord", keys: ["won.example"] },
        { id: "a3", name: "Один", keys: ["alone.example"] },
      ],
    });
    const first = ui.group("a1");
    await expect(first.locator("[data-desync-lost-count]")).toHaveText("без стратегии 12");
    await expect(ui.group("a2").locator("[data-desync-lost-count]")).toHaveCount(0);
    await expect(ui.group("a3").locator("[data-desync-lost-count]")).toHaveText("без стратегии 1");
    await expect(ui.line).toHaveCount(0);
    await first.locator(".group-toggle").click();
    await expect(first.locator("[data-desync-lost]")).toContainText(
      "Без стратегии: 12 доменов, идут через запасной путь",
    );
    await expect(first.locator("[data-desync-find]")).toHaveText("Подобрать");
    await ui.group("a2").locator(".group-toggle").click();
    await expect(ui.group("a2").locator("[data-desync-row]")).toHaveCount(1);
    await expect(ui.line).toHaveCount(1);
    await ui.group("a3").locator(".group-toggle").click();
    await expect(ui.group("a3").locator("[data-desync-lost]")).toContainText(
      "Без стратегии: 1 домен, идёт через запасной путь",
    );
  });

  test("a table without groups has the line above it until every name has a strategy", async ({
    page,
  }) => {
    const ui = await start(page, [lost("a.example"), lost("b.example"), known("c.example")]);
    await expect(ui.line.locator("span")).toHaveText("No strategy: 2 domains");
    await expect(ui.find).toHaveText("Find");
    const above = await ui.line.boundingBox();
    const table = await ui.card.locator("[data-desync-memory] table").boundingBox();
    expect(above!.y + above!.height).toBeLessThanOrEqual(table!.y + 1);
    ui.seen.rows = [known("a.example"), known("b.example"), known("c.example")];
    await expect(ui.line).toHaveCount(0);
    await expect(ui.card.locator("[data-desync-row]")).toHaveCount(3);
  });

  test("the number is a floor when the router says the table is full", async ({ page }) => {
    const rows = [
      ...many(12, away),
      ...Array.from({ length: 20 }, (_, i) => known(`w${i}.example`)),
    ];
    const ui = await start(page, rows, {
      groups: [
        { id: "a1", name: "YouTube", keys: rows.slice(0, 12).map((r) => r.key) },
        { id: "a2", name: "Other", keys: [] },
      ],
    });
    const count = ui.group("a1").locator("[data-desync-lost-count]");
    await expect(count).toHaveText("no strategy 12");
    ui.seen.rows = rows.slice(0, 29);
    ui.seen.full = true;
    await expect(count).toHaveText("no strategy 12+");
    await ui.group("a1").locator(".group-toggle").click();
    await expect(ui.line.locator("span")).toHaveText(
      "No strategy: 12+ domains, they go through the fallback",
    );
  });

  test("the button opens the search for the last lost name through this tunnel", async ({
    page,
  }) => {
    const rows = [
      lost("old.example", { ...away, at: AT - 900 }),
      lost("rutracker.org", { ...away, proto: "quic", at: AT - 60 }),
      known("won.example", { at: AT }),
    ];
    const ui = await start(page, rows, {
      card: "e",
      tunnels: [
        desyncTunnel("d", "tunvless0", { description: "First" }),
        desyncTunnel("e", "tunvless1", { description: "Second" }),
      ],
    });
    await ui.find.click();
    await expect(ui.site).toHaveValue("rutracker.org");
    await expect(ui.radio(/^HTTPS/)).toBeChecked();
    await expect(ui.radio(/^Quick/)).toBeChecked();
    await expect(ui.dialog.locator("[data-through]")).toContainText("Second");
    await ui.dialog.locator("[data-find-button]").click();
    await expect
      .poll(() => ui.asked("POST", "/strategy-check").map((r) => r.body))
      .toEqual([{ sites: ["rutracker.org"], find: "quick", tunnel: "e" }]);
  });

  test("the button in a group searches for a name of that group", async ({ page }) => {
    const ui = await start(
      page,
      [lost("new.example", { at: AT - 60 }), lost("old.example", { at: AT - 900 })],
      {
        groups: [
          { id: "a1", name: "New", keys: ["new.example"] },
          { id: "a2", name: "Old", keys: ["old.example"] },
        ],
      },
    );
    await ui.group("a2").locator(".group-toggle").click();
    await ui.group("a2").locator("[data-desync-find]").click();
    await expect(ui.site).toHaveValue("old.example");
  });

  test("a name that opens over TCP is searched for over QUIC", async ({ page }) => {
    const ui = await start(page, [
      known("youtube.com"),
      lost("youtube.com", { proto: "quic", at: AT - 60 }),
    ]);
    await ui.find.click();
    await expect(ui.site).toHaveValue("youtube.com");
    await expect(ui.radio(/^QUIC/)).toBeChecked();
    await ui.dialog.locator("[data-find-button]").click();
    await expect
      .poll(() => ui.asked("POST", "/strategy-check").map((r) => r.body))
      .toEqual([{ sites: ["youtube.com"], find: "quic", tunnel: "d" }]);
  });

  test("the_line_during_a_search_opens_it_as_it_is", async ({ page }) => {
    const ui = await start(page, [lost("a.example")], { locale: "ru" });
    await expect(ui.find).toHaveText("Подобрать");
    ui.begin({ sites: ["rutracker.org"], find: "full" });
    await ui.enter();
    await ui.card.getByRole("button", { name: "Развернуть", exact: true }).click();
    await expect(ui.find).toHaveText("Идёт подбор");
    await ui.find.click();
    await expect(ui.site).toHaveValue("rutracker.org");
    await expect(ui.radio("Полностью")).toBeChecked();
    await expect(ui.dialog.locator("[data-find-button]")).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")).toEqual([]);
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
  });

  test("the button is off while the tunnel is off on the router", async ({ page }) => {
    const ui = await start(page, [lost("a.example")], {
      tunnels: [desyncTunnel("d", "tunvless0", { enable: false })],
    });
    await expect(ui.find).toHaveAttribute("aria-disabled", "true");
    await ui.find.click({ force: true });
    await expect(ui.dialog).toHaveCount(0);
    await ui.card.locator(".enable-tunnel").click();
    await expect(ui.card.getByRole("switch", { name: "Switch the tunnel off" })).toBeVisible();
    await expect(ui.find).toHaveAttribute("aria-disabled", "true");
    await new TunnelsPage(page).save.click();
    await expect(ui.find).toHaveAttribute("aria-disabled", "false");
    await ui.find.click();
    await expect(ui.site).toHaveValue("a.example");
  });

  test("focus returns to the button of the line", async ({ page }) => {
    const ui = await start(page, [lost("a.example")]);
    await ui.find.click();
    await expect(ui.site).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.find).toBeFocused();
  });

  test("a pinned name shows its pin and is not in the number", async ({ page }) => {
    const ui = await start(page, [
      lost("a.example", { ...away, pinned: "golden:5" }),
      known("b.example", { pinned: "" }),
      lost("c.example", { pinned: "user:gone" }),
      lost("d.example", away),
    ]);
    const cell = (key: string) =>
      ui.card.locator(`[data-desync-row="${key}"] [data-desync-verdict]`);
    await ui.section.getByRole("button", { name: /^Built-in for sites/ }).click();
    const told = await ui.section.locator('[data-strategy-row="golden:5"] .about').innerText();
    expect(told).not.toBe("");
    await expect(cell("a.example").locator(".how")).toHaveText(told);
    await expect(cell("a.example")).toHaveText(`pinned: Golden #5${told}`);
    await expect(cell("a.example")).not.toHaveClass(/\boff\b/);
    await expect(cell("b.example")).toHaveText("the groups pin it differently");
    await expect(cell("b.example")).toHaveClass(/\boff\b/);
    await expect(cell("c.example")).toHaveText("pinned: gone, there is no such strategy");
    await expect(cell("c.example")).toHaveClass(/\boff\b/);
    await expect(ui.card.locator("[data-desync-via]")).toHaveCount(1);
    await expect(ui.card.locator('[data-desync-row="a.example"]')).toContainText("4");
    await expect(ui.line.locator("span")).toHaveText(
      "No strategy: 1 domain, it goes through the fallback",
    );
    await ui.find.click();
    await expect(ui.site).toHaveValue("d.example");
  });

  test("a pin the router cannot use is grey, and is judged only by a list that came", async ({
    page,
  }) => {
    const ui = await start(
      page,
      [known("a.example", { pinned: "user:no-file" }), known("b.example", { pinned: "user:gone" })],
      { own: [{ name: "no-file", text: "--lua-desync=fake:blob=absent" }] },
    );
    const cell = (key: string) =>
      ui.card.locator(`[data-desync-row="${key}"] [data-desync-verdict]`);
    await expect(cell("a.example")).toHaveText("pinned: no-file, the router cannot use it");
    await expect(cell("a.example")).toHaveClass(/\boff\b/);
    await expect(cell("b.example")).toHaveText("pinned: gone, there is no such strategy");
    ui.daemon.answer = (method, path) =>
      method === "GET" && path === "/strategies" ? { status: 500, body: { error: "x" } } : null;
    for (const [key, text] of [
      ["a.example", "pinned: no-file"],
      ["b.example", "pinned: gone"],
    ]) {
      await expect(cell(key)).toHaveText(text, { timeout: 30000 });
      await expect(cell(key)).not.toHaveClass(/\boff\b/);
    }
  });

  test("focus goes to the strategies block when the line has gone", async ({ page }) => {
    const ui = await start(page, [lost("a.example")]);
    await ui.find.click();
    await expect(ui.site).toBeFocused();
    ui.seen.rows = [known("a.example")];
    await expect(ui.line).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.section.locator("[data-strategies-find]")).toBeFocused();
  });

  test("only a working button answers the pointer", async ({ page }) => {
    const ui = await start(page, [lost("a.example")], {
      tunnels: [desyncTunnel("d", "tunvless0"), desyncTunnel("e", "tunvless1", { enable: false })],
    });
    await page.addStyleTag({ content: "* { transition: none !important; }" });
    const look = (button: Locator) =>
      button.evaluate((el) => {
        const { backgroundColor, borderColor, color } = getComputedStyle(el);
        return [backgroundColor, borderColor, color];
      });
    const off = page.locator('[data-tunnel="e"] [data-desync-find]');
    await page.locator('[data-tunnel="e"]').getByRole("button", { name: "Expand" }).click();
    await new TunnelsPage(page).stillAfterAnimation("e");
    for (const button of [ui.find, ui.section.locator("[data-strategies-find]")]) {
      await page.mouse.move(0, 0);
      const still = await look(button);
      await button.hover();
      expect((await look(button))[0]).not.toBe(still[0]);
    }
    await page.mouse.move(0, 0);
    const still = await look(off);
    await off.hover({ force: true });
    expect(await off.evaluate((el) => el.matches(":hover"))).toBe(true);
    expect(await look(off)).toEqual(still);
  });

  test("a closed name is off even when the fallback is up", async ({ page }) => {
    const ui = await start(page, [lost("a.example", { ...away, proto: "quic", closed: true })]);
    const verdict = ui.card.locator("[data-desync-verdict]");
    await expect(verdict).toHaveText("closed, via TCP");
    await expect(verdict).toHaveClass(/\boff\b/);
    await expect(verdict.locator("[data-desync-via]")).toHaveCount(0);
    await expect(ui.line).toHaveCount(0);
  });

  for (const groups of [true, false]) {
    test(`the line fits 320 px ${groups ? "in a group" : "without groups"}`, async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 800 });
      const rows = [...many(31, away), known("won.example")];
      const ui = await start(page, rows, {
        locale: "ru",
        phone: true,
        groups: groups
          ? [
              { id: "a1", name: "g".repeat(64), keys: rows.map((r) => r.key) },
              { id: "a2", name: "Other", keys: [] },
            ]
          : [],
      });
      ui.seen.full = true;
      if (groups) await ui.group("a1").locator(".group-toggle").click();
      await expect(ui.line).toContainText("31+ доменов");
      const wide = await ui.card
        .locator("[data-desync-memory]")
        .evaluate((root) =>
          [document.documentElement, root, ...root.querySelectorAll("*")]
            .filter((el) => el.clientWidth > 0 && el.scrollWidth > el.clientWidth)
            .map((el) => `${el.tagName}.${el.className}`),
        );
      expect(wide).toEqual([]);
      const box = (await ui.find.boundingBox())!;
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(320);
    });
  }
});

test.describe("The whole strategy memory", () => {
  const entry = (key: string, extra: Record<string, unknown> = {}) => ({
    key,
    strategy: "golden:7",
    wins: 3,
    losses: 1,
    at: AT - 600,
    proto: "tcp",
    closed: false,
    ...extra,
  });
  const lost = { strategy: "none", wins: 0, via: "fallback" };
  const WHOLE = [
    entry("alpha.example", { at: AT - 100 }),
    entry("bravo.example", { at: AT - 200, strategy: "silver:3" }),
    entry("bravo.example", { at: AT - 300, strategy: "quic:4", proto: "quic" }),
    entry("charlie.example", { at: AT - 400, ...lost }),
    entry("delta.example", { at: AT - 500, ...lost, proto: "quic" }),
    entry("echo.example", { at: AT - 700, wins: 90 }),
  ];

  type Options = NonNullable<Parameters<typeof setup>[1]> & { groups?: Memory["groups"] };

  async function card(page: Page, options: Options = {}) {
    const { groups, ...rest } = options;
    const seen = await memory(page, WHOLE.slice(0, 2));
    seen.whole = WHOLE;
    seen.groups = groups;
    const ui = await setup(page, {
      steps: 0,
      folded: true,
      tunnels: [desyncTunnel("d", "tunvless0")],
      ...rest,
    });
    ui.states[0].desyncKeys = WHOLE.length;
    const tunnels = new TunnelsPage(page);
    const box = tunnels.card("d");
    await box.getByRole("button", { name: /^(Expand|Развернуть)$/ }).click();
    await tunnels.stillAfterAnimation("d");
    const whole = page.locator("[data-desync-whole]");
    const rows = whole.locator("[data-desync-row]");
    return {
      ...ui,
      seen,
      card: box,
      cardTable: box.locator("[data-desync-memory] table"),
      count: box.locator("[data-desync-count]"),
      all: box.locator("[data-desync-all]"),
      whole,
      rows,
      names: () => rows.evaluateAll((all) => all.map((el) => el.getAttribute("data-desync-row"))),
      search: whole.locator("[data-desync-search]"),
      chip: (name: string) => whole.locator(`[data-desync-filter="${name}"]`),
      total: ui.dialog.locator("[data-desync-total]"),
      again: ui.dialog.locator("[data-desync-reload]"),
      failure: whole.locator("[data-desync-failure]"),
    };
  }

  async function opened(page: Page, options: Options = {}) {
    const ui = await card(page, options);
    await ui.all.click();
    await expect(ui.rows).toHaveCount(WHOLE.length);
    return ui;
  }

  test("the card counts its rows of the whole and opens it while it remembers anything", async ({
    page,
  }) => {
    const ui = await card(page);
    await expect(ui.count).toHaveText("2 of 6");
    await expect(ui.all).toHaveText("Show all names");
    ui.states[0].desyncKeys = 2;
    await expect(ui.count).toHaveText("2");
    await expect(ui.all).toBeVisible();
    ui.states[0].desyncKeys = 0;
    ui.seen.rows = [];
    await expect(ui.all).toHaveCount(0);
  });

  test("the dialog loads when it opens and on Refresh, and never by itself", async ({ page }) => {
    const ui = await opened(page);
    await expect(ui.dialog).toContainText("Strategy memory: tunvless0");
    await expect(ui.search).toBeFocused();
    expect(await ui.names()).toEqual(WHOLE.map(({ key }) => key));
    await expect(ui.total).toHaveText("Total: 6, the limit is 1024");
    ui.seen.whole = [entry("fresh.example"), ...WHOLE];
    const polled = ui.seen.gets;
    await expect.poll(() => ui.seen.gets, { timeout: 8000 }).toBeGreaterThan(polled + 1);
    expect(ui.seen.wholes).toBe(1);
    await expect(ui.rows).toHaveCount(6);
    await ui.again.click();
    await expect(ui.rows).toHaveCount(7);
    expect(ui.seen.wholes).toBe(2);
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.all).toBeFocused();
    await ui.all.click();
    await expect(ui.rows).toHaveCount(7);
    expect(ui.seen.wholes).toBe(3);
  });

  test("chips and search narrow the list and say how much is shown", async ({ page }) => {
    const ui = await opened(page);
    await expect(ui.whole.locator("[data-desync-filter]")).toHaveText([
      "All names 6",
      "Without a strategy 2",
      "Sites (TCP) 4",
      "QUIC 2",
    ]);
    await expect(ui.whole.getByRole("button", { name: "Group" })).toHaveCount(0);
    await ui.chip("lost").click();
    await expect(ui.chip("lost")).toHaveAttribute("aria-pressed", "true");
    await expect(ui.chip("all")).toHaveAttribute("aria-pressed", "false");
    expect(await ui.names()).toEqual(["charlie.example", "delta.example"]);
    await expect(ui.total).toHaveText("Shown: 2 of 6");
    await ui.chip("quic").click();
    expect(await ui.names()).toEqual(["bravo.example", "delta.example"]);
    await ui.search.fill("BRAVO");
    await expect(ui.total).toHaveText("Shown: 1 of 6");
    await ui.chip("all").click();
    await ui.search.fill("silver #3");
    await expect(ui.rows).toHaveCount(1);
    await ui.search.fill("nowhere");
    await expect(ui.whole.locator("[data-desync-none]")).toHaveText("Nothing matched");
    await expect(ui.total).toHaveText("Shown: 0 of 6");
  });

  test("with two groups the list is narrowed to one or to the other domains", async ({ page }) => {
    const ui = await opened(page, {
      groups: [
        { id: "a1", name: "Video", keys: ["alpha.example", "charlie.example"] },
        { id: "a2", name: "Chat", keys: ["bravo.example"] },
      ],
    });
    const select = ui.whole.getByRole("button", { name: "Group" });
    const items = page.locator("[data-select-item]");
    await select.click();
    await expect(items).toHaveText(["All groups", "Video", "Chat", "Other domains"]);
    await items.filter({ hasText: "Video" }).click();
    await expect(ui.rows).toHaveCount(2);
    expect(await ui.names()).toEqual(["alpha.example", "charlie.example"]);
    await expect(ui.chip("lost")).toHaveText("Without a strategy 1");
    await select.click();
    await items.filter({ hasText: "Other domains" }).click();
    await expect(ui.rows).toHaveCount(2);
    expect(await ui.names()).toEqual(["delta.example", "echo.example"]);
  });

  test("a column sorts the dialog without touching the card", async ({ page }) => {
    const ui = await opened(page);
    const worked = ui.whole.getByRole("button", { name: "Worked", exact: true });
    await worked.click();
    await worked.click();
    expect((await ui.names())[0]).toBe("echo.example");
    await expect(ui.whole.locator("th[aria-sort]")).toHaveAttribute("aria-sort", "descending");
    await expect(ui.cardTable.locator("th[aria-sort]")).toHaveCount(0);
  });

  test("a forgotten name leaves the list and the card, only over its protocol", async ({
    page,
  }) => {
    const ui = await opened(page);
    await ui.whole.getByRole("button", { name: "Forget bravo.example", exact: true }).focus();
    await page.keyboard.press("Enter");
    await expect(ui.rows).toHaveCount(5);
    expect(await ui.names()).toEqual([
      "alpha.example",
      "bravo.example",
      "charlie.example",
      "delta.example",
      "echo.example",
    ]);
    expect(ui.seen.forgets).toEqual([{ key: "bravo.example", proto: "tcp" }]);
    await expect(ui.whole.getByRole("button", { name: "Forget bravo.example QUIC" })).toBeFocused();
    await expect(ui.total).toHaveText("Total: 5, the limit is 1024");
    await expect(ui.cardTable.locator("[data-desync-row]")).toHaveCount(1);
  });

  test("after the last row is forgotten the focus goes back to the search", async ({ page }) => {
    const ui = await opened(page);
    await ui.search.fill("alpha");
    await expect(ui.rows).toHaveCount(1);
    await ui.whole.getByRole("button", { name: "Forget alpha.example" }).focus();
    await page.keyboard.press("Enter");
    await expect(ui.rows).toHaveCount(0);
    await expect(ui.search).toBeFocused();
  });

  for (const [status, error, text, kept] of [
    [404, "the tunnel does not remember this name", "", 5],
    [504, "the tunnel did not answer in time", "The tunnel did not answer, try again", 6],
  ] as const) {
    test(`a name the tunnel answers ${status} for ${kept === 6 ? "stays" : "is gone"}`, async ({
      page,
    }) => {
      const ui = await opened(page);
      ui.seen.refuse = { status, error };
      await ui.whole.getByRole("button", { name: "Forget alpha.example" }).click();
      if (text) await expect(ui.failure).toHaveText(text);
      await expect(ui.rows).toHaveCount(kept);
      expect(ui.seen.forgets).toHaveLength(1);
    });
  }

  test("a name is not forgotten and the list not refreshed at the same time", async ({ page }) => {
    const ui = await opened(page);
    let answer = () => {};
    const held = new Promise<void>((done) => (answer = done));
    await page.route(/\/desync\/forget$/, async (route) => {
      await held;
      await route.fallback();
    });
    await ui.whole.getByRole("button", { name: "Forget alpha.example" }).click();
    await expect(ui.again).toHaveAttribute("aria-disabled", "true");
    await ui.again.click({ force: true });
    expect(ui.seen.wholes).toBe(1);
    answer();
    await expect(ui.rows).toHaveCount(5);
    await expect(ui.again).toHaveAttribute("aria-disabled", "false");
  });

  test("a list that does not come says why, and Refresh brings it", async ({ page }) => {
    const ui = await card(page);
    ui.seen.refuse = { status: 503, error: "the tunnel is not running" };
    await ui.all.click();
    await expect(ui.failure).toHaveText("The tunnel is not running, try again later");
    await expect(ui.whole.locator("[data-desync-none]")).toHaveCount(0);
    ui.seen.refuse = null;
    await ui.again.click();
    await expect(ui.rows).toHaveCount(6);
    await expect(ui.failure).toHaveCount(0);
    ui.seen.refuse = { status: 504, error: "the tunnel did not answer in time" };
    await ui.again.click();
    await expect(ui.failure).toHaveText("The tunnel did not answer, try again");
    await expect(ui.rows).toHaveCount(6);
  });

  test("a name without a strategy is searched for from its row", async ({ page }) => {
    const ui = await opened(page);
    await expect(ui.whole.locator("[data-desync-find]")).toHaveCount(2);
    await ui.whole.getByRole("button", { name: "Find: delta.example" }).click();
    await expect(ui.whole).toHaveCount(0);
    await expect(ui.dialog.locator("input.site")).toHaveValue("delta.example");
    await ui.dialog.locator("[data-find-button]").click();
    await expect
      .poll(() => ui.asked("POST", "/strategy-check").map((r) => r.body))
      .toEqual([{ sites: ["delta.example"], find: "quick", tunnel: "d" }]);
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.all).toBeFocused();
  });

  test("the dialog fits 320 px in Russian", async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 640 });
    const ui = await card(page, { phone: true, locale: "ru" });
    ui.seen.whole = [
      ...WHOLE,
      entry(`${"a".repeat(52)}.example`, { ...lost, wins: 12345, losses: 67890, proto: "quic" }),
      entry("learning.example", { ...lost, learning: true }),
    ];
    ui.seen.groups = [
      { id: "a1", name: "g".repeat(64), keys: ["alpha.example"] },
      { id: "a2", name: "Chat", keys: ["bravo.example"] },
    ];
    await expect(ui.count).toHaveText("2 из 6");
    await expect(ui.all).toHaveText("Показать все");
    await ui.all.click();
    await expect(ui.rows).toHaveCount(8);
    const spill = await ui.dialog.evaluate((el) =>
      [el, ...el.querySelectorAll("*")]
        .filter((x) => x.clientWidth > 0 && !x.closest("input"))
        .filter(
          (x) =>
            (x.scrollWidth > x.clientWidth + 1 && getComputedStyle(x).overflowX !== "visible") ||
            x.getBoundingClientRect().right > innerWidth + 0.5,
        )
        .map((x) => `${x.tagName}.${x.className}`),
    );
    expect(spill).toEqual([]);
    const search = (await ui.search.boundingBox())!;
    const foot = (await ui.total.boundingBox())!;
    expect(search.y).toBeGreaterThanOrEqual(0);
    expect(foot.y + foot.height).toBeLessThanOrEqual(640);
  });
});
