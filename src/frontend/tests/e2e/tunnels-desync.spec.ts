import { expect, test, type Page } from "@playwright/test";

import { answerConfirm } from "./pages/confirm";
import {
  D1_STRATEGIES,
  D2_REASON,
  state,
  STRATEGIES,
  STRATEGY_IDS,
  stubDaemon,
  tunnel,
  TunnelsPage,
  type Daemon,
} from "./pages/TunnelsPage";

const AT = Math.floor(Date.parse("2026-06-01T12:00:00Z") / 1000);

const ROWS = [
  { key: "youtube.com", id: 7, wins: 14, losses: 1, at: AT - 3600, proto: "tcp", closed: false },
  { key: "discord.com", id: 0, wins: 5, losses: 0, at: AT - 600, proto: "tcp", closed: false },
];

const desyncTunnel = (id: string, device: string, extra: Record<string, unknown> = {}) =>
  tunnel(id, device, { desync: true, ...extra });

type Memory = {
  rows: Record<string, unknown>[];
  groups?: { id: string; name: string; keys: string[] }[];
  gets: number;
  clears: number;
};

async function memory(page: Page, rows: Record<string, unknown>[] = ROWS): Promise<Memory> {
  const seen: Memory = { rows, gets: 0, clears: 0 };
  await page.route(/\/tunnels\/[^/]+\/desync$/, (route) => {
    seen.gets++;
    return route.fulfill({ json: { keys: seen.rows, groups: seen.groups } });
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
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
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

  const row = (key: string, id: number, wins: number, losses: number, extra = {}) => ({
    key,
    id,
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
      row("youtube.com", 3, 6, 2, { proto: "quic" }),
      row("youtube.com", 7, 14, 1),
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
      row("scontent-fallback.cdninstagram.com", 0, 12345, 67890, {
        proto: "quic",
        via: "fallback",
        learning: true,
      }),
      row("i.instagram.com", 0, 2, 0, { via: "fallback", learning: true }),
      row("test-gateway.instagram.com", 0, 4, 31),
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

  test("strategy memory folds routing groups independently and keeps the open group across polls", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 3 })],
    });
    const seen = await memory(page, [
      row("youtube.com", 7, 14, 1),
      row("discord.com", 0, 0, 25, { via: "fallback", learning: true }),
      row("old.example", 2, 1, 0),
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
    seen.rows[1] = row("discord.com", 4, 1, 0);
    await expect(second.locator("[data-desync-verdict]")).toHaveText("Golden #4");
    await expect(first.locator(".group-toggle")).toHaveAttribute("aria-expanded", "false");
    await other.locator(".group-toggle").click();
    await expect(other.locator("[data-desync-row]")).toContainText("old.example");
  });

  test("strategy memory sorts by a column and flips on a second click", async ({ page }) => {
    const rows = await openRows(page, [
      row("b.example", 7, 5, 0),
      row("c.example", 2, 9, 1),
      row("a.example", 3, 1, 4),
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
      row("rutracker.org", 0, 0, 25, { proto: "quic", closed: true }),
    ]);
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveText("closed, via TCP");
    await expect(rows.nth(0).locator("[data-desync-verdict]")).toHaveClass(/\boff\b/);
    await expect(rows.nth(0).locator("[data-desync-quic]")).toHaveText("QUIC");
    await expect(rows.nth(0)).toContainText("25");
  });

  test("row without a win says did not open", async ({ page }) => {
    const rows = await openRows(page, [
      row("a.example", 30, 0, 4),
      row("b.example", 0, 0, 2),
      row("c.example", 0, 3, 0),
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
      { key: "instagram.com", id: 45, wins: 1, losses: 2, at: AT, proto: "tcp", closed: false },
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

  test("clear shows pending, keeps rows until the 204 arrives, then empties the table", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    await page.route(/\/tunnels\/[^/]+\/desync\/clear$/, async (route) => {
      seen.clears++;
      await gate;
      seen.rows = [];
      return route.fulfill({ status: 204, body: "" });
    });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const clear = card.getByRole("button", { name: "Clear the memory" });
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await clear.click();
    await answerConfirm(page, true);
    await expect.poll(() => seen.clears).toBe(1);
    await expect(clear).toBeDisabled();
    await expect(clear).toHaveAttribute("aria-busy", "true");
    await expect(clear).toHaveAttribute("data-desync-clearing", "true");
    await expect(card.locator("[data-desync-clearing-spinner]")).toBeVisible();
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(card.locator("[data-desync-empty]")).toHaveCount(0);
    await expect(card.locator("[data-desync-clear-error]")).toHaveCount(0);
    release();
    await expect(card.locator("[data-desync-row]")).toHaveCount(0);
    await expect(card.locator("[data-desync-empty]")).toBeVisible();
    await expect(clear).not.toBeDisabled();
    await expect(clear).not.toHaveAttribute("aria-busy", "true");
    await expect(clear).not.toHaveAttribute("data-desync-clearing", "true");
  });

  test("a failed durable clear keeps rows, shows the server error verbatim and allows retry", async ({
    page,
  }) => {
    const failedText =
      "POLICY_IO_FAILED: could not write d.policy: no space left on device (old file is intact)";
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    let mode: "fail" | "ok" = "fail";
    await page.route(/\/tunnels\/[^/]+\/desync\/clear$/, (route) => {
      seen.clears++;
      if (mode === "fail") {
        return route.fulfill({
          status: 500,
          json: { error: failedText, field: "policy", tunnel: "d", durabilityUnknown: false },
        });
      }
      seen.rows = [];
      return route.fulfill({ status: 204, body: "" });
    });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const clear = card.getByRole("button", { name: "Clear the memory" });
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await clear.click();
    await answerConfirm(page, true);
    await expect.poll(() => seen.clears).toBe(1);
    const error = card.locator("[data-desync-clear-error]");
    await expect(error).toBeVisible();
    await expect(error).toHaveAttribute("role", "alert");
    await expect(error.locator("[data-desync-clear-error-text]")).toHaveText(failedText);
    await expect(error).not.toHaveAttribute("data-desync-durability-unknown", "true");
    await expect(card.locator("[data-desync-durability-warning]")).toHaveCount(0);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(card.locator("[data-desync-empty]")).toHaveCount(0);
    await expect(clear).not.toBeDisabled();
    await expect(clear).not.toHaveAttribute("aria-busy", "true");
    await expect(clear).not.toHaveAttribute("data-desync-clearing", "true");

    mode = "ok";
    await clear.click();
    await answerConfirm(page, true);
    await expect.poll(() => seen.clears).toBe(2);
    await expect(card.locator("[data-desync-row]")).toHaveCount(0);
    await expect(error).toHaveCount(0);
  });

  test("clear with durabilityUnknown keeps rows and adds a distinct durability warning", async ({
    page,
  }) => {
    const durabilityText =
      "POLICY_IO_DURABILITY_UNKNOWN: directory fsync failed after rename for d.policy; the file on disk is new, but its durability after a crash is not guaranteed";
    const warningText = "Durability is not guaranteed: the change may be lost after a restart";
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [state("d", "tunvless0", { desyncKeys: 2 })],
    });
    const seen = await memory(page);
    await page.route(/\/tunnels\/[^/]+\/desync\/clear$/, (route) => {
      seen.clears++;
      return route.fulfill({
        status: 503,
        json: { error: durabilityText, field: "policy", tunnel: "d", durabilityUnknown: true },
      });
    });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const clear = card.getByRole("button", { name: "Clear the memory" });
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await clear.click();
    await answerConfirm(page, true);
    await expect.poll(() => seen.clears).toBe(1);
    const error = card.locator("[data-desync-clear-error]");
    await expect(error).toBeVisible();
    await expect(error).toHaveAttribute("data-desync-durability-unknown", "true");
    await expect(error.locator("[data-desync-clear-error-text]")).toHaveText(durabilityText);
    const warning = card.locator("[data-desync-durability-warning]");
    await expect(warning).toBeVisible();
    await expect(warning).toContainText(warningText);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(card.locator("[data-desync-empty]")).toHaveCount(0);
    await expect(card).not.toContainText("old file is intact");
    await expect(clear).not.toBeDisabled();
    await expect(clear).not.toHaveAttribute("aria-busy", "true");
    await expect(clear).not.toHaveAttribute("data-desync-clearing", "true");
  });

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
    await expect(tunnels.card("d")).toContainText("запомнено имён: 2");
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
    id: 0,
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
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
    const saved = daemon.puts[0].tunnels;
    expect(saved.find((tn: any) => tn.id === "d").desyncFallback).toBe("v");
    expect(saved.find((tn: any) => tn.id === "v").desyncFallback).toBeUndefined();

    await tunnels.card("d").getByRole("button", { name: "Fallback", exact: true }).click();
    await item("").click();
    await tunnels.save.click();
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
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
      fallbackRow("a.example", { via: "desync", learning: false, id: 7, wins: 1, at: AT }),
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
      { key: "b.example", id: 0, wins: 0, losses: 2, at: AT - 60, proto: "tcp", closed: false },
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

const GOLDEN_1 = STRATEGY_IDS.tcpGolden1;
const GOLDEN_7 = STRATEGY_IDS.tcpGolden7;
const QUIC_3 = STRATEGY_IDS.quic3;
const NOOP_TCP = STRATEGY_IDS.noopTcp;
const D2_SPLIT = STRATEGY_IDS.d2Split;
const B4_WHY = "SET_LIMIT: admission refused before spawn: others=... old=... new=... ledger ...";

const picker = (tunnels: TunnelsPage, id: string) =>
  tunnels.card(id).locator("[data-desync-strategy]");
const selectButton = (tunnels: TunnelsPage, id: string, name: string) =>
  tunnels.card(id).getByRole("button", { name, exact: true });
const option = (page: Page, value: string) =>
  page.locator(`[data-select-item][data-value="${value}"]`);

async function choose(tunnels: TunnelsPage, id: string, name: string, value: string) {
  await selectButton(tunnels, id, name).click();
  await option(tunnels.page, value).click();
}

const blockedSave = (page: Page) =>
  page.locator('[data-tabs-content][data-state="active"] .page-controls button.accent');

test.describe("Desync strategies", () => {
  test("auto keeps memory and fetches the catalog once without new PUT keys", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    const seen = await memory(page);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    await page.clock.runFor(1000);
    expect(daemon.strategyFetches).toBe(1);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await expect(card.locator("[data-desync-policy-error]")).toHaveCount(0);
    await expect(card.locator("[data-desync-clear-error]")).toHaveCount(0);
    await expect(card.locator("[data-desync-keys]")).toHaveText("2 names remembered");
    await expect(card.locator("[data-desync-draft-state]")).toHaveText("Saved");
    await expect(card.locator("[data-desync-saved]")).toContainText("Saved mode: Auto");
    await expect(card.locator("[data-desync-applied]")).toContainText("Applied mode: Auto");
    await expect(card.locator("[data-desync-apply-chip]")).toHaveText("Applied");
    await expect(card.locator("[data-desync-apply-chip]")).toHaveAttribute(
      "data-desync-apply-state",
      "applied",
    );
    const pollsBefore = daemon.polls;
    await page.clock.runFor(6000);
    expect(daemon.polls).toBeGreaterThan(pollsBefore);
    expect(daemon.strategyFetches).toBe(1);
    expect(seen.clears).toBe(0);

    await card.getByRole("textbox", { name: "Description" }).fill("changed");
    await tunnels.save.click();
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
    const put = daemon.puts[0].tunnels[0];
    expect(put.desync).toBe(true);
    expect("strategyMode" in put).toBe(false);
    expect("strategy" in put).toBe(false);
    expect(daemon.strategyFetches).toBe(1);
  });

  test("auto to manual draft hides memory, stops polling and offers a notice until saved", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    const seen = await memory(page);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const card = tunnels.card("d");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    await page.clock.runFor(1000);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(card.locator("[data-desync-keys]")).toBeVisible();

    await choose(tunnels, "d", "Mode", "manual");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    await expect(card.locator("[data-desync-keys]")).toHaveCount(0);
    await expect(card.locator("[data-desync-draft-state]")).toHaveText("Not saved");
    await expect(card.locator("[data-desync-saved]")).toContainText("Saved mode: Auto");
    await expect(card.locator("[data-desync-applied]")).toContainText("Applied mode: Auto");
    await expect(card.locator("[data-desync-applied-notice]")).toHaveText(
      "The saved tunnel is still Auto until you save; its strategy memory is kept",
    );
    await expect(card.locator("[data-desync-strategy-select]")).toContainText("Choose a strategy");
    await expect(card.locator("[data-desync-protocol-lines]")).toHaveCount(0);
    const stopped = seen.gets;
    await page.clock.runFor(5000);
    expect(seen.gets).toBe(stopped);
    expect(seen.clears).toBe(0);

    await expect(
      page.getByRole("button", { name: "Choose a valid strategy for every manual tunnel" }),
    ).toBeVisible();
    await blockedSave(page).click();
    await expect(
      page
        .locator(".toast", { hasText: "Choose a valid strategy for every manual tunnel" })
        .first(),
    ).toBeVisible();
    await expect(card.locator("[data-desync-strategy-error]")).toBeFocused();

    await choose(tunnels, "d", "Mode", "auto");
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await expect(card.locator("[data-desync-keys]")).toBeVisible();
    await expect(card.locator("[data-desync-draft-state]")).toHaveText("Saved");
    await expect(card.locator("[data-desync-protocol-lines]")).toHaveCount(0);
    await page.clock.runFor(2500);
    await expect.poll(() => seen.gets).toBeGreaterThan(stopped);
    expect(seen.clears).toBe(0);
  });

  test("manual choices show metadata, D2 is selectable and QUIC never claims general UDP", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0"), tunnel("v", "tunvless1")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
        state("v", "tunvless1"),
      ],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await choose(tunnels, "d", "Mode", "manual");
    await expect(root).toContainText(
      "The tunnel uses only the chosen strategy and keeps no strategy memory",
    );
    const trigger = selectButton(tunnels, "d", "Strategy");
    await expect(trigger).toContainText("Choose a strategy");
    await trigger.click();
    const d2 = option(page, D2_SPLIT);
    await expect(d2).toBeVisible();
    await expect(d2).toContainText("Split TLS record");
    await expect(d2).toContainText("Desync2");
    await expect(d2).toContainText("TCP · #tls · #split");
    await expect(d2).not.toContainText("Unavailable:");
    await expect(d2).not.toHaveAttribute("data-disabled", "");
    await d2.click();
    await expect(trigger).toContainText("Split TLS record");
    await expect(root.locator('[data-desync-protocol="tcp"]')).toHaveText("TCP: Split TLS record");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText("UDP: refused");
    await expect(root.locator("[data-desync-draft]")).toContainText("Split TLS record");
    await expect(root.locator("[data-desync-draft]")).toContainText("Desync2");
    await expect(root.locator("[data-desync-strategy-error]")).toHaveCount(0);
    await expect(root.locator("[data-desync-strategy-warning]")).toHaveCount(0);
    await selectButton(tunnels, "d", "Strategy").click();
    const noop = option(page, NOOP_TCP);
    await expect(noop).toContainText("None (TCP)");
    await expect(noop).toContainText("Desync1");
    await expect(noop).toContainText("TCP · #noop");
    await expect(noop).not.toHaveAttribute("data-disabled", "");
    await noop.click();
    await expect(trigger).toContainText("None (TCP)");
    await expect(root.locator("[data-desync-protocol-lines]")).toContainText("TCP: None (TCP)");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText("UDP: refused");

    await choose(tunnels, "d", "Strategy", GOLDEN_1);
    await expect(root.locator('[data-desync-protocol="tcp"]')).toHaveText("TCP: Golden #1");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText("UDP: refused");
    await choose(tunnels, "d", "Fallback", "v");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText(
      "UDP: fallback tunvless1",
    );
    await choose(tunnels, "d", "Strategy", QUIC_3);
    await expect(root.locator('[data-desync-protocol="tcp"]')).toHaveText(
      "TCP: fallback tunvless1",
    );
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText(
      "UDP: QUIC only — QUIC #3; other UDP: fallback tunvless1",
    );
    await expect(root.locator('[data-desync-protocol="udp"]')).not.toHaveText("UDP: QUIC #3");
    await choose(tunnels, "d", "Fallback", "");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText(
      "UDP: QUIC only — QUIC #3; other UDP: refused",
    );
    await expect(root.locator("[data-desync-draft]")).toContainText("QUIC #3");
    await expect(root.locator("[data-desync-draft]")).toContainText("Desync1");
    await expect(root.locator("[data-desync-draft]")).toContainText("QUIC");
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Not saved");
    await expect(tunnels.note).toContainText("tunvless0");
    await expect(card.locator("[data-desync-keys]")).toHaveCount(0);
  });

  test("manual save PUTs its fields and shows Pending until the state is up and applied", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    const seen = await memory(page);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const card = tunnels.card("d");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    await page.clock.runFor(1000);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);

    await choose(tunnels, "d", "Mode", "manual");
    await choose(tunnels, "d", "Strategy", GOLDEN_1);
    daemon.states = [
      state("d", "tunvless0", {
        status: "starting",
        desyncKeys: 0,
        appliedStrategyMode: "manual",
        appliedStrategy: GOLDEN_1,
        strategyApplyState: "pending",
      }),
    ];
    await expect(tunnels.save).toBeVisible();
    await tunnels.save.click();
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
    const put = daemon.puts[0].tunnels[0];
    expect(put.strategyMode).toBe("manual");
    expect(put.strategy).toBe(GOLDEN_1);
    await expect(card.locator("[data-desync-draft-state]")).toHaveText("Saved");
    await expect(card.locator("[data-desync-saved]")).toContainText("Saved mode: Manual");
    await expect(card.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #1");
    await expect(card.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #1",
    );
    await expect(card.locator("[data-desync-apply-chip]")).toHaveText("Pending");
    await expect(card.locator("[data-desync-apply-chip]")).not.toHaveText("Applied");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    await expect(card.locator("[data-desync-keys]")).toHaveCount(0);
    const stopped = seen.gets;
    await page.clock.runFor(5000);
    expect(seen.gets).toBe(stopped);
    expect(seen.clears).toBe(0);

    daemon.states = [
      state("d", "tunvless0", {
        status: "up",
        desyncKeys: 0,
        appliedStrategyMode: "manual",
        appliedStrategy: GOLDEN_1,
        strategyApplyState: "applied",
      }),
    ];
    await page.clock.runFor(2100);
    await expect(card.locator("[data-desync-apply-chip]")).toHaveText("Applied");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
  });

  test("manual to auto draft keeps saved and applied manual until save, then restores memory without clear", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: GOLDEN_7 })],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "manual",
          appliedStrategy: GOLDEN_7,
          strategyApplyState: "applied",
          status: "up",
        }),
      ],
    });
    const seen = await memory(page, []);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const card = tunnels.card("d");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    await page.clock.runFor(1000);
    const root = picker(tunnels, "d");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    await expect(card.locator("[data-desync-keys]")).toHaveCount(0);
    expect(seen.gets).toBe(0);
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved mode: Manual");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #7");
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #7",
    );
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Applied");

    await choose(tunnels, "d", "Mode", "auto");
    await expect(root.locator("[data-desync-strategy-select]")).toHaveCount(0);
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Not saved");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved mode: Manual");
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #7",
    );
    await expect(root.locator("[data-desync-applied-notice]")).toHaveText(
      "The saved tunnel still uses Golden #7 until you save",
    );
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    await expect(tunnels.note).toContainText("tunvless0");
    await page.clock.runFor(3000);
    expect(seen.gets).toBe(0);

    daemon.putAnswer = (body, route) => {
      daemon.tunnels = body.tunnels;
      daemon.states = [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
          status: "up",
        }),
      ];
      return route.fulfill({
        json: { tunnels: body.tunnels, restarted: ["tunvless0"], updated: [] },
      });
    };
    await tunnels.save.click();
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
    const payload = daemon.puts[0].tunnels[0];
    expect("strategyMode" in payload).toBe(false);
    expect("strategy" in payload).toBe(false);
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved mode: Auto");
    await expect(root.locator("[data-desync-saved]")).not.toContainText("Saved strategy:");
    await expect(root.locator("[data-desync-applied]")).toContainText("Applied mode: Auto");
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Applied");
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await page.clock.runFor(2500);
    await expect.poll(() => seen.gets).toBeGreaterThan(0);
    await expect(card.locator("[data-desync-empty]")).toHaveText("Nothing learned yet");
    expect(seen.clears).toBe(0);
    expect(daemon.strategyFetches).toBe(1);
  });

  test("saved manual with another draft strategy keeps the old applied summary separate", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: GOLDEN_1 })],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "manual",
          appliedStrategy: GOLDEN_1,
          strategyApplyState: "applied",
          status: "up",
        }),
      ],
    });
    const seen = await memory(page, []);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await choose(tunnels, "d", "Strategy", GOLDEN_7);
    await expect(root.locator("[data-desync-draft]")).toContainText("Golden #7");
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Not saved");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #1");
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #1",
    );
    await expect(root.locator("[data-desync-applied-notice]")).toHaveText(
      "The saved tunnel still uses Golden #1 until you save",
    );
    await expect(tunnels.note).toContainText("tunvless0");

    daemon.putAnswer = (body, route) => {
      daemon.tunnels = body.tunnels;
      daemon.states = [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "manual",
          appliedStrategy: GOLDEN_1,
          strategyApplyState: "not_applied",
          status: "up",
        }),
      ];
      return route.fulfill({
        json: { tunnels: body.tunnels, restarted: ["tunvless0"], updated: [] },
      });
    };
    await tunnels.save.click();
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Saved");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #7");
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #1",
    );
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Saved but not applied");
    await expect(root.locator("[data-desync-apply-chip]")).not.toHaveText("Applied");

    daemon.states = [
      state("d", "tunvless0", {
        status: "starting",
        desyncKeys: 0,
        appliedStrategyMode: "manual",
        appliedStrategy: GOLDEN_7,
        strategyApplyState: "pending",
      }),
    ];
    await page.clock.runFor(2100);
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #7",
    );
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Pending");
    daemon.states = [
      state("d", "tunvless0", {
        status: "up",
        desyncKeys: 0,
        appliedStrategyMode: "manual",
        appliedStrategy: GOLDEN_7,
        strategyApplyState: "applied",
      }),
    ];
    await page.clock.runFor(2100);
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Applied");
    expect(seen.gets).toBe(0);
    expect(seen.clears).toBe(0);
  });

  const applyCases: {
    name: string;
    tunnelExtra?: Record<string, unknown>;
    stateExtra: Record<string, unknown>;
    chip: string | null;
    appliedText: string;
    why?: string;
  }[] = [
    {
      name: "applied",
      stateExtra: {
        status: "up",
        desyncKeys: 0,
        appliedStrategyMode: "manual",
        appliedStrategy: GOLDEN_1,
        strategyApplyState: "applied",
      },
      chip: "Applied",
      appliedText: "Applied strategy: Golden #1",
    },
    {
      name: "pending with a process",
      stateExtra: {
        status: "starting",
        desyncKeys: 0,
        appliedStrategyMode: "manual",
        appliedStrategy: GOLDEN_1,
        strategyApplyState: "pending",
      },
      chip: "Pending",
      appliedText: "Applied strategy: Golden #1",
    },
    {
      name: "pending in backoff without a process",
      stateExtra: {
        status: "backoff",
        desyncKeys: 0,
        strategyApplyState: "pending",
      },
      chip: "Pending",
      appliedText: "No applied configuration",
    },
    {
      name: "not applied with the old applied auto",
      stateExtra: {
        status: "up",
        desyncKeys: 0,
        appliedStrategyMode: "auto",
        strategyApplyState: "not_applied",
      },
      chip: "Saved but not applied",
      appliedText: "Applied mode: Auto",
    },
    {
      name: "runtime error with the server why",
      stateExtra: {
        status: "bad_config",
        desyncKeys: 0,
        strategyApplyState: "error",
        why: "strategy requires TCP_REPAIR, not available on this kernel",
      },
      chip: "Not applied",
      appliedText: "No applied configuration",
      why: "strategy requires TCP_REPAIR, not available on this kernel",
    },
    {
      name: "B-4 overlap error with the old applied auto",
      stateExtra: {
        status: "up",
        desyncKeys: 0,
        appliedStrategyMode: "auto",
        strategyApplyState: "error",
        why: B4_WHY,
      },
      chip: "Not applied",
      appliedText: "Applied mode: Auto",
      why: B4_WHY,
    },
    {
      name: "off",
      tunnelExtra: { enable: false },
      stateExtra: { status: "off", desyncKeys: 0, strategyApplyState: "off" },
      chip: "Off",
      appliedText: "No applied configuration",
    },
    {
      name: "legacy state without applied fields",
      stateExtra: { status: "up", desyncKeys: 0 },
      chip: null,
      appliedText: "No applied configuration",
    },
  ];

  for (const testCase of applyCases) {
    test(`apply state: ${testCase.name}`, async ({ page }) => {
      await stubDaemon(page, {
        tunnels: [
          desyncTunnel("d", "tunvless0", {
            strategyMode: "manual",
            strategy: GOLDEN_1,
            ...testCase.tunnelExtra,
          }),
        ],
        states: [state("d", "tunvless0", testCase.stateExtra)],
      });
      await memory(page, []);
      const tunnels = await open(page, "d");
      const card = tunnels.card("d");
      const root = picker(tunnels, "d");
      await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
      await expect(root.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #1");
      await expect(root.locator("[data-desync-applied]")).toContainText(testCase.appliedText);
      const chip = root.locator("[data-desync-apply-chip]");
      if (testCase.chip === null) {
        await expect(chip).toHaveCount(0);
      } else {
        await expect(chip).toHaveText(testCase.chip);
        await expect(chip).toHaveAttribute("data-desync-apply-state", /.+/);
        if (testCase.chip !== "Applied") await expect(chip).not.toHaveText("Applied");
      }
      if (testCase.why) {
        await expect(root.locator("[data-desync-apply-why]")).toHaveText(testCase.why);
      } else {
        await expect(root.locator("[data-desync-apply-why]")).toHaveCount(0);
      }
      if (testCase.name.includes("B-4")) {
        await expect(card).not.toContainText("4 MiB");
        await expect(card).not.toContainText("512 KiB");
        await expect(card).not.toContainText("64 KiB");
        await expect(card).not.toContainText("2 MiB");
        await expect(root.locator("[data-desync-draft]")).toContainText("Golden #1");
        await selectButton(tunnels, "d", "Strategy").click();
        await expect(option(page, GOLDEN_1)).not.toHaveAttribute("data-disabled", "");
        await page.keyboard.press("Escape");
      }
    });
  }

  test("B-4 not_applied with a live old manual configuration shows its why verbatim", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: GOLDEN_7 })],
      states: [
        state("d", "tunvless0", {
          status: "up",
          desyncKeys: 0,
          appliedStrategyMode: "manual",
          appliedStrategy: GOLDEN_1,
          strategyApplyState: "not_applied",
          why: B4_WHY,
        }),
      ],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    const root = picker(tunnels, "d");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #7");
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Golden #1",
    );
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Saved but not applied");
    await expect(root.locator("[data-desync-apply-why]")).toHaveText(B4_WHY);
  });

  test("a missing saved strategy blocks save, can be replaced, and a 400 refusal keeps the draft", async ({
    page,
  }) => {
    const missing = `d1:${"f".repeat(64)}`;
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: missing })],
      states: [
        state("d", "tunvless0", {
          status: "bad_config",
          desyncKeys: 0,
          strategyApplyState: "error",
          why: "no strategy with this id",
        }),
      ],
    });
    const seen = await memory(page, []);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await expect(selectButton(tunnels, "d", "Strategy")).toContainText(missing);
    await expect(root.locator("[data-desync-strategy-error]")).toHaveText(
      "This strategy is not in the catalog",
    );
    await expect(root.locator("[data-desync-strategy-warning]")).toHaveText(
      "This strategy is not in the catalog",
    );
    await expect(root.locator("[data-desync-saved]")).toContainText(`Saved strategy: ${missing}`);
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Not applied");
    await expect(root.locator("[data-desync-apply-why]")).toHaveText("no strategy with this id");
    await expect(
      page.getByRole("button", { name: "Choose a valid strategy for every manual tunnel" }),
    ).toBeVisible();
    await blockedSave(page).click();
    await expect(
      page
        .locator(".toast", { hasText: "Choose a valid strategy for every manual tunnel" })
        .first(),
    ).toBeVisible();
    expect(daemon.puts.length).toBe(0);

    await choose(tunnels, "d", "Strategy", GOLDEN_1);
    await expect(root.locator("[data-desync-strategy-error]")).toHaveCount(0);
    await expect(selectButton(tunnels, "d", "Strategy")).toContainText("Golden #1");
    await expect(root.locator("[data-desync-protocol-lines]")).toContainText("TCP: Golden #1");
    await expect(tunnels.save).toBeVisible();
    daemon.putAnswer = (body, route) => {
      daemon.tunnels = body.tunnels;
      return route.fulfill({
        status: 400,
        json: { error: "no strategy with this id", field: "strategy", tunnel: "d" },
      });
    };
    await tunnels.save.click();
    await expect(card.locator(".refusal")).toContainText("strategy");
    await expect(card.locator(".refusal")).toContainText("no strategy with this id");
    await expect(selectButton(tunnels, "d", "Strategy")).toContainText("Golden #1");
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Not saved");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved mode: Manual");
    expect(seen.gets).toBe(0);
    expect(daemon.strategyFetches).toBe(1);
    expect(await card.evaluate((el) => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  });

  test("a statically compatible D2 strategy is selectable and saves as manual", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await choose(tunnels, "d", "Mode", "manual");
    await selectButton(tunnels, "d", "Strategy").click();
    const d2 = option(page, D2_SPLIT);
    await expect(d2).toBeVisible();
    await expect(d2).toContainText("Split TLS record");
    await expect(d2).toContainText("Desync2");
    await expect(d2).not.toContainText("Unavailable:");
    await expect(d2).not.toHaveAttribute("data-disabled", "");
    await d2.click();
    await expect(selectButton(tunnels, "d", "Strategy")).toContainText("Split TLS record");
    await expect(root.locator("[data-desync-strategy-error]")).toHaveCount(0);
    await expect(root.locator("[data-desync-strategy-warning]")).toHaveCount(0);
    await expect(root.locator('[data-desync-protocol="tcp"]')).toHaveText("TCP: Split TLS record");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText("UDP: refused");
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Not saved");
    await expect(
      page.getByRole("button", { name: "Choose a valid strategy for every manual tunnel" }),
    ).toHaveCount(0);
    daemon.putAnswer = (body, route) => {
      daemon.tunnels = body.tunnels;
      daemon.states = [
        state("d", "tunvless0", {
          status: "up",
          desyncKeys: 0,
          appliedStrategyMode: "manual",
          appliedStrategy: D2_SPLIT,
          strategyApplyState: "applied",
        }),
      ];
      return route.fulfill({
        json: { tunnels: body.tunnels, restarted: ["tunvless0"], updated: [] },
      });
    };
    await tunnels.save.click();
    await expect(page.locator(".toast", { hasText: "Saved" }).first()).toBeVisible();
    const put = daemon.puts[0].tunnels[0];
    expect(put.strategyMode).toBe("manual");
    expect(put.strategy).toBe(D2_SPLIT);
    await expect(root.locator("[data-desync-saved]")).toContainText(
      "Saved strategy: Split TLS record",
    );
    await expect(root.locator("[data-desync-applied]")).toContainText(
      "Applied strategy: Split TLS record",
    );
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Applied");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    await expect(card.locator("[data-desync-keys]")).toHaveCount(0);
    expect(daemon.strategyFetches).toBe(1);
  });

  test("a statically compatible D2 runtime error is shown from /state why, not as a catalog block", async ({
    page,
  }) => {
    const runtimeWhy = "Split TLS record requires TCP_REPAIR, not available on this kernel";
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: D2_SPLIT })],
      states: [
        state("d", "tunvless0", {
          status: "bad_config",
          desyncKeys: 0,
          strategyApplyState: "error",
          why: runtimeWhy,
        }),
      ],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await expect(selectButton(tunnels, "d", "Strategy")).toContainText("Split TLS record");
    await expect(root.locator("[data-desync-strategy-error]")).toHaveCount(0);
    await expect(root.locator("[data-desync-strategy-warning]")).toHaveCount(0);
    await expect(root.locator("[data-desync-saved]")).toContainText(
      "Saved strategy: Split TLS record",
    );
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Not applied");
    await expect(root.locator("[data-desync-apply-why]")).toHaveText(runtimeWhy);
    await expect(
      page.getByRole("button", { name: "Choose a valid strategy for every manual tunnel" }),
    ).toHaveCount(0);
    await selectButton(tunnels, "d", "Strategy").click();
    const d2 = option(page, D2_SPLIT);
    await expect(d2).toBeVisible();
    await expect(d2).not.toHaveAttribute("data-disabled", "");
    await expect(d2).not.toContainText("Unavailable:");
    await expect(d2).not.toContainText(runtimeWhy);
    await page.keyboard.press("Escape");
    await expect(card.locator("[data-desync-draft-state]")).toHaveText("Saved");
  });

  for (const variant of ["incompatible", "unsupported-engine"] as const) {
    test(`D2 static incompatibility still disables and blocks the option (${variant})`, async ({
      page,
    }) => {
      const strategies = STRATEGIES.map((entry) => {
        if (entry.id !== D2_SPLIT) return entry;
        return variant === "incompatible"
          ? { ...entry, compatible: false, unavailableReason: D2_REASON }
          : { ...entry, engine: "desync3", compatible: true, unavailableReason: "" };
      });
      const expectedReason =
        variant === "incompatible" ? D2_REASON : "This engine is not available in this version";
      await stubDaemon(page, {
        strategies,
        tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: D2_SPLIT })],
        states: [
          state("d", "tunvless0", {
            status: "bad_config",
            desyncKeys: 0,
            strategyApplyState: "error",
            why: expectedReason,
          }),
        ],
      });
      await memory(page, []);
      const tunnels = await open(page, "d");
      const card = tunnels.card("d");
      const root = picker(tunnels, "d");
      await expect(selectButton(tunnels, "d", "Strategy")).toContainText("Split TLS record");
      await expect(root.locator("[data-desync-strategy-error]")).toHaveText(expectedReason);
      await expect(root.locator("[data-desync-strategy-warning]")).toHaveText(expectedReason);
      await expect(root.locator("[data-desync-saved]")).toContainText(
        "Saved strategy: Split TLS record",
      );
      await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Not applied");
      await expect(root.locator("[data-desync-apply-why]")).toHaveText(expectedReason);
      await expect(
        page.getByRole("button", { name: "Choose a valid strategy for every manual tunnel" }),
      ).toBeVisible();
      await selectButton(tunnels, "d", "Strategy").click();
      const d2 = option(page, D2_SPLIT);
      await expect(d2).toBeVisible();
      await expect(d2).toHaveAttribute("data-disabled", "");
      await expect(d2).toContainText("Unavailable:");
      await expect(d2).toContainText(expectedReason);
      await page.keyboard.press("Escape");
      await expect(card.locator("[data-desync-draft-state]")).toHaveText("Saved");
    });
  }

  test("a saved, but not applied PUT 500 reloads the new saved config and separates it from old applied", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    await memory(page, ROWS);
    daemon.putAnswer = (body, route) => {
      daemon.tunnels = body.tunnels;
      daemon.states = [
        state("d", "tunvless0", {
          status: "up",
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "not_applied",
        }),
      ];
      return route.fulfill({ status: 500, json: { error: "saved, but not applied" } });
    };
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    await choose(tunnels, "d", "Mode", "manual");
    await choose(tunnels, "d", "Strategy", GOLDEN_1);
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].tunnels[0].strategyMode).toBe("manual");
    expect(daemon.puts[0].tunnels[0].strategy).toBe(GOLDEN_1);
    await expect.poll(() => daemon.tunnels[0].strategy).toBe(GOLDEN_1);
    await expect(root.locator("[data-desync-draft-state]")).toHaveText("Saved");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved mode: Manual");
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved strategy: Golden #1");
    await expect(root.locator("[data-desync-applied]")).toContainText("Applied mode: Auto");
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Saved but not applied");
    await expect(root.locator("[data-desync-apply-chip]")).not.toHaveText("Applied");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);

    await page.reload();
    await tunnels.open();
    const reloadedCard = tunnels.card("d");
    await reloadedCard.getByRole("button", { name: "Expand", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    const reloadedRoot = picker(tunnels, "d");
    await expect(reloadedRoot.locator("[data-desync-draft-state]")).toHaveText("Saved");
    await expect(reloadedRoot.locator("[data-desync-saved]")).toContainText(
      "Saved strategy: Golden #1",
    );
    await expect(reloadedRoot.locator("[data-desync-applied]")).toContainText("Applied mode: Auto");
    await expect(reloadedRoot.locator("[data-desync-apply-chip]")).toHaveText(
      "Saved but not applied",
    );
    await expect(reloadedRoot.locator("[data-desync-apply-chip]")).not.toHaveText("Applied");
    await expect(reloadedCard.locator("[data-desync-memory]")).toHaveCount(0);
  });

  test("a catalog error shows Retry only in manual mode and never spams or blocks auto memory", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
      strategiesAnswer: (route) =>
        route.fulfill({
          status: 500,
          json: { error: "strategy catalog is not available" },
        }),
    });
    await memory(page, ROWS);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await page.clock.runFor(1000);
    expect(daemon.strategyFetches).toBe(1);
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(root.locator("[data-desync-strategies-error]")).toHaveCount(0);

    await choose(tunnels, "d", "Mode", "manual");
    await expect(root.locator("[data-desync-strategies-error]")).toContainText(
      "Could not load strategies",
    );
    await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
    await expect(root.locator("[data-desync-strategy-select]")).toHaveClass(/disabled/);
    await expect(root.locator("[data-desync-strategy-warning]")).toHaveCount(0);
    await page.clock.runFor(6000);
    expect(daemon.strategyFetches).toBe(1);

    daemon.strategiesAnswer = null;
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect.poll(() => daemon.strategyFetches).toBe(2);
    await expect(root.locator("[data-desync-strategies-error]")).toHaveCount(0);
    await expect(root.locator("[data-desync-strategy-select]")).not.toHaveClass(/disabled/);
    await choose(tunnels, "d", "Strategy", GOLDEN_1);
    await expect(root.locator("[data-desync-protocol-lines]")).toContainText("TCP: Golden #1");
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
  });

  test("a D1-only catalog shows only D1 entries and marks a saved D2 id missing", async ({
    page,
  }) => {
    await stubDaemon(page, {
      strategies: D1_STRATEGIES,
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: D2_SPLIT })],
      states: [
        state("d", "tunvless0", {
          status: "bad_config",
          desyncKeys: 0,
          strategyApplyState: "error",
          why: "no strategy with this id",
        }),
      ],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    const root = picker(tunnels, "d");
    await expect(selectButton(tunnels, "d", "Strategy")).toContainText(D2_SPLIT);
    await expect(root.locator("[data-desync-strategy-error]")).toHaveText(
      "This strategy is not in the catalog",
    );
    await selectButton(tunnels, "d", "Strategy").click();
    await expect(page.locator("[data-select-item]")).toHaveCount(72);
    const missing = option(page, D2_SPLIT);
    await expect(missing).toContainText("This strategy is not in the catalog");
    await expect(missing).toHaveAttribute("data-disabled", "");
    await expect(page.locator("[data-select-item]", { hasText: "Desync2" })).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(
      page.getByRole("button", { name: "Choose a valid strategy for every manual tunnel" }),
    ).toBeVisible();
  });

  test("options keep the catalog order received from the server", async ({ page }) => {
    const custom = [D1_STRATEGIES[10], D1_STRATEGIES[2], D1_STRATEGIES[0], D1_STRATEGIES[50]];
    const daemon = await stubDaemon(page, {
      strategies: custom,
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 0,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    await memory(page, []);
    const tunnels = await open(page, "d");
    await choose(tunnels, "d", "Mode", "manual");
    await selectButton(tunnels, "d", "Strategy").click();
    const values = await page
      .locator("[data-select-item]")
      .evaluateAll((els) => els.map((el) => el.getAttribute("data-value")));
    expect(values).toEqual(custom.map((entry) => entry.id));
    expect(daemon.strategyFetches).toBe(1);
    await page.keyboard.press("Escape");
  });

  test("auto keeps memory visible when a B-4 refusal is shown and shows the server why verbatim", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          status: "up",
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "error",
          why: B4_WHY,
        }),
      ],
    });
    await memory(page, ROWS);
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await page.clock.runFor(1000);
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(root.locator("[data-desync-saved]")).toContainText("Saved mode: Auto");
    await expect(root.locator("[data-desync-applied]")).toContainText("Applied mode: Auto");
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Not applied");
    await expect(root.locator("[data-desync-apply-chip]")).not.toHaveText("Applied");
    await expect(root.locator("[data-desync-apply-why]")).toHaveText(B4_WHY);
    await expect(card).not.toContainText("4 MiB");
    await expect(card).not.toContainText("512 KiB");
    await expect(card).not.toContainText("64 KiB");
    await expect(card).not.toContainText("2 MiB");
  });

  test("strategy memory tells D1 no-op, D2 rows without an id and legacy rows apart", async ({
    page,
  }) => {
    const row = (key: string, id: number, wins: number, losses: number, extra = {}) => ({
      key,
      id,
      wins,
      losses,
      at: AT - 60,
      proto: "tcp",
      closed: false,
      ...extra,
    });
    const rows = [
      row("youtube.com", 7, 14, 1, {
        engine: "desync1",
        strategyId: GOLDEN_7,
        strategyName: "Golden #7",
      }),
      row("discord.com", 0, 5, 0, {
        engine: "desync1",
        strategyId: NOOP_TCP,
        strategyName: "None (TCP)",
      }),
      {
        key: "d2.example",
        wins: 2,
        losses: 0,
        at: AT - 60,
        proto: "tcp",
        closed: false,
        engine: "desync2",
        strategyId: D2_SPLIT,
        strategyName: "Split TLS record",
      },
      {
        key: "d2-noname.example",
        wins: 1,
        losses: 0,
        at: AT - 60,
        proto: "tcp",
        closed: false,
        engine: "desync2",
        strategyId: STRATEGY_IDS.d2Udp,
        strategyName: "",
      },
      row("old.example", 4, 1, 0),
    ];
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: rows.length,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    await memory(page, rows);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const verdict = (key: string) =>
      card.locator(`[data-desync-row="${key}"] [data-desync-verdict]`);
    await expect(card.locator("[data-desync-row]")).toHaveCount(5);
    await expect(verdict("youtube.com")).toHaveText("Golden #7");
    await expect(verdict("discord.com")).toHaveText("none");
    await expect(verdict("d2.example")).toHaveText("Split TLS record");
    await expect(verdict("d2-noname.example")).toHaveText("UDP padding");
    await expect(verdict("old.example")).toHaveText("Golden #4");
    await expect(verdict("d2.example")).not.toHaveText("none");
    await expect(verdict("d2.example")).not.toContainText("Golden");
  });

  test("D1 and D2 rows for the same name and protocol coexist in the memory table without an id on D2", async ({
    page,
  }) => {
    const rows = [
      {
        key: "youtube.com",
        id: 7,
        wins: 14,
        losses: 1,
        at: AT - 60,
        proto: "tcp",
        closed: false,
        engine: "desync1",
        strategyId: GOLDEN_7,
        strategyName: "Golden #7",
      },
      {
        key: "youtube.com",
        wins: 2,
        losses: 1,
        at: AT - 30,
        proto: "tcp",
        closed: false,
        engine: "desync2",
        strategyId: D2_SPLIT,
        strategyName: "Split TLS record",
      },
      {
        key: "youtube.com",
        id: 0,
        wins: 3,
        losses: 0,
        at: AT - 10,
        proto: "quic",
        closed: false,
        engine: "desync1",
        strategyId: NOOP_TCP,
        strategyName: "None (TCP)",
      },
    ];
    expect("id" in rows[1]).toBe(false);
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: rows.length,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    await memory(page, rows);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    await expect(card.locator("[data-desync-row]")).toHaveCount(3);
    const d1Row = card.locator(
      '[data-desync-row="youtube.com"][data-desync-proto="tcp"][data-desync-engine="desync1"]',
    );
    const d2Row = card.locator(
      '[data-desync-row="youtube.com"][data-desync-proto="tcp"][data-desync-engine="desync2"]',
    );
    await expect(d1Row.locator("[data-desync-verdict]")).toHaveText("Golden #7");
    await expect(d1Row).toHaveAttribute("data-desync-strategy-id", GOLDEN_7);
    await expect(d2Row.locator("[data-desync-verdict]")).toHaveText("Split TLS record");
    await expect(d2Row).toHaveAttribute("data-desync-strategy-id", D2_SPLIT);
    await expect(d2Row.locator("[data-desync-verdict]")).not.toHaveText("none");
    await expect(d2Row.locator("[data-desync-verdict]")).not.toContainText("Golden");
    const quicRow = card.locator('[data-desync-row="youtube.com"][data-desync-proto="quic"]');
    await expect(quicRow.locator("[data-desync-quic]")).toHaveText("QUIC");
    await expect(quicRow.locator("[data-desync-verdict]")).toHaveText("none");
  });

  test("auto memory shows a policy error from /state verbatim without hiding the table", async ({
    page,
  }) => {
    const policyError =
      "POLICY_IO_FAILED: could not write d.policy: no space left on device (old file is intact)";
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
          policyState: "error",
          policyError,
          policyDurableGen: 4,
        }),
      ],
    });
    await memory(page, ROWS);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    const root = picker(tunnels, "d");
    await expect(card.locator("[data-desync-memory]")).toBeVisible();
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    const warning = card.locator("[data-desync-policy-error]");
    await expect(warning).toBeVisible();
    await expect(warning).toHaveAttribute("role", "alert");
    await expect(warning).toHaveAttribute("data-desync-policy-state", "error");
    await expect(warning.locator("[data-desync-policy-error-text]")).toHaveText(policyError);
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Applied");
    await expect(root.locator("[data-desync-apply-chip]")).toHaveAttribute(
      "data-desync-apply-state",
      "applied",
    );
    await expect(root.locator("[data-desync-apply-why]")).toHaveCount(0);
    await expect(card.locator("[data-desync-clear-error]")).toHaveCount(0);
    await expect(card.getByRole("button", { name: "Clear the memory" })).not.toHaveClass(
      /inactive/,
    );
  });

  test("policy error falls back to /desync top-level fields and /state wins once it reports policy", async ({
    page,
  }) => {
    const policyError = "POLICY_IO_FAILED: could not write d.policy: disk full";
    const daemon = await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
        }),
      ],
    });
    await page.route(/\/tunnels\/[^/]+\/desync$/, (route) =>
      route.fulfill({
        json: { keys: ROWS, policyState: "error", policyError, policyDurableGen: 7 },
      }),
    );
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    await page.clock.runFor(1000);
    await expect(card.locator("[data-desync-policy-error-text]")).toHaveText(policyError);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
    await expect(card.locator("[data-desync-policy-error]")).toBeVisible();

    daemon.states = [
      state("d", "tunvless0", {
        desyncKeys: 2,
        appliedStrategyMode: "auto",
        strategyApplyState: "applied",
        policyState: "active",
        policyDurableGen: 5,
      }),
    ];
    await page.clock.runFor(2100);
    await expect(card.locator("[data-desync-policy-error]")).toHaveCount(0);
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
  });

  test("a bare policy error state without server text shows the existing generic label", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0")],
      states: [
        state("d", "tunvless0", {
          desyncKeys: 2,
          appliedStrategyMode: "auto",
          strategyApplyState: "applied",
          policyState: "error",
          policyError: "",
        }),
      ],
    });
    await memory(page, ROWS);
    const tunnels = await open(page, "d");
    const card = tunnels.card("d");
    await expect(card.locator("[data-desync-policy-error-text]")).toHaveText("Configuration error");
    await expect(card.locator("[data-desync-row]")).toHaveCount(2);
  });

  test("manual strategy strings fit a phone in Russian with QUIC-only UDP wording", async ({
    page,
  }) => {
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    await page.setViewportSize({ width: 360, height: 740 });
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: QUIC_3 })],
      states: [
        state("d", "tunvless0", {
          status: "starting",
          desyncKeys: 0,
          appliedStrategyMode: "manual",
          appliedStrategy: QUIC_3,
          strategyApplyState: "pending",
        }),
      ],
    });
    await memory(page, []);
    const tunnels = new TunnelsPage(page);
    await page.goto("/");
    await page.getByRole("button", { name: "Open menu" }).click();
    await page.getByRole("tab", { name: "Туннели" }).click();
    const card = tunnels.card("d");
    await card.getByRole("button", { name: "Развернуть", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    const root = card.locator("[data-desync-strategy]");
    await expect(root).toContainText("Режим");
    await expect(root).toContainText(
      "Туннель использует только выбранную стратегию и не ведёт память стратегий",
    );
    await expect(root).toContainText("Сохранённый режим: Вручную");
    await expect(root).toContainText("Сохранённая стратегия: QUIC #3");
    await expect(root).toContainText("Применённая стратегия: QUIC #3");
    await expect(root.locator("[data-desync-apply-chip]")).toHaveText("Ожидает применения");
    await expect(root.locator('[data-desync-protocol="tcp"]')).toHaveText("TCP: будет отклонён");
    await expect(root.locator('[data-desync-protocol="udp"]')).toHaveText(
      "UDP: только QUIC — QUIC #3; остальной UDP: будет отклонён",
    );
    await expect(card.locator("[data-desync-memory]")).toHaveCount(0);
    const overflow = await card.evaluate((el) => {
      const cardRect = el.getBoundingClientRect();
      return [...el.querySelectorAll("[data-desync-strategy] *")].filter((node) => {
        const rect = node.getBoundingClientRect();
        return (
          rect.width > 0 && (rect.right > cardRect.right + 0.5 || rect.left < cardRect.left - 0.5)
        );
      }).length;
    });
    expect(overflow).toBe(0);
  });

  test("a long missing strategy id and the server why fit a phone card", async ({ page }) => {
    const missing = `d1:${"e".repeat(64)}`;
    const longWhy = `${B4_WHY} generation=18446744073709551615 tunnel=${missing}`;
    await page.setViewportSize({ width: 360, height: 740 });
    await stubDaemon(page, {
      tunnels: [desyncTunnel("d", "tunvless0", { strategyMode: "manual", strategy: missing })],
      states: [
        state("d", "tunvless0", {
          status: "bad_config",
          desyncKeys: 0,
          strategyApplyState: "error",
          why: longWhy,
        }),
      ],
    });
    await memory(page, []);
    const tunnels = new TunnelsPage(page);
    await tunnels.openOnPhone();
    const card = tunnels.card("d");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await tunnels.stillAfterAnimation("d");
    const root = card.locator("[data-desync-strategy]");
    await expect(root.locator("[data-desync-apply-why]")).toHaveText(longWhy);
    await expect(root.locator("[data-desync-saved]")).toContainText(missing);
    const layout = await card.evaluate((el) => {
      const cardRect = el.getBoundingClientRect();
      const strategy = el.querySelector("[data-desync-strategy]") as HTMLElement;
      const overflowing = [...el.querySelectorAll("[data-desync-strategy] *")].filter((node) => {
        const rect = node.getBoundingClientRect();
        return (
          rect.width > 0 && (rect.right > cardRect.right + 0.5 || rect.left < cardRect.left - 0.5)
        );
      }).length;
      return { overflowing, scroll: strategy.scrollWidth > strategy.clientWidth + 1 };
    });
    expect(layout.overflowing).toBe(0);
    expect(layout.scroll).toBe(false);
  });
});
