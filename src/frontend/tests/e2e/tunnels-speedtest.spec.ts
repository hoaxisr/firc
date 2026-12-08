import { expect, test } from "@playwright/test";

import { NODES, SPEED_IDLE, state, stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const SERVER = "iperf3-vie-at.alwyzon.net:5201";
const at = () => Math.floor(Date.parse("2026-06-01T12:00:00Z") / 1000) - 120;
const measured = (down: number | null, up: number | null, why = "") => ({
  down,
  up,
  downWhy: down === null ? why : "",
  upWhy: up === null ? why : "",
  at: at(),
  server: SERVER,
  ports: "5201-5210",
});
const running = (key: string, phase: string) => ({
  ...SPEED_IDLE,
  running: { tunnel: "a", key, phase },
});

async function unfold(tunnels: TunnelsPage) {
  await tunnels.card("a").getByRole("button", { name: "Expand", exact: true }).click();
  await expect(tunnels.card("a").getByText(/^\d+ of \d+ match$/)).toBeVisible();
}

async function open(page: import("@playwright/test").Page, nodes = NODES, extra = {}) {
  const daemon = await stubDaemon(page, {
    tunnels: [tunnel("a", "tunvless0", { exclude: ["0000000a:C"] })],
    states: [state("a", "tunvless0")],
    nodes,
    ...extra,
  });
  const tunnels = new TunnelsPage(page);
  await tunnels.open();
  await unfold(tunnels);
  return { daemon, tunnels };
}

const speedCell = (tunnels: TunnelsPage, key: string) =>
  tunnels.card("a").locator(`.node[data-key="${key}"] .speed`);

test.describe("Node speed test", () => {
  // Catches the column or its units missing, an unmeasured node shown as a number, or a failure without its reason.
  test("the speed column shows each node's last result and a dash for the rest", async ({
    page,
  }) => {
    const nodes = [
      { ...NODES[0], speed: measured(218.4, null, "iperf3: the server is busy") },
      NODES[1],
      NODES[2],
    ];
    const { tunnels } = await open(page, nodes);
    const head = tunnels.card("a").locator(".table .head");
    await expect(head).toContainText("Speed ↓/↑");
    await expect(head.getByText("Speed ↓/↑")).toHaveAttribute(
      "title",
      "Mbit/s, measured with iperf3\nOver the TUN path, not kernel TCP",
    );
    await expect(speedCell(tunnels, "0000000a:A")).toContainText("218 / —");
    await expect(speedCell(tunnels, "0000000a:B")).toContainText("—");
    await speedCell(tunnels, "0000000a:A").locator(".sv").hover();
    const tip = page.getByRole("tooltip");
    await expect(tip).toContainText("↓ Download: 218.4 Mbit/s");
    await expect(tip).toContainText("↑ Upload: iperf3: the server is busy");
    await expect(tip).toContainText(`ago via ${SERVER}`);
  });

  // Catches the wrong node started, its phases not shown, or the result not read back at the end.
  test("a test runs on its own row through its phases and ends with the result", async ({
    page,
  }) => {
    const { daemon, tunnels } = await open(page);
    const button = speedCell(tunnels, "0000000a:B").getByRole("button", {
      name: "Measure this node's speed with iperf3",
    });
    daemon.speed = running("0000000a:B", "preparing");
    await button.click();
    await expect.poll(() => daemon.speedStarts).toEqual([{ id: "a", key: "0000000a:B" }]);
    const status = speedCell(tunnels, "0000000a:B").getByRole("status");
    await expect(status).toHaveAttribute(
      "aria-label",
      "Starting a tunnel of its own for the node…",
    );
    await expect(
      speedCell(tunnels, "0000000a:A").getByRole("button", {
        name: "Measure this node's speed with iperf3",
      }),
    ).toHaveClass(/inactive/);
    daemon.speed = running("0000000a:B", "download");
    await expect(status).toHaveAttribute("aria-label", "Measuring the download…");
    await expect(status).toHaveText("↓…");
    daemon.speed = running("0000000a:B", "upload");
    await expect(status).toHaveText("↑…");
    const previews = daemon.previews.length;
    daemon.nodes = [NODES[0], { ...NODES[1], speed: measured(231.6, 190.1) }, NODES[2]];
    daemon.speed = SPEED_IDLE;
    await expect(speedCell(tunnels, "0000000a:B")).toContainText("232 / 190");
    expect(daemon.previews.length).toBeGreaterThan(previews);
    await expect(speedCell(tunnels, "0000000a:B").getByRole("status")).toHaveCount(0);
  });

  for (const [locale, marker, text] of [
    [
      "en",
      "server busy",
      "The iperf3 server is busy: all ports 5201-5210 are taken by other tests right now. Try later or pick another server in Settings.",
    ],
    [
      "ru",
      "сервер занят",
      "Сервер iperf3 занят: все порты 5201-5210 сейчас заняты другими тестами. Попробуйте позже или выберите другой сервер в настройках.",
    ],
  ]) {
    // Catches a busy server shown as iperf3's raw text or a failure, or the user's test ending busy without a toast.
    test(`a busy server is a marker, its reason and one toast (${locale})`, async ({ page }) => {
      const { daemon, tunnels } = await open(page);
      if (locale === "ru") await page.locator(".locale button").click();
      daemon.speed = running("0000000a:B", "download");
      await speedCell(tunnels, "0000000a:B").getByRole("button").click();
      await expect(speedCell(tunnels, "0000000a:B").getByRole("status")).toBeVisible();
      daemon.nodes = [NODES[0], { ...NODES[1], speed: measured(null, null, "busy") }, NODES[2]];
      daemon.speed = SPEED_IDLE;
      const cell = speedCell(tunnels, "0000000a:B").locator(".sv");
      await expect(cell).toHaveText(marker);
      await expect(cell.locator(".busy")).toBeVisible();
      await expect(page.getByText(text)).toHaveCount(1);
      await page.mouse.move(0, 0);
      await cell.hover();
      await expect(page.getByRole("tooltip")).toContainText(text);
    });
  }

  // Catches a measured direction hidden when the other was busy.
  test("one busy direction shows beside the measured one", async ({ page }) => {
    const nodes = [{ ...NODES[0], speed: measured(156.2, null, "busy") }, NODES[1], NODES[2]];
    const { tunnels } = await open(page, nodes);
    const cell = speedCell(tunnels, "0000000a:A").locator(".sv");
    await expect(cell).toHaveText("156 / busy");
    await expect(cell.locator(".busy")).toHaveText("busy");
  });

  // Catches a running test that cannot be cancelled, or the cancel not sent.
  test("a running test is cancelled from its row", async ({ page }) => {
    const { daemon, tunnels } = await open(page);
    daemon.speed = running("0000000a:A", "download");
    await speedCell(tunnels, "0000000a:A")
      .getByRole("button", { name: "Measure this node's speed with iperf3" })
      .click();
    const cancel = speedCell(tunnels, "0000000a:A").getByRole("button", {
      name: "Cancel the speed test",
    });
    await expect(cancel).toBeVisible();
    daemon.speed = SPEED_IDLE;
    await cancel.click();
    await expect.poll(() => daemon.speedCancels).toBe(1);
    await expect(page.getByText("Speed test cancelled")).toBeVisible();
    await expect(cancel).toHaveCount(0);
  });

  // Catches an excluded node that can still be measured.
  test("an excluded node cannot be measured", async ({ page }) => {
    const { daemon, tunnels } = await open(page);
    const button = speedCell(tunnels, "0000000a:C").getByRole("button", {
      name: "Measure this node's speed with iperf3",
    });
    await expect(button).toHaveClass(/inactive/);
    await button.click({ force: true });
    await tunnels.settle();
    expect(daemon.speedStarts).toEqual([]);
  });

  // Catches a missing iperf3 reported as a bare refusal, or the button left startable without it.
  test("without iperf3 the button says where to get it", async ({ page }) => {
    const { daemon, tunnels } = await open(page);
    const hint = "iperf3 not found: install the iperf3 component or `opkg install iperf3`";
    daemon.speedAnswer = (_body, route) =>
      route.fulfill({ status: 409, json: { error: "iperf3 not found", iperf3: false } });
    daemon.speed = { ...SPEED_IDLE, iperf3: false };
    const button = speedCell(tunnels, "0000000a:A").getByRole("button", {
      name: "Measure this node's speed with iperf3",
    });
    await button.click();
    await expect(page.getByText(hint)).toBeVisible();
    await expect(button).toHaveClass(/inactive/);
    await page.mouse.move(0, 0);
    await button.hover();
    await expect(page.getByRole("tooltip")).toHaveText(hint);
  });

  // Catches a poll that gives up with the test still shown running, or never picks up the daemon again.
  test("after a daemon restart the poll slows down, then refreshes the row", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const { daemon, tunnels } = await open(page, NODES, {
      speed: running("0000000a:A", "download"),
    });
    await expect(speedCell(tunnels, "0000000a:A").getByRole("status")).toBeVisible();
    let gets = 0;
    const fail = (route: import("@playwright/test").Route) => {
      if (route.request().method() !== "GET") return route.fallback();
      gets++;
      return route.fulfill({ status: 502, body: "" });
    };
    await page.route("**/tunnels/speedtest", fail);
    await page.clock.runFor(60_000);
    await expect(speedCell(tunnels, "0000000a:A").getByRole("status")).toHaveCount(0);
    const measure = (key: string) =>
      speedCell(tunnels, key).getByRole("button", {
        name: "Measure this node's speed with iperf3",
      });
    await expect(measure("0000000a:B")).not.toHaveClass(/inactive/);
    const before = gets;
    await page.clock.runFor(60_000);
    expect(gets - before).toBeGreaterThanOrEqual(4);
    expect(gets - before).toBeLessThanOrEqual(7);
    daemon.speed = SPEED_IDLE;
    daemon.nodes = [{ ...NODES[0], speed: measured(231.6, 190.1) }, NODES[1], NODES[2]];
    await page.unroute("**/tunnels/speedtest", fail);
    await page.clock.runFor(11_000);
    await expect(speedCell(tunnels, "0000000a:A")).toContainText("232 / 190");
  });

  // Catches a second start sent while the first is still on its way.
  test("the button is inactive while its start is on its way", async ({ page }) => {
    const { daemon, tunnels } = await open(page);
    let release = () => {};
    const held = new Promise<void>((r) => (release = r));
    daemon.speedAnswer = async (_body, route) => {
      await held;
      await route.fulfill({ status: 202, json: running("0000000a:A", "preparing") });
    };
    const button = speedCell(tunnels, "0000000a:A").getByRole("button", {
      name: "Measure this node's speed with iperf3",
    });
    await button.click();
    await expect(button).toHaveClass(/inactive/);
    await button.click({ force: true });
    release();
    await expect(speedCell(tunnels, "0000000a:A").getByRole("status")).toBeVisible();
    expect(daemon.speedStarts.length).toBe(1);
  });

  // Catches a poll that keeps running behind a hidden page or another tab.
  test("the poll stops while the page is hidden or another tab is open", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const { tunnels } = await open(page, NODES, { speed: running("0000000a:A", "download") });
    await expect(speedCell(tunnels, "0000000a:A").getByRole("status")).toBeVisible();
    let gets = 0;
    page.on("request", (r) => {
      if (r.method() === "GET" && r.url().endsWith("/tunnels/speedtest")) gets++;
    });
    const visibility = (hidden: boolean) =>
      page.evaluate((h) => {
        Object.defineProperty(document, "hidden", { value: h, configurable: true });
        Object.defineProperty(document, "visibilityState", {
          value: h ? "hidden" : "visible",
          configurable: true,
        });
        document.dispatchEvent(new Event("visibilitychange"));
      }, hidden);
    await visibility(true);
    gets = 0;
    await page.clock.runFor(30_000);
    expect(gets).toBe(0);
    await visibility(false);
    await expect.poll(() => gets).toBeGreaterThan(0);
    await tunnels.tab("Groups").click();
    await page.clock.runFor(2_000);
    gets = 0;
    await page.clock.runFor(30_000);
    expect(gets).toBe(0);
  });

  // Catches the column pushing the table past a phone's width, or the measure button out of reach.
  test("on a phone the column fits without a horizontal scroll", async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 760 });
    const nodes = [{ ...NODES[0], speed: measured(218.4, 184.2) }, NODES[1], NODES[2]];
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0")],
      states: [state("a", "tunvless0")],
      nodes,
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.openOnPhone();
    await tunnels.expand("a");
    const cell = speedCell(tunnels, "0000000a:A");
    await expect(cell).toContainText("218 / 184");
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBe(0);
    const box = await cell
      .getByRole("button", { name: "Measure this node's speed with iperf3" })
      .boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x + box!.width).toBeLessThanOrEqual(360);
    await cell.getByRole("button", { name: "Measure this node's speed with iperf3" }).click();
    await expect.poll(() => daemon.speedStarts.length).toBe(1);
  });
});
