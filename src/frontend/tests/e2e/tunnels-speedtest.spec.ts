import { expect, test } from "@playwright/test";

import { answerConfirm } from "./pages/confirm";
import { NODES, SPEED_IDLE, state, stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const SERVER = "speedtest.fra1.de.leaseweb.net:5201";
const at = () => Math.floor(Date.now() / 1000) - 120;
const measured = (down: number | null, up: number | null, why = "") => ({
  down,
  up,
  downWhy: down === null ? why : "",
  upWhy: up === null ? why : "",
  at: at(),
  server: SERVER,
});
const running = (key: string, phase: string, extra = {}) => ({
  ...SPEED_IDLE,
  running: { tunnel: "a", key, phase, ...extra },
});
const finished = (key: string, seq: number, outcome = "done") => ({
  ...SPEED_IDLE,
  last: { seq, tunnel: "a", key, outcome, why: "" },
});

/* Unfolds the tunnel without waiting for its animations to end: a running test's spinner never does. */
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
  // Catches the column missing, its header without the units, a result not shown in Mbit/s or a node never measured
  // shown as a number.
  test("the speed column shows each node's last result and a dash for the rest", async ({
    page,
  }) => {
    const nodes = [{ ...NODES[0], speed: measured(218.4, 184.2) }, NODES[1], NODES[2]];
    const { tunnels } = await open(page, nodes);
    const head = tunnels.card("a").locator(".table .head");
    await expect(head).toContainText("Speed ↓/↑");
    await expect(head.getByText("Speed ↓/↑")).toHaveAttribute(
      "title",
      "Mbit/s, measured with iperf3",
    );
    await expect(speedCell(tunnels, "0000000a:A")).toContainText("218 / 184");
    await expect(speedCell(tunnels, "0000000a:B")).toContainText("—");
    await speedCell(tunnels, "0000000a:A").locator(".sv").hover();
    const tip = page.getByRole("tooltip");
    await expect(tip).toContainText("↓ Download: 218.4 Mbit/s");
    await expect(tip).toContainText("↑ Upload: 184.2 Mbit/s");
    await expect(tip).toContainText(`ago via ${SERVER}`);
  });

  // Catches a start for the wrong node, the phases not shown on the node's row, other rows left startable meanwhile,
  // or the result not read back once the test ends.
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
    daemon.speed = running("0000000a:B", "upload", { down: 231.6 });
    await expect(status).toHaveText("232 / ↑…");
    const previews = daemon.previews.length;
    daemon.nodes = [NODES[0], { ...NODES[1], speed: measured(231.6, 190.1) }, NODES[2]];
    daemon.speed = finished("0000000a:B", 1);
    await expect(speedCell(tunnels, "0000000a:B")).toContainText("232 / 190");
    expect(daemon.previews.length).toBeGreaterThan(previews);
    await expect(speedCell(tunnels, "0000000a:B").getByRole("status")).toHaveCount(0);
  });

  // Catches a partial result hidden as a failure, or a failure shown as a speed or without its reason.
  test("one measured direction shows beside a dash, and a failure says why", async ({ page }) => {
    const nodes = [
      {
        ...NODES[0],
        speed: measured(156.2, null, "iperf3: the server is busy running a test. try again later"),
      },
      { ...NODES[1], speed: measured(null, null, "the node does not answer: connection refused") },
      NODES[2],
    ];
    const { tunnels } = await open(page, nodes);
    await expect(speedCell(tunnels, "0000000a:A")).toContainText("156 / —");
    await speedCell(tunnels, "0000000a:A").locator(".sv").hover();
    await expect(page.getByRole("tooltip")).toContainText(
      "↑ Upload: not measured — iperf3: the server is busy",
    );
    const failed = speedCell(tunnels, "0000000a:B").locator(".sv");
    await expect(failed).toHaveText("—");
    await expect(failed).toHaveClass(/fail/);
    await failed.hover();
    await expect(page.getByRole("tooltip")).toContainText(
      "The node does not answer: connection refused",
    );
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
    daemon.speed = {
      ...SPEED_IDLE,
      last: { seq: 1, tunnel: "a", key: "0000000a:A", outcome: "cancelled", why: "cancelled" },
    };
    await cancel.click();
    await expect.poll(() => daemon.speedCancels).toBe(1);
    await expect(page.getByText("Speed test cancelled")).toBeVisible();
    await expect(cancel).toHaveCount(0);
  });

  // Catches iperf3 installed without asking, an install sent after Cancel, or the test not run once it is installed.
  test("a missing iperf3 is installed only when the person agrees, then the test runs", async ({
    page,
  }) => {
    const { daemon, tunnels } = await open(page);
    daemon.speedAnswer = (_body, route) =>
      route.fulfill({ status: 409, json: { error: "iperf3 is not installed", iperf3: false } });
    const button = speedCell(tunnels, "0000000a:A").getByRole("button", {
      name: "Measure this node's speed with iperf3",
    });
    await button.click();
    expect(await answerConfirm(page, false)).toBe("Install iperf3?");
    expect(daemon.installs).toBe(0);

    await button.click();
    daemon.speed = { ...SPEED_IDLE, iperf3: false, installing: true };
    await answerConfirm(page, true);
    await expect.poll(() => daemon.installs).toBe(1);
    await expect(page.getByText("Installing iperf3…")).toBeVisible();
    daemon.speedAnswer = null;
    daemon.speed = running("0000000a:A", "preparing");
    await page.evaluate(() => undefined);
    daemon.speed = { ...SPEED_IDLE, iperf3: true, installing: false };
    await expect(page.getByText("iperf3 installed")).toBeVisible();
    await expect.poll(() => daemon.speedStarts.length).toBe(3);
  });

  // Catches an install failure that says nothing of why or of the way to do it by hand.
  test("a failed install says why and how to install by hand", async ({ page }) => {
    const { daemon, tunnels } = await open(page);
    daemon.speedAnswer = (_body, route) =>
      route.fulfill({ status: 409, json: { error: "iperf3 is not installed", iperf3: false } });
    await speedCell(tunnels, "0000000a:A")
      .getByRole("button", { name: "Measure this node's speed with iperf3" })
      .click();
    daemon.speed = { ...SPEED_IDLE, iperf3: false, installing: true };
    await answerConfirm(page, true);
    await expect(page.getByText("Installing iperf3…")).toBeVisible();
    daemon.speed = {
      ...SPEED_IDLE,
      iperf3: false,
      installing: false,
      installError: "not enough free space for iperf3",
    };
    await expect(
      page.getByText(
        "iperf3 was not installed: Not enough free space for iperf3. By hand: opkg install iperf3",
      ),
    ).toBeVisible();
    expect(daemon.speedStarts.length).toBe(1);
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

  // Catches a test in flight forgotten after a reload, or the results gone with the page.
  test("after a reload the results and a running test are still shown", async ({ page }) => {
    const nodes = [{ ...NODES[0], speed: measured(99.4, 45.2) }, NODES[1], NODES[2]];
    const { daemon, tunnels } = await open(page, nodes, {
      speed: running("0000000a:B", "upload", { down: 12.5 }),
    });
    await expect(speedCell(tunnels, "0000000a:B").getByRole("status")).toHaveText("13 / ↑…");
    await tunnels.open();
    await unfold(tunnels);
    await expect(speedCell(tunnels, "0000000a:A")).toContainText("99 / 45");
    await expect(speedCell(tunnels, "0000000a:B").getByRole("status")).toHaveText("13 / ↑…");
    daemon.speed = finished("0000000a:B", 1);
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
