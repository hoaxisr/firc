import { expect, test, type Locator } from "@playwright/test";

import { answerConfirm } from "./pages/confirm";
import { state, stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const SUB = {
  id: "s1",
  kind: "subscription",
  name: "Provider",
  url: "https://sub.example/feed",
  interval: 21600,
};
const RENAMED = [
  { key: "0000000a:A", name: "A", source: "Provider" },
  { key: "0000000a:B", name: "B", source: "Provider" },
  { key: "0000000a:Латвия [FAST]", name: "Латвия [FAST]", source: "Provider" },
];
const LINK = { id: "l1", kind: "link", link: "vless://u@h.example:443#Solo" };

async function saved(page: import("@playwright/test").Page, extra = {}, rows = 3) {
  const daemon = await stubDaemon(page, {
    tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK], ...extra })],
    states: [state("a", "tunvless0")],
  });
  const tunnels = new TunnelsPage(page);
  await tunnels.open();
  await tunnels.expand("a");
  await expect(tunnels.nodeRows("a")).toHaveCount(rows);
  return { daemon, tunnels };
}

test.describe("Tunnel editor", () => {
  // Catches the kernel TCP switch not reaching `advanced.kernelTcp`, or the port shown from the saved flag instead of the daemon's answer.
  test("the kernel TCP switch writes kernelTcp and the port comes from the daemon", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.more("a");
    const sw = card.getByRole("switch", { name: "TCP through the kernel" });
    await expect(sw).not.toBeChecked();
    await sw.click();
    await expect(card).not.toContainText("tunvless listens on port");
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].advanced.kernelTcp).toBe(true);

    daemon.states = [state("a", "tunvless0", { tcpPort: 3600 })];
    await expect(card).toContainText("Now: tunvless listens on port 3600");
  });

  // Catches the select not reaching `advanced.fingerprint`, or a changed fingerprint not restarting the tunnel.
  test("the fingerprint select writes advanced.fingerprint and a change restarts the tunnel", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.more("a");
    await expect(page.getByText("will restart on save")).toHaveCount(0);
    await card.getByRole("button", { name: "ClientHello fingerprint" }).click();
    await page.locator('[data-select-item][data-value="firefox"]').click();
    await expect(page.getByText("will restart on save")).toContainText("tunvless0");
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].advanced.fingerprint).toBe("firefox");
  });

  // Catches the AES warning shown for the link default or Chrome, or never shown for Firefox.
  test("the fingerprint hint warns about AES on routers", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.more("a");
    const hint = card.getByText("Firefox lists AES first", { exact: false });
    await expect(hint).toHaveCount(0);
    await card.getByRole("button", { name: "ClientHello fingerprint" }).click();
    await page.locator('[data-select-item][data-value="firefox"]').click();
    await expect(hint).toBeVisible();
    await card.getByRole("button", { name: "ClientHello fingerprint" }).click();
    await page.locator('[data-select-item][data-value="chrome"]').click();
    await expect(hint).toHaveCount(0);
  });

  // Catches the AES hint cut off or pushing the page sideways at phone width.
  test("the Firefox hint stays inside a 390 px screen", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.openOnPhone();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.more("a");
    await card.getByRole("button", { name: "ClientHello fingerprint" }).click();
    await page.locator('[data-select-item][data-value="firefox"]').click();
    const hint = card.getByText("Firefox lists AES first", { exact: false });
    await expect(hint).toBeVisible();
    const box = await hint.boundingBox();
    expect(box!.x).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width).toBeLessThanOrEqual(390);
    const scrollW = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollW).toBeLessThanOrEqual(390);
  });

  for (const [fingerprint, note] of [
    ["firefox", "Firefox ClientHello"],
    ["chrome", "Chrome ClientHello"],
    ["", ""],
  ]) {
    // Catches a fixed fingerprint missing from the collapsed summary, or a summary naming one when the link decides.
    test(`the collapsed summary for fingerprint "${fingerprint}" says "${note}"`, async ({
      page,
    }) => {
      const advanced = { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint };
      await stubDaemon(page, {
        tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK], advanced })],
        states: [state("a", "tunvless0")],
      });
      const tunnels = new TunnelsPage(page);
      await tunnels.open();
      await tunnels.expand("a");
      const more = tunnels.card("a").getByRole("button", { name: "More: connect timeout" });
      if (note) {
        await expect(more).toContainText(note);
      } else {
        await expect(more).toBeVisible();
        await expect(more).not.toContainText("ClientHello");
      }
    });
  }

  // Catches the skipped segments not shown, shown by kernel name, shown with the switch off, or joined without a separator.
  test("kernel TCP names the segments it leaves on the TUN", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      interfaces: ["br1", "wg0"],
      names: { br1: "Home" },
      roles: { br1: "lan" },
      tunnels: [
        tunnel("a", "tunvless0", {
          sources: [SUB, LINK],
          advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: true, fingerprint: "" },
        }),
      ],
      states: [state("a", "tunvless0", { tcpPort: 3600, tcpSkipped: ["br1", "nwg2"] })],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.more("a");
    await expect(card).toContainText("Not used for: Home, nwg2 (access list denies)");
    await card.getByRole("switch", { name: "TCP through the kernel" }).click();
    await expect(card).not.toContainText("Not used for:");
    expect(daemon.puts.length).toBe(0);
  });

  // Catches a fail-closed kernel TCP shown as listening, a reason given the wrong text, an unknown reason shown as refused, the skipped hint kept beside it, or the port line not back once it works.
  test("kernel TCP says why it is not working now", async ({ page }) => {
    const off = (tcpOff: string) => [
      state("a", "tunvless0", { tcpPort: 3600, tcpSkipped: ["nwg2"], tcpOff }),
    ];
    const daemon = await stubDaemon(page, {
      tunnels: [
        tunnel("a", "tunvless0", {
          sources: [SUB, LINK],
          advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: true, fingerprint: "" },
        }),
      ],
      states: off("acl"),
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.more("a");
    await expect(card).toContainText(
      "Not working now: an access list cannot be read or judged, TCP goes through the TUN. Details in the journal",
    );
    await expect(card).not.toContainText("tunvless listens on port");
    await expect(card).not.toContainText("Not used for:");

    daemon.states = off("kernel");
    await expect(card).toContainText(
      "Not working now: the kernel lacks REDIRECT or addrtype, TCP goes through the TUN",
    );
    daemon.states = off("refused");
    await expect(card).toContainText(
      "Not working now: the kernel refused the redirect rule, TCP goes through the TUN. Details in the journal",
    );

    daemon.states = off("future");
    await expect(card).toContainText(
      "Not working now: TCP goes through the TUN. Details in the journal",
    );
    await expect(card).not.toContainText("refused the redirect rule");

    daemon.states = off("");
    await expect(card).toContainText("Now: tunvless listens on port 3600");
    await expect(card).toContainText("Not used for: nwg2 (access list denies)");
    await expect(card).not.toContainText("Not working now");
  });

  // Catches a preview request per keystroke, or the match count never shown.
  test("typing a filter asks for one preview after the debounce and shows the count", async ({
    page,
  }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const { daemon, tunnels } = await saved(page);
    await expect(tunnels.card("a")).toContainText("3 of 3 match");
    const before = daemon.previews.length;

    await tunnels.filter("a").pressSequentially("B", { delay: 0 });
    await tunnels.filter("a").pressSequentially("|C", { delay: 0 });
    await page.clock.runFor(400);
    await expect(tunnels.card("a")).toContainText("2 of 3 match");
    await page.clock.runFor(5000);
    await tunnels.settle();

    expect(daemon.previews.length).toBe(before + 1);
    expect(daemon.previews.at(-1)?.tunnel.filter).toBe("B|C");
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "C"]);
  });

  // Catches the exclude switch not reaching `exclude`, or excluding the wrong key.
  test("the node switch writes exclude into the save", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    await tunnels.nodeRows("a").nth(1).getByRole("switch").click();
    await expect(tunnels.nodeRows("a").nth(1)).toContainText("excluded by hand");
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].exclude).toEqual(["0000000a:B"]);

    await tunnels.nodeRows("a").nth(1).getByRole("switch").click();
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(2);
    expect(daemon.puts[1].tunnels[0].exclude).toEqual([]);
  });

  // Catches a drop writing only the visible keys, or the hidden ones landing before them.
  test("dragging B above A writes order with the filtered-out key kept last", async ({ page }) => {
    const { daemon, tunnels } = await saved(
      page,
      { filter: "^[AB]$", order: ["0000000a:C", "0000000a:A", "0000000a:B"] },
      2,
    );
    await expect(tunnels.nodeNames("a")).toHaveText(["A", "B"]);

    await tunnels.drag(tunnels.nodeRows("a").nth(1), tunnels.nodeRows("a").nth(0), "before");
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A"]);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();

    expect(daemon.puts[0].tunnels[0].order).toEqual(["0000000a:B", "0000000a:A", "0000000a:C"]);
  });

  // Catches the column or "By latency" reading one part of the wait instead of connect plus reply.
  test("checking nodes shows connect plus reply, and By latency sorts by it", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [
            { key: "0000000a:A", ok: true, handshakeMs: 18, firstByteMs: 1400, why: "" },
            {
              key: "0000000a:B",
              ok: false,
              handshakeMs: null,
              firstByteMs: null,
              why: "node refused the TCP connection (nothing listens on that port)",
              code: "tcp_refused",
            },
            { key: "0000000a:C", ok: true, handshakeMs: 113, firstByteMs: 300, why: "" },
          ],
        },
      });
    const card = tunnels.card("a");
    await card.locator("button", { hasText: "Check nodes" }).click();
    await expect(tunnels.nodeRows("a").nth(0).locator(".vals")).toHaveText(
      /^1418 ms\s*connect 18 · reply 1400 ms$/,
    );
    await expect(tunnels.nodeRows("a").nth(2).locator(".vals")).toHaveText(
      /^413 ms\s*connect 113 · reply 300 ms$/,
    );
    await expect(tunnels.nodeRows("a").nth(1).locator(".vals")).toHaveText(
      /^—\s*the node refused the TCP connection: nothing listens on the port$/,
    );
    expect(daemon.probes[0]).toEqual({ id: "a" });

    await card.locator("button", { hasText: "By latency" }).click();
    await expect(tunnels.nodeNames("a")).toHaveText(["C", "A", "B"]);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].order).toEqual(["0000000a:C", "0000000a:A", "0000000a:B"]);
  });

  test("each node shows its last automatic check, a manual check wins until a newer one", async ({
    page,
  }) => {
    const now = Math.floor(Date.now() / 1000);
    const node = (key: string, name: string, st: string, check: unknown) => ({
      key,
      name,
      source: "Provider",
      state: st,
      since: 0,
      skipReason: "",
      check,
    });
    const nodes = (aCheck: unknown) => [
      node("0000000a:A", "A", "active", aCheck),
      node("0000000a:B", "B", "reserve", {
        ok: false,
        handshakeMs: null,
        firstByteMs: null,
        at: now - 75,
        ageS: 75,
        why: "refused",
      }),
      node("0000000a:C", "C", "down", {
        ok: true,
        handshakeMs: 5,
        firstByteMs: 6,
        at: now - 10,
        ageS: 10,
      }),
    ];
    const { daemon, tunnels } = await saved(page, {}, 3);
    daemon.states = [
      state("a", "tunvless0", {
        nodes: nodes({ ok: true, handshakeMs: 18, firstByteMs: 1400, at: now - 10800, ageS: 150 }),
      }),
    ];
    const vals = (i: number) => tunnels.nodeRows("a").nth(i).locator(".vals");
    await expect(vals(0)).toHaveText(/^1418 ms\s*checked 2 min ago$/);
    await expect(vals(1)).toHaveText(/^—\s*refused\s*checked 1 min ago$/);
    await expect(vals(2)).toHaveText("");
    await vals(1).getByText("—").hover();
    await expect(page.locator("#global-tooltip")).toContainText("refused");

    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [{ key: "0000000a:A", ok: true, handshakeMs: 50, firstByteMs: 60, why: "" }],
        },
      });
    await tunnels.card("a").locator("button", { hasText: "Check nodes" }).click();
    await expect(vals(0)).toHaveText(/^110 ms\s*connect 50 · reply 60 ms$/);
    await page.waitForTimeout(2500);
    await expect(vals(0)).toHaveText(/^110 ms\s*connect 50 · reply 60 ms$/);

    daemon.states = [
      state("a", "tunvless0", {
        nodes: nodes({ ok: true, handshakeMs: 30, firstByteMs: 70, at: now - 10790, ageS: 3 }),
      }),
    ];
    await expect(vals(0)).toHaveText(/^100 ms\s*checked 3 s ago$/);
  });

  test("in Russian a failed check shows its reason, a down node its reason and age", async ({
    page,
  }) => {
    await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "ru" })));
    const now = Math.floor(Date.now() / 1000);
    const fail = (ageS: number, why: string, code: string, arg: string) => ({
      ok: false,
      handshakeMs: null,
      firstByteMs: null,
      at: now - ageS,
      ageS,
      why,
      code,
      arg,
    });
    const node = (key: string, name: string, st: string, check: unknown) => ({
      key,
      name,
      source: "Provider",
      state: st,
      since: 0,
      skipReason: "",
      check,
    });
    const tunnels = new TunnelsPage(page);
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [
        state("a", "tunvless0", {
          nodes: [
            node("0000000a:A", "A", "active", null),
            node(
              "0000000a:B",
              "B",
              "reserve",
              fail(75, "the check URL answered 403, not 204", "check_url", "403"),
            ),
            node(
              "0000000a:C",
              "C",
              "down",
              fail(
                10,
                "the check passes but connections do not open (4 failed connects in a row)",
                "unproven",
                "4",
              ),
            ),
          ],
        }),
      ],
    });
    await page.goto("/");
    await tunnels.tab("Туннели").click();
    await tunnels.card("a").getByRole("button", { name: "Развернуть", exact: true }).click();
    await expect(tunnels.nodeRows("a")).toHaveCount(3);
    const vals = (i: number) => tunnels.nodeRows("a").nth(i).locator(".vals");
    await expect(vals(1)).toContainText("проверочный адрес ответил 403, а не 204");
    await expect(vals(1)).toContainText(/^—/);
    await expect(vals(2)).toHaveText(
      /^проверка проходит, но соединения не открываются \(4 подряд\)\s*проверен 10 с назад$/,
    );
    const reason = vals(2).locator(".why");
    await expect(reason).toBeVisible();
    expect(
      await reason.evaluate(
        (el) => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight + 1,
      ),
    ).toBe(true);
    await vals(1).getByText("проверочный адрес ответил 403, а не 204").hover();
    await expect(page.locator("#global-tooltip")).toContainText(
      "the check URL answered 403, not 204",
    );
  });

  test("a check without a reply time shows connect, one without times shows ok", async ({
    page,
  }) => {
    const now = Math.floor(Date.now() / 1000);
    const { daemon, tunnels } = await saved(page, {}, 3);
    daemon.states = [
      state("a", "tunvless0", {
        nodes: [
          {
            key: "0000000a:A",
            name: "A",
            source: "Provider",
            state: "active",
            since: 0,
            check: { ok: true, handshakeMs: 230, firstByteMs: null, at: now - 5, ageS: 5 },
          },
          {
            key: "0000000a:B",
            name: "B",
            source: "Provider",
            state: "reserve",
            since: 0,
            check: { ok: true, handshakeMs: null, firstByteMs: null, at: now + 7200, ageS: 5 },
          },
          {
            key: "0000000a:C",
            name: "C",
            source: "Provider",
            state: "reserve",
            since: 0,
            check: null,
          },
        ],
      }),
    ];
    const vals = (i: number) => tunnels.nodeRows("a").nth(i).locator(".vals");
    await expect(vals(0)).toHaveText(/^connect 230 ms\s*checked 5 s ago$/);
    await expect(vals(1)).toHaveText(/^ok\s*checked 5 s ago$/);
    await expect(vals(2)).toHaveText("");
  });

  // Catches a running check with no count on its button or no latency until it ends.
  test("a running check counts on its button and fills the column as it goes", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeProgress = {
      total: 3,
      nodes: [{ key: "0000000a:A", ok: true, handshakeMs: 18, firstByteMs: 40, why: "" }],
    };
    let release = () => {};
    daemon.probeAnswer = (_body, route) =>
      new Promise<void>((done) => {
        release = () => void route.fulfill({ json: { nodes: [] } }).then(done);
      });
    const button = tunnels.card("a").locator("button", { hasText: "Check nodes" });
    await button.click();
    await expect(button).toHaveText(/1\/3/);
    await expect(tunnels.nodeRows("a").nth(0).locator(".vals")).toHaveText(/^58 ms/);
    release();
    await expect(button).not.toHaveText(/\//);
  });

  // Catches a node's own check probing every node, or wiping the latencies already shown.
  test("a node's own check sends its key and keeps the other rows", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeAnswer = (body, route) =>
      route.fulfill({
        json: {
          nodes: body.keys
            ? [{ key: "0000000a:C", ok: true, handshakeMs: 10, firstByteMs: 20, why: "" }]
            : [{ key: "0000000a:A", ok: true, handshakeMs: 18, firstByteMs: 40, why: "" }],
        },
      });
    const card = tunnels.card("a");
    await card.locator("button", { hasText: "Check nodes" }).click();
    await expect(tunnels.nodeRows("a").nth(0).locator(".vals")).toHaveText(/^58 ms/);
    await tunnels.nodeRows("a").nth(2).getByRole("button", { name: "Check this node" }).click();
    await expect(tunnels.nodeRows("a").nth(2).locator(".vals")).toHaveText(/^30 ms/);
    await expect(tunnels.nodeRows("a").nth(0).locator(".vals")).toHaveText(/^58 ms/);
    expect(daemon.probes[1]).toEqual({ id: "a", keys: ["0000000a:C"] });
  });

  // Catches the node's check button moving sideways when a result appears beside it.
  test("a node's check button stays put when its result appears", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [{ key: "0000000a:A", ok: true, handshakeMs: 1180, firstByteMs: 2430, why: "" }],
        },
      });
    const row = tunnels.nodeRows("a").nth(0);
    const button = row.getByRole("button", { name: "Check this node" });
    const before = await button.boundingBox();
    await button.click();
    await expect(row.locator(".vals")).toHaveText(/^3610 ms/);
    const after = await button.boundingBox();
    expect(after?.x).toBe(before?.x);
  });

  // Catches an edited card probed as the saved tunnel, so the edit goes unmeasured.
  test("Check nodes on an edited card sends the draft", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    await tunnels.filter("a").fill("B");
    await tunnels.card("a").locator("button", { hasText: "Check nodes" }).click();
    await expect.poll(() => daemon.probes.length).toBe(1);
    expect(daemon.probes[0].id).toBeUndefined();
    expect(daemon.probes[0].tunnel.filter).toBe("B");
  });

  // Catches the second line shown without the words that tell it from the first, at any width.
  test("the connect and reply line explains both numbers on a phone too", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    await page.setViewportSize({ width: 390, height: 844 });
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [{ key: "0000000a:A", ok: true, handshakeMs: 18, firstByteMs: 1400, why: "" }],
        },
      });
    await tunnels.card("a").locator("button", { hasText: "Check nodes" }).click();
    const number = tunnels.nodeRows("a").nth(0).getByText("connect 18 · reply 1400 ms");
    await number.scrollIntoViewIfNeeded();
    await number.hover();
    const bubble = page.locator("#global-tooltip");
    await expect(bubble).toBeVisible();
    await expect(bubble).toContainText("first answer through the node");
    await expect(bubble).toContainText("connect plus reply");
  });

  // Catches the reset leaving the saved order in the save, or the rows in the sorted order.
  test("As in the subscription empties order and puts the rows back in source order", async ({
    page,
  }) => {
    const { daemon, tunnels } = await saved(page, {
      order: ["0000000a:C", "0000000a:B", "0000000a:A"],
    });
    await expect(tunnels.nodeNames("a")).toHaveText(["C", "B", "A"]);
    const reset = tunnels.card("a").locator("button", { hasText: "As in the subscription" });
    await expect(reset).not.toHaveClass(/inactive/);

    await reset.click();
    await expect(tunnels.nodeNames("a")).toHaveText(["A", "B", "C"]);
    await expect(reset).toHaveClass(/inactive/);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].order).toEqual([]);
  });

  // Catches the button leaving excluded nodes in place or not reaching `order`.
  test("Excluded to the end moves excluded nodes down and writes order", async ({ page }) => {
    const { daemon, tunnels } = await saved(page, { exclude: ["0000000a:A"] });
    await expect(tunnels.nodeNames("a")).toHaveText(["A", "B", "C"]);
    const sink = tunnels.card("a").locator("button", { hasText: "Excluded to the end" });
    await expect(sink).not.toHaveClass(/inactive/);

    await sink.click();
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "C", "A"]);
    await expect(sink).toHaveClass(/inactive/);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].order).toEqual(["0000000a:B", "0000000a:C", "0000000a:A"]);
  });

  // Catches the button offered with no excluded node to move.
  test("Excluded to the end is inactive with nothing excluded", async ({ page }) => {
    const { tunnels } = await saved(page);
    const sink = tunnels.card("a").locator("button", { hasText: "Excluded to the end" });
    await expect(sink).toHaveClass(/inactive/);
  });

  // Catches By latency ignoring exclude, so an excluded fast node goes first.
  test("By latency puts an excluded node last", async ({ page }) => {
    const { daemon, tunnels } = await saved(page, { exclude: ["0000000a:C"] });
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [
            { key: "0000000a:A", ok: true, handshakeMs: 20, firstByteMs: 900, why: "" },
            { key: "0000000a:B", ok: true, handshakeMs: 20, firstByteMs: 500, why: "" },
            { key: "0000000a:C", ok: true, handshakeMs: 20, firstByteMs: 100, why: "" },
          ],
        },
      });
    const card = tunnels.card("a");
    await card.locator("button", { hasText: "Check nodes" }).click();
    await expect(tunnels.nodeRows("a").nth(2).locator(".vals")).toHaveText(/^120 ms/);
    await card.locator("button", { hasText: "By latency" }).click();
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A", "C"]);
  });

  // Catches the reset offered when there is no saved order to drop.
  test("As in the subscription is inactive while the order is empty", async ({ page }) => {
    const { tunnels } = await saved(page);
    const reset = tunnels.card("a").locator("button", { hasText: "As in the subscription" });
    await expect(reset).toHaveClass(/inactive/);
  });

  // Catches a repeated key from the daemon blanking the section or showing a node twice.
  test("a preview repeating a key lists each node once", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const row = (key: string, name: string, extra = {}) => ({
      key,
      name,
      source: "Provider",
      excluded: false,
      isNew: false,
      overCap: false,
      skipReason: "",
      ...extra,
    });
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB] })],
      states: [state("a", "tunvless0")],
    });
    daemon.previewAnswer = (_body, route) =>
      route.fulfill({
        json: {
          matched: 3,
          total: 3,
          subscriptions: [],
          nodes: [
            row("0000000a:C", "C"),
            row("0000000a:A", "A"),
            row("0000000a:A", "A", { isNew: true }),
            row("0000000a:B", "B"),
          ],
        },
      });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await expect(tunnels.nodeNames("a")).toHaveText(["C", "A", "B"]);
    await expect(tunnels.nodeRows("a").nth(1)).not.toContainText("new");
    expect(errors).toEqual([]);
  });

  // Catches a drop writing away the key of a renamed node, so the node coming back loses its place and its exclusion.
  test("a renamed node's old key stays in order and exclude after a drop", async ({ page }) => {
    const old = "0000000a:⚡ Латвия [FAST]";
    const daemon = await stubDaemon(page, {
      tunnels: [
        tunnel("a", "tunvless0", { sources: [SUB], order: [old, "0000000a:B"], exclude: [old] }),
      ],
      states: [state("a", "tunvless0")],
      nodes: RENAMED,
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A", "Латвия [FAST]"]);

    await tunnels.drag(tunnels.nodeRows("a").nth(1), tunnels.nodeRows("a").nth(0), "before");
    await expect(tunnels.nodeNames("a")).toHaveText(["A", "B", "Латвия [FAST]"]);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();

    expect(daemon.puts[0].tunnels[0].order).toEqual([
      "0000000a:A",
      "0000000a:B",
      "0000000a:Латвия [FAST]",
      old,
    ]);
    expect(daemon.puts[0].tunnels[0].exclude).toEqual([old]);
  });

  // Catches the list blanking or repeating rows after a latency sort is saved and reopened.
  test("a saved latency order lists every node once after collapse and expand", async ({
    page,
  }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [
            { key: "0000000a:A", ok: true, handshakeMs: 10, firstByteMs: 300, why: "" },
            { key: "0000000a:B", ok: true, handshakeMs: 10, firstByteMs: 200, why: "" },
            { key: "0000000a:C", ok: true, handshakeMs: 10, firstByteMs: 100, why: "" },
          ],
        },
      });
    const card = tunnels.card("a");
    await card.locator("button", { hasText: "Check nodes" }).click();
    await expect(tunnels.nodeRows("a").nth(2).locator(".vals")).toHaveText(/^110 ms/);
    await card.locator("button", { hasText: "By latency" }).click();
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].order).toEqual(["0000000a:C", "0000000a:B", "0000000a:A"]);

    await card.getByRole("button", { name: "Collapse", exact: true }).click();
    await expect(tunnels.nodeRows("a")).toHaveCount(0);
    await tunnels.expand("a");
    await expect(tunnels.nodeNames("a")).toHaveText(["C", "B", "A"]);
  });

  // Catches a probe answer outliving the sources it measured.
  test("probe results are dropped when the sources change", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [{ key: "0000000a:A", ok: true, handshakeMs: 90, firstByteMs: 120, why: "" }],
        },
      });
    const card = tunnels.card("a");
    await card.locator("button", { hasText: "Check nodes" }).click();
    await expect(tunnels.nodeRows("a").nth(0).locator(".vals")).toHaveText(
      /^210 ms\s*connect 90 · reply 120 ms$/,
    );

    await card
      .locator(".src")
      .filter({ hasText: "Solo" })
      .getByRole("button", { name: "Delete" })
      .click();
    await answerConfirm(page, true);
    await expect(card.getByText("Solo")).toHaveCount(0);
    await expect(tunnels.nodeRows("a").nth(0).locator(".vals")).toHaveText("");
    await expect(card.locator("button", { hasText: "By latency" })).toHaveClass(/inactive/);
  });

  // Catches a probe offered, or sent, for a tunnel the daemon does not know yet.
  test("Check nodes is inactive on an unsaved tunnel", async ({ page }) => {
    const daemon = await stubDaemon(page);
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.addTunnel();
    await tunnels.addLink("tunnel1", "vless://u@h.example:443#Solo");
    const button = tunnels.card("tunnel1").locator("button", { hasText: "Check nodes" });
    await expect(button).toHaveClass(/inactive/);
    await button.click();
    await tunnels.settle();
    expect(daemon.probes).toEqual([]);
  });

  // Catches a probe 409 passing without a word, or showing the wrong cause.
  test("a probe already running shows a toast", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({ status: 409, json: { error: "a probe is running" } });
    await tunnels.card("a").locator("button", { hasText: "Check nodes" }).click();
    await expect(page.getByText("A check is already running")).toBeVisible();
  });

  // Catches a filter refusal shown away from the filter, or another field's refusal marking the filter.
  test("a preview refusal lands by its field", async ({ page }) => {
    const { daemon, tunnels } = await saved(page);
    const filter = tunnels.filter("a");

    daemon.previewAnswer = (_body, route) =>
      route.fulfill({ status: 400, json: { error: "bad regular expression", field: "filter" } });
    await filter.fill("(");
    const inline = tunnels.card("a").locator(".problem:not(.top)");
    await expect(inline).toHaveText("bad regular expression");
    await expect(filter).toHaveClass(/invalid/);
    await expect(tunnels.card("a").locator(".problem.top")).toHaveCount(0);

    daemon.previewAnswer = (_body, route) =>
      route.fulfill({ status: 400, json: { error: "bad url", field: "sources[0].url" } });
    await filter.fill("x");
    const top = tunnels.card("a").locator(".problem.top");
    await expect(top).toHaveText("sources[0].url: bad url");
    await expect(filter).not.toHaveClass(/invalid/);
    await expect(inline).toHaveCount(0);
  });

  // Catches the browser's own URL bubble pre-empting the dialog's message.
  test("the subscription URL field does not use native validation", async ({ page }) => {
    await stubDaemon(page);
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.addTunnel();
    await tunnels.card("tunnel1").getByRole("button", { name: "Subscription" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name").fill("Provider");
    const url = dialog.getByLabel("URL");
    await url.fill("ftp://nope");
    expect(await url.evaluate((el: HTMLInputElement) => el.type)).toBe("text");
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await expect(dialog.getByRole("alert")).toHaveText(
      "The URL must start with http:// or https://",
    );
    expect(await url.evaluate((el: HTMLInputElement) => el.validity.valid)).toBe(true);
  });

  // Catches the edited flag dropped: an untouched Apply would rewrite a stored override that equals today's default and light Save.
  test("applying an untouched subscription keeps its stored headers and Save inactive", async ({
    page,
  }) => {
    const { daemon, tunnels } = await saved(page, {
      sources: [{ ...SUB, headers: { "User-Agent": "firc/0.4.1" } }, LINK],
    });
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("textbox", { name: /^Value of/ })).toHaveCount(5);
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(dialog).toBeHidden();
    await expect(tunnels.sourceRow("a", "Provider")).toContainText("own headers");
    await expect(tunnels.save).toHaveClass(/inactive/);
    expect(daemon.puts).toHaveLength(0);
  });

  // Catches a refused header name accepted by the dialog and failing only after Save.
  test("a header the fetch sets itself blocks Apply with a message naming it", async ({ page }) => {
    const { tunnels } = await saved(page);
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /Request headers/ }).click();
    await dialog.getByRole("button", { name: "Add header" }).click();
    await dialog.getByRole("textbox", { name: "Header name" }).nth(5).fill("host");
    await dialog.getByRole("textbox", { name: "Value of host" }).fill("x");
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(dialog.getByRole("alert")).toHaveText("Header host is set by the fetch itself");
    await expect(dialog).toBeVisible();
  });

  // Catches a value typed back to its default still saved as an override.
  test("a header edited and put back to its default is not saved as an override", async ({
    page,
  }) => {
    const { daemon, tunnels } = await saved(page);
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /Request headers/ }).click();
    const value = dialog.getByRole("textbox", { name: /^(Value of|Header value)/ }).nth(4);
    await value.fill("Other");
    await value.fill("Ultra (KN-1810)");
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(tunnels.sourceRow("a", "Provider")).not.toContainText("own headers");
    expect(daemon.puts).toHaveLength(0);
  });

  // Catches a header edit saved as the whole set, a removed default saved as absent, or the edit button missing on a subscription.
  test("an edited subscription saves only what differs from the default headers", async ({
    page,
  }) => {
    const { daemon, tunnels } = await saved(page);
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /Request headers/ }).click();
    const values = dialog.getByRole("textbox", { name: /^(Value of|Header value)/ });
    await expect(values).toHaveCount(5);
    await values.nth(4).fill("Mine");
    await dialog.getByRole("button", { name: "Do not send" }).nth(1).click();
    await expect(values.nth(1)).toBeDisabled();
    await dialog.getByRole("button", { name: "Add header" }).click();
    await dialog.getByRole("textbox", { name: "Header name" }).nth(5).fill("Authorization");
    await values.nth(5).fill("Bearer x");
    await expect(dialog.getByRole("button", { name: /Request headers/ })).toContainText(
      "changed: 3",
    );
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(tunnels.sourceRow("a", "Provider")).toContainText("own headers");
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].sources[0].headers).toEqual({
      "X-HWID": "",
      "X-Device-Model": "Mine",
      Authorization: "Bearer x",
    });
  });

  test("a client preset replaces the headers but keeps X-HWID", async ({ page }) => {
    const { daemon, tunnels } = await saved(page, {
      sources: [{ ...SUB, headers: { Authorization: "Bearer x" } }, LINK],
    });
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("combobox", { name: "Client preset" }).selectOption("happ");
    await expect(dialog.getByRole("combobox", { name: "Client preset" })).toHaveValue("");
    await dialog.getByRole("button", { name: "Apply" }).click();
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    const headers = daemon.puts[0].tunnels[0].sources[0].headers;
    expect(headers["User-Agent"]).toMatch(/^Happ\/4\.6\.0\/ios\/\d+$/);
    expect(headers).toMatchObject({
      "X-Device-OS": "iOS",
      "X-Device-Locale": "ru",
      "X-App-Version": "4.6.0",
    });
    expect(Object.keys(headers)).not.toContain("X-HWID");
    expect(Object.keys(headers)).not.toContain("Authorization");
  });

  // Catches Reset to defaults leaving an empty headers object in the save, or the badge staying.
  test("Reset to defaults drops the subscription's own headers", async ({ page }) => {
    const { daemon, tunnels } = await saved(page, {
      sources: [{ ...SUB, headers: { "X-HWID": "" } }, LINK],
    });
    await expect(tunnels.sourceRow("a", "Provider")).toContainText("own headers");
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("textbox", { name: /^(Value of|Header value)/ }).nth(1),
    ).toBeDisabled();
    await dialog.getByRole("button", { name: "Reset to defaults" }).click();
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(tunnels.sourceRow("a", "Provider")).not.toContainText("own headers");
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect("headers" in daemon.puts[0].tunnels[0].sources[0]).toBe(false);
  });

  // Catches the phone layout squeezing a header's name and value into one line.
  test("on a phone a header's name sits above its value", async ({ page }) => {
    const { tunnels } = await saved(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /Request headers/ }).click();
    const name = await dialog.getByRole("textbox", { name: "Header name" }).first().boundingBox();
    const value = await dialog
      .getByRole("textbox", { name: /^(Value of|Header value)/ })
      .first()
      .boundingBox();
    expect(name).not.toBeNull();
    expect(value).not.toBeNull();
    expect(value!.y).toBeGreaterThanOrEqual(name!.y + name!.height - 1);
  });

  // Catches the fold losing the nodes for good, the summary missing the active node, or the choice forgotten on reload.
  test("Hide the nodes folds the table to a summary and is remembered", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0", { active: ["A"] })],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await expect(tunnels.nodeRows("a")).toHaveCount(3);
    await page.getByRole("button", { name: "Hide the nodes" }).click();
    await expect(tunnels.nodeRows("a")).toHaveCount(0);
    await expect(page.locator(".fold-sum")).toHaveText("3 of 3 match · active: A");
    await expect(page.getByRole("button", { name: "Check nodes" })).toHaveCount(0);
    await tunnels.open();
    await tunnels.card("a").getByRole("button", { name: "Expand", exact: true }).click();
    await expect(page.locator(".fold-sum")).toBeVisible();
    await expect(tunnels.nodeRows("a")).toHaveCount(0);
    await page.getByRole("button", { name: "Show the nodes" }).click();
    await expect(tunnels.nodeRows("a")).toHaveCount(3);
    expect(daemon.puts).toHaveLength(0);
  });

  // Catches a long node list opened unfolded, or the fold threshold off by one.
  test("more than 20 nodes open folded, 20 open unfolded", async ({ page }) => {
    const many = (n: number) =>
      Array.from({ length: n }, (_, i) => ({
        key: `0000000a:N${i}`,
        name: `N${i}`,
        source: "Provider",
      }));
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB] })],
      states: [state("a", "tunvless0")],
      nodes: many(21),
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.card("a").getByRole("button", { name: "Expand", exact: true }).click();
    await expect(page.locator(".fold-sum")).toHaveText("21 of 21 match");
    await expect(tunnels.nodeRows("a")).toHaveCount(0);
    daemon.nodes = many(20);
    await tunnels.open();
    await tunnels.expand("a");
    await expect(tunnels.nodeRows("a")).toHaveCount(20);
  });

  // Catches the source's action buttons squeezing its text into a narrow column on a phone.
  test("on a phone a subscription's text spans the row and its badges stay one line", async ({
    page,
  }) => {
    const sub = { ...SUB, headers: { "X-Token": "t" } };
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [sub, LINK] })],
      states: [
        state("a", "tunvless0", {
          subscriptions: [
            {
              name: "Provider",
              nodes: 2,
              fetching: false,
              lastOk: 1790000000,
              lastTry: 1790000000,
              error: "the server answered: Please turn on HWID in your app, or find the new one",
            },
          ],
        }),
      ],
    });
    await page.setViewportSize({ width: 360, height: 800 });
    const tunnels = new TunnelsPage(page);
    await tunnels.openOnPhone();
    await tunnels.expand("a");
    const row = tunnels.sourceRow("a", "Provider");
    const box = (await row.boundingBox())!;
    const main = (await row.locator(".main").boundingBox())!;
    expect(main.width).toBeGreaterThanOrEqual(box.width - 70);
    const own = (await row.getByText("own headers").boundingBox())!;
    expect(own.height).toBeLessThan(24);
    const error = (await row.locator(".badge.red").boundingBox())!;
    expect(error.height).toBeLessThan(60);
  });

  // Catches the node name squeezed to nothing by its port badges and the latency column on a phone.
  test("on a phone a checked node with ports still shows its name", async ({ page }) => {
    const inbound = (port: number) => ({
      port,
      listen: "br0",
      node: "0000000a:A",
      user: "",
      password: "",
    });
    const daemon = await stubDaemon(page, {
      tunnels: [
        tunnel("a", "tunvless0", { sources: [SUB], inbounds: [inbound(1080), inbound(1081)] }),
      ],
      states: [state("a", "tunvless0")],
      nodes: [{ key: "0000000a:A", name: "Netherlands", source: "Provider" }],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await page.setViewportSize({ width: 360, height: 800 });
    daemon.probeAnswer = (_body, route) =>
      route.fulfill({
        json: {
          nodes: [{ key: "0000000a:A", ok: true, handshakeMs: 40, firstByteMs: 60, why: "" }],
        },
      });
    await tunnels.card("a").locator("button", { hasText: "Check nodes" }).click();
    const row = tunnels.nodeRows("a").nth(0);
    await expect(row.locator(".vals")).toHaveText(/^100 ms/);
    const name = row.locator(".name");
    const width = await name.evaluate((el) => ({ client: el.clientWidth, scroll: el.scrollWidth }));
    expect(width.client).toBeGreaterThan(0);
    expect(width.scroll).toBeLessThanOrEqual(width.client);
  });

  // Catches a long node name cut to one line with no way to read it whole.
  test("a long node name wraps onto two lines and keeps its full text in the title", async ({
    page,
  }) => {
    const long = "IT 🎮 ⚡ ⭐ 0.1X - LTE №109 - Италия, Милан, резервный узел";
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB] })],
      states: [state("a", "tunvless0")],
      nodes: [{ key: "0000000a:A", name: long, source: "Provider" }],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const name = tunnels.nodeRows("a").nth(0).locator(".name");
    await expect(name).toHaveAttribute("title", long);
    const box = await name.evaluate((el) => ({
      cw: el.clientWidth,
      sw: el.scrollWidth,
      ch: el.clientHeight,
      sh: el.scrollHeight,
      font: parseFloat(getComputedStyle(el).fontSize),
    }));
    expect(box.sw).toBeLessThanOrEqual(box.cw);
    expect(box.sh).toBeLessThanOrEqual(box.ch);
    expect(box.ch).toBeGreaterThan(box.font * 2);
  });

  // Catches the fold chevron dropping off the Nodes heading onto the buttons' second line on a phone.
  test("on a phone the nodes fold button stays on the heading line", async ({ page }) => {
    const { tunnels } = await saved(page);
    await page.setViewportSize({ width: 360, height: 800 });
    const head = tunnels.card("a").locator(".sec-h", { hasText: "Check nodes" });
    const title = (await head.getByText("Nodes", { exact: true }).boundingBox())!;
    const fold = (await head.getByRole("button", { name: "Hide the nodes" }).boundingBox())!;
    expect(Math.abs(fold.y + fold.height / 2 - (title.y + title.height / 2))).toBeLessThanOrEqual(
      4,
    );
    const reset = (await head
      .locator("button", { hasText: "As in the subscription" })
      .boundingBox())!;
    expect(reset.x + reset.width).toBeLessThanOrEqual(360);
  });

  // Catches the More disclosure's chevron shrunk to a dot by its long wrapped text on a phone.
  test("on a phone the More chevron keeps its size", async ({ page }) => {
    const { tunnels } = await saved(page);
    await page.setViewportSize({ width: 360, height: 800 });
    const more = tunnels.card("a").locator(".more");
    await more.scrollIntoViewIfNeeded();
    const icon = (await more.locator("svg").boundingBox())!;
    expect(icon.width).toBeGreaterThanOrEqual(14);
  });
});

test.describe("The route a subscription is fetched through", () => {
  const item = (page: import("@playwright/test").Page, value: string) =>
    page.locator(`[data-select-item][data-value="${value}"]`);
  const subState = (error: string) => ({
    name: "Provider",
    nodes: 2,
    lastOk: 1790000000,
    lastTry: 1790000000,
    error,
    fetching: false,
    usage: null,
  });

  async function open(page: import("@playwright/test").Page, source: Record<string, unknown>) {
    const daemon = await stubDaemon(page, {
      tunnels: [
        tunnel("a", "tunvless0", { sources: [source, LINK] }),
        tunnel("b", "tunvless1", { enable: false, description: "Estonia" }),
      ],
      states: [state("a", "tunvless0"), state("b", "tunvless1", { status: "off" })],
      interfaces: ["wg0", "ppp0", "tunvless0"],
      roles: { ppp0: "wan" },
    });
    const tunnels = new TunnelsPage(page);
    if ((page.viewportSize()?.width ?? 1280) < 700) await tunnels.openOnPhone();
    else await tunnels.open();
    await tunnels.expand("a");
    return { daemon, tunnels };
  }

  test("the source dialog picks a route, the row names it, and the save carries fetchVia", async ({
    page,
  }) => {
    const { daemon, tunnels } = await open(page, SUB);
    await expect(tunnels.sourceRow("a", "Provider").locator("[data-fetch-via]")).toHaveCount(0);
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Fetch through" }).click();
    await expect(item(page, "")).toContainText("Tunnel uplink");
    await expect(item(page, "a")).toContainText("this tunnel");
    await expect(item(page, "b")).toContainText("Estonia");
    await expect(item(page, "iface:ppp0")).toBeVisible();
    await expect(item(page, "iface:wg0")).toBeVisible();
    await expect(item(page, "iface:tunvless0")).toHaveCount(0);
    await item(page, "b").click();
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(tunnels.sourceRow("a", "Provider").locator("[data-fetch-via]")).toHaveText(
      "via tunvless1",
    );
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].tunnels[0].sources[0].fetchVia).toBe("b");

    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    await dialog.getByRole("button", { name: "Fetch through" }).click();
    await item(page, "").click();
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(tunnels.sourceRow("a", "Provider").locator("[data-fetch-via]")).toHaveCount(0);
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(2);
    expect("fetchVia" in daemon.puts[1].tunnels[0].sources[0]).toBe(false);
  });

  test("router routes are per subscription and can be reset to the tunnel uplink", async ({
    page,
  }) => {
    const { daemon, tunnels } = await open(page, SUB);
    const row = tunnels.sourceRow("a", "Provider");
    const dialog = page.getByRole("dialog");
    for (const via of ["wan", ""]) {
      await row.getByRole("button", { name: "Edit" }).click();
      const selector = dialog.getByRole("button", { name: "Fetch through" });
      await expect(selector).toContainText(via ? "Tunnel uplink" : "Router routes");
      await selector.click();
      await item(page, via).click();
      await dialog.getByRole("button", { name: "Apply" }).click();
      const badge = row.locator("[data-fetch-via]");
      if (via) await expect(badge).toHaveText("Router routes");
      else await expect(badge).toHaveCount(0);
      await tunnels.save.click();
      await expect.poll(() => daemon.puts.length).toBe(via ? 1 : 2);
      const source = daemon.puts[via ? 0 : 1].tunnels[0].sources[0];
      if (via) expect(source.fetchVia).toBe("wan");
      else expect("fetchVia" in source).toBe(false);
    }
  });

  test("a route reason names the target as the page does", async ({ page }) => {
    const { daemon, tunnels } = await open(page, { ...SUB, fetchVia: "b" });
    daemon.states = [
      state("a", "tunvless0", { subscriptions: [subState("tunnel b is not up")] }),
      state("b", "tunvless1", { status: "off" }),
    ];
    await expect(tunnels.sourceRow("a", "Provider")).toContainText(
      "error: tunnel tunvless1 is not up",
    );
  });

  test("a saved route that is gone stays chosen and marked", async ({ page }) => {
    const { daemon, tunnels } = await open(page, { ...SUB, fetchVia: "iface:eth9" });
    await expect(tunnels.sourceRow("a", "Provider").locator("[data-fetch-via]")).toHaveText(
      "via eth9",
    );
    await tunnels.sourceRow("a", "Provider").getByRole("button", { name: "Edit" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("button", { name: "Fetch through" })).toContainText("eth9");
    await dialog.getByRole("button", { name: "Fetch through" }).click();
    await expect(item(page, "iface:eth9")).toContainText("not on the router");
    await page.keyboard.press("Escape");
    await dialog.getByRole("button", { name: "Apply" }).click();
    await expect(tunnels.save).toHaveClass(/inactive/);
    expect(daemon.puts).toHaveLength(0);
  });
});

test.describe("Node selection", () => {
  test("switching node selection updates failback, timeout, and custom check URLs", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await expect(card.getByRole("switch", { name: "Return to the first nodes" })).toBeVisible();
    await card.getByRole("button", { name: "Node selection" }).click();
    await page.locator('[data-select-item][data-value="latency"]').click();
    await expect(card.getByRole("switch", { name: "Return to the first nodes" })).toHaveCount(0);
    await tunnels.more("a");
    await expect(card.getByLabel("Connect timeout")).toHaveValue("5");
    await expect(card.getByLabel("Active node check")).toBeVisible();
    await expect(card.getByLabel("Accepted HTTP codes")).toHaveCount(0);
    const urls = card.getByLabel("Custom check URLs");
    await urls.fill("https://a.test/\nhttp://b.test/204");
    await expect(card.getByLabel("Accepted HTTP codes")).toBeVisible();
    await card.getByLabel("Accepted HTTP codes").fill("200-299");
    const before1 = daemon.interfaceFetches;
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    await expect.poll(() => daemon.interfaceFetches).toBeGreaterThan(before1);
    await expect(tunnels.save).toHaveClass(/inactive/);
    const put = daemon.puts[0].tunnels[0];
    expect(put.select).toBe("latency");
    expect(put.failback).toBe(false);
    expect(put.advanced.timeout).toBe(5);
    expect(put.checkUrls).toEqual(["https://a.test/", "http://b.test/204"]);
    expect(put.checkStatus).toBe("200-299");
    expect("idleTimeout" in put).toBe(false);

    await card.getByRole("button", { name: "Node selection" }).click();
    await page.locator('[data-select-item][data-value="order"]').click();
    await expect(card.getByLabel("Connect timeout")).toHaveValue("8");
    await expect(card.getByLabel("Active node check")).toHaveCount(0);
    await expect(card.getByRole("switch", { name: "Return to the first nodes" })).toBeChecked();
    await card.getByLabel("Idle pause").fill("0");
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(2);
    expect(daemon.puts[1].tunnels[0].select).toBe("order");
    expect(daemon.puts[1].tunnels[0].selectedCheckInterval).toBe(0);
    expect(daemon.puts[1].tunnels[0].tolerance).toBe(50);
    expect(daemon.puts[1].tunnels[0].failback).toBe(true);
    expect(daemon.puts[1].tunnels[0].advanced.timeout).toBe(8);
    expect(daemon.puts[1].tunnels[0].idleTimeout).toBe(0);
  });

  test("the idle pause placeholder shows the daemon's default for a long interval", async ({
    page,
  }) => {
    await stubDaemon(page, {
      tunnels: [
        tunnel("a", "tunvless0", {
          sources: [SUB, LINK],
          select: "latency",
          interval: 3600,
          failback: false,
        }),
        tunnel("b", "tunvless1", {
          sources: [SUB, LINK],
          select: "latency",
          interval: 60,
          failback: false,
        }),
      ],
      states: [state("a", "tunvless0"), state("b", "tunvless1")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await tunnels.more("a");
    await expect(tunnels.card("a").getByLabel("Idle pause")).toHaveAttribute("placeholder", "3600");
    await tunnels.expand("b");
    await tunnels.more("b");
    await expect(tunnels.card("b").getByLabel("Idle pause")).toHaveAttribute("placeholder", "1800");
  });

  test("switching speed selection on takes node selection by latency and saves the settings", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await card.getByRole("button", { name: "Connection reset" }).click();
    await page.locator('[data-select-item][data-value="degraded"]').click();
    await expect(card.getByLabel("Test file")).toHaveCount(0);
    await expect(card.getByText("Turning it on switches node selection")).toBeVisible();
    await tunnels.speedMode("a", "Prefer faster nodes");
    await expect(card.getByText("Turning it on switches node selection")).toHaveCount(0);
    await card.getByLabel("Test file").fill("http://cdn.test/probe.bin");
    await expect(card.getByRole("button", { name: "Node selection" })).toContainText("By latency");
    await expect(card.getByRole("switch", { name: "Return to the first nodes" })).toHaveCount(0);
    await expect(
      card.getByText("By order is unavailable while choosing by speed is on"),
    ).toBeVisible();
    await card.getByRole("button", { name: "Node selection" }).click();
    await expect(page.locator('[data-select-item][data-value="order"]')).toHaveAttribute(
      "data-disabled",
      "",
    );
    await page.keyboard.press("Escape");
    await tunnels.more("a");
    await expect(card.getByLabel("Connect timeout")).toHaveValue("5");
    await expect(card.getByLabel("Ignore a difference up to")).toHaveCount(0);
    await tunnels.fineTuning("a");
    await expect(card.getByLabel("Ignore a difference up to")).toBeVisible();
    await expect(card.getByLabel("Minimum speed")).toHaveCount(0);
    await tunnels.speedMode("a", "Only nodes above a minimum");
    await expect(card.getByLabel("Ignore a difference up to")).toHaveCount(0);
    await expect(card.getByLabel("Avoid nodes slower than")).toHaveCount(0);
    await expect(card.getByLabel("Minimum speed")).toHaveValue("50");
    await card.getByRole("switch", { name: "Watch the node in use" }).click();
    await expect(card.getByLabel("Measure the node in use every")).toBeVisible();
    const before1 = daemon.interfaceFetches;
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    await expect.poll(() => daemon.interfaceFetches).toBeGreaterThan(before1);
    await expect(tunnels.save).toHaveClass(/inactive/);
    const put = daemon.puts[0].tunnels[0];
    expect(put.select).toBe("latency");
    expect(put.interrupt).toBe("degraded");
    expect(put.bandwidth.url).toBe("http://cdn.test/probe.bin");
    expect(put.bandwidth.strategy).toBe("qualify");
    expect(put.bandwidth.minMbps).toBe(50);
    expect(put.bandwidth.adaptive).toBe(true);
    expect("selectedInterval" in put.bandwidth).toBe(false);

    await tunnels.speedMode("a", "Turned off");
    await expect(card.getByRole("button", { name: "Node selection" })).toContainText("By latency");
    await expect(card.getByLabel("Daily traffic limit")).toHaveCount(0);
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(2);
    expect("bandwidth" in daemon.puts[1].tunnels[0]).toBe(false);
    expect(daemon.puts[1].tunnels[0].select).toBe("latency");
  });

  test("speed selection keeps a custom timeout and flags a bad period of the node in use", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [
        tunnel("a", "tunvless0", {
          sources: [SUB, LINK],
          advanced: { ca: "", insecure: false, timeout: 12, kernelTcp: false, fingerprint: "" },
        }),
      ],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.speedMode("a", "Prefer faster nodes");
    await card.getByLabel("Test file").fill("http://cdn.test/p.bin");
    await tunnels.more("a");
    await expect(card.getByLabel("Connect timeout")).toHaveValue("12");
    await tunnels.fineTuning("a");
    await card.getByLabel("Avoid nodes slower than").fill("0");
    await card.getByLabel("Measure all nodes again every").fill("300");
    await card.getByRole("switch", { name: "Watch the node in use" }).click();
    await expect(card.getByLabel("Measure the node in use every")).toHaveAttribute(
      "aria-invalid",
      "false",
    );
    await expect(card.getByLabel("Measure the node in use every")).toHaveAttribute(
      "placeholder",
      "10800",
    );
    await card.getByLabel("Measure the node in use every").fill("400");
    await expect(card.getByLabel("Measure the node in use every")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    await card.getByLabel("Measure the node in use every").fill("300");
    await expect(card.getByLabel("Measure the node in use every")).toHaveAttribute(
      "aria-invalid",
      "false",
    );
    const before1 = daemon.interfaceFetches;
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    await expect.poll(() => daemon.interfaceFetches).toBeGreaterThan(before1);
    await expect(tunnels.save).toHaveClass(/inactive/);
    expect(daemon.puts[0].tunnels[0].bandwidth.minMbps).toBe(0);
    expect(daemon.puts[0].tunnels[0].bandwidth.selectedInterval).toBe(300);

    await tunnels.speedMode("a", "Only nodes above a minimum");
    await expect(card.getByLabel("Minimum speed")).toHaveValue("50");
    await card.getByLabel("Minimum speed").fill("");
    const before2 = daemon.interfaceFetches;
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(2);
    await expect.poll(() => daemon.interfaceFetches).toBeGreaterThan(before2);
    await expect(tunnels.save).toHaveClass(/inactive/);
    expect("minMbps" in daemon.puts[1].tunnels[0].bandwidth).toBe(false);

    await card.getByRole("switch", { name: "Watch the node in use" }).click();
    await expect(card.getByLabel("Measure the node in use every")).toHaveCount(0);
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(3);
    expect(daemon.puts[2].tunnels[0].bandwidth.adaptive).toBe(false);
    expect("selectedInterval" in daemon.puts[2].tunnels[0].bandwidth).toBe(false);
  });

  test("the daily limit is saved and marked when below one measurement", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK], select: "latency" })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.speedMode("a", "Prefer faster nodes");
    await card.getByLabel("Test file").fill("http://cdn.test/p.bin");
    const limit = card.getByLabel("Daily traffic limit");
    await expect(limit).toHaveValue("256");
    await expect(card.getByTestId("speed-spend")).toHaveCount(0);
    await tunnels.fineTuning("a");
    await expect(card.getByLabel("Traffic per measurement")).toHaveValue("8");
    await card.getByLabel("Traffic per measurement").fill("64");
    await limit.fill("63");
    await expect(limit).toHaveAttribute("aria-invalid", "true");
    await limit.fill("64");
    await expect(limit).toHaveAttribute("aria-invalid", "false");
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].tunnels[0].bandwidth.budgetMiB).toBe(64);
  });

  test.describe("the spend of the day", () => {
    test.use({ timezoneId: "Europe/Moscow" });

    test("the block shows the spend, a running measurement and a used up limit", async ({
      page,
    }) => {
      const bandwidth = { url: "http://cdn.test/p.bin", strategy: "throughput" };
      const at = (spentMiB: number, running: boolean) => [
        state("a", "tunvless0", {
          bandwidth: { running, mode: running ? "full" : "", spentMiB, budgetMiB: 256 },
        }),
      ];
      const daemon = await stubDaemon(page, {
        tunnels: [tunnel("a", "tunvless0", { sources: [SUB], select: "latency", bandwidth })],
        states: at(0, false),
      });
      const tunnels = new TunnelsPage(page);
      await tunnels.open();
      await tunnels.expand("a");
      const spend = tunnels.card("a").getByTestId("speed-spend");
      const bar = spend.getByRole("progressbar");
      await expect(spend).toContainText("Nothing measured yet");
      daemon.states = at(64, true);
      await expect(spend).toContainText("Today: 64 of 256 MiB");
      await expect(spend).toContainText("Measuring now");
      await expect(bar).toHaveAttribute("aria-valuenow", "25");
      daemon.states = at(240, false);
      await expect(spend).toContainText("Today: 240 of 256 MiB");
      await expect(spend).toContainText("Nothing measured yet");
      daemon.states = at(250, false);
      await expect(spend).toContainText("The limit is used up, measuring goes on at 03:00");
      await expect(spend).not.toContainText("Measuring now");
    });
  });

  test("speed selection without a test file is not saved and says why at the field", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB, LINK] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.speedMode("a", "Prefer faster nodes");
    await tunnels.save.click();
    const file = card.locator(".row").filter({ has: page.getByLabel("Test file") });
    await expect(file).toContainText("Enter the address of a test file");
    await expect(card.getByLabel("Test file")).toHaveAttribute("aria-invalid", "true");
    expect(daemon.puts).toHaveLength(0);
    await expect(card.getByRole("button", { name: "Fine tuning" })).toBeVisible();
    await expect(card.getByLabel("Traffic per measurement")).toHaveCount(0);
  });

  test("each mode keeps its own minimum speed while the card is open", async ({ page }) => {
    const bandwidth = { url: "http://cdn.test/p.bin", strategy: "throughput", minMbps: 30 };
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB], select: "latency", bandwidth })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.fineTuning("a");
    await expect(card.getByLabel("Avoid nodes slower than")).toHaveValue("30");
    await tunnels.speedMode("a", "Only nodes above a minimum");
    await expect(card.getByLabel("Minimum speed")).toHaveValue("30");
    await card.getByLabel("Minimum speed").fill("80");
    await tunnels.speedMode("a", "Turned off");
    await expect(card.getByLabel("Test file")).toHaveCount(0);
    await tunnels.speedMode("a", "Prefer faster nodes");
    await expect(card.getByLabel("Test file")).toHaveValue("http://cdn.test/p.bin");
    await expect(card.getByLabel("Avoid nodes slower than")).toHaveValue("30");
    await expect(tunnels.save).toHaveClass(/inactive/);
  });

  test("a refusal of a folded speed setting opens the fold and stands at its field", async ({
    page,
  }) => {
    const bandwidth = { url: "http://cdn.test/p.bin", strategy: "throughput" };
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { sources: [SUB], select: "latency", bandwidth })],
      states: [state("a", "tunvless0")],
    });
    daemon.putAnswer = (_body, route) =>
      route.fulfill({
        status: 400,
        json: {
          error: "whole seconds, 1s..60s",
          field: "bandwidth.timeout",
          tunnel: "a",
        },
      });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    const field = card.getByLabel("Longest single measurement");
    await expect(field).toHaveCount(0);
    await card.getByLabel("Daily traffic limit").fill("300");
    await tunnels.save.click();
    await expect(field).toBeVisible();
    await expect(
      card.locator(".row").filter({ has: page.getByLabel("Longest single measurement") }),
    ).toContainText("whole seconds, 1s..60s");
    await tunnels.fineTuning("a");
    await expect(field).toHaveCount(0);
  });

  const BW = {
    url: "http://cdn.test/p.bin",
    strategy: "throughput",
    minMbps: 10,
    speedTolerance: 30,
    interval: 7200,
    timeout: 5,
    sampleMiB: 2,
    confirmations: 3,
    budgetMiB: 32,
    adaptive: true,
    selectedInterval: 1200,
  };
  const bySpeed = (bandwidth: object, extra = {}) =>
    tunnel("a", "tunvless0", {
      sources: [SUB],
      select: "latency",
      failback: false,
      bandwidth,
      ...extra,
    });

  test("retyping the test file keeps every other speed setting", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [bySpeed(BW)],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const file = tunnels.card("a").getByLabel("Test file");
    await file.fill("");
    await file.pressSequentially("http://cdn.test/b.bin");
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].tunnels[0].bandwidth).toEqual({ ...BW, url: "http://cdn.test/b.bin" });
  });

  test("a letter typed into the test file and deleted leaves nothing to save", async ({ page }) => {
    const advanced = {
      ca: "",
      insecure: false,
      timeout: 8,
      kernelTcp: false,
      fingerprint: "",
    };
    await stubDaemon(page, {
      tunnels: [bySpeed(BW, { failback: true, advanced })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    await tunnels.card("a").getByLabel("Test file").pressSequentially("x");
    await expect(tunnels.save).not.toHaveClass(/inactive/);
    await page.keyboard.press("Backspace");
    await expect(tunnels.save).toHaveClass(/inactive/);
  });

  test("an emptied speed setting is marked and takes its old value back", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [bySpeed(BW)],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.fineTuning("a");
    for (const [label, value] of [
      ["Daily traffic limit", "32"],
      ["Ignore a difference up to", "30"],
      ["Measure all nodes again every", "7200"],
      ["Longest single measurement", "5"],
      ["Traffic per measurement", "2"],
      ["Slow results before leaving a node", "3"],
    ]) {
      const field = card.getByLabel(label);
      await field.fill("");
      await expect(field).toHaveAttribute("aria-invalid", "true");
      const edge = await field.evaluate((el) => {
        const { outlineStyle, outlineColor, borderColor } = getComputedStyle(el);
        return { outlineStyle, outlineColor, borderColor };
      });
      expect(edge.outlineStyle).toBe("solid");
      expect(edge.outlineColor).toBe(edge.borderColor);
      await expect(tunnels.save).toHaveClass(/inactive/);
      await field.blur();
      await expect(field).toHaveValue(value);
      await expect(field).toHaveAttribute("aria-invalid", "false");
    }
    await card.getByLabel("Avoid nodes slower than").fill("");
    await card.getByLabel("Measure the node in use every").fill("");
    await tunnels.save.click();
    await expect.poll(() => daemon.puts.length).toBe(1);
    const { minMbps: _min, selectedInterval: _watch, ...rest } = BW;
    expect(daemon.puts[0].tunnels[0].bandwidth).toEqual(rest);
  });

  test("a look at the minimum mode leaves no minimum behind", async ({ page }) => {
    const { minMbps: _min, ...bandwidth } = BW;
    await stubDaemon(page, {
      tunnels: [bySpeed(bandwidth)],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    await tunnels.speedMode("a", "Only nodes above a minimum");
    await expect(card.getByLabel("Minimum speed")).toHaveValue("50");
    await tunnels.speedMode("a", "Prefer faster nodes");
    await tunnels.fineTuning("a");
    await expect(card.getByLabel("Avoid nodes slower than")).toHaveValue("");
    await expect(tunnels.save).toHaveClass(/inactive/);
  });

  test("the block tells what the daily limit allows", async ({ page }) => {
    const { selectedInterval: _watch, ...bandwidth } = { ...BW, sampleMiB: 8, budgetMiB: 256 };
    await stubDaemon(page, {
      tunnels: [bySpeed(bandwidth, { exclude: ["0000000a:C"] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const card = tunnels.card("a");
    const rowOf = (label: string) => card.locator(".row").filter({ has: page.getByLabel(label) });
    const limit = rowOf("Daily traffic limit");
    await expect(limit).toContainText("Each tunnel has its own");
    await expect(limit).toContainText("Nodes: 2. Measuring them all spends about 16 MiB");
    await tunnels.fineTuning("a");
    const watch = rowOf("Measure the node in use every");
    await expect(watch).toContainText("Empty: 3 h");
    await expect(card.getByLabel("Measure the node in use every")).toHaveAttribute(
      "placeholder",
      "10800",
    );
    await expect(watch).not.toContainText("With this daily limit");
    await card.getByLabel("Measure the node in use every").fill("600");
    await expect(watch).toContainText("With this daily limit it comes to once every 3 h");
    const every = rowOf("Measure all nodes again every");
    await expect(every).not.toContainText("With this daily limit");
    await card.getByLabel("Measure all nodes again every").fill("3600");
    await expect(every).toContainText("With this daily limit it comes to once every 2 h");
    const idle = "Has no effect while the daily limit covers fewer than 4 measurements";
    await expect(card.getByText(idle)).toHaveCount(0);
    await card.getByLabel("Daily traffic limit").fill("31");
    await expect(rowOf("Watch the node in use")).toContainText(idle);
    await expect(watch).not.toContainText("Empty");
    await card.getByLabel("Daily traffic limit").fill("8");
    await expect(limit).toContainText("Nodes: 2, measurements a day within the limit: 1.");
  });

  test("a desync tunnel offers no speed selection", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0", { desync: true, sources: [] })],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const card = tunnels.card("a");
    await card.getByRole("button", { name: "Expand", exact: true }).click();
    await expect(card.getByText("TCP through the kernel")).toBeVisible();
    await expect(card.getByText("Choose by speed")).toHaveCount(0);
  });

  const LONG = "Германия-1 Франкфурт [FAST] premium x10";
  const measured = (name: string, extra = {}) => ({
    key: `0000000a:${name}`,
    name,
    source: "Provider",
    state: "reserve",
    since: 0,
    check: { ok: true, handshakeMs: 230, firstByteMs: 1400, at: 1, ageS: 5 },
    ...extra,
  });
  const speed = (mbps: number, reason = {}) => ({
    speed: { mbps, admitted: mbps >= 50, measuredAt: 1, ageS: 7300, ...reason },
  });

  const HOST = "speedtest.provider.example";
  const CERT = "the certificate does not match the name";

  for (const width of [1280, 1000, 981, 980, 768, 710, 360]) {
    test(`the measured speed of a node fits its row at ${width} px and only with speed selection`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: 844 });
      const nodes = [
        measured(LONG, speed(1187.4)),
        measured("B", speed(0, { why: "incomplete download", code: "bw_incomplete" })),
        measured("C"),
        measured("D", speed(6.3)),
        measured("E", speed(0, { why: `TLS with ${HOST} failed: ${CERT}`, code: "bw_tls" })),
      ];
      const bandwidth = { url: "http://cdn.test/p.bin", strategy: "qualify" };
      await stubDaemon(page, {
        nodes: nodes.map(({ key, name, source }) => ({ key, name, source })),
        tunnels: [
          tunnel("a", "tunvless0", { sources: [SUB, LINK], select: "latency", bandwidth }),
          tunnel("b", "tunvless1", { sources: [SUB, LINK] }),
        ],
        states: [state("a", "tunvless0", { nodes }), state("b", "tunvless1", { nodes })],
      });
      const tunnels = new TunnelsPage(page);
      if (width < 700) await tunnels.openOnPhone();
      else await tunnels.open();
      await tunnels.expand("a");
      const card = tunnels.card("a");
      const cells = card.getByTestId("auto-speed");
      await expect(cells).toHaveText([
        /^\s*1187 Mbit\/s\s*measured 2 h ago$/,
        /^\s*failed\s*the download broke off or gave less than 1 MiB\s*measured 2 h ago$/,
        /^\s*not yet\s*$/,
        /^\s*6\.3 Mbit\/s\s*Below the set minimum of 50 Mbit\/s\s*measured 2 h ago$/,
        /^\s*failed\s*file server: TLS with speedtest\.provider\.example failed: the certificate does not match the name\s*measured 2 h ago$/,
      ]);
      const label = (cell: Locator) =>
        cell.evaluate((el) => getComputedStyle(el, "::before").content);
      const own = width > 980 ? "none" : '"Auto-measured"';
      expect(await label(cells.first())).toBe(own);
      expect(await label(card.getByTestId("hand-speed").first())).toBe(
        width > 980 ? "none" : '"By hand ↓/↑"',
      );
      await expect(card.locator(".table .head").getByText("By hand ↓/↑")).toHaveCount(
        width > 980 ? 1 : 0,
      );
      const name = await tunnels.nodeRows("a").first().locator(".nm").boundingBox();
      expect(name!.width).toBeGreaterThan(110);
      for (const el of await card.locator(".node > div").all()) {
        const [inner, outer] = await el.evaluate((d) => [d.scrollWidth, d.clientWidth]);
        expect(inner).toBeLessThanOrEqual(outer);
      }
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
        width,
      );
      await tunnels.expand("b");
      await expect(tunnels.nodeRows("b")).toHaveCount(5);
      await expect(tunnels.card("b").getByTestId("auto-speed")).toHaveCount(0);
      await expect(tunnels.card("b").locator(".table .head")).toHaveCount(width > 700 ? 1 : 0);
    });
  }

  test("a node promises a measurement only while its tunnel is up and it is not excluded", async ({
    page,
  }) => {
    const nodes = [measured("A"), measured("B")];
    const daemon = await stubDaemon(page, {
      nodes: nodes.map(({ key, name, source }) => ({ key, name, source })),
      tunnels: [bySpeed(BW, { exclude: ["0000000a:B"] })],
      states: [state("a", "tunvless0", { nodes })],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.expand("a");
    const cells = tunnels.card("a").getByTestId("auto-speed");
    await expect(cells).toHaveText(["not yet", "—"]);
    daemon.states = [state("a", "tunvless0", { status: "off", nodes })];
    await expect(cells).toHaveText(["—", "—"]);
  });
});
