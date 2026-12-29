import { expect, test, type Page, type Route } from "@playwright/test";

import { state, stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const SUB = {
  id: "s1",
  kind: "subscription",
  name: "Provider",
  url: "https://sub.example/feed",
  interval: 21600,
};

const LONG =
  "Нидерланды Амстердам 2 · резервный канал провайдера с очень длинным названием для проверки переноса строк";

type Json = Record<string, any>;

const NODES: Json[] = [
  {
    key: "0000000a:A",
    name: "A",
    source: "Provider",
    info: {
      host: "de1.example.net",
      port: 443,
      proto: "vless",
      transport: "xhttp",
      mode: "stream-one",
      path: "/api/v2",
      hostHeader: "cdn.example.net",
      security: "reality",
      sni: "www.example.org",
      fp: "firefox",
      flow: "xtls-rprx-vision",
    },
  },
  {
    key: "0000000a:B",
    name: "B",
    source: "Provider",
    info: {
      host: "2001:db8::7",
      port: 8443,
      proto: "hysteria2",
      security: "tls",
      sni: "fi.example.net",
      alpn: "h3",
      obfs: "salamander",
      ports: "20000-30000",
      insecure: true,
    },
  },
  {
    key: "0000000a:C",
    name: "C",
    source: "Provider",
    info: { host: "c.example.net", port: 443, proto: "vless", transport: "ws", security: "tls" },
  },
  {
    key: "0000000a:D",
    name: "D",
    source: "Provider",
    skipReason: "unsupported transport: kcp",
  },
];

const nodeStates = (active: string, extra: Record<string, Record<string, unknown>> = {}) =>
  NODES.map((n) => ({
    key: n.key,
    name: n.name,
    source: n.source,
    state: n.skipReason ? "skipped" : n.name === active ? "active" : "reserve",
    since: 0,
    check: { ok: true, handshakeMs: 40, firstByteMs: 60, at: 1790000000, ageS: 5 },
    ...extra[n.name],
  }));

const failed = (code = "probe_timeout") => ({
  state: "down",
  check: { ok: true, handshakeMs: 30, firstByteMs: 50, at: 1790000101, ageS: 0 },
  hand: { ok: false, at: 1790000100, ageS: 0, why: "no answer", code },
});

const live = (active: string, extra: Record<string, Record<string, unknown>> = {}) => [
  state("a", "tunvless0", { nodes: nodeStates(active, extra), active: [active] }),
];

async function opened(page: Page, extra: Json = {}, nodes = NODES) {
  const daemon = await stubDaemon(page, {
    tunnels: [tunnel("a", "tunvless0", { sources: [SUB], ...extra })],
    states: live("A"),
    nodes,
  });
  const tunnels = new TunnelsPage(page);
  return { daemon, tunnels };
}

async function onDesk(page: Page, extra: Json = {}, nodes = NODES) {
  const { daemon, tunnels } = await opened(page, extra, nodes);
  await tunnels.open();
  await tunnels.expand("a");
  await expect(tunnels.nodeRows("a")).toHaveCount(nodes.length);
  return { daemon, tunnels };
}

const row = (tunnels: TunnelsPage, name: string) =>
  tunnels.nodeRows("a").filter({ has: tunnels.page.locator(".name", { hasText: name }) });

const info = (tunnels: TunnelsPage, name: string) =>
  row(tunnels, name).getByRole("button", { name: `Details of ${name}`, exact: true });

const named = (tunnels: TunnelsPage, name: string) =>
  row(tunnels, name).getByRole("button", { name, exact: true });

const facts = (page: Page) =>
  page
    .getByRole("dialog")
    .locator("dl")
    .evaluate((dl) => {
      const cells = [...dl.children].map((c) => c.textContent?.trim() ?? "");
      return cells.reduce<string[][]>(
        (pairs, cell, i) => (i % 2 ? (pairs.at(-1)!.push(cell), pairs) : [...pairs, [cell]]),
        [],
      );
    });

const switchButton = (page: Page) =>
  page.getByRole("dialog").getByRole("button", { name: "Switch to this node" });

test.describe("Node card", () => {
  test("opens by the info button and by the name, with the mouse and the keyboard", async ({
    page,
  }) => {
    const { tunnels } = await onDesk(page);
    const dialog = page.getByRole("dialog");

    await info(tunnels, "A").click();
    await expect(dialog.getByRole("heading", { name: "A" })).toBeVisible();
    expect(await facts(page)).toEqual([
      ["Address", "de1.example.net:443"],
      ["Protocol", "VLESS"],
      ["Transport", "XHTTP, stream-one"],
      ["Path", "/api/v2"],
      ["Host", "cdn.example.net"],
      ["Security", "REALITY"],
      ["SNI", "www.example.org"],
      ["Fingerprint", "firefox"],
      ["Flow", "xtls-rprx-vision"],
    ]);
    await expect(dialog).toContainText("Provider · active · 100 ms");
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);

    await named(tunnels, "B").click();
    await expect(dialog.getByRole("heading", { name: "B" })).toBeVisible();
    await dialog.getByRole("button", { name: "Close", exact: true }).last().click();
    await expect(dialog).toHaveCount(0);
    await expect(named(tunnels, "B")).toBeFocused();

    await named(tunnels, "C").focus();
    await page.keyboard.press("Enter");
    await expect(dialog.getByRole("heading", { name: "C" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(named(tunnels, "C")).toBeFocused();

    await expect(info(tunnels, "B")).toHaveAttribute("tabindex", "-1");
    await named(tunnels, "B").focus();
    await page.keyboard.press("Space");
    await expect(dialog.getByRole("heading", { name: "B" })).toBeVisible();
    expect(await facts(page)).toEqual([
      ["Address", "[2001:db8::7]:8443, port hopping 20000-30000"],
      ["Protocol", "Hysteria2"],
      ["Security", "TLS"],
      ["SNI", "fi.example.net"],
      ["ALPN", "h3"],
      ["Obfuscation", "salamander"],
    ]);
    await expect(dialog).toContainText("The node's certificate is not checked");
  });

  test("a skipped node shows its reason without parameters and offers no switch", async ({
    page,
  }) => {
    const { tunnels } = await onDesk(page);
    await info(tunnels, "D").click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator("[data-node-skip]")).toHaveText("unsupported transport: kcp");
    await expect(dialog.locator("dl")).toHaveCount(0);
    await expect(dialog.locator("[data-node-gate]")).toHaveText("The tunnel cannot use this node");
    await expect(switchButton(page)).toHaveCount(0);
  });

  test("the active first node says so instead of a button", async ({ page }) => {
    const { tunnels } = await onDesk(page);
    await info(tunnels, "A").click();
    await expect(page.locator("[data-node-gate]")).toHaveText(
      "The tunnel already works through this node",
    );
    await expect(switchButton(page)).toHaveCount(0);
  });

  test("a latency tunnel chooses by itself and offers no switch", async ({ page }) => {
    const { tunnels } = await onDesk(page, { select: "latency", failback: false });
    await info(tunnels, "B").click();
    await expect(page.locator("[data-node-gate]")).toHaveText(
      "The tunnel picks its nodes by latency itself",
    );
    await expect(switchButton(page)).toHaveCount(0);
  });

  test("a switch sends the key, waits, and closes with a toast once the node is active", async ({
    page,
  }) => {
    const { daemon, tunnels } = await onDesk(page);
    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect(
      page.getByRole("dialog").getByRole("button", { name: "Waiting for the node…" }),
    ).toBeVisible();
    expect(daemon.switches).toEqual([{ id: "a", body: { key: "0000000a:B" } }]);
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A", "C", "D"]);
    await expect(tunnels.save).toHaveClass(/inactive/);

    daemon.states = live("B");
    await expect(page.getByText("The tunnel switched to B")).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(tunnels.save).toHaveClass(/inactive/);
    expect(daemon.puts).toEqual([]);
  });

  test("a switch on a phone, with a long name on two lines beside its info button", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const nodes = [...NODES, { key: `0000000a:${LONG}`, name: LONG, source: "Provider" }];
    const { daemon, tunnels } = await opened(page, {}, nodes);
    await tunnels.openOnPhone();
    await tunnels.expand("a");
    await expect(tunnels.nodeRows("a")).toHaveCount(5);

    const long = tunnels.nodeRows("a").nth(4);
    const name = await long.locator(".name").boundingBox();
    const button = await info(tunnels, LONG).boundingBox();
    const lineHeight = (await tunnels.nodeRows("a").nth(0).locator(".name").boundingBox())!.height;
    expect(name!.height).toBeLessThanOrEqual(lineHeight * 2 + 1);
    expect(name!.height).toBeGreaterThan(lineHeight * 1.5);
    const end = await named(tunnels, LONG).evaluate((el) => {
      const rects = [...el.getClientRects()];
      const last = rects.at(-1)!;
      return { right: last.right, top: last.top, bottom: last.bottom };
    });
    expect(button!.x - end.right).toBeGreaterThanOrEqual(0);
    expect(button!.x - end.right).toBeLessThanOrEqual(6);
    expect(button!.y + button!.height / 2).toBeGreaterThan(end.top);
    expect(button!.y + button!.height / 2).toBeLessThan(end.bottom);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      390,
    );

    await info(tunnels, "C").click();
    const close = await page
      .getByRole("dialog")
      .getByRole("button", { name: "Close", exact: true })
      .last()
      .boundingBox();
    const go = await switchButton(page).boundingBox();
    expect(go!.y + go!.height).toBeLessThanOrEqual(close!.y);
    expect(Math.abs(go!.width - close!.width)).toBeLessThanOrEqual(1);
    expect(go!.width).toBeGreaterThan(300);
    expect(go!.height).toBeLessThan(close!.height * 1.5);
    await switchButton(page).click();
    expect(daemon.switches).toEqual([{ id: "a", body: { key: "0000000a:C" } }]);
    daemon.states = live("C");
    await expect(page.getByText("The tunnel switched to C")).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });

  test("a dirty draft keeps its edits through a switch and saves them with the new order", async ({
    page,
  }) => {
    const { daemon, tunnels } = await onDesk(page, { order: ["0000000a:A"] });
    await tunnels.card("a").getByRole("textbox", { name: "Leave out by name" }).fill("RU");
    await expect(tunnels.save).not.toHaveClass(/inactive/);

    await info(tunnels, "C").click();
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    daemon.states = live("C");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(tunnels.card("a").getByRole("textbox", { name: "Leave out by name" })).toHaveValue(
      "RU",
    );
    await expect(tunnels.save).not.toHaveClass(/inactive/);

    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].filterNot).toBe("RU");
    expect(daemon.puts[0].tunnels[0].order).toEqual(["0000000a:C", "0000000a:A"]);
  });

  test("a draft with its own order gets the key at its front", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    await tunnels.drag(row(tunnels, "C"), row(tunnels, "A"), "before");
    await expect(tunnels.nodeNames("a")).toHaveText(["C", "A", "B", "D"]);
    await expect(page.getByRole("dialog")).toHaveCount(0);

    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "C", "A", "D"]);
    daemon.states = live("B");
    await expect(page.getByRole("dialog")).toHaveCount(0);

    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].order).toEqual([
      "0000000a:B",
      "0000000a:C",
      "0000000a:A",
      "0000000a:D",
    ]);
  });

  test("a node that never answers: after 20 s the card says the tunnel stayed", async ({
    page,
  }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const { daemon, tunnels } = await onDesk(page);
    await info(tunnels, "B").click();
    await switchButton(page).click();
    const alert = page.getByRole("dialog").getByRole("alert");
    await page.clock.runFor(19000);
    await expect(
      page.getByRole("dialog").getByRole("button", { name: "Waiting for the node…" }),
    ).toBeVisible();
    await expect(alert).toHaveCount(0);
    await page.clock.runFor(3500);
    await expect(alert.locator("p")).toHaveText([
      "The node does not answer. The tunnel stayed on the previous node",
      "It moves to this node by itself once the node answers",
    ]);
    const colors = await alert
      .locator("p")
      .evaluateAll((ps) => ps.map((p) => getComputedStyle(p).color));
    expect(colors[0]).not.toBe(colors[1]);
    await expect(page.getByRole("dialog")).not.toContainText("New connections go through");
    await expect(
      page.getByRole("dialog").getByRole("button", { name: "Try again", exact: true }),
    ).toBeVisible();

    daemon.states = live("B");
    await page.clock.runFor(2500);
    await expect(page.getByText("The tunnel switched to B")).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });

  test("a failed check without the switch's mark is no failure", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const { daemon, tunnels } = await onDesk(page);
    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    daemon.states = live("A", {
      B: { state: "down", check: { ok: false, at: 1790000100, ageS: 0, why: "no answer" } },
    });
    await page.clock.runFor(6000);
    await tunnels.settle();
    await expect(page.getByRole("dialog").getByRole("alert")).toHaveCount(0);
    await expect(
      page.getByRole("dialog").getByRole("button", { name: "Waiting for the node…" }),
    ).toBeVisible();
  });

  test("failing polls through the timeout blame the router, never the node", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const { daemon, tunnels } = await onDesk(page);
    await info(tunnels, "B").click();
    await page.route("**/tunnels/state", (route) => route.abort());
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    await page.clock.runFor(21000);
    const alert = page.getByRole("dialog").getByRole("alert");
    await expect(alert).toHaveText("The router does not answer");
    await page.clock.runFor(30000);
    await expect(alert).toHaveText("The router does not answer");
  });

  test("a late answer to a closed card leaves the next card open", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    let release = () => {};
    const held = new Promise<void>((r) => (release = r));
    daemon.switchAnswer = async (_id, body, route) => {
      await held;
      await route.fulfill({ json: { order: [body.key], active: true } });
    };
    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await info(tunnels, "C").click();
    await expect(page.getByRole("dialog").getByRole("heading", { name: "C" })).toBeVisible();
    release();
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A", "C", "D"]);
    await expect(page.getByRole("dialog").getByRole("heading", { name: "C" })).toBeVisible();
    await expect(switchButton(page)).toBeVisible();
  });

  test("a card whose node leaves the preview closes with a toast", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    await info(tunnels, "B").click();
    daemon.nodes = NODES.filter((n) => n.name !== "B");
    daemon.states = [
      state("a", "tunvless0", {
        nodes: nodeStates("A"),
        active: ["A"],
        subscriptions: [
          {
            name: "Provider",
            nodes: 3,
            fetching: false,
            lastOk: 1790000500,
            lastTry: 0,
            error: "",
          },
        ],
      }),
    ];
    await expect(page.getByText("The node is gone from the tunnel")).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  });

  test("the switch's own failed check ends the wait at once, without failback no promise", async ({
    page,
  }) => {
    const { daemon, tunnels } = await onDesk(page, { failback: false });
    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    daemon.states = live("A", { B: failed() });
    await expect(page.getByRole("dialog").getByRole("alert").locator("p")).toHaveText([
      "The node does not answer. The tunnel stayed on the previous node",
    ]);
  });

  test("a node that fails the group's service check says so", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    daemon.states = live("A", { B: failed("service") });
    await expect(page.getByRole("dialog").getByRole("alert").locator("p").first()).toHaveText(
      "The node answers but does not pass the group's service check. The tunnel stayed on the previous node",
    );
  });

  test("a second quick attempt does not show the first one's failure", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page, { failback: false });
    await info(tunnels, "B").click();
    await switchButton(page).click();
    await expect.poll(() => daemon.switches.length).toBe(1);
    const old = live("A", { B: failed() });
    daemon.states = old;
    const alert = page.getByRole("dialog").getByRole("alert");
    await expect(alert).toHaveCount(1);

    let releasePost = () => {};
    const post = new Promise<void>((r) => (releasePost = r));
    daemon.switchAnswer = async (_id, body, route) => {
      await post;
      await route.fulfill({ json: { order: [body.key, "0000000a:A"], active: false } });
    };
    const held: Route[] = [];
    await page.route("**/tunnels/state", (route) => void held.push(route));
    await page.getByRole("dialog").getByRole("button", { name: "Try again", exact: true }).click();
    await expect(alert).toHaveCount(0);
    await expect.poll(() => held.length).toBeGreaterThan(0);
    const before = held.length;
    daemon.states = live("A");
    releasePost();
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A", "C", "D"]);
    await expect.poll(() => held.length).toBeGreaterThan(before);
    for (const route of held.splice(0, before)) await route.fulfill({ json: { tunnels: old } });
    await tunnels.settle();
    await expect(alert).toHaveCount(0);
    await expect(
      page.getByRole("dialog").getByRole("button", { name: "Waiting for the node…" }),
    ).toBeVisible();
    await page.unroute("**/tunnels/state");
    for (const route of held.splice(0)) await route.fallback();
    await tunnels.settle();
    await expect(alert).toHaveCount(0);
  });

  test("an answer that the node is already active closes at once", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    daemon.switchAnswer = (_id, _body, route) =>
      route.fulfill({ json: { order: ["0000000a:C"], active: true } });
    await info(tunnels, "C").click();
    await switchButton(page).click();
    await expect(page.getByText("The tunnel switched to C")).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(tunnels.nodeNames("a")).toHaveText(["C", "A", "B", "D"]);
  });

  test("a refusal of the router shows in words and changes nothing", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    daemon.switchAnswer = (_id, _body, route) =>
      route.fulfill({ status: 400, json: { error: "node is excluded", code: "excluded" } });
    await info(tunnels, "C").click();
    await switchButton(page).click();
    await expect(page.getByRole("dialog").getByRole("alert")).toHaveText("The node is excluded");
    await expect(tunnels.nodeNames("a")).toHaveText(["A", "B", "C", "D"]);
  });

  test("dragging by the grip still reorders and opens no card", async ({ page }) => {
    const { daemon, tunnels } = await onDesk(page);
    await tunnels.drag(row(tunnels, "B"), row(tunnels, "A"), "before");
    await expect(tunnels.nodeNames("a")).toHaveText(["B", "A", "C", "D"]);
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await tunnels.save.click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(daemon.puts[0].tunnels[0].order).toEqual([
      "0000000a:B",
      "0000000a:A",
      "0000000a:C",
      "0000000a:D",
    ]);
  });
});
