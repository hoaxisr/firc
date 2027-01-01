import { expect, test, type Page } from "@playwright/test";

import { signedIn } from "./pages/session";

type Answer = { status?: number; json: Record<string, unknown> };

const HOSTS = [
  { mac: "aa:00:00:00:00:01", name: "TV", ip: "192.168.1.5", ip6: [], active: true },
  { mac: "aa:00:00:00:00:02", name: "Laptop", ip: "192.168.1.6", ip6: [], active: true },
];

const VIDEO = { id: "0000000b", name: "Video" };

const GROUPS = [
  {
    id: VIDEO.id,
    name: VIDEO.name,
    interface: "tunvless0",
    enable: true,
    devices: { allow: [], deny: [] },
    resolve: { tunnel: true, server: "" },
    rules: [],
    lists: [{ id: "1a2b3c4d", url: "https://example.org/lists/video.lst", rulesTotal: 3 }],
    live: true,
  },
];

function conn(id: number, extra: Record<string, unknown> = {}) {
  return {
    id,
    proto: "tcp",
    family: 4,
    client: "192.168.1.5",
    port: 50000 + id,
    dstPort: 443,
    real: "142.250.1.1",
    fake: "198.18.0.5",
    name: "rr1.googlevideo.com",
    group: VIDEO,
    interface: "tunvless0",
    tunnel: { id: "t1", node: { key: "s:de", name: "Germany" } },
    down: 1000,
    up: 100,
    ...extra,
  };
}

const answer = (connections: unknown[], extra: Record<string, unknown> = {}): Answer => ({
  json: {
    firc: connections.length,
    past: 0,
    shown: connections.length,
    tookMs: 0,
    connections,
    ...extra,
  },
});

async function setup(
  page: Page,
  answers: (n: number, url: URL) => Answer | Promise<Answer>,
  rule: (url: URL, n: number) => Answer | Promise<Answer> = () => ({
    json: { rule: "googlevideo.com", type: "namespace" },
  }),
  path = "/journal/connections",
) {
  const daemon = { polls: [] as URL[], rules: [] as URL[] };
  await signedIn(page);
  await page.addInitScript(() => localStorage.setItem("locale", JSON.stringify({ value: "en" })));
  await page.clock.install({ time: new Date("2026-12-27T12:00:00Z") });
  await page.clock.pauseAt(new Date("2026-12-27T12:00:01Z"));
  await page.route(/\/api\/v1\//, (r) => r.abort());
  await page.route("**/interfaces", (r) => r.fulfill({ json: { interfaces: [] } }));
  await page.route(/\/subscriptions(\?.*)?$/, (r) => r.fulfill({ json: { subscriptions: [] } }));
  await page.route("**/system/resolvers", (r) => r.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (r) => r.fulfill({ json: { hosts: HOSTS } }));
  await page.route("**/system/policies", (r) => r.fulfill({ json: { policies: [] } }));
  await page.route(/\/system\/capture(\?.*)?$/, (r) => r.fulfill({ json: { running: false } }));
  await page.route(/\/system\/events(\?.*)?$/, (r) =>
    r.fulfill({ json: { events: [], next: 0, dropped: 0, boot: "b1" } }),
  );
  await page.route(/\/groups(\?.*)?$/, (r) => r.fulfill({ json: { groups: GROUPS } }));
  await page.route(/\/system\/connections\/rule\?/, async (r) => {
    const url = new URL(r.request().url());
    daemon.rules.push(url);
    const a = await rule(url, daemon.rules.length);
    await r.fulfill({ status: a.status ?? 200, json: a.json }).catch(() => {});
  });
  await page.route(/\/system\/connections\?/, async (r) => {
    const url = new URL(r.request().url());
    daemon.polls.push(url);
    const n = daemon.polls.length;
    const a = await answers(n, url);
    await r.fulfill({ status: a.status ?? 200, json: { at: n * 2000, ...a.json } }).catch(() => {});
  });
  await page.goto(path);
  return daemon;
}

const rowOf = (page: Page, text: string) => page.locator(".item").filter({ hasText: text });
const order = (page: Page) => page.locator(".body > .item:not(.kid) .dom").allInnerTexts();
const later = (ms: number, a: Answer) =>
  new Promise<Answer>((done) => setTimeout(() => done(a), ms));
const pointerAway = (page: Page) => page.mouse.move(1, 1);
const blur = (page: Page) => page.evaluate(() => (document.activeElement as HTMLElement)?.blur());

test("the connections tab has its own address and asks firc's connections first", async ({
  page,
}) => {
  const daemon = await setup(page, () => answer([conn(1)]), undefined, "/journal");
  await page.getByRole("tab", { name: "Connections" }).click();
  await expect(page).toHaveURL(/\/journal\/connections$/);
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  expect(daemon.polls[0].searchParams.get("scope")).toBe("firc");
  await page.getByRole("button", { name: "All connections" }).click();
  await expect.poll(() => daemon.polls.at(-1)?.searchParams.get("scope")).toBe("all");
});

test("speed shows from the second answer, from the bytes between the two", async ({ page }) => {
  await setup(page, (n) => answer([conn(1, { down: n === 1 ? 1000 : 251000, up: 100 })]));
  const speed = rowOf(page, "rr1.googlevideo.com").locator(".sp");
  await expect(speed).toContainText("↓ —");
  await page.clock.runFor(2000);
  await expect(speed.locator(".dn")).toHaveText("↓ 1 Mbit/s");
  await expect(speed.locator(".up")).toHaveText("↑ 0 Kbit/s");
});

test("an opened row asks its rule once and names the type and the list", async ({ page }) => {
  const daemon = await setup(
    page,
    () => answer([conn(1)]),
    () => ({ json: { rule: "googlevideo.com", type: "namespace", list: "1a2b3c4d" } }),
  );
  await rowOf(page, "rr1.googlevideo.com").locator(".crow").click();
  const details = rowOf(page, "rr1.googlevideo.com").locator(".details");
  await expect(details.locator(".rule")).toHaveText(
    /googlevideo\.com\s*Namespace\s*list video\.lst/,
  );
  await page.clock.runFor(6000);
  await expect.poll(() => daemon.polls.length).toBeGreaterThan(2);
  expect(
    daemon.rules.map((u) => [u.searchParams.get("group"), u.searchParams.get("name")]),
  ).toEqual([[VIDEO.id, "rr1.googlevideo.com"]]);
  await expect(details).toContainText("198.18.0.5");
  await expect(details).toContainText("142.250.1.1:443");
});

test("a rule that no longer matches says so", async ({ page }) => {
  await setup(
    page,
    () => answer([conn(1)]),
    () => ({ status: 404, json: { error: "no rule matches" } }),
  );
  await rowOf(page, "rr1.googlevideo.com").locator(".crow").click();
  await expect(rowOf(page, "rr1.googlevideo.com").locator(".rule")).toHaveText(
    "the rule has changed since",
  );
});

test("a row without a group asks no rule and marks its name as a guess", async ({ page }) => {
  const past = conn(2, {
    name: "ya.ru",
    group: undefined,
    interface: undefined,
    tunnel: undefined,
    fake: undefined,
  });
  const daemon = await setup(page, () => answer([past]));
  await rowOf(page, "ya.ru").locator(".crow").click();
  const details = rowOf(page, "ya.ru").locator(".details");
  await expect(details.locator(".name")).toHaveText("ya.ru");
  await expect(details.locator(".soft", { hasText: "probably" })).toBeVisible();
  await expect(details.locator(".rule")).toHaveCount(0);
  await expect(rowOf(page, "ya.ru").locator(".way")).toHaveText("usual route");
  await expect(rowOf(page, "ya.ru").locator(".grp")).toHaveText("no group");
  expect(daemon.rules).toHaveLength(0);
});

test("a partial answer says not everything is shown and keeps its rows", async ({ page }) => {
  await setup(page, () => answer([conn(1)], { partial: true }));
  await expect(page.locator(".sum")).toContainText(
    "Not everything is shown: there are too many connections",
  );
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
});

test("a refused read is told by its code and asked again by itself", async ({ page }) => {
  await setup(page, (n) =>
    n === 1
      ? { status: 503, json: { error: "Operation not permitted", code: "conntrack-overflow" } }
      : answer([conn(1)]),
  );
  await expect(page.getByRole("alert")).toHaveText(
    /The router has too many connections for firc to read\.\s*Trying again in a few seconds\./,
  );
  await page.clock.runFor(5000);
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("nothing is asked while another tab is open or the page is hidden", async ({ page }) => {
  const daemon = await setup(page, () => answer([conn(1)]));
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await page.getByRole("tab", { name: "Events" }).click();
  const before = daemon.polls.length;
  await page.clock.runFor(10_000);
  expect(daemon.polls.length).toBe(before);
  await page.getByRole("tab", { name: "Connections" }).click();
  await expect.poll(() => daemon.polls.length).toBe(before + 1);
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await page.clock.runFor(10_000);
  expect(daemon.polls.length).toBe(before + 1);
});

test("a line of the diagram filters the table until it is cleared", async ({ page }) => {
  await setup(page, (n) => {
    const k = n - 1;
    return answer([
      conn(1, { down: 1000 + k * 400000 }),
      conn(2, {
        client: "192.168.1.6",
        name: "ya.ru",
        group: { id: "g2", name: "Mail" },
        down: 1000 + k * 100000,
      }),
    ]);
  });
  await page.clock.runFor(2000);
  const line = page.locator('.diagram path[aria-label^="Laptop → Mail"]');
  await expect(line).toHaveCount(1);
  await line.dispatchEvent("click");
  await expect(page.locator(".picked")).toContainText("Only: Laptop → Mail");
  await expect(page.locator(".item")).toHaveCount(1);
  await expect(rowOf(page, "ya.ru")).toBeVisible();
  await page.locator(".picked").getByRole("button", { name: "Show all" }).click();
  await expect(page.locator(".item")).toHaveCount(2);
});

test("the diagram switch is remembered and a phone shows the table only", async ({ page }) => {
  await setup(page, () => answer([conn(1)]));
  await expect(page.locator(".diagram")).toBeVisible();
  await page.getByRole("button", { name: "Diagram", exact: true }).click();
  await expect(page.locator(".diagram")).toHaveCount(0);
  await page.reload();
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await expect(page.locator(".diagram")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Diagram", exact: true })).toHaveAttribute(
    "aria-pressed",
    "false",
  );
  await page.evaluate(() => localStorage.removeItem("connections_diagram"));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload();
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await expect(page.locator(".diagram")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Diagram", exact: true })).toHaveCount(0);
});

test("a repeated answer keeps the speed it had", async ({ page }) => {
  await setup(page, (n) =>
    n < 3
      ? answer([conn(1, { down: n === 1 ? 1000 : 251000 })])
      : answer([conn(1, { down: 251000 })], { at: 4000, past: 1 }),
  );
  const speed = rowOf(page, "rr1.googlevideo.com").locator(".sp .dn");
  await page.clock.runFor(2000);
  await expect(speed).toHaveText("↓ 1 Mbit/s");
  await page.clock.runFor(2000);
  await expect(page.locator(".sum")).toContainText("no group: 1");
  await expect(speed).toHaveText("↓ 1 Mbit/s");
});

test("a reused id with another port starts its speed over", async ({ page }) => {
  await setup(page, (n) =>
    answer([
      n === 1
        ? conn(1, { down: 1000 })
        : conn(1, { port: 60001, name: "new.example", down: 251000 }),
    ]),
  );
  await page.clock.runFor(2000);
  const speed = rowOf(page, "new.example").locator(".sp .dn");
  await expect(speed).toHaveText("↓ —");
});

test("the table keeps its order while the pointer or the focus is in it", async ({ page }) => {
  await setup(page, (n) => {
    const k = n - 1;
    return answer([
      conn(1, { down: 1000 + (n <= 2 ? k * 400000 : 400000 + (k - 1) * 10000) }),
      conn(2, { name: "ya.ru", down: 1000 + (n <= 2 ? k * 100000 : 100000 + (k - 1) * 900000) }),
    ]);
  });
  await page.clock.runFor(2000);
  await expect.poll(() => order(page)).toEqual(["rr1.googlevideo.com", "ya.ru"]);
  await page.locator(".card .head").hover();
  await page.clock.runFor(2000);
  await expect(rowOf(page, "ya.ru").locator(".sp .dn")).toHaveText("↓ 3.6 Mbit/s");
  expect(await order(page)).toEqual(["rr1.googlevideo.com", "ya.ru"]);
  await rowOf(page, "ya.ru").locator(".crow").focus();
  await pointerAway(page);
  await page.clock.runFor(2000);
  expect(await order(page)).toEqual(["rr1.googlevideo.com", "ya.ru"]);
  await blur(page);
  await expect.poll(() => order(page)).toEqual(["ya.ru", "rr1.googlevideo.com"]);
});

test("an open fold keeps the order and shows its connections", async ({ page }) => {
  await setup(page, (n) => {
    const k = n - 1;
    const laptop = n <= 2 ? k * 1000 : 1000 + (k - 1) * 2000000;
    return answer([
      conn(1, { down: 1000 + k * 400000 }),
      conn(2, { name: "ya.ru", down: 2000 + k * 100000 }),
      conn(3, { client: "192.168.1.6", name: "mail.ru", down: laptop }),
    ]);
  });
  await page.getByLabel("View").click();
  await page.getByRole("option", { name: "By device" }).click();
  await page.clock.runFor(2000);
  await expect.poll(() => order(page)).toEqual(["TV", "Laptop"]);
  const tv = page.locator(".item.fold").filter({ hasText: "TV" });
  await expect(tv.locator(".cnt")).toHaveText("2 connections");
  await expect(tv.locator(".by .dn")).toHaveText("↓ 491.2 KB");
  await tv.locator(".crow").click();
  await expect(page.locator(".item.kid")).toHaveCount(2);
  await pointerAway(page);
  await blur(page);
  await page.clock.runFor(2000);
  await expect(
    page.locator(".item.fold").filter({ hasText: "Laptop" }).locator(".sp .dn"),
  ).toHaveText("↓ 8 Mbit/s");
  expect(await order(page)).toEqual(["TV", "Laptop"]);
  await tv.locator(".crow").click();
  await pointerAway(page);
  await blur(page);
  await expect.poll(() => order(page)).toEqual(["Laptop", "TV"]);
});

test("a cut answer says how many of all are shown", async ({ page }) => {
  await setup(page, () => answer([conn(1), conn(2)], { firc: 5, past: 3, shown: 2 }));
  await expect(page.locator(".sum .cut")).toHaveText("shown 2 of 5, with the most traffic");
});

test("an answer for the scope left behind never lands", async ({ page }) => {
  const daemon = await setup(page, (n, url) =>
    url.searchParams.get("scope") === "all"
      ? answer([conn(9, { name: "all.example" })])
      : n === 1
        ? answer([conn(1)])
        : later(800, answer([conn(8, { name: "late.example" })])),
  );
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await page.clock.runFor(2000);
  await expect.poll(() => daemon.polls.length).toBe(2);
  await page.getByRole("button", { name: "All connections" }).click();
  await expect(rowOf(page, "all.example")).toBeVisible();
  await page.waitForTimeout(1200);
  await expect(rowOf(page, "late.example")).toHaveCount(0);
  await expect(rowOf(page, "all.example")).toBeVisible();
});

test("choosing the chosen scope again keeps the rows", async ({ page }) => {
  const daemon = await setup(page, () => answer([conn(1)]));
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  const before = daemon.polls.length;
  await page.getByRole("button", { name: "Only in groups" }).click();
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await expect(page.locator(".empty")).toHaveCount(0);
  expect(daemon.polls.length).toBe(before);
});

test("a late rule answer stays with the row that asked", async ({ page }) => {
  await setup(
    page,
    () => answer([conn(1), conn(2, { name: "ya.ru" })]),
    (url) =>
      url.searchParams.get("name") === "rr1.googlevideo.com"
        ? later(800, { json: { rule: "googlevideo.com", type: "namespace" } })
        : { json: { rule: "ya.ru", type: "domain" } },
  );
  await rowOf(page, "rr1.googlevideo.com").locator(".crow").click();
  await rowOf(page, "ya.ru").locator(".crow").click();
  const yaRule = rowOf(page, "ya.ru").locator(".rule");
  await expect(yaRule).toContainText("ya.ru");
  await page.waitForTimeout(1200);
  await expect(yaRule).toContainText("ya.ru");
});

test("a busy rule lookup is asked once more after a short wait", async ({ page }) => {
  const daemon = await setup(
    page,
    () => answer([conn(1)]),
    (_url, n) =>
      n === 1
        ? { status: 429, json: { error: "busy" } }
        : { json: { rule: "googlevideo.com", type: "namespace" } },
  );
  await rowOf(page, "rr1.googlevideo.com").locator(".crow").click();
  await expect
    .poll(async () => {
      await page.clock.runFor(500);
      return daemon.rules.length;
    })
    .toBe(2);
  await expect(rowOf(page, "rr1.googlevideo.com").locator(".rule")).toContainText("Namespace");
  expect(daemon.rules).toHaveLength(2);
});

test("a failed read keeps the last rows under the error and hides the diagram", async ({
  page,
}) => {
  await setup(page, (n) =>
    n === 1 ? answer([conn(1)]) : { status: 503, json: { error: "x", code: "conntrack-denied" } },
  );
  await expect(page.locator(".diagram")).toBeVisible();
  await page.clock.runFor(2000);
  await expect(page.getByRole("alert")).toContainText("The rows are from the last good answer.");
  await expect(rowOf(page, "rr1.googlevideo.com")).toBeVisible();
  await expect(page.locator(".diagram")).toHaveCount(0);
});

test("a line into the more node follows the present answer", async ({ page }) => {
  const clients = [10, 11, 12, 13, 14, 15, 16];
  await setup(page, (n) => {
    const k = n - 1;
    return answer(
      clients.map((c, i) =>
        conn(i + 1, {
          client: `192.168.1.${c}`,
          down: i < 5 ? 1000 + k * 1000000 : 1000 + (n <= 2 ? k * 25000 : 25000 + (k - 1) * 50000),
        }),
      ),
    );
  });
  await page.clock.runFor(2000);
  const more = page.locator('.diagram path.hit[aria-label^="2 more → Video"]');
  await expect(more).toHaveCount(1);
  await more.focus();
  const tip = page.locator(".diagram .tip");
  await expect(tip).toContainText("↓ 48.8 KB");
  await page.clock.runFor(2000);
  await expect(tip).toContainText("↓ 146.5 KB");
  await blur(page);
  await expect(tip).toHaveText("Click a line to show only its connections");
});

test("the diagram keeps the traffic of a closed connection for five minutes", async ({ page }) => {
  await setup(page, (n) =>
    answer(
      [
        conn(1, { down: 1048576 * Math.min(n, 3) }),
        ...(n === 2
          ? [
              conn(2, {
                client: "192.168.1.6",
                name: "ya.ru",
                group: { id: "g2", name: "Mail" },
                down: 524288,
                up: 0,
              }),
            ]
          : []),
      ],
      { at: n > 3 ? 400_000 + n : n * 2000 },
    ),
  );
  await expect(page.locator(".diagram")).toContainText("Collecting…");
  await page.clock.runFor(4000);
  await expect(page.locator(".diagram .got")).toHaveText("collected: 0:04");
  const mail = page.locator('.diagram path.hit[aria-label^="Laptop → Mail"]');
  await expect(mail).toHaveAttribute("aria-label", /↓ 512 KB/);
  await mail.dispatchEvent("click");
  await expect(page.locator(".empty")).toContainText("These connections are closed already.");
  await page.getByRole("button", { name: "Show all" }).first().click();
  await expect(page.locator('.diagram path.hit[aria-label^="TV → Video"]')).toHaveAttribute(
    "aria-label",
    /↓ 2 MB/,
  );
  await page.clock.runFor(2000);
  await expect(mail).toHaveCount(0);
  await expect(page.locator(".diagram")).toContainText("Nothing went through in this time.");
});

test("going back to the groups drops the diagram of all connections", async ({ page }) => {
  const daemon = await setup(page, (n, url) =>
    url.searchParams.get("scope") === "all"
      ? answer(
          [
            conn(2, {
              name: "ya.ru",
              group: undefined,
              interface: undefined,
              tunnel: undefined,
              fake: undefined,
              down: n * 1048576,
            }),
          ],
          { firc: 0, past: 1 },
        )
      : answer([], { past: 1 }),
  );
  await page.getByRole("button", { name: "All connections" }).click();
  await expect(rowOf(page, "ya.ru")).toBeVisible();
  await page.clock.runFor(2000);
  const lines = page.locator('.diagram path.hit[aria-label*="no group"]');
  await expect(lines).toHaveCount(2);
  const asked = daemon.polls.length;
  await page.getByRole("button", { name: "Only in groups" }).click();
  await expect(page.getByRole("region", { name: "Connections" })).toContainText(
    "Nothing goes through the groups now.",
  );
  expect(daemon.polls[asked].searchParams.get("scope")).toBe("firc");
  await expect(page.locator(".diagram")).toHaveCount(0);
});

test("the diagram keeps its traffic over a hidden page and skips what passed meanwhile", async ({
  page,
}) => {
  const daemon = await setup(page, (n) =>
    answer([conn(1, { down: [1, 2, 50, 51][Math.min(n, 4) - 1] * 1048576, up: 0 })]),
  );
  const line = page.locator('.diagram path.hit[aria-label^="TV → Video"]');
  await expect(page.locator(".diagram")).toContainText("Collecting…");
  await page.clock.runFor(2000);
  await expect(line).toHaveAttribute("aria-label", /↓ 1 MB/);
  const show = (value: string) =>
    page.evaluate((v) => {
      Object.defineProperty(document, "visibilityState", { value: v, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, value);
  await show("hidden");
  await show("visible");
  await expect.poll(() => daemon.polls.length).toBe(3);
  await expect(rowOf(page, "rr1.googlevideo.com").locator(".by .dn")).toHaveText("↓ 50 MB");
  await expect(line).toHaveAttribute("aria-label", /↓ 1 MB/);
  await page.clock.runFor(2000);
  await expect(line).toHaveAttribute("aria-label", /↓ 2 MB/);
});
