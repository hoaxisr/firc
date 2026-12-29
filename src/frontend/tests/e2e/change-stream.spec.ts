import { expect, test, type Page } from "@playwright/test";

import { signedIn } from "./pages/session";
import { answer, openSettings } from "./pages/settings";
import { liveStream, send } from "./pages/stream";
import { state, stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const group = (id: string, name: string, live: boolean) => ({
  id,
  name,
  interface: "wg0",
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules: [],
  live,
  ...(live ? {} : { liveReason: "no-interface" }),
});

async function setup(page: Page, refuse = false) {
  const daemon = {
    groups: [group("0a000001", "Telegram", true), group("0a000002", "Work", true)],
    reads: 0,
  };
  await signedIn(page);
  await liveStream(page, refuse);
  await page.route("**/interfaces", (route) =>
    route.fulfill({ json: { interfaces: [{ id: "wg0" }] } }),
  );
  for (const list of ["resolvers", "hosts", "policies"])
    await page.route(`**/system/${list}`, (route) => route.fulfill({ json: { [list]: [] } }));
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route(/\/groups(\?.*)?$/, (route) => {
    if (!route.request().url().includes("with_rules=true")) daemon.reads++;
    return route.fulfill({ json: { groups: daemon.groups } });
  });
  await page.goto("/");
  await expect(page.locator(".group")).toHaveCount(2);
  return daemon;
}

const statusOf = (page: Page, n: number) => page.locator(".group").nth(n).locator(".live-status");
test.describe("The change stream", () => {
  test("a change is read when it is named, and not before", async ({ page }) => {
    const daemon = await setup(page);
    await expect(statusOf(page, 1)).toHaveAttribute("data-kind", "live");
    await expect.poll(() => daemon.reads).toBeGreaterThan(0);
    await page.locator("input.group-name").nth(0).fill("Edited");

    await page.waitForTimeout(500);
    const before = daemon.reads;
    daemon.groups[1] = group("0a000002", "Work", false);
    await page.waitForTimeout(6000);
    expect(daemon.reads, "no polls while the stream lives").toBe(before);
    await send(page, "journal");
    await page.waitForTimeout(300);
    expect(daemon.reads, "another part is not ours").toBe(before);

    await send(page, "groups");
    await expect(statusOf(page, 1)).toHaveAttribute("data-kind", "no-interface", { timeout: 1000 });
    expect(daemon.reads).toBe(before + 1);
    await expect(page.locator("input.group-name").nth(0)).toHaveValue("Edited");
    await expect(statusOf(page, 0)).toHaveAttribute("data-kind", "unsaved");
  });

  test("a refused stream leaves the page polling", async ({ page }) => {
    const daemon = await setup(page, true);
    daemon.groups[1] = group("0a000002", "Work", false);
    await expect(statusOf(page, 1)).toHaveAttribute("data-kind", "no-interface", { timeout: 7000 });
  });

  test("a lost stream reads at once and is opened again", async ({ page }) => {
    const daemon = await setup(page);
    await expect(statusOf(page, 1)).toHaveAttribute("data-kind", "live");
    daemon.groups[1] = group("0a000002", "Work", false);
    await page.evaluate(() => (window as any).stream.end());
    await expect(statusOf(page, 1)).toHaveAttribute("data-kind", "no-interface", { timeout: 3000 });
    await expect
      .poll(() => page.evaluate(() => (window as any).stream.opened), { timeout: 12000 })
      .toBe(2);
  });

  test("a tunnel that went down shows at once, and only the traffic keeps asking", async ({
    page,
  }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    await liveStream(page);
    const daemon = await stubDaemon(page, {
      tunnels: [tunnel("a", "tunvless0")],
      states: [state("a", "tunvless0")],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await expect(tunnels.card("a").getByText("Backoff")).toHaveCount(0);
    await tunnels.settle();
    const before = daemon.polls;
    daemon.states = [state("a", "tunvless0", { status: "no_node" })];
    await send(page, "tunnels");
    await expect(tunnels.card("a")).toContainText("No node answers");
    expect(daemon.polls).toBe(before + 1);
  });

  test("what the stream does not count is asked for twice a minute", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const daemon = await setup(page);
    await page.clock.runFor(3000);
    await page.waitForTimeout(300);
    const before = daemon.reads;
    await page.clock.runFor(15_000);
    await send(page, "journal");
    await page.waitForTimeout(300);
    expect(daemon.reads).toBe(before);
    await page.clock.runFor(16_000);
    await expect.poll(() => daemon.reads).toBe(before + 1);
  });

  test("the journal is read when it has news", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-06-01T12:00:00Z") });
    const daemon = await setup(page);
    const events: object[] = [];
    let asked = 0;
    await page.route(/\/system\/events(\?.*)?$/, (route) => {
      asked++;
      const since = Number(new URL(route.request().url()).searchParams.get("since") ?? 0);
      return route.fulfill({
        json: { events: events.slice(since), next: events.length, dropped: 0, boot: "b" },
      });
    });
    await page.getByRole("tab", { name: "Journal" }).click();
    await page.clock.runFor(4000);
    await page.waitForTimeout(300);
    const before = asked;
    await page.clock.runFor(15_000);
    await page.waitForTimeout(300);
    expect(asked, "a quiet journal is not asked").toBe(before);
    events.push({ seq: 1, at: 1, kind: "log", level: "warn", source: "fircd", message: "news" });
    await send(page, "journal");
    await expect(page.locator(".pane .row").getByText("news")).toBeVisible();
    expect(daemon.groups.length).toBe(2);
  });

  test("another page's settings come in and never undo an edit or are undone by a look", async ({
    page,
  }) => {
    await liveStream(page);
    let values: Record<string, unknown> = { "app.autolist.exclude": ["a.example"] };
    await openSettings(page, (route) => route.fulfill({ json: answer(values) }));
    const names = page.getByRole("textbox", { name: "Never add" });
    const url = page.getByRole("textbox", { name: "Check URL" }).first();
    await expect(names).toHaveValue("a.example");
    await url.fill("https://mine.example/");
    await names.focus();

    values = {
      "app.autolist.exclude": ["a.example", "b.example"],
      "app.check.url": "http://theirs.example/",
    };
    const read = page.waitForResponse("**/system/settings");
    await send(page, "settings");
    await read;
    await page.waitForTimeout(100);
    await url.focus();
    await expect(names).toHaveValue("a.example\nb.example");
    await expect(url).toHaveValue("https://mine.example/");
  });
});
