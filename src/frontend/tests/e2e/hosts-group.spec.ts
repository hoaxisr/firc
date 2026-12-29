import { expect, test, type Page } from "@playwright/test";

import { GroupsPage } from "./pages/GroupsPage";
import { signedIn } from "./pages/session";
import { answer, openSettings } from "./pages/settings";

const IFACES = [
  { id: "blackhole" },
  { id: "block" },
  { id: "dns" },
  { id: "hosts" },
  { id: "nwg0", name: "WARP", role: "tunnel" },
  { id: "ppp0", name: "Broadband", role: "wan" },
];

const NONE = {
  source: "none",
  servers: [],
  health: { window: 600, total: 0, fallbacks: 0, last: 0, reason: "", resting: false, since: 0 },
};

const group = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
  id,
  name,
  interface: "hosts",
  enable: true,
  devices: { allow: [], deny: [] },
  resolve: { tunnel: true, server: "" },
  rules: [],
  resolver: NONE,
  live: true,
  ...extra,
});

async function setup(page: Page, groups: Record<string, unknown>[] = []) {
  const daemon = { groups, puts: [] as any[], previews: [] as string[] };
  await signedIn(page);
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: IFACES } }));
  await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const body = request.postDataJSON();
      daemon.puts.push(body);
      daemon.groups = body.groups.map((g: any) => ({ ...g, resolver: NONE, live: true }));
      await route.fulfill({ json: { groups: daemon.groups } });
      return;
    }
    const withRules = request.url().includes("with_rules=true");
    await route.fulfill({
      json: {
        groups: daemon.groups.map(({ rules, ...g }: any) => (withRules ? { ...g, rules } : g)),
      },
    });
  });
  await page.route(/\/groups\/list\/preview\?/, async (route) => {
    daemon.previews.push(route.request().url());
    await route.fulfill({
      json: {
        rules: [
          { id: "0d000001", enable: true, rule: "discord.com", type: "domain", answer: "1.2.3.4" },
          { id: "0d000002", enable: true, rule: "bare.example", type: "domain" },
        ],
        total: 2,
        byType: { domain: 2 },
        dropped: 0,
        unanswered: 1,
      },
    });
  });
  await page.goto("/");
  await expect(page.locator(".group")).toHaveCount(groups.length);
  return { daemon, groupsPage: new GroupsPage(page) };
}

async function pickHosts(page: Page) {
  const dialog = page.getByRole("dialog");
  await dialog.locator(".interface-select [data-select-trigger]").click();
  const item = page.locator('[data-select-item][data-value="hosts"]');
  await expect(item).toContainText("Own DNS answers");
  await item.click();
  return dialog;
}

const rule = (page: Page, n = 0) => page.locator(".group").last().locator(".rule").nth(n);

test.describe("A hosts group", () => {
  test("the picker offers Own DNS answers after DNS only, and the dialog drops routing fields", async ({
    page,
  }) => {
    await setup(page);
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator(".interface-select [data-select-trigger]").click();
    const values = await page
      .locator("[data-select-item]:not([hidden])")
      .evaluateAll((items) => items.map((i) => i.getAttribute("data-value")));
    expect(values.indexOf("hosts")).toBe(values.indexOf("dns") + 1);
    await page.keyboard.press("Escape");
    await expect(dialog.locator("#gd-check")).toBeVisible();
    await pickHosts(page);
    await expect(dialog.locator("#gd-check")).toHaveCount(0);
    await expect(dialog.getByRole("switch", { name: "One Cloudflare address" })).toHaveCount(0);
    await expect(dialog.locator("#gd-dns [data-select-trigger]")).toHaveCount(0);
    await expect(
      dialog.getByText("the daemon answers the group's names from its rules"),
    ).toBeVisible();
  });

  test("create a hosts group, add nas.lan -> 192.168.1.10, save, reload shows it", async ({
    page,
  }) => {
    const { daemon, groupsPage } = await setup(page);
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = await pickHosts(page);
    await dialog.locator("#gd-name").fill("Home names");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await groupsPage.addRuleToGroup(0);
    await rule(page).locator(".pattern-input").fill("nas.lan");
    await groupsPage.setRuleType(0, 0, "Domain");
    await expect(rule(page).locator(".answer-input")).toHaveClass(/invalid/);
    await rule(page).locator(".answer-input").fill("192.168.1.10");
    await expect(rule(page).locator(".answer-input")).not.toHaveClass(/invalid/);
    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    const sent = daemon.puts[0].groups[0];
    expect(sent.interface).toBe("hosts");
    expect(sent.rules).toEqual([
      expect.objectContaining({ rule: "nas.lan", type: "domain", answer: "192.168.1.10" }),
    ]);
    expect("cloudflare" in sent).toBe(false);

    await page.reload();
    await expect(page.locator(".group")).toHaveCount(1);
    await groupsPage.expandGroup(0);
    await expect(rule(page).locator(".pattern-input")).toHaveValue("nas.lan");
    await expect(rule(page).locator(".answer-input")).toHaveValue("192.168.1.10");
    await expect(page.locator(".group").first().locator(".resolver-badge")).toHaveText(
      "DNS: own answers",
    );
  });

  test("a bad answer or a subnet rule blocks the save", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [
      group("0a000001", "Home", {
        rules: [{ id: "0b000001", enable: true, rule: "nas.lan", type: "domain", answer: "a b" }],
      }),
    ]);
    await groupsPage.expandGroup(0);
    await expect(rule(page).locator(".answer-input")).toHaveClass(/invalid/);
    await expect(page.getByText("Invalid rules: 1")).toBeVisible();
    await rule(page).locator(".answer-input").fill("fd00::10");
    await expect(page.getByText("Invalid rules: 1")).toHaveCount(0);
    await rule(page).locator(".type [data-select-trigger]").click();
    await expect(page.getByRole("option", { name: "IPv4 subnet" })).toHaveCount(0);
    await expect(page.getByRole("option", { name: "Domain", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].groups[0].rules[0].answer).toBe("fd00::10");
  });

  test("the import dialog turns hosts lines into rules with answers", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [group("0a000001", "Home")]);
    await page.locator('[data-value="Import Rule List"] button').first().click();
    const dialog = page.getByRole("dialog");
    await dialog
      .locator("textarea")
      .fill("# home\n192.168.1.10 nas.lan files.lan\nfd00::10 nas.lan bad..lan\n10.0.0.1");
    await dialog.locator("textarea").blur();
    const rows = dialog.locator(".line-row");
    await expect(rows.filter({ hasText: "files.lan" })).toContainText("→ 192.168.1.10");
    await expect(rows.filter({ hasText: "bad..lan" })).toHaveClass(/invalid/);
    await expect(rows.filter({ hasText: "10.0.0.1" })).toHaveClass(/invalid/);
    await expect(rows.filter({ hasText: "bad..lan" })).toContainText("not a domain name");
    await expect(rows.filter({ hasText: "10.0.0.1" })).toContainText(
      "needs an address, then names",
    );
    await dialog.getByRole("button", { name: "Import", exact: true }).click();
    await expect(dialog).toBeHidden();
    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    const sent = daemon.puts[0].groups[0].rules.map((r: any) => [r.rule, r.type, r.answer]);
    expect(sent).toEqual([
      ["nas.lan", "domain", "192.168.1.10"],
      ["files.lan", "domain", "192.168.1.10"],
      ["nas.lan", "domain", "fd00::10"],
    ]);
  });

  test("a WireGuard group rule nas.home -> 10.8.0.5 is saved and reloaded", async ({ page }) => {
    const { daemon, groupsPage } = await setup(page, [
      group("0a000001", "Home VPN", { interface: "nwg0" }),
    ]);
    await groupsPage.expandGroup(0);
    await groupsPage.addRuleToGroup(0);
    await rule(page).locator(".pattern-input").fill("nas.home");
    await groupsPage.setRuleType(0, 0, "Domain");
    const answerInput = rule(page).locator(".answer-input");
    await expect(answerInput).not.toHaveClass(/invalid/);
    await answerInput.fill("127.0.0.1");
    await expect(answerInput).toHaveClass(/invalid/);
    await expect(rule(page).locator(".answer-error")).toHaveText(
      "a sink address cannot be the answer of a routing group",
    );
    await rule(page).locator(".pattern-input").focus();
    await expect(rule(page).locator(".answer-error")).toBeVisible();
    await answerInput.fill("a b");
    await expect(rule(page).locator(".answer-error")).toHaveText("not an address or a name");
    await expect(page.getByText("Invalid rules: 1")).toBeVisible();
    await answerInput.fill("10.8.0.5");
    await expect(answerInput).not.toHaveClass(/invalid/);
    await expect(rule(page).locator(".answer-error")).toHaveCount(0);
    await expect(rule(page).locator(".answer-hint")).toHaveText(
      "address or name; traffic goes through the group's interface",
    );
    await expect(rule(page).locator(".answer-hint")).toBeVisible();
    await rule(page).locator(".pattern-input").focus();
    await expect(rule(page).locator(".answer-hint")).toBeHidden();
    await groupsPage.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].groups[0].rules).toEqual([
      expect.objectContaining({ rule: "nas.home", type: "domain", answer: "10.8.0.5" }),
    ]);

    await page.reload();
    await expect(page.locator(".group")).toHaveCount(1);
    await groupsPage.expandGroup(0);
    await expect(rule(page).locator(".pattern-input")).toHaveValue("nas.home");
    await expect(rule(page).locator(".answer-input")).toHaveValue("10.8.0.5");
    await groupsPage.setRuleType(0, 0, "IPv4 subnet");
    await expect(rule(page).locator(".answer-input")).toHaveCount(0);
  });

  test("a block group's rule has no answer input", async ({ page }) => {
    const { groupsPage } = await setup(page, [
      group("0a000001", "Ads", {
        interface: "block",
        block: "nxdomain",
        rules: [{ id: "0b000001", enable: true, rule: "ads.example", type: "domain" }],
      }),
    ]);
    await groupsPage.expandGroup(0);
    await expect(rule(page).locator(".pattern-input")).toHaveValue("ads.example");
    await expect(rule(page).locator(".answer-input")).toHaveCount(0);
  });

  test("a hosts group list row offers no subnet type", async ({ page }) => {
    await page.route(/\/lists\/[0-9a-f]{8}\/rules(\?.*)?$/, (route) =>
      route.fulfill({
        json: {
          total: 1,
          matched: 1,
          offset: 0,
          rules: [
            { id: "0d000009", enable: true, rule: "nas.lan", type: "domain", answer: "10.0.0.2" },
          ],
        },
      }),
    );
    await setup(page, [
      group("0a000001", "Home", {
        lists: [
          {
            id: "0c000001",
            url: "https://example.com/hosts",
            interval: 86400,
            rulesTotal: 1,
            sync: { state: "idle", error: "", lastCheck: 1790000000, cachedAt: 0 },
          },
        ],
      }),
    ]);
    for (const trigger of await page.locator("[data-collapsible-trigger]").all()) {
      if ((await trigger.getAttribute("aria-expanded")) !== "true") await trigger.click();
    }
    await page.locator(".list-rule .list-rule-type [data-select-trigger]").click();
    await expect(page.getByRole("option", { name: "Domain", exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: "IPv4 subnet" })).toHaveCount(0);
    await expect(page.getByRole("option", { name: "IPv6 subnet" })).toHaveCount(0);
  });

  test("a routing group's list row shows a real answer", async ({ page }) => {
    await page.route(/\/lists\/[0-9a-f]{8}\/rules(\?.*)?$/, (route) =>
      route.fulfill({
        json: {
          total: 2,
          matched: 2,
          offset: 0,
          rules: [
            { id: "0d000011", enable: true, rule: "git.home", type: "domain", answer: "10.8.0.7" },
            {
              id: "0d000012",
              enable: true,
              rule: "ads.home",
              type: "domain",
              answer: "::ffff:127.0.0.1",
            },
          ],
        },
      }),
    );
    await setup(page, [
      group("0a000003", "Home VPN", {
        interface: "nwg0",
        lists: [
          {
            id: "0c000003",
            url: "https://example.com/0c000003",
            interval: 86400,
            rulesTotal: 2,
            sync: { state: "idle", error: "", lastCheck: 1790000000, cachedAt: 0 },
          },
        ],
      }),
    ]);
    for (const trigger of await page.locator("[data-collapsible-trigger]").all()) {
      if ((await trigger.getAttribute("aria-expanded")) !== "true") await trigger.click();
    }
    const rows = page.locator(".list-rule");
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(0).locator(".list-rule-answer")).toHaveText("→ 10.8.0.7");
    await expect(rows.nth(1).locator(".list-rule-answer")).toHaveCount(0);
  });

  test("a list row shows its answer in a hosts group, a sink one not in a routing or block group", async ({
    page,
  }) => {
    await page.route(/\/lists\/[0-9a-f]{8}\/rules(\?.*)?$/, (route) =>
      route.fulfill({
        json: {
          total: 1,
          matched: 1,
          offset: 0,
          rules: [
            {
              id: "0d000009",
              enable: true,
              rule: "ads.example",
              type: "domain",
              answer: "0.0.0.0",
            },
          ],
        },
      }),
    );
    const list = (id: string) => ({
      id,
      url: `https://example.com/${id}`,
      interval: 86400,
      rulesTotal: 1,
      sync: { state: "idle", error: "", lastCheck: 1790000000, cachedAt: 0 },
    });
    await setup(page, [
      group("0a000001", "Ads", {
        interface: "block",
        block: "nxdomain",
        lists: [list("0c000001")],
      }),
      group("0a000002", "Home", { lists: [list("0c000002")] }),
      group("0a000003", "Home VPN", { interface: "nwg0", lists: [list("0c000003")] }),
    ]);
    for (const trigger of await page.locator("[data-collapsible-trigger]").all()) {
      if ((await trigger.getAttribute("aria-expanded")) !== "true") await trigger.click();
    }
    const rows = page.locator(".list-rule");
    await expect(rows).toHaveCount(3);
    await expect(page.locator(".group").nth(0).locator(".list-rule")).not.toContainText("0.0.0.0");
    await expect(page.locator(".group").nth(1).locator(".list-rule-answer")).toHaveText(
      "→ 0.0.0.0",
    );
    await expect(page.locator(".group").nth(2).locator(".list-rule")).toHaveText(/ads\.example/);
    await expect(page.locator(".group").nth(2).locator(".list-rule-answer")).toHaveCount(0);
    await expect(page.locator(".group").nth(2).locator(".list-rule-unanswered")).toHaveCount(0);
  });

  test("a hosts list shows how many rules have no answer, and the preview asks as hosts", async ({
    page,
  }) => {
    const { daemon } = await setup(page, [
      group("0a000001", "Discord", {
        lists: [
          {
            id: "0c000001",
            url: "https://example.com/hosts",
            interval: 86400,
            rulesTotal: 12,
            unanswered: 2,
            sync: { state: "idle", error: "", lastCheck: 1790000000, cachedAt: 0 },
          },
        ],
      }),
    ]);
    await expect(page.locator(".group").first().locator(".list-header")).toContainText(
      "without an answer: 2",
    );
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    await dialog.locator(".gd-list-preview").first().click();
    await expect(dialog.locator(".gd-preview-unanswered")).toHaveText(
      "Rules without an answer, unused here: 1",
    );
    await expect(dialog.locator(".preview-rule-answer")).toHaveText("→ 1.2.3.4");
    expect(new URL(daemon.previews[0]).searchParams.get("hosts")).toBe("true");
  });
});

test("the settings switch toggles dropHttps", async ({ page }) => {
  const puts: unknown[] = [];
  const classes = { ...answer().classes, "app.dnsProxy.dropHttps": "live" };
  await openSettings(page, async (route) => {
    if (route.request().method() === "PUT") {
      puts.push(route.request().postDataJSON());
      await route.fulfill({ json: { applied: ["app.dnsProxy.dropHttps"], pendingRestart: [] } });
      return;
    }
    await route.fulfill({
      json: answer({ "app.dnsProxy.dropHttps": false }, [], classes),
    });
  });
  const toggle = page.getByRole("switch", { name: "Strip HTTPS records" });
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Applies at once")).toBeVisible();
  await dialog.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  expect(puts).toEqual([{ settings: { "app.dnsProxy.dropHttps": true } }]);
});

test("the journal words hosts answers and HTTPS cuts", async ({ page }) => {
  await signedIn(page);
  await page.route("**/groups?with_rules=true", (route) => route.fulfill({ json: { groups: [] } }));
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route(/\/system\/capture(\?.*)?$/, (route) =>
    route.fulfill({ json: { running: false } }),
  );
  const events = [
    {
      seq: 1,
      at: 1790000000,
      kind: "dns",
      client: "192.168.1.42",
      name: "nas.lan",
      qtype: "A",
      rcode: "NOERROR",
      decision: "hosts",
      resolver: "local",
      group: { id: "0a000001", name: "Home" },
      fakes: [],
      reals: [],
    },
    {
      seq: 2,
      at: 1790000001,
      kind: "dns",
      client: "192.168.1.42",
      name: "example.com",
      qtype: "HTTPS",
      rcode: "NOERROR",
      decision: "https-cut",
      resolver: "local",
      fakes: [],
      reals: [],
    },
  ];
  await page.route(/\/system\/events(\?.*)?$/, (route) => {
    const since = Number(new URL(route.request().url()).searchParams.get("since") ?? 0);
    return route.fulfill({
      json: { events: since === 0 ? events : [], next: events.length, dropped: 0 },
    });
  });
  await page.goto("/");
  await page.getByRole("tab", { name: "Journal" }).click();
  await expect(page.locator(".row.dns.hosts .tail")).toHaveText("A → Home · own answer");
  await expect(page.locator(".row.dns.https-cut .tail")).toHaveText("HTTPS → HTTPS stripped");
});
