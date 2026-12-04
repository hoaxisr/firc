import { expect, type Page } from "@playwright/test";

import { signedIn } from "./session";

export type FixtureRule = { id: string; enable: boolean; rule: string; type: string };

export const LIST = {
  id: "0a0a0a0a",
  url: "https://lists.example.com/blocked.txt",
  interval: 86400,
  lastUpdate: 1790000000,
  rulesTotal: 2,
  sync: { state: "idle", error: "", lastCheck: 1790000000 },
};

export function fixtureGroup(id: string, name: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    name,
    interface: "wg0",
    enable: true,
    devices: { allow: [], deny: [] },
    resolve: { tunnel: true, server: "" },
    rules: [
      { id: `r${id}`, enable: true, rule: `${name.toLowerCase()}.example.com`, type: "domain" },
    ] as FixtureRule[],
    live: true,
    ...extra,
  };
}

/* Mocks the daemon around a set of groups; `puts` collects every saved config. */
export async function openGroups(page: Page, groups: ReturnType<typeof fixtureGroup>[]) {
  const daemon = { puts: [] as any[] };
  await signedIn(page);
  await page.route("**/system/interfaces", (route) =>
    route.fulfill({
      json: {
        interfaces: [
          { id: "wg0", name: "WireGuard Interface", role: "tunnel" },
          { id: "nwg9", name: "[Sub] Xeovo SE (1 server) [t2s1] backup", role: "tunnel" },
          { id: "nwg8", name: "[AWG 3.1] Proton USA-East", role: "tunnel" },
        ],
      },
    }),
  );
  await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/system/netfilter", (route) =>
    route.fulfill({ json: { ok: true, error: "", since: 0 } }),
  );
  await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
  await page.route(/\/groups\/[^/]+\/lists\/[^/]+\/rules/, (route) =>
    route.fulfill({ json: { total: 2, matched: 2, offset: 0, rules: [] } }),
  );
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const body = request.postDataJSON();
      daemon.puts.push(body);
      await route.fulfill({
        json: { groups: body.groups.map((g: any) => ({ ...g, live: true })) },
      });
      return;
    }
    await route.fulfill({ json: { groups } });
  });
  await page.goto("/");
  await expect(page.locator(".group")).toHaveCount(groups.length, { timeout: 20000 });
  return daemon;
}
