import { expect, type Locator, type Page, type Route } from "@playwright/test";

import { dragTo } from "./drag";
import { signedIn } from "./session";

type Json = Record<string, any>;

export const tunnel = (id: string, device: string, extra: Json = {}): Json => ({
  id,
  device,
  description: "",
  enable: true,
  active: 1,
  by: "connection",
  interval: 60,
  silence: 20,
  failback: true,
  filter: "",
  filterNot: "",
  order: [],
  exclude: [],
  sources: [],
  uplink: { kind: "auto", ref: "" },
  advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint: "" },
  inbounds: [],
  ...extra,
});

export const state = (id: string, device: string, extra: Json = {}): Json => ({
  id,
  device,
  status: "up",
  since: 1790000000,
  backoffS: 0,
  active: [],
  groups: [],
  nodes: [],
  subscriptions: [],
  rxBps: 0,
  txBps: 0,
  traffic: { day: { rx: 0, tx: 0 }, month: { rx: 0, tx: 0 } },
  lastExit: 0,
  uplinkOk: true,
  tcpPort: 0,
  tcpSkipped: [],
  tcpOff: "",
  inbounds: [],
  ...extra,
});

export const HEADERS = [
  { name: "User-Agent", value: "firc/0.4.1" },
  { name: "X-HWID", value: "6e58d9776d738a31" },
  { name: "X-Device-OS", value: "KeeneticOS" },
  { name: "X-Ver-OS", value: "5.01.C.6.0-1" },
  { name: "X-Device-Model", value: "Ultra (KN-1810)" },
];

export const NODES = [
  { key: "0000000a:A", name: "A", source: "Provider" },
  { key: "0000000a:B", name: "B", source: "Provider" },
  { key: "0000000a:C", name: "C", source: "Provider" },
];

export type Daemon = {
  tunnels: Json[];
  states: Json[];
  interfaces: string[];
  link: string[];
  names: Record<string, string>;
  ndms: Record<string, string>;
  roles: Record<string, string>;
  groups: Json[];
  puts: Json[];
  previews: Json[];
  probes: Json[];
  probeProgress: Json;
  polls: number;
  interfaceFetches: number;
  putAnswer: ((body: Json, route: Route) => Promise<void> | void) | null;
  probeAnswer: ((body: Json, route: Route) => Promise<void> | void) | null;
  previewAnswer: ((body: Json, route: Route) => Promise<void> | void) | null;
  switches: { id: string; body: Json }[];
  switchAnswer: ((id: string, body: Json, route: Route) => Promise<void> | void) | null;
  nodes: Json[];
  headers: Json[];
  speed: Json;
  speedStarts: Json[];
  speedCancels: number;
  speedAnswer: ((body: Json, route: Route) => Promise<void> | void) | null;
};

export const unfoldStrategies = (page: Page) =>
  page.addInitScript(() => {
    localStorage.setItem("strategies_open", JSON.stringify({ value: { open: true } }));
  });

export const SPEED_IDLE = {
  iperf3: true,
  running: null,
};

export async function stubDaemon(page: Page, init: Partial<Daemon> = {}): Promise<Daemon> {
  const daemon: Daemon = {
    tunnels: [],
    states: [],
    interfaces: ["wg0"],
    link: ["br0"],
    names: {},
    ndms: {},
    roles: {},
    groups: [],
    puts: [],
    previews: [],
    probes: [],
    probeProgress: { total: 0, nodes: [] },
    polls: 0,
    interfaceFetches: 0,
    putAnswer: null,
    probeAnswer: null,
    previewAnswer: null,
    switches: [],
    switchAnswer: null,
    nodes: NODES,
    headers: HEADERS,
    speed: SPEED_IDLE,
    speedStarts: [],
    speedCancels: 0,
    speedAnswer: null,
    ...init,
  };
  await signedIn(page);
  await page.route("**/interfaces", (route) => {
    daemon.interfaceFetches++;
    return route.fulfill({
      json: {
        interfaces: daemon.interfaces.map((id) =>
          id === "blackhole"
            ? { id }
            : {
                id,
                role: daemon.roles[id] ?? "tunnel",
                ...(daemon.names[id] ? { name: daemon.names[id] } : {}),
                ...(daemon.ndms[id] ? { ndmsName: daemon.ndms[id] } : {}),
              },
        ),
      },
    });
  });
  await page.route("**/groups?with_rules=true", (route) =>
    route.fulfill({ json: { groups: daemon.groups } }),
  );
  await page.route("**/system/settings", (route) =>
    route.fulfill({
      json: {
        settings: { "app.link": daemon.link },
        classes: {},
        boot: "b",
        pendingRestart: [],
        restarting: false,
      },
    }),
  );
  await page.route("**/system/netfilter", (route) => route.fulfill({ json: { ok: true } }));
  await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
  await page.route("**/system/hosts", (route) => route.fulfill({ json: { hosts: [] } }));
  await page.route("**/system/policies", (route) => route.fulfill({ json: { policies: [] } }));
  await page.route("**/tunnels", async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      return route.fulfill({ json: { tunnels: daemon.tunnels } });
    }
    const body = request.postDataJSON();
    daemon.puts.push(body);
    if (daemon.putAnswer) return daemon.putAnswer(body, route);
    daemon.tunnels = body.tunnels;
    return route.fulfill({ json: { tunnels: body.tunnels, restarted: [], updated: [] } });
  });
  await page.route("**/tunnels/state", (route) => {
    daemon.polls++;
    return route.fulfill({ json: { tunnels: daemon.states } });
  });
  await page.route("**/tunnels/headers", (route) =>
    route.fulfill({ json: { headers: daemon.headers } }),
  );
  await page.route("**/tunnels/preview", async (route) => {
    const body = route.request().postDataJSON();
    daemon.previews.push(body);
    if (daemon.previewAnswer) return daemon.previewAnswer(body, route);
    let matcher: RegExp | null = null;
    try {
      matcher = body.tunnel.filter ? new RegExp(body.tunnel.filter, "i") : null;
    } catch {
      matcher = null;
    }
    const known = daemon.nodes.filter((n) => !matcher || matcher.test(n.name));
    const order: string[] = body.tunnel.order ?? [];
    const rows = [...known]
      .sort((a, b) => {
        const ia = order.indexOf(a.key);
        const ib = order.indexOf(b.key);
        return (ia < 0 ? 1e6 : ia) - (ib < 0 ? 1e6 : ib);
      })
      .map((n) => ({
        key: n.key,
        name: n.name,
        source: n.source,
        excluded: (body.tunnel.exclude ?? []).includes(n.key),
        isNew: false,
        overCap: false,
        skipReason: n.skipReason ?? "",
        ...(n.speed ? { speed: n.speed } : {}),
        ...(n.info ? { info: n.info } : {}),
      }));
    return route.fulfill({
      json: { matched: known.length, total: daemon.nodes.length, nodes: rows, subscriptions: [] },
    });
  });
  await page.route("**/tunnels/*/nodes/first", async (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-3) ?? "");
    const body = route.request().postDataJSON();
    daemon.switches.push({ id, body });
    if (daemon.switchAnswer) return daemon.switchAnswer(id, body, route);
    const tn = daemon.tunnels.find((x) => x.id === id);
    const order = [body.key, ...(tn?.order ?? []).filter((k: string) => k !== body.key)];
    if (tn) tn.order = order;
    return route.fulfill({ json: { order, active: false } });
  });
  await page.route("**/tunnels/probe", async (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: daemon.probeProgress });
    const body = route.request().postDataJSON();
    daemon.probes.push(body);
    if (daemon.probeAnswer) return daemon.probeAnswer(body, route);
    return route.fulfill({ json: { nodes: [] } });
  });
  await page.route("**/tunnels/speedtest", async (route) => {
    const method = route.request().method();
    if (method === "POST") {
      const body = route.request().postDataJSON();
      daemon.speedStarts.push(body);
      if (daemon.speedAnswer) return daemon.speedAnswer(body, route);
      return route.fulfill({ status: 202, json: daemon.speed });
    }
    if (method === "DELETE") daemon.speedCancels++;
    return route.fulfill({ json: daemon.speed });
  });
  return daemon;
}

export class TunnelsPage {
  readonly page: Page;
  readonly save: Locator;
  readonly add: Locator;
  readonly note: Locator;

  constructor(page: Page) {
    this.page = page;
    const pane = page.locator('[data-tabs-content][data-state="active"]');
    this.save = pane.getByRole("button", { name: "Save Changes", exact: true });
    this.add = pane.getByRole("button", { name: "Add tunnel", exact: true });
    this.note = page.getByRole("status").filter({ hasText: "restart on save" });
  }

  async open() {
    await this.page.goto("/");
    await this.tab("Tunnels").click();
  }

  async openOnPhone() {
    await this.page.goto("/");
    await this.page.getByRole("button", { name: "Open menu" }).click();
    await this.tab("Tunnels").click();
  }

  async addTunnel() {
    await expect(this.add).not.toHaveClass(/inactive/);
    await this.add.click();
  }

  sourceRow(id: string, name: string): Locator {
    return this.card(id)
      .locator(".src")
      .filter({ hasText: name, has: this.page.locator(".url") });
  }

  tab(name: string): Locator {
    return this.page.getByRole("tab", { name });
  }

  card(id: string): Locator {
    return this.page.locator(`[data-tunnel="${id}"]`);
  }

  async expand(id: string) {
    await this.card(id).getByRole("button", { name: "Expand", exact: true }).click();
    await expect(this.card(id).getByText(/^\d+ of \d+ match$/)).toBeVisible();
    await this.stillAfterAnimation(id);
  }

  async more(id: string) {
    await this.card(id)
      .getByRole("button", { name: /^More: connect timeout/ })
      .click();
    await this.stillAfterAnimation(id);
  }

  async speedMode(id: string, label: string) {
    await this.card(id).getByRole("button", { name: "Choose by speed" }).click();
    await this.page.locator("[data-select-item]").filter({ hasText: label }).click();
  }

  async fineTuning(id: string) {
    await this.card(id).getByRole("button", { name: "Fine tuning" }).click();
    await this.stillAfterAnimation(id);
  }

  async stillAfterAnimation(id: string) {
    await this.card(id).evaluate(async (el) => {
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      await Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished));
    });
  }

  nodeRows(id: string): Locator {
    return this.card(id).locator(".node[data-key]");
  }

  inboundRows(id: string): Locator {
    return this.card(id).locator("[data-inbound]");
  }

  nodeNames(id: string): Locator {
    return this.nodeRows(id).locator(".name");
  }

  filter(id: string): Locator {
    return this.card(id).getByRole("textbox", { name: "Filter by name" });
  }

  async addSubscription(id: string, name: string, url: string) {
    await this.card(id).getByRole("button", { name: "Subscription" }).click();
    const dialog = this.page.getByRole("dialog");
    await dialog.getByLabel("Name").fill(name);
    await dialog.getByLabel("URL").fill(url);
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
  }

  async addLink(id: string, link: string) {
    await this.card(id).getByRole("button", { name: "Link", exact: true }).click();
    const dialog = this.page.getByRole("dialog");
    await dialog.getByLabel("Node link").fill(link);
    await dialog.getByRole("button", { name: "Add", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
  }

  async drag(source: Locator, target: Locator, where: "before" | "after") {
    await dragTo(this.page, source.locator(".grip"), target, where);
  }

  async settle() {
    for (let i = 0; i < 2; i++)
      await this.page.evaluate(() => fetch("/api/v1/system/hosts").then((r) => r.text()));
  }

  async setVisibility(state: "hidden" | "visible") {
    await this.page.evaluate((s) => {
      Object.defineProperty(document, "visibilityState", { value: s, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  }
}
