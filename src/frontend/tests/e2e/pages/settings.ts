import type { Page, Route } from "@playwright/test";

import { signedIn } from "./session";

// Default units: timeout ms, ttlClamp s, startMarkTableIndex hex.
export const DEFAULTS: Record<string, unknown> = {
  "app.dnsProxy.upstream.address": "127.0.0.1",
  "app.dnsProxy.upstream.port": 53,
  "app.dnsProxy.disableDropAAAA": false,
  "app.dnsProxy.unmatchedTtl": 60,
  "app.dnsProxy.timeout": 5000,
  "app.dnsProxy.groupTimeout": 1000,
  "app.dnsProxy.maxConcurrent": 100,
  "app.dnsProxy.maxIdleConns": 10,
  "app.dnsProxy.host.address": "[::]",
  "app.dnsProxy.host.port": 3553,
  "app.dnsProxy.disableRemap53": false,
  "app.dnsProxy.forceRemap53": false,
  "app.dnsProxy.forceRemap53Exclude": [],
  "app.addressPool.ttlClamp": 300,
  "app.addressPool.maxNames": 65536,
  "app.addressPool.v4.pool": "198.18.0.0/15",
  "app.addressPool.v4.chunk": 24,
  "app.addressPool.v6.pool": "",
  "app.addressPool.v6.chunk": 64,
  "app.netfilter.disableIPv4": false,
  "app.netfilter.disableIPv6": false,
  "app.link": ["br0"],
  "app.netfilter.iptables.chainPrefix": "FIRC_",
  "app.netfilter.startMarkTableIndex": "0x66697263",
  "app.httpWeb.host.address": "[::]",
  "app.httpWeb.host.port": 666,
  "app.update.check": false,
  "app.check.url": "http://cp.cloudflare.com/generate_204",
  "app.check.wanUrl": "",
  "app.check.interval": 30,
  "app.check.timeout": 5,
  "app.check.serviceInterval": 300,
  "app.check.opkgHealth": true,
  "app.speedtest.host": "iperf3-vie-at.alwyzon.net",
  "app.speedtest.ports": "5201-5210",
};

const LIVE = new Set([
  "app.check.url",
  "app.check.wanUrl",
  "app.check.interval",
  "app.check.timeout",
  "app.check.serviceInterval",
  "app.check.opkgHealth",
  "app.dnsProxy.upstream.address",
  "app.dnsProxy.upstream.port",
  "app.dnsProxy.disableDropAAAA",
  "app.dnsProxy.unmatchedTtl",
  "app.dnsProxy.groupTimeout",
  "app.update.check",
  "app.speedtest.host",
  "app.speedtest.ports",
]);

export const CLASSES: Record<string, string> = Object.fromEntries(
  Object.keys(DEFAULTS).map((k) => [k, LIVE.has(k) ? "live" : "restart"]),
);

export function answer(
  overrides: Record<string, unknown> = {},
  pendingRestart: string[] = [],
  classes: Record<string, string> = CLASSES,
  boot = "boot-1",
  restarting = false,
) {
  return { settings: { ...DEFAULTS, ...overrides }, classes, pendingRestart, boot, restarting };
}

export const oldDaemon = (pendingRestart: string[] = []) =>
  answer({}, pendingRestart, undefined, "boot-1", true);

export type Handler = (route: Route) => Promise<void> | void;

export const upToDate = {
  installed: { version: "0.2.0", revision: 1, target: "mipsel-3.4_kn" },
  canInstall: true,
  reason: null,
  check: {
    checkedAt: 1791831000,
    ageS: 10,
    latest: {
      version: "0.2.0",
      revision: 1,
      tag: "0.2.0",
      publishedAt: "2026-10-07T20:27:40Z",
      notes: "",
      asset: { name: "firc_0.2.0-1_entware_mipsel-3.4_kn.ipk", size: 829104 },
    },
    newer: false,
    installable: true,
    reason: null,
    error: null,
  },
  state: "idle",
  progress: null,
  error: null,
  result: null,
};

export async function openSettings(
  page: Page,
  onSettings: Handler,
  opts: {
    onRestart?: Handler;
    onUpdate?: Handler;
    onCheck?: Handler;
    onInstall?: Handler;
    locale?: string;
    hosts?: unknown[];
    groups?: unknown[];
  } = {},
) {
  await signedIn(page);
  if (opts.locale) {
    await page.addInitScript((l) => {
      localStorage.setItem("locale", JSON.stringify({ value: l }));
    }, opts.locale);
  }
  await page.route("**/groups?with_rules=true", (r) => r.fulfill({ json: { groups: [] } }));
  await page.route("**/groups", (r) => r.fulfill({ json: { groups: opts.groups ?? [] } }));
  await page.route("**/system/hosts", (r) => r.fulfill({ json: { hosts: opts.hosts ?? [] } }));
  await page.route("**/system/policies", (r) => r.fulfill({ json: { policies: [] } }));
  await page.route("**/interfaces", (r) =>
    r.fulfill({
      json: {
        interfaces: [
          { id: "blackhole" },
          { id: "br0", name: "Home network", role: "lan" },
          { id: "br1", name: "Guest", role: "lan" },
          { id: "ppp0", name: "Broadband", role: "wan" },
          { id: "eth2.1", role: "other" },
          { id: "tunvless0", name: "VLESS", role: "tunnel" },
        ],
      },
    }),
  );
  await page.route("**/tunnels", (r) =>
    r.fulfill({ json: { tunnels: [{ id: "t0", device: "tunvless0" }] } }),
  );
  await page.route("**/system/settings", onSettings);
  if (opts.onRestart) await page.route("**/system/restart", opts.onRestart);
  await page.route("**/system/update", opts.onUpdate ?? ((r) => r.fulfill({ json: upToDate })));
  if (opts.onCheck) await page.route("**/system/update/check", opts.onCheck);
  if (opts.onInstall) await page.route("**/system/update/install", opts.onInstall);
  await page.goto("/");
  await page.getByRole("tab", { name: opts.locale === "ru" ? "Настройки" : "Settings" }).click();
}
