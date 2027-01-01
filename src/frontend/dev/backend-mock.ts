import { Hono } from "hono";
import { cors } from "hono/cors";
import { serveStatic } from "hono/deno";
import { logger } from "hono/logger";
import { streamSSE } from "hono/streaming";

import { settingsTimeoutRefusal } from "../src/modules/settings/dns-proxy.ts";
import type { Interfaces } from "../src/types.ts";
import { isSinkAnswer } from "../src/utils/device-validators.ts";
import { desyncView, manyRows, pinnedBy } from "./desync-view.ts";
import { fallbackRefusal, groupHasResolver, keptFallback } from "./group-resolve.ts";
import { activeOf, listOf, moveUp, type MockIfaceState } from "./move-up.ts";
import {
  activeNode,
  NODE_INFO,
  nodeFirst,
  SKIP_REASON,
  SKIPPED_NODE,
  switchCheck,
  type MockSwitch,
} from "./node-first.ts";
import { MockStrategies } from "./strategies.ts";

const API_BASE = "/api/v1";

const INTERFACES: Interfaces = {
  interfaces: [
    { id: "blackhole" },
    { id: "block" },
    { id: "dns" },
    { id: "hosts" },
    { id: "nwg0", name: "WARP", ndmsName: "Wireguard0", role: "tunnel" },
    { id: "nwg1", name: "AmneziaWG NL", ndmsName: "Wireguard1", role: "tunnel" },
    { id: "nwg2", ndmsName: "Wireguard2", role: "tunnel" },
    { id: "wg0", name: "WireGuard Interface", role: "tunnel" },
    { id: "opkgtun10", name: "sing-box", role: "tunnel" },
    { id: "tunvless0", role: "tunnel" },
    { id: "tunvless2", role: "tunnel" },
    { id: "opkgtun2", role: "tunnel" },
    { id: "ppp0", name: "Broadband connection", ndmsName: "PPPoE0", role: "wan" },
    { id: "eth3", ndmsName: "GigabitEthernet1", role: "wan" },
    { id: "br0", name: "Home network", ndmsName: "Bridge0", role: "lan" },
    { id: "br1", name: "Guest", ndmsName: "Bridge1", role: "lan" },
    { id: "eth1", role: "other" },
    { id: "eth2.1", role: "other" },
    { id: "longinterf", role: "other" },
  ],
};

const RESOLVERS = {
  resolvers: [
    { interface: "nwg0", servers: ["9.9.9.9", "1.0.0.1"] },
    { interface: "wg0", servers: ["1.1.1.1", "1.0.0.1"] },
  ],
};

const NOW = () => Math.floor(Date.now() / 1000);
const CALM = { window: 600, total: 0, fallbacks: 0, last: 0, reason: "", resting: false, since: 0 };
const FLAKY: Record<string, any> = {};

function fetchViaSyntaxOk(via: string) {
  if (/^(wan|group)$/i.test(via)) return via === "wan" || via === "group";
  return /^([A-Za-z0-9_-]{1,15}|iface:[^\s/]{1,15})$/.test(via);
}

function resolverOf(group: any, active: string) {
  const resolve = group.resolve ?? { tunnel: true, server: "" };
  const health = FLAKY[group.id] ?? CALM;
  const live = (servers: string[]) => (group.enable === false ? [] : servers);
  if (group.interface === "dns") {
    return { source: "group", servers: live(serverEntries(resolve.server)), health };
  }
  if (!resolve.tunnel) return { source: "off", servers: [], health: CALM };
  if (active === "blackhole" || active === "block" || active === "hosts") {
    return { source: "none", servers: [], health: CALM };
  }
  if (resolve.server)
    return { source: "group", servers: live(serverEntries(resolve.server)), health };
  if (TUNNELS.some((tn) => tn.desync && tn.device === active))
    return {
      source: "desync-default",
      servers: live(["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]),
      health,
    };
  const fw = RESOLVERS.resolvers.find((r) => r.interface === active)?.servers ?? [];
  return fw.length
    ? { source: "firmware", servers: live(fw), health }
    : { source: "none", servers: [], health: CALM };
}

function serverEntries(server: string): string[] {
  return server.split(",").map((e) => e.trim());
}

function resolveRefusal(group: any): { error: string; field: string; group: string } | null {
  const value: string = group?.resolve?.server ?? "";
  const isDns = group?.interface === "dns";
  const fallback = fallbackRefusal(group);
  if (fallback) return fallback;
  if (!value) {
    return isDns
      ? { error: "a dns group needs resolve.server", field: "resolve.server", group: group.id }
      : null;
  }
  const refuse = (why: string) => ({
    error: `resolve.server "${value}" ${why}`,
    field: "resolve.server",
    group: group.id,
  });
  const seen: string[] = [];
  for (const [i, server] of serverEntries(value).entries()) {
    if (server === "") return refuse("has an empty entry");
    if (i === 4) return refuse("names more than 4 servers");
    const refusal = entryRefusal(server, group.id);
    if (refusal) return refusal;
    const key = server.replace(/^\[(.*)\]:53$|^([^:]*):53$/, "$1$2");
    if (seen.includes(key)) return refuse(`names "${server}" twice`);
    seen.push(key);
  }
  return null;
}

function entryRefusal(server: string, id: string) {
  if (server.includes("://")) {
    if (/^tls:\/\//i.test(server)) {
      const m =
        /^tls:\/\/(\[[0-9a-f:.]+\]|[^\s/:@[\]?#]+)(?::([0-9]{1,5}))?(?:#([^\s/:@[\]?#]+))?$/i.exec(
          server,
        );
      const portOk =
        m !== null && (m[2] === undefined || (Number(m[2]) >= 1 && Number(m[2]) <= 65535));
      return portOk && server.length <= 255
        ? null
        : {
            error: `resolve.server "${server}" is not a DoT address (tls://host[:port][#sni])`,
            field: "resolve.server",
            group: id,
          };
    }
    return /^https:\/\/[^\s/?#@]+\/[^\s?#]*$/i.test(server) && server.length <= 255
      ? null
      : {
          error: `resolve.server "${server}" is not a DoH URL (https://host[:port]/path)`,
          field: "resolve.server",
          group: id,
        };
  }
  const host = server.startsWith("[")
    ? server.slice(1, server.indexOf("]"))
    : server.split(":").length === 2
      ? server.split(":")[0]
      : server;
  if (["0.0.0.0", "::", "::1"].includes(host) || host.startsWith("127.")) {
    return {
      error: `resolve.server "${server}" is a sink address`,
      field: "resolve.server",
      group: id,
    };
  }
  if (/^198\.(18|19)\./.test(host)) {
    return {
      error: `resolve.server "${server}" is inside firc's address pool`,
      field: "resolve.server",
      group: id,
    };
  }
  return null;
}

function loadGroups() {
  try {
    return JSON.parse(Deno.readTextFileSync("./dev/groups.json"));
  } catch (e) {
    if (e instanceof Deno.errors.NotFound) return { groups: [] };
    throw e;
  }
}

const DATA = loadGroups();
if (DATA.groups[0]) {
  FLAKY[DATA.groups[0].id] = {
    window: 600,
    total: 37,
    fallbacks: 4,
    last: NOW() - 90,
    reason: "fallback_timeout",
    resting: false,
    since: 0,
  };
}

if (!DATA.groups.some((g: any) => g.id === "a1b2c3d4")) {
  DATA.groups.push({
    id: "a1b2c3d4",
    name: "Bad Bad Services",
    interface: "blackhole",
    enable: true,
    devices: { allow: [], deny: [] },
    rules: [],
    lists: [
      {
        id: "b1b1b1b1",
        url: "https://services.should.be.blocked.com",
        interval: 86400,
        lastUpdate: Math.floor(Date.now() / 1000),
        sync: {
          state: "error",
          error: "fetch failed: HTTP 503",
          lastCheck: Math.floor(Date.now() / 1000) - 600,
          cachedAt: Math.floor(Date.now() / 1000) - 4 * 3600,
        },
        syncProgress: null,
        rules: [
          { enable: true, id: "11223344", rule: "google.com", type: "domain" },
          { enable: true, id: "55667788", rule: "facebook.com", type: "domain" },
        ],
      },
    ],
  });
}

if (!DATA.groups.some((g: any) => g.id === "d5d5d5d5")) {
  DATA.groups.push({
    id: "d5d5d5d5",
    name: "DPI",
    interface: "tunvless2",
    enable: true,
    devices: { allow: [], deny: [] },
    rules: [
      {
        enable: true,
        id: "d5d5d501",
        rule: "youtube.com",
        type: "namespace",
        strategy: { tcp: "golden:3", quic: "quic:2" },
      },
      {
        enable: true,
        id: "d5d5d502",
        rule: "discord.com",
        type: "domain",
        strategy: { tcp: "user:gone" },
      },
      { enable: true, id: "d5d5d503", rule: "rutracker.org", type: "namespace" },
      {
        enable: true,
        id: "d5d5d505",
        rule: "instagram.com",
        type: "namespace",
        strategy: { tcp: "user:fresh" },
      },
      { enable: true, id: "d5d5d504", rule: "149.154.160.0/20", type: "subnet" },
      { enable: true, id: "d5d5d506", rule: "46", type: "dscp" },
    ],
  });
}

if (!DATA.groups.some((g: any) => g.id === "d6d6d6d6")) {
  DATA.groups.push({
    id: "d6d6d6d6",
    name: "DPI 2",
    interface: "tunvless2",
    enable: true,
    devices: { allow: ["mac:aa:00:00:00:00:03"], deny: [] },
    rules: [
      {
        enable: true,
        id: "d6d6d601",
        rule: "rutracker.org",
        type: "namespace",
        strategy: { tcp: "golden:5" },
      },
      {
        enable: true,
        id: "d6d6d602",
        rule: "discordapp.com",
        type: "namespace",
        strategy: { tcp: "user:discord-split" },
      },
    ],
  });
}

if (!DATA.groups.some((g: any) => g.id === "ad5ad5ad")) {
  DATA.groups.push({
    id: "ad5ad5ad",
    name: "Ads",
    interface: "block",
    block: "nxdomain",
    enable: true,
    devices: { allow: [], deny: [] },
    rules: [
      { enable: true, id: "ad5ad501", rule: "doubleclick.net", type: "namespace" },
      { enable: true, id: "ad5ad502", rule: "tracker.example.com", type: "domain" },
    ],
  });
}

if (!DATA.groups.some((g: any) => g.id === "g1g1g1g1")) {
  DATA.groups.unshift({
    id: "g1g1g1g1",
    name: "Example Group",
    interface: "nwg0",
    enable: true,
    devices: { allow: [], deny: [] },
    rules: [
      { enable: true, id: "e1e1e101", rule: "facebook.com", type: "namespace" },
      { enable: true, id: "e1e1e102", rule: "youtube.com", type: "namespace" },
      {
        enable: true,
        id: "e1e1e103",
        rule: "googlevideo.com",
        type: "namespace",
        autolist: "rr3---sn-4g5e6nsz.googlevideo.com",
        autolistByDomain: true,
      },
    ],
  });
}
if (!DATA.groups.some((g: any) => g.id === "4d5b10c0")) {
  DATA.groups.push({
    id: "4d5b10c0",
    name: "Kids block",
    interface: "block",
    block: "null",
    enable: true,
    devices: { allow: ["mac:aa:00:00:00:00:03"], deny: [] },
    rules: [{ enable: true, id: "4d5b1001", rule: "tiktok.com", type: "namespace" }],
  });
}
if (!DATA.groups.some((g: any) => g.id === "7ac7e125")) {
  DATA.groups.push({
    id: "7ac7e125",
    name: "Trackers",
    interface: "block",
    block: "null",
    enable: true,
    devices: { allow: [], deny: [] },
    rules: [{ enable: true, id: "7ac7e101", rule: "app-measurement.com", type: "namespace" }],
  });
}

if (!DATA.groups.some((g: any) => g.id === "0a57e000")) {
  DATA.groups.push({
    id: "0a57e000",
    name: "Home names",
    interface: "hosts",
    enable: true,
    devices: { allow: [], deny: [] },
    rules: [
      { enable: true, id: "0a57e001", rule: "nas.lan", type: "domain", answer: "192.168.1.10" },
      { enable: true, id: "0a57e002", rule: "nas.lan", type: "domain", answer: "fd00::10" },
      { enable: true, id: "0a57e003", rule: "media.lan", type: "domain", answer: "nas.lan" },
    ],
    lists: [
      {
        id: "0a57e100",
        url: "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/.service/hosts",
        interval: 86400,
        lastUpdate: Math.floor(Date.now() / 1000),
        sync: { state: "idle", error: "", lastCheck: Math.floor(Date.now() / 1000), cachedAt: 0 },
        syncProgress: null,
        rules: hostsListRules(12),
      },
    ],
  });
}

function hostsListRules(count: number) {
  return Array.from({ length: count }).map((_, i) =>
    i % 6 === 5
      ? {
          enable: true,
          id: Math.random().toString(16).substring(2, 10).padEnd(8, "0"),
          rule: `bare${i}.example.com`,
          type: "domain",
        }
      : {
          enable: true,
          id: Math.random().toString(16).substring(2, 10).padEnd(8, "0"),
          rule: `discord-${i}.example.com`,
          type: "domain",
          answer: `162.159.138.${(i % 200) + 1}`,
        },
  );
}

function markSaved() {
  for (const group of DATA.groups) {
    for (const list of group.lists ?? []) list.savedUrl = list.url;
  }
}
markSaved();

const LIVE_REASONS: Record<string, string> = {};
let NETFILTER: Record<string, unknown> = { ok: true };
let DNS_HOLDER: { name: string; pid: number } | null | undefined;

function dnsProxyState() {
  const port = RUNNING["app.dnsProxy.host.port"];
  if (DNS_HOLDER === undefined)
    return { listening: true, port, proto: "", error: "", holder: null };
  const by = DNS_HOLDER
    ? `by ${DNS_HOLDER.name} (pid ${DNS_HOLDER.pid})`
    : "(is another program using this port?)";
  return {
    listening: false,
    port,
    proto: "udp",
    error: `[::]:${port}/udp: address already in use ${by}`,
    holder: DNS_HOLDER,
  };
}

const IFACE_STATES: Record<string, MockIfaceState> = {};
const ACTIVE: Record<string, number> = {};

function liveOf(group: any, active: string): { live: boolean; liveReason?: string } {
  if (group.enable === false) return { live: false, liveReason: "disabled" };
  if (DNS_HOLDER !== undefined) return { live: false, liveReason: "dns-down" };
  if (group.interface === "dns" || group.interface === "hosts") return { live: true };
  const forced = LIVE_REASONS[group.id];
  if (forced && forced !== "not-written") return { live: false, liveReason: forced };
  const tunnel = TUNNELS.find((tn) => tn.device === active);
  if (tunnel && tunnelStatus(tunnel) !== "up") return { live: false, liveReason: "tunnel-down" };
  if (active === "longinterf") return { live: false, liveReason: "no-interface" };
  if (forced === "not-written" || NETFILTER.ok === false) {
    return { live: false, liveReason: "not-written" };
  }
  return { live: true };
}

const STRATEGIES = new MockStrategies({
  tunnels: () => TUNNELS,
  now: NOW,
  own: [
    {
      name: "strategy-1",
      text: "--filter-tcp=443 --filter-l7=tls --hostlist=/opt/etc/nfqws2/user.list\n--lua-desync=fake:blob=tls_clienthello_www_google_com:tcp_md5:repeats=6 --lua-desync=multisplit:pos=1,midsld",
      stats: {
        tried: 14,
        won: 12,
        names: [
          "youtube.com",
          "googlevideo.com",
          "rutracker.org",
          "nyaa.si",
          "scontent-arn2-1.cdninstagram.com",
        ],
      },
    },
    {
      name: "discord-split",
      text: "--lua-desync=multisplit:pos=1,midsld",
      stats: { tried: 1, won: 1, names: ["discord.com"] },
    },
    { name: "fresh", text: "--lua-desync=multidisorder:pos=2", unloaded: true },
    { name: "strategy-2", text: "--lua-desync=multidisorder:pos=1,midsld:seqovl=8" },
    {
      name: "old-fake",
      text: "--lua-desync=fake:blob=my_hello.bin:tcp_seq=1000000 --lua-desync=multisplit:pos=2",
      stats: { tried: 4, won: 0, names: [] },
    },
    {
      name: "extra-fake",
      text: "--lua-desync=fake:blob=extra.bin:optional:tcp_md5 --lua-desync=multisplit:pos=1,midsld",
    },
    { name: "broken", text: "--lua-desync=fake:tcp_ts=-1000" },
    {
      name: "strategy-4",
      text: "--blob=tls_sochi:@/opt/etc/nfqws2/tls_sochi.bin --lua-desync=fake:blob=tls_sochi:tcp_md5 --lua-desync=multidisorder:pos=2",
    },
    {
      name: "from-chat",
      text: "--lua-desync=multisplit:pos=3 --new --lua-desync=multidisorder:pos=4",
    },
    { name: "Bad Name", text: "" },
  ],
  files: [
    { name: "my_hello.bin", size: 517, at: NOW() - 86400 },
    { name: "spare.bin", size: 1390, at: NOW() - 3 * 86400 },
  ],
  unreadable: ["broken.bin"],
});

const strategyRes = () =>
  STRATEGIES.rows(
    DATA.groups,
    TUNNELS.some((tn) => tn.desync && tn.enable),
  );

const TCP_STRATEGY =
  /^(none|golden:([1-9]|[1-3]\d|4[0-5])|silver:([1-9]|1\d|20)|user:[a-z0-9][a-z0-9_-]{0,31})$/;
const QUIC_STRATEGY = /^(none|quic:([1-9]|1\d|2[0-5])|user:[a-z0-9][a-z0-9_-]{0,31})$/;

function missingPin(id: string, proto: "tcp" | "quic"): string | undefined {
  const row = strategyRes().strategies.find((r) => r.id === id && !("error" in r));
  if (!row) return `strategy ${id} does not exist`;
  return row.proto && row.proto !== proto ? `strategy ${id} is not for ${proto}` : undefined;
}

function onDesync(group: any) {
  const desync = new Set(TUNNELS.filter((tn) => tn.desync).map((tn) => tn.device));
  return listOf(group).some((name: string) => desync.has(name));
}

function pinOf(rule: any): [string, string] {
  return [rule?.strategy?.tcp || "", rule?.strategy?.quic || ""];
}

function strategyRefusal(group: any, existing: any) {
  const iface = listOf(group);
  const routes = !(iface.length === 1 && ["block", "dns", "hosts", "blackhole"].includes(iface[0]));
  const rules: any[] = group?.rules ?? [];
  const refuse = (i: number, field: string, error: string) => ({
    error,
    field: `rules[${i}].${field}`,
    group: group.id,
  });
  for (const [i, rule] of rules.entries()) {
    const st = rule?.strategy;
    if (st === undefined) continue;
    if (
      st === null ||
      typeof st !== "object" ||
      Array.isArray(st) ||
      ["tcp", "quic"].some((k) => st[k] !== undefined && typeof st[k] !== "string")
    ) {
      return refuse(i, "strategy", "strategy is an object of tcp and quic strings");
    }
  }
  for (const [i, rule] of rules.entries()) {
    if (rule?.strategy === undefined) continue;
    const [tcp, quic] = pinOf(rule);
    if (rule.type === "subnet" || rule.type === "subnet6") {
      return refuse(i, "type", "a subnet rule has no strategy");
    }
    if (!routes) {
      return refuse(
        i,
        "strategy",
        "strategy is not for a rule of a group whose interface is block, dns, hosts or blackhole",
      );
    }
    if (!tcp && !quic) return refuse(i, "strategy", "a strategy names tcp, quic or both");
    if (tcp && !TCP_STRATEGY.test(tcp)) return refuse(i, "strategy.tcp", "not a tcp strategy id");
    if (quic && !QUIC_STRATEGY.test(quic)) {
      return refuse(i, "strategy.quic", "not a quic strategy id");
    }
  }
  for (const [i, rule] of rules.entries()) {
    if (rule?.strategy === undefined) continue;
    const [tcp, quic] = pinOf(rule);
    const old = (existing?.rules ?? []).find((r: any) => r.id === rule.id);
    if (old?.strategy !== undefined && pinOf(old).join() === [tcp, quic].join()) continue;
    if (!onDesync(group)) {
      return refuse(i, "strategy", "a strategy needs a desync tunnel in the group's interfaces");
    }
    const missing = (tcp && missingPin(tcp, "tcp")) || (quic && missingPin(quic, "quic"));
    if (missing) return refuse(i, "strategy", missing);
  }
  return null;
}

function pinClash(group: any, rule: any): string | undefined {
  const desync = TUNNELS.filter((tn) => tn.desync).map((tn) => tn.device);
  const mine = pinOf(rule).join();
  for (const device of listOf(group).filter((name: string) => desync.includes(name))) {
    for (const other of DATA.groups) {
      if (other.id === group.id || !listOf(other).includes(device)) continue;
      const twin = (other.rules ?? []).find(
        (r: any) => r.enable !== false && r.rule === rule.rule && pinOf(r).join() !== mine,
      );
      if (!twin) continue;
      const at = (id: string) => DATA.groups.findIndex((g: any) => g.id === id);
      const [a, b] = at(other.id) < at(group.id) ? [other, group] : [group, other];
      return `name ${rule.rule} is pinned differently by groups ${a.name} and ${b.name} on ${device}`;
    }
  }
  return undefined;
}

function strategyErrorOf(group: any, rule: any): string | undefined {
  if (rule?.strategy === undefined) return pinClash(group, rule);
  if (!onDesync(group)) return "no desync tunnel in the group's interfaces";
  const [tcp, quic] = pinOf(rule);
  const missing = (tcp && missingPin(tcp, "tcp")) || (quic && missingPin(quic, "quic"));
  if (missing) return missing;
  const clash = pinClash(group, rule);
  if (clash) return clash;
  const lost = STRATEGIES.own.filter((o) => o.unloaded).map((o) => `user:${o.name}`);
  const unloaded = [tcp, quic].find((id) => id && lost.includes(id));
  const device = listOf(group).find((name: string) =>
    TUNNELS.some((tn) => tn.desync && tn.device === name),
  );
  return unloaded ? `strategy ${unloaded} is not loaded in ${device}` : undefined;
}

function rulesRes(group: any, rules: any[] | undefined) {
  return rules?.map((rule: any) => {
    const { strategyError: _old, ...rest } = rule;
    const why = strategyErrorOf(group, rule);
    return why ? { ...rest, strategyError: why } : rest;
  });
}

function groupRes({ lists, rules: handRules, block, ...group }: any, withRules = false) {
  const isDns = group.interface === "dns";
  const baseResolve = group.resolve ?? { tunnel: true, server: "" };
  const withResolve = {
    ...group,
    resolve: isDns
      ? { server: baseResolve.server, fallback: baseResolve.fallback !== false }
      : { ...baseResolve, fallback: !groupHasResolver(group) || baseResolve.fallback !== false },
    cloudflare: !["block", "dns", "hosts"].includes(group.interface) && group.cloudflare === true,
    ...(group.interface === "block" ? { block: block ?? "null" } : {}),
  };
  const out: any = withRules
    ? { ...withResolve, rules: rulesRes(group, handRules) }
    : { ...withResolve };
  const names = listOf(withResolve);
  out.active = activeOf(withResolve, ACTIVE[group.id]);
  out.resolver = resolverOf(withResolve, out.active);
  Object.assign(out, liveOf(withResolve, out.active));
  if (names.length > 1 || group.check) {
    out.interfaces = names.map((name: string) => {
      const { check, ...state } = IFACE_STATES[name] ?? { state: "unknown", since: 0, error: "" };
      return { name, ...state, ...(group.check ? { check: check ?? "unknown" } : {}) };
    });
  }
  const hosts = group.interface === "hosts";
  return { ...out, lists: (lists ?? []).map((list: any) => listRes(list, hosts)) };
}

const isRunning = (list: any) => list.sync?.state === "queued" || list.sync?.state === "fetching";

function listRes(list: any, hosts = false) {
  const { rules, syncProgress: _syncProgress, sync, fetchVia, ...meta } = list;
  return {
    ...meta,
    fetchVia: fetchVia ?? "wan",
    rulesTotal: rules?.length ?? 0,
    ...(hosts ? { unanswered: (rules ?? []).filter((r: any) => !r.answer).length } : {}),
    sync: { ...sync, progress: isRunning(list) ? syncStage(list) : null },
  };
}

function findList(group: any, id: string) {
  return (group.lists ?? []).find((l: any) => l.id === id);
}

function newListId(group: any) {
  for (;;) {
    const id = Math.random().toString(16).substring(2, 10).padEnd(8, "0");
    if (!findList(group, id)) return id;
  }
}

function syncStage(list: any) {
  const progress = list.syncProgress ?? { stage: "fetch", bytes: 0, total: 0, lines: 0 };
  if (progress.stage === "parse") return { stage: "parse", lines: progress.lines };
  if (progress.stage === "apply") return { stage: "apply" };
  return { stage: "fetch", bytes: progress.bytes, total: progress.total };
}

function runSync(list: any, hosts = false) {
  const total = 7786120;
  let bytes = 0;
  list.sync = { state: "fetching", error: "", lastCheck: list.sync?.lastCheck ?? 0, cachedAt: 0 };
  list.syncProgress = { stage: "fetch", bytes: 0, total, lines: 0 };

  const tick = () => {
    bytes = Math.min(total, bytes + Math.round(total / 6));
    if (bytes < total) {
      list.syncProgress = { stage: "fetch", bytes, total, lines: 0 };
      setTimeout(tick, 400);
      return;
    }

    list.syncProgress = { stage: "parse", bytes, total, lines: 120000 };
    setTimeout(() => {
      list.syncProgress = { stage: "apply", bytes, total, lines: 120000 };
      setTimeout(() => {
        const now = Math.floor(Date.now() / 1000);
        if (Math.random() < 0.2) {
          list.sync = {
            state: "error",
            error: "fetch failed: HTTP 404",
            lastCheck: now,
            cachedAt: 0,
          };
          return;
        }
        const count = Math.floor(Math.random() * 70) + 5;
        if (hosts) {
          list.rules = hostsListRules(count);
          list.lastUpdate = now;
          list.sync = { state: "idle", error: "", lastCheck: now, cachedAt: 0 };
          return;
        }
        list.rules = Array.from({ length: count }).map((_, i) =>
          i % 5 === 0
            ? {
                enable: true,
                id: Math.random().toString(16).substring(2, 10),
                rule: "66.22.192.0/18",
                type: "subnet",
                proto: "udp",
                ports: "50000-50099",
              }
            : {
                enable: true,
                id: Math.random().toString(16).substring(2, 10),
                rule: `mock.rule.${Math.random().toString(36).substring(7)}.com`,
                type: Math.random() < 0.5 ? "namespace" : "domain",
              },
        );
        list.lastUpdate = now;
        list.sync = { state: "idle", error: "", lastCheck: now, cachedAt: 0 };
      }, 400);
    }, 600);
  };

  setTimeout(tick, 400);
}

const EVENTS_RING = 4096;
const EVENTS_BOOT = `${Math.floor(Date.now() / 1000).toString(16)}-${crypto
  .randomUUID()
  .slice(0, 8)}`;
type DnsDecision =
  | "issued"
  | "not-covered"
  | "no-match"
  | "pool-refused"
  | "passed"
  | "blocked"
  | "dns-only"
  | "hosts"
  | "https-cut";
type Event =
  | { seq: number; at: number; kind: "log"; level: string; source: string; message: string }
  | {
      seq: number;
      at: number;
      kind: "dns";
      client: string;
      name: string;
      qtype: string;
      rcode: string;
      decision: DnsDecision;
      resolver?: string;
      group?: { id: string; name: string };
      fakes: string[];
      reals: string[];
      more?: number;
    }
  | {
      seq: number;
      at: number;
      kind: "bypass";
      client: string;
      dst: string;
      port?: number;
      proto: string;
      how: "addr" | "sni";
      name: string;
      group?: { id: string; name: string };
      last?: { decision: DnsDecision; at: number; fake?: string };
      repeats: number;
    };
type Fresh<E> = E extends unknown ? Omit<E, "seq" | "at"> : never;
const EVENTS: Event[] = [];
let eventSeq = 0;
const LOG_SAMPLES: [string, string, string][] = [
  ["info", "fircd", "netfilter rebuilt: 3 group(s), 1 subscription(s)"],
  ["debug", "fircd", "committer: request folded into the running pass"],
  ["info", "fircd", 'subscription "Bad Bad Services" synced: 1204 rule(s)'],
  ["warn", "fircd", 'group Example routes nothing: "" is not an interface name'],
  ["debug", "fircd", "pool: 12 name(s) idle past the window, quarantined"],
  ["error", "fircd", "upstream 127.0.0.1:53 did not answer within 2s"],
  ["info", "tunvless0", "active Amsterdam-1"],
  ["warn", "tunvless0", "Frankfurt-2 does not answer (timeout)"],
  ["error", "tunvless1", "no usable VLESS node"],
  ["debug", "tunvless0", "tun: rx 40"],
  [
    "warn",
    "fircd",
    `group resolver: group "Bad Services" (a1b2c3d4): 3 consecutive failures, the group's names go to the common upstream until one query every 30 s finds it answering`,
  ],
  [
    "debug",
    "fircd",
    'group resolver: group "Bad Services" (a1b2c3d4): the probe failed; resting another 30 s',
  ],
  [
    "info",
    "fircd",
    `group resolver: group "Old Group" (deadbeef): answering again; the group's names go through its tunnel`,
  ],
];
function pushEvent(e: Fresh<Event>) {
  if (e.kind === "dns") tally(e.name, e.client, e.group?.id ?? "", e.decision === "blocked");
  eventSeq += 1;
  EVENTS.push({ ...e, seq: eventSeq, at: Math.floor(Date.now() / 1000) });
  if (EVENTS.length > EVENTS_RING) EVENTS.shift();
}
function pushLogLine() {
  const [level, source, message] = LOG_SAMPLES[Math.floor(Math.random() * LOG_SAMPLES.length)];
  pushEvent({ kind: "log", level, source, message });
}

const DNS_CLIENTS = ["192.168.1.42", "192.168.1.51", "192.168.1.7", "fd00::5"];
const DNS_NAMES = ["youtube.com", "googlevideo.com", "ya.ru", "example.com"];
const ROUTED_NAMES = new Set(["youtube.com", "googlevideo.com"]);
const BLOCKED_NAMES: [string, string][] = [
  ["ads.doubleclick.net", "A"],
  ["tracker.example.com", "AAAA"],
  ["stats.doubleclick.net", "HTTPS"],
];
let dnsN = 0;
let blockedN = 0;
function pushBlockedEvent(client: string) {
  const ads = DATA.groups.find((g: any) => g.interface === "block" && g.enable !== false);
  if (!ads) return false;
  const [name, qtype] = BLOCKED_NAMES[blockedN % BLOCKED_NAMES.length];
  blockedN += 1;
  const code = ads.block ?? "null";
  pushEvent({
    kind: "dns",
    client,
    name,
    qtype,
    rcode: code === "nxdomain" ? "NXDOMAIN" : code === "refused" ? "REFUSED" : "NOERROR",
    decision: "blocked",
    resolver: "local",
    group: { id: ads.id, name: ads.name },
    fakes: [],
    reals: [],
  });
  return true;
}
let hostsN = 0;
function pushHostsEvent(client: string) {
  hostsN += 1;
  if (hostsN % 3 === 0) {
    if (!RUNNING["app.dnsProxy.dropHttps"]) return false;
    pushEvent({
      kind: "dns",
      client,
      name: "example.com",
      qtype: "HTTPS",
      rcode: "NOERROR",
      decision: "https-cut",
      resolver: "local",
      fakes: [],
      reals: [],
    });
    return true;
  }
  const home = DATA.groups.find((g: any) => g.interface === "hosts" && g.enable !== false);
  if (!home) return false;
  const alias = hostsN % 3 === 2;
  pushEvent({
    kind: "dns",
    client,
    name: alias ? "media.lan" : "nas.lan",
    qtype: "A",
    rcode: "NOERROR",
    decision: "hosts",
    resolver: alias ? "upstream" : "local",
    group: { id: home.id, name: home.name },
    fakes: [],
    reals: [],
  });
  return true;
}
function pushDnsEvent() {
  const client = DNS_CLIENTS[Math.floor(Math.random() * DNS_CLIENTS.length)];
  if ((client === "192.168.1.7" || client === "fd00::5") && pushBlockedEvent(client)) return;
  if (client === "192.168.1.51" && pushHostsEvent(client)) return;
  const name = DNS_NAMES[Math.floor(Math.random() * DNS_NAMES.length)];
  if (ROUTED_NAMES.has(name)) {
    dnsN += 1;
    const pairs = dnsN % 5 === 0 ? 8 : 1 + (dnsN % 2);
    pushEvent({
      kind: "dns",
      client,
      name,
      qtype: "A",
      rcode: "NOERROR",
      decision: "issued",
      group:
        dnsN % 4 === 0
          ? { id: "deadbeef", name: "Old Group" }
          : { id: "g1g1g1g1", name: "Example Group" },
      fakes: Array.from({ length: pairs }, (_, i) => `198.18.${i}.${dnsN}`),
      reals: Array.from({ length: pairs }, (_, i) => `142.250.${i}.${dnsN}`),
      ...(pairs === 8 ? { more: 4 } : {}),
    });
    return;
  }
  pushEvent({
    kind: "dns",
    client,
    name,
    qtype: "A",
    rcode: "NOERROR",
    decision: "no-match",
    fakes: [],
    reals: [],
  });
}

const BYPASS_CLIENTS = ["192.168.1.42", "192.168.1.51", "192.168.1.77", "192.168.1.7"];
const BYPASS_ADDR_NAMES = ["cdn.example.net", "edge.example.net"];
const BYPASS_SNI_NAMES = ["news.example.com", "bank.example.org"];
let bypassSeq = 0;
function pushBypassEvent() {
  bypassSeq += 1;
  const how: "addr" | "sni" = bypassSeq % 2 === 0 ? "addr" : "sni";
  const client = BYPASS_CLIENTS[bypassSeq % BYPASS_CLIENTS.length];
  const name =
    how === "addr"
      ? BYPASS_ADDR_NAMES[bypassSeq % BYPASS_ADDR_NAMES.length]
      : BYPASS_SNI_NAMES[bypassSeq % BYPASS_SNI_NAMES.length];
  const withLast = bypassSeq % 3 !== 0;
  const last = withLast
    ? {
        decision: (bypassSeq % 6 === 1 ? "not-covered" : "issued") as DnsDecision,
        at: Math.floor(Date.now() / 1000) - 30,
        ...(bypassSeq % 6 === 1 ? {} : { fake: `198.18.0.${(bypassSeq % 200) + 1}` }),
      }
    : undefined;
  pushEvent({
    kind: "bypass",
    client,
    dst: `104.21.0.${(bypassSeq % 250) + 1}`,
    port: 443,
    proto: bypassSeq % 4 === 0 ? "tcp" : "udp",
    how,
    name,
    group: { id: "g1g1g1g1", name: "Example Group" },
    last,
    repeats: bypassSeq % 5 === 0 ? bypassSeq % 4 : 0,
  });
}

for (let i = 0; i < 20; i++) pushLogLine();
setInterval(pushLogLine, 2000);
setInterval(pushDnsEvent, 1000);

const PORT = Number(Deno.env.get("MOCK_PORT") ?? 6969);
const STATIC_TOKEN = "firc_mock_token_2026";
const AUTH_ENABLED = true;

const app = new Hono();

app.use(logger());
app.use(cors());

app.use(`${API_BASE}/*`, async (c, next) => {
  if (c.req.path === `${API_BASE}/auth` || !AUTH_ENABLED) {
    await next();
    return;
  }

  const authHeader = c.req.header("X-Firc-Token");
  if (authHeader !== STATIC_TOKEN && authHeader !== "disabled") {
    return c.json({ error: "Unauthorized" }, 401);
  }

  await next();
});

/* Registered before the routes: Hono runs a middleware only for routes registered after it. */
let RESTART_UNTIL = 0;
let RESTARTING = false;
let BOOT = crypto.randomUUID();
app.use(`${API_BASE}/*`, async (c, next) => {
  if (Date.now() < RESTART_UNTIL) return c.text("", 503);
  if (RESTARTING) {
    RESTARTING = false;
    BOOT = crypto.randomUUID();
    RUNNING = structuredClone(SAVED);
  }
  await next();
});

let WRITES = 0;
app.use("*", async (c, next) => {
  await next();
  if (c.req.method !== "GET" && c.res.ok) WRITES++;
});

app.get(`${API_BASE}/system/changes`, (c) =>
  streamSSE(c, async (stream) => {
    const every = "groups,tunnels,autolist,journal,capture,speedtest,strategies,settings";
    const asked = (c.req.query("parts") ?? every).split(",");
    let seen = WRITES;
    await stream.writeSSE({ data: JSON.stringify({ changed: [] }) });
    for (let n = 1; !stream.aborted; n++) {
      await stream.sleep(1000);
      const changed = seen !== WRITES ? asked : n % 5 === 0 ? asked.slice(0, 4) : [];
      seen = WRITES;
      if (changed.length > 0) await stream.writeSSE({ data: JSON.stringify({ changed }) });
    }
  }),
);

app.get(`${API_BASE}/auth`, async (c) => {
  return c.json({ enabled: AUTH_ENABLED }, 200);
});

app.post(`${API_BASE}/auth`, async (c) => {
  const body = await c.req.json();
  if (body.login === "root" && body.password === "keenetic") {
    return c.json({ token: STATIC_TOKEN });
  }
  return c.json({ error: "Invalid credentials" }, 403);
});

function portsAreReadable(ports: string): boolean {
  if (!/^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*$/.test(ports)) return false;
  let slots = 0;
  for (const entry of ports.split(",")) {
    const [from, to = from] = entry.split("-").map(Number);
    if (from < 1 || from > 65535) return false;
    if (to > 65535 || to < from) return false;
    slots += from === to ? 1 : 2;
  }
  return slots <= 15;
}

function commentRefusal(rule: any): string | null {
  const raw = rule?.comment;
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") return "comment is a string";
  if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(raw)) {
    return "comment is one line without control characters";
  }
  const trimmed = raw.replace(/^ +| +$/g, "");
  if (new TextEncoder().encode(trimmed).length > 256) return "comment is at most 256 bytes";
  if (trimmed === "") delete rule.comment;
  else rule.comment = trimmed;
  return null;
}

function answerRefusal(answer: string): string | null {
  if (/[ \t]/.test(answer)) return "an answer holds no spaces";
  const v4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  if (v4.test(answer) || (answer.includes(":") && /^[0-9a-fA-F:.]+$/.test(answer))) return null;
  const name = answer.replace(/\.$/, "");
  const ok =
    name.length > 0 &&
    name.length <= 253 &&
    name.split(".").every((l) => l.length > 0 && l.length <= 63 && /^[A-Za-z0-9_-]+$/.test(l));
  return ok ? null : "a name has no empty label";
}

function dscpRefusal(group: any): { error: string; field: string; group: string } | null {
  const iface = listOf(group);
  const answersNames = iface.length === 1 && ["block", "dns", "hosts"].includes(iface[0]);
  for (const [i, rule] of (group?.rules ?? []).entries()) {
    if (rule?.type !== "dscp") continue;
    const error = answersNames
      ? "a group whose interface is block, dns or hosts cannot hold dscp rules"
      : rule.answer
        ? "a dscp rule has no answer"
        : rule.strategy
          ? "a dscp rule has no strategy"
          : "";
    if (error) return { error, field: `rules[${i}].type`, group: group.id };
  }
  return null;
}

function hostsRefusal(group: any): { error: string; field: string; group: string } | null {
  const only =
    Array.isArray(group?.interface) && group.interface.length === 1
      ? group.interface[0]
      : group?.interface;
  const hosts = only === "hosts";
  if (hosts && group.cloudflare === true) {
    return {
      error: "cloudflare is not for a group whose interface is hosts",
      field: "cloudflare",
      group: group.id,
    };
  }
  for (const [i, rule] of (group?.rules ?? []).entries()) {
    const answer = typeof rule?.answer === "string" ? rule.answer : "";
    const refuse = (field: string, error: string) => ({
      error,
      field: `rules[${i}].${field}`,
      group: group.id,
    });
    if (!hosts) {
      if (!answer) continue;
      if (only === "block" || only === "dns" || only === "blackhole") {
        return refuse(
          "answer",
          "answer is not for a rule of a group whose interface is block, dns or blackhole",
        );
      }
      if (rule?.type === "subnet" || rule?.type === "subnet6") {
        return refuse("type", "a subnet rule has no answer");
      }
      const why = answerRefusal(answer);
      if (why) return refuse("answer", why);
      if (isSinkAnswer(answer)) {
        return refuse("answer", "a sink address cannot be the answer of a routing group");
      }
      continue;
    }
    if (rule?.type === "subnet" || rule?.type === "subnet6") {
      return refuse("type", "a hosts group cannot hold subnet rules");
    }
    if (!answer) return refuse("answer", "a rule of a hosts group needs an answer");
    const why = answerRefusal(answer);
    if (why) return refuse("answer", why);
  }
  return null;
}

function ruleRefusal(rule: any): string | null {
  const comment = commentRefusal(rule);
  if (comment) return comment;
  if (rule?.type === "dscp" && !/^([1-9]|[1-5][0-9]|6[0-3])$/.test(rule.rule)) {
    return "a dscp value is a number from 1 to 63";
  }
  const rawProto = rule?.proto;
  const rawPorts = rule?.ports;
  const protoGiven = rawProto !== undefined && rawProto !== null;
  const portsGiven = rawPorts !== undefined && rawPorts !== null;
  if (
    (protoGiven && typeof rawProto !== "string") ||
    (portsGiven && typeof rawPorts !== "string")
  ) {
    return "proto and ports are strings";
  }
  const proto: string = protoGiven ? rawProto : "";
  const ports: string = portsGiven ? rawPorts : "";
  if (proto === "" && ports === "") return null;
  if (rule?.type !== "subnet" && rule?.type !== "subnet6") {
    return "proto and ports apply to subnet and subnet6 rules only";
  }
  if (proto === "") return "ports need a protocol (tcp or udp)";
  if (proto !== "tcp" && proto !== "udp") return "proto is tcp or udp";
  if (ports !== "" && !portsAreReadable(ports)) {
    return "ports are a comma-separated list of ports or ranges, like 53,1000-2000 (at most 15 ports, a range counts as two)";
  }
  return null;
}

app.get(`${API_BASE}/groups`, (c) => {
  const withRules = c.req.query("with_rules") === "true";
  return c.json({ groups: DATA.groups.map((g: any) => groupRes(g, withRules)) });
});

function listUrlIsSupported(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function applyListsFromReq(
  existing: any,
  body: any,
): { lists: any[] | undefined; toSync: any[]; refusal?: string } {
  if (!("lists" in body)) return { lists: existing?.lists, toSync: [] };
  if (!Array.isArray(body.lists))
    return { lists: existing?.lists, toSync: [], refusal: "invalid lists" };
  if (body.lists.length > 16) {
    return { lists: existing?.lists, toSync: [], refusal: "a group carries at most 16 lists" };
  }

  const seenUrls = new Set<string>();
  const seenIds = new Set<string>();
  for (const item of body.lists) {
    if (!item || typeof item !== "object" || !listUrlIsSupported(item.url)) {
      return { lists: existing?.lists, toSync: [], refusal: "invalid list" };
    }
    if (seenUrls.has(item.url)) {
      return { lists: existing?.lists, toSync: [], refusal: "duplicate list url" };
    }
    const via = item.fetchVia;
    if (typeof via !== "string" || !fetchViaSyntaxOk(via)) {
      return {
        lists: existing?.lists,
        toSync: [],
        refusal: "fetchVia must be wan, group, a tunnel id or iface:<name>",
      };
    }
    const only =
      Array.isArray(body.interface) && body.interface.length === 1
        ? body.interface[0]
        : body.interface;
    if (via === "group" && ["block", "dns", "hosts"].includes(only)) {
      return {
        lists: existing?.lists,
        toSync: [],
        refusal:
          "fetchVia group is not for a list of a group whose interface is block, dns or hosts",
      };
    }
    if (via.startsWith("iface:") && TUNNELS.some((tn: any) => tn.device === via.slice(6))) {
      return { lists: existing?.lists, toSync: [], refusal: "use the tunnel id, not its device" };
    }
    if (
      via !== "wan" &&
      via !== "group" &&
      !via.startsWith("iface:") &&
      !TUNNELS.some((tn: any) => tn.id === via)
    ) {
      return {
        lists: existing?.lists,
        toSync: [],
        refusal: `group "${body.name ?? ""}" fetches a list through tunnel ${via}, which is not there`,
      };
    }
    seenUrls.add(item.url);
    if (item.id !== undefined) {
      if (seenIds.has(item.id)) {
        return { lists: existing?.lists, toSync: [], refusal: "duplicate list id" };
      }
      seenIds.add(item.id);
    }
  }

  const live: any[] = existing?.lists ?? [];
  const used = new Set<any>();
  const toSync: any[] = [];
  const next = body.lists.map((item: any) => {
    const byId = item.id !== undefined ? live.find((l) => l.id === item.id) : undefined;
    const byUrl = live.find((l) => l.url === item.url && !used.has(l));
    const match = byId ?? byUrl;
    if (match) used.add(match);
    const interval = item.interval !== undefined ? item.interval : (match?.interval ?? 86400);
    const fetchVia = item.fetchVia;

    if (match && match.url === item.url) {
      const flipped = (match.fetchVia ?? "wan") !== fetchVia;
      Object.assign(match, { interval, fetchVia });
      if (flipped) {
        match.sync = { ...match.sync, state: "queued", error: "" };
        toSync.push(match);
      }
      return match;
    }

    const list = {
      id: item.id ?? newListId({ lists: [...live, ...body.lists] }),
      url: item.url,
      savedUrl: match?.savedUrl ?? "",
      interval,
      fetchVia,
      lastUpdate: 0,
      sync: { state: "queued", error: "", lastCheck: match?.sync?.lastCheck ?? 0, cachedAt: 0 },
      syncProgress: null,
      rules: [],
    };
    toSync.push(list);
    return list;
  });
  return { lists: next, toSync };
}

app.put(`${API_BASE}/groups`, async (c) => {
  const body = await c.req.json();
  console.debug("recieved", body?.groups?.length, "groups");

  for (const group of body?.groups ?? []) {
    for (const rule of group?.rules ?? []) {
      const refusal = ruleRefusal(rule);
      if (refusal) return c.json({ error: refusal }, 400);
    }
    const dscp = dscpRefusal(group);
    if (dscp) return c.json(dscp, 400);
    const hosts = hostsRefusal(group);
    if (hosts) return c.json(hosts, 400);
    const pin = strategyRefusal(
      group,
      DATA.groups.find((g: any) => g.id === group.id),
    );
    if (pin) return c.json(pin, 400);
  }

  for (const group of body?.groups ?? []) {
    const refusal = resolveRefusal(group);
    if (refusal) return c.json(refusal, 400);
    if (
      typeof group?.check === "string" &&
      group.check !== "" &&
      !/^https?:\/\/[^/\s]/.test(group.check)
    ) {
      return c.json({ error: "check is not an http(s) URL", field: "check", group: group.id }, 400);
    }
    if (
      group?.block !== undefined &&
      ![null, "null", "nxdomain", "refused"].includes(group.block)
    ) {
      return c.json(
        { error: `block "${group.block}" is not an answer`, field: "block", group: group.id },
        400,
      );
    }
  }

  await new Promise((resolve) => setTimeout(resolve, 2000));
  if (Math.random() < 0.5) {
    return c.json({ error: "random error" }, 500);
  }

  for (const group of body?.groups ?? []) {
    const { refusal } = applyListsFromReq({ lists: [] }, group);
    if (refusal) {
      const field = /fetchVia|tunnel/.test(refusal)
        ? { field: "lists.fetchVia", group: group.id }
        : {};
      return c.json({ error: refusal, ...field }, 400);
    }
  }

  const toSync: any[] = [];
  const next = (body?.groups ?? []).map((group: any) => {
    const existing: any = DATA.groups.find((g: any) => g.id === group.id);
    const { lists: _requestedLists, resolver: _requestedResolver, ...rest } = group;
    const applied = applyListsFromReq(existing, group);
    const merged: any = { ...rest };
    const icon = rest.icon === undefined ? existing?.icon : rest.icon;
    if (icon) merged.icon = icon;
    else delete merged.icon;
    if (rest.check === undefined && existing?.check) merged.check = existing.check;
    else if (!rest.check) delete merged.check;
    if (rest.interface !== "block") delete merged.block;
    if (merged.resolve) merged.resolve = keptFallback(merged, existing);
    if (rest.interface === "dns" || !merged.resolve) {
      if (rest.block === undefined) merged.block = existing?.block ?? "null";
      else if (rest.block === null) merged.block = "null";
    }
    merged.lists = applied.lists ?? [];
    toSync.push(...applied.toSync.map((list: any) => [list, rest.interface === "hosts"]));
    return merged;
  });

  DATA.groups = next;
  if (c.req.query("save") === "true") markSaved();
  for (const [list, hosts] of toSync) runSync(list, hosts);
  return c.json({ groups: DATA.groups.map((g: any) => groupRes(g, true)) });
});

const readSizeParam = (raw: string | undefined, dflt: number): number | null => {
  if (raw === undefined || raw === "") return dflt;
  if (!/^[0-9]+$/.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) ? value : null;
};

app.get(`${API_BASE}/groups/:id{[0-9a-f]{8}}/lists/:lid/rules`, (c) => {
  const group: any = DATA.groups.find((g: any) => g.id === c.req.param("id"));
  if (!group) return c.json({ error: "group not found" }, 404);
  const list = findList(group, c.req.param("lid"));
  if (!list) return c.json({ error: "group has no such list" }, 404);
  const offset = readSizeParam(c.req.query("offset"), 0);
  if (offset === null) return c.json({ error: "invalid offset" }, 400);
  const asked = readSizeParam(c.req.query("limit"), 50);
  if (asked === null) return c.json({ error: "invalid limit" }, 400);
  const limit = Math.min(asked || 50, 500);
  const q = (c.req.query("q") ?? "").toLowerCase();
  const matches = (list.rules ?? []).filter((r: any) => !q || r.rule.toLowerCase().includes(q));
  return c.json({
    total: list.rules?.length ?? 0,
    matched: matches.length,
    offset,
    rules: matches.slice(offset, offset + limit),
  });
});

app.patch(`${API_BASE}/groups/:id/lists/:lid/rules`, async (c) => {
  const group: any = DATA.groups.find((g: any) => g.id === c.req.param("id"));
  if (!group) return c.json({ error: "group not found" }, 404);
  const list = findList(group, c.req.param("lid"));
  if (!list) return c.json({ error: "group has no such list" }, 404);
  const body = await c.req.json();
  const staged: { rule: any; edit: any }[] = [];
  for (const edit of body.rules ?? []) {
    if (edit.rule !== undefined) {
      return c.json({ error: "a list's pattern comes from the list itself" }, 400);
    }
    if (edit.comment !== undefined) {
      return c.json({ error: "a list's rules carry no comment" }, 400);
    }
    if (edit.answer !== undefined) {
      return c.json({ error: "a list rule's answer comes from the list itself" }, 400);
    }
    if (edit.type === "dscp") {
      return c.json({ error: "a list cannot hold a dscp rule" }, 400);
    }
    const rule = (list.rules ?? []).find((r: any) => r.id === edit.id);
    if (!rule) return c.json({ error: "rule not found" }, 404);
    staged.push({ rule, edit });
  }
  for (const { rule, edit } of staged) {
    if (edit.type !== undefined) rule.type = edit.type;
    if (edit.enable !== undefined) rule.enable = edit.enable;
  }
  if (c.req.query("save") === "true") markSaved();
  return c.json({ status: "ok" });
});

const RAW = "https://raw.githubusercontent.com";
const providerCatalogs: Record<string, { id: string; url: string; names: string[] }[]> = {
  runetfreedom: [
    {
      id: "runetfreedom-geosite",
      url: `${RAW}/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-{}.srs`,
      names: ["ru-blocked", "youtube", "google"],
    },
    {
      id: "runetfreedom-geoip",
      url: `${RAW}/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-{}.srs`,
      names: ["ru-blocked", "telegram"],
    },
  ],
  itdog: [
    {
      id: "itdog-services",
      url: `${RAW}/itdoginfo/allow-domains/main/Services/{}.lst`,
      names: ["youtube", "discord", "telegram"],
    },
    {
      id: "itdog-ipv4",
      url: `${RAW}/itdoginfo/allow-domains/main/Subnets/IPv4/{}.lst`,
      names: ["discord", "telegram"],
    },
  ],
};

app.get(`${API_BASE}/groups/list/catalog`, (c) => {
  const provider = c.req.query("provider");
  if (provider !== undefined) {
    if (provider.length === 0 || provider.length > 32 || /[^a-z0-9-]/.test(provider)) {
      return c.json({ error: "provider is not a catalog id" }, 400);
    }
    if (!Object.hasOwn(providerCatalogs, provider)) {
      return c.json({ error: "provider is not in the catalog" }, 404);
    }
    const sources = providerCatalogs[provider];
    return c.json({
      generated: "2026-11-27T00:00:00Z",
      fetchedAt: Math.floor(Date.now() / 1000),
      stale: false,
      sources,
    });
  }
  return c.json({
    generated: "2026-10-22T00:00:00Z",
    fetchedAt: Math.floor(Date.now() / 1000),
    stale: false,
    sources: [
      {
        id: "sagernet",
        url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{}.srs",
        names: ["youtube", "youtube@cn", "google", "google@cn", "telegram", "netflix", "openai"],
      },
      {
        id: "hoaxisr",
        url: "https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/{}.srs",
        names: ["youtube", "discord", "telegram-ip", "meta"],
      },
    ],
    providers: [
      { id: "sagernet", name: "SagerNet" },
      { id: "hoaxisr", name: "hoaxisr" },
      { id: "itdog", name: "ITDog" },
      { id: "runetfreedom", name: "RunetFreedom" },
    ],
  });
});

app.get(`${API_BASE}/groups/list/preview`, (c) => {
  const url = c.req.query("url");
  if (!url) return c.json({ error: "list url is required" }, 400);
  const via = c.req.query("via") ?? "wan";
  if (!fetchViaSyntaxOk(via)) {
    return c.json({ error: "fetchVia must be wan, group, a tunnel id or iface:<name>" }, 400);
  }
  const groupId = c.req.query("group");
  if (via === "group" && groupId === undefined) {
    return c.json({ error: "group is required for fetchVia group" }, 400);
  }
  if (via !== "group" && groupId !== undefined) {
    return c.json({ error: "group is only for fetchVia group" }, 400);
  }
  if (
    via !== "wan" &&
    via !== "group" &&
    !DATA.groups.some((g: any) => (g.lists ?? []).some((l: any) => l.fetchVia === via)) &&
    !TUNNELS.some((tn: any) => (tn.sources ?? []).some((src: any) => src.fetchVia === via))
  ) {
    return c.json({ error: "save to check through this route" }, 409);
  }
  if (groupId !== undefined) {
    if (!/^[0-9a-f]{8}$/.test(groupId)) return c.json({ error: "invalid group id" }, 400);
    const group: any = DATA.groups.find((g: any) => g.id === groupId);
    if (!group) return c.json({ error: "group not exist" }, 404);
    if (["block", "dns", "hosts"].includes(group.interface)) {
      return c.json({ error: "a block, dns or hosts group downloads no list through itself" }, 400);
    }
  }
  if (Math.random() < 0.5) {
    return c.json({ error: "the server answered 404" }, 502);
  }

  if (c.req.query("hosts") === "true") {
    const rules = hostsListRules(Math.floor(Math.random() * 50) + 5);
    return c.json({
      rules: rules.slice(0, 100),
      total: rules.length,
      byType: { domain: rules.length },
      dropped: 0,
      unanswered: rules.filter((r: any) => !r.answer).length,
    });
  }

  const count = Math.random() < 0.2 ? 0 : Math.floor(Math.random() * 50) + 5;
  const rules = Array.from({ length: count }).map((_, i) =>
    i % 5 === 0
      ? {
          enable: true,
          id: Math.random().toString(16).substring(2, 10),
          rule: "66.22.192.0/18",
          type: "subnet",
          proto: "udp",
          ports: "50000-50099",
        }
      : {
          enable: true,
          id: Math.random().toString(16).substring(2, 10),
          rule: `mock.rule.${Math.random().toString(36).substring(7)}.com`,
          type: Math.random() < 0.5 ? "namespace" : "domain",
        },
  );

  const byType: Record<string, number> = {};
  for (const rule of rules) byType[rule.type] = (byType[rule.type] ?? 0) + 1;
  const dropped = count % 7;
  const unconstrained = count % 3;
  return c.json({
    rules: rules.slice(0, 100),
    total: rules.length,
    byType,
    dropped,
    unconstrained,
  });
});

app.put(`${API_BASE}/groups/:id/icon`, async (c) => {
  const group: any = DATA.groups.find((g: any) => g.id === c.req.param("id"));
  if (!group) return c.json({ error: "group not exist" }, 404);
  const body = await c.req.json().catch(() => null);
  const icon = body?.icon;
  if (body === null || !("icon" in body)) return c.json({ error: "no icon in request" }, 400);
  if (icon !== null && (typeof icon !== "string" || !/^[A-Za-z0-9._+&!-]{0,64}$/.test(icon))) {
    return c.json({ error: "icon is not a catalog name", field: "icon", group: group.id }, 400);
  }
  if (icon) group.icon = icon;
  else delete group.icon;
  if (c.req.query("save") === "true") markSaved();
  return c.json(groupRes(group));
});

app.post(`${API_BASE}/groups/:id/move-up`, (c) => {
  const group = DATA.groups.find((g: any) => g.id === c.req.param("id"));
  const answer = moveUp(group, group ? ACTIVE[group.id] : undefined, IFACE_STATES);
  if (answer.status !== 200)
    return c.json({ error: answer.error }, answer.status as 400 | 404 | 409);
  ACTIVE[group.id] = 0;
  return c.json(groupRes(group));
});

function queueList(list: any, hosts = false) {
  list.sync = { state: "queued", error: "", lastCheck: list.sync?.lastCheck ?? 0, cachedAt: 0 };
  runSync(list, hosts);
}

app.post(`${API_BASE}/groups/:id/lists/:lid/sync`, async (c) => {
  const id = c.req.param("id");
  const body = await c.req.json().catch(() => ({}));
  console.debug("queued a sync", id, body);
  const group: any = DATA.groups.find((g: any) => g.id === id);
  if (!group) return c.json({ error: "group not found" }, 404);
  const list = findList(group, c.req.param("lid"));
  if (!list) return c.json({ error: "group has no such list" }, 404);

  const url = body?.url || list.url;
  if (String(url).includes("fail")) return c.json({ error: "sync failed" }, 500);
  if (body?.url) list.url = body.url;
  queueList(list, group.interface === "hosts");
  return c.json(groupRes(group), 202);
});

app.post(`${API_BASE}/groups/:id/sync`, (c) => {
  const id = c.req.param("id");
  const group: any = DATA.groups.find((g: any) => g.id === id);
  if (!group) return c.json({ error: "group not found" }, 404);
  if (!group.lists?.length) return c.json({ error: "group has no list" }, 404);
  if (group.lists.some((l: any) => String(l.url).includes("fail"))) {
    return c.json({ error: "sync failed" }, 500);
  }
  for (const list of group.lists) queueList(list, group.interface === "hosts");
  return c.json(groupRes(group), 202);
});

app.get(`${API_BASE}/groups/:id/sync/events`, (c) => {
  const id = c.req.param("id");
  const group: any = DATA.groups.find((g: any) => g.id === id);
  if (!group) return c.json({ error: "group not found" }, 404);
  if (!group.lists?.length) return c.json({ error: "group has no list" }, 404);

  const payload = (list: any) =>
    JSON.stringify({ groupId: group.id, listId: list.id, list: listRes(list) });
  const running = () => group.lists.some(isRunning);

  return streamSSE(c, async (stream) => {
    const sent = new Map<string, string>();
    for (const list of [...group.lists]) {
      const data = payload(list);
      sent.set(list.id, data);
      const last = list === group.lists[group.lists.length - 1] && !running();
      await stream.writeSSE({ event: last ? "done" : "progress", data });
    }
    if (!running()) return;

    for (;;) {
      await stream.sleep(300);
      const changed = group.lists.filter((l: any) => sent.get(l.id) !== payload(l));
      const finished = !running();
      const tail = finished ? (changed.pop() ?? group.lists[group.lists.length - 1]) : undefined;
      for (const list of changed) {
        sent.set(list.id, payload(list));
        await stream.writeSSE({ event: "progress", data: payload(list) });
      }
      if (tail) {
        await stream.writeSSE({ event: "done", data: payload(tail) });
        return;
      }
    }
  });
});

const TUNNEL_LINK =
  "vless://00000000-0000-4000-8000-000000000001@a.example.invalid:443?security=none#A";
const TUNNEL_HEADERS = [
  { name: "User-Agent", value: "firc/0.4.1" },
  { name: "X-HWID", value: "3f9c2a71d04be658" },
  { name: "X-Device-OS", value: "KeeneticOS" },
  { name: "X-Ver-OS", value: "5.01.C.6.0-1" },
  { name: "X-Device-Model", value: "Ultra (KN-1810)" },
];
let TUNNELS: any[] = [
  {
    id: "main",
    device: "tunvless0",
    description: "PRAW-1",
    enable: true,
    routerPolicies: false,
    active: 1,
    by: "connection",
    interval: 60,
    silence: 20,
    failback: true,
    filter: "",
    order: [],
    exclude: [],
    sources: [
      { id: "0000000a", kind: "link", link: TUNNEL_LINK },
      {
        id: "0000000b",
        kind: "subscription",
        name: "Provider",
        url: "https://sub.example.invalid/feed",
        interval: 21600,
      },
      {
        id: "0000000c",
        kind: "subscription",
        name: "Reborn VPN",
        url: "https://panel.example.invalid/au9P",
        interval: 21600,
      },
      {
        id: "0000000d",
        kind: "subscription",
        name: "Office",
        url: "https://office.example.invalid/sub",
        interval: 21600,
        headers: {
          "User-Agent": "sing-box/1.12.0",
          "X-Device-Model": "",
          Authorization: "Bearer 7f3a…",
        },
      },
    ],
    uplink: { kind: "auto", ref: "" },
    advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint: "" },
    inbounds: [
      { port: 1080, listen: "br0", node: "0000000a:A", user: "", password: "" },
      { port: 1081, listen: "br0", node: "0000000a:A", user: "bob", password: "s3cret" },
    ],
  },
  {
    id: "router",
    device: "opkgtun2",
    description: "NL",
    enable: true,
    routerPolicies: true,
    opkgHealth: false,
    opkgHealthDelay: 30,
    active: 1,
    by: "connection",
    interval: 60,
    silence: 20,
    failback: true,
    filter: "",
    order: [],
    exclude: [],
    sources: [{ id: "0000000e", kind: "link", link: TUNNEL_LINK }],
    uplink: { kind: "auto", ref: "" },
    advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint: "" },
    inbounds: [],
  },
  {
    id: "dpi",
    device: "tunvless2",
    description: "",
    enable: true,
    desync: true,
    routerPolicies: false,
    active: 1,
    by: "connection",
    interval: 60,
    silence: 20,
    failback: true,
    filter: "",
    order: [],
    exclude: [],
    sources: [],
    uplink: { kind: "auto", ref: "" },
    advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint: "" },
    inbounds: [],
  },
];

const TUNNEL_STATUS_CYCLE = ["up", "up", "up", "no_node", "backoff", "starting"];
let TUNNEL_TICK = 0;
const ROUTER_WRITTEN: Record<string, number> = {};

const tunnelRouter = (tn: any) => {
  const m = /^opkgtun(\d+)$/.exec(tn.device ?? "");
  if (!m) return null;
  const age = TUNNEL_TICK - (ROUTER_WRITTEN[tn.id] ?? -100);
  return {
    name: `OpkgTun${m[1]}`,
    state: age < 3 ? "pending" : "ready",
    saved: age >= 8,
    error: "",
    policies: tn.routerPolicies
      ? { state: age < 3 ? "off" : "on", error: "" }
      : { state: "off", error: "" },
  };
};

const derivedId = (text: string) => {
  let h = 0x811c9dc5;
  for (const ch of text) h = Math.imul(h ^ ch.charCodeAt(0), 0x01000193) >>> 0;
  return h.toString(16).padStart(8, "0");
};

const tunnelRefusal = (tunnels: any[]) => {
  if (tunnels.length > 16) return { error: "at most 16 tunnels", field: null, tunnel: null };
  const ids = new Set<string>();
  const devices = new Set<string>();
  for (const tn of tunnels) {
    if (!/^[A-Za-z0-9_-]{1,15}$/.test(tn?.id ?? "")) {
      return {
        error: "id: letters, digits, - and _, under 16 bytes",
        field: "id",
        tunnel: tn?.id ?? null,
      };
    }
    if (ids.has(tn.id)) return { error: "id is used twice", field: "id", tunnel: tn.id };
    ids.add(tn.id);
    if (!/^(tunvless([0-9]|[1-9][0-9])|opkgtun([0-9]|1[0-6]))$/.test(tn.device ?? "")) {
      return {
        error: String(tn.device ?? "").startsWith("opkgtun")
          ? "opkgtun<N> needs N 0..16, the router's limit for OpkgTun"
          : "tunvless<N> needs N 0..99",
        field: "device",
        tunnel: tn.id,
      };
    }
    const description = String(tn.description ?? "");
    if (
      new TextEncoder().encode(description).length > 63 ||
      /[\u0000-\u001f\u007f-\u009f]/.test(description)
    ) {
      return {
        error: "up to 63 bytes, no control characters",
        field: "description",
        tunnel: tn.id,
      };
    }
    if (devices.has(tn.device))
      return { error: "device is used twice", field: "device", tunnel: tn.id };
    if (tn.routerPolicies && !String(tn.device).startsWith("opkgtun")) {
      return {
        error: "routerPolicies needs an opkgtun<N> device",
        field: "routerPolicies",
        tunnel: tn.id,
      };
    }
    for (const field of ["opkgHealth", "opkgHealthDelay"]) {
      if (tn[field] !== undefined && !tn.device.startsWith("opkgtun")) {
        return { error: `${field} needs an opkgtun<N> device`, field, tunnel: tn.id };
      }
    }
    if (tn.opkgHealth !== undefined && typeof tn.opkgHealth !== "boolean")
      return { error: "must be true or false", field: "opkgHealth", tunnel: tn.id };
    const delay = tn.opkgHealthDelay;
    if (delay !== undefined && (!Number.isInteger(delay) || delay < 0 || delay > 3600))
      return {
        error: "must be an integer from 0 to 3600",
        field: "opkgHealthDelay",
        tunnel: tn.id,
      };
    devices.add(tn.device);
    const fb = String(tn.desyncFallback ?? "");
    if (fb !== "") {
      const target = tunnels.find((x: any) => x.id === fb);
      const problem = !tn.desync
        ? "only a desync tunnel has a fallback"
        : fb.startsWith("iface:") && tunnels.some((x: any) => x.device === fb.slice(6))
          ? "use the tunnel id, not its device"
          : fb.startsWith("iface:")
            ? tn.uplink?.kind === "iface" && fb.slice(6) === tn.uplink.ref
              ? "the fallback cannot be the tunnel's own uplink"
              : ""
            : !target
              ? `tunnel ${fb} is the fallback of desync tunnel ${tn.id}`
              : target === tn || target.desync
                ? "a desync fallback must be an ordinary tunnel"
                : "";
      if (problem) return { error: problem, field: "desyncFallback", tunnel: tn.id };
    }
    for (const [i, src] of (tn.sources ?? []).entries()) {
      if (src.kind === "link" && !/^(vless|hysteria2|hy2):\/\//.test(String(src.link ?? ""))) {
        return {
          error: "link must be a vless://, hysteria2://, hy2:// or tt:// link",
          field: `sources[${i}].link`,
          tunnel: tn.id,
        };
      }
      if (src.kind === "subscription" && !/^https?:\/\//.test(String(src.url ?? ""))) {
        return { error: "url must be http or https", field: `sources[${i}].url`, tunnel: tn.id };
      }
      const via = String(src.fetchVia ?? "");
      if (src.kind === "subscription" && via !== "" && via !== "wan") {
        const field = `sources[${i}].fetchVia`;
        if (!/^([A-Za-z0-9_-]{1,15}|iface:[^\s/]{1,15})$/.test(via)) {
          return { error: "wan, a tunnel id, iface:<name> or empty", field, tunnel: tn.id };
        }
        if (via.startsWith("iface:") && tunnels.some((x: any) => x.device === via.slice(6))) {
          return { error: "use the tunnel id, not its device", field, tunnel: tn.id };
        }
        if (!via.startsWith("iface:") && !tunnels.some((x: any) => x.id === via)) {
          return {
            error: `subscription ${src.name} of tunnel ${tn.id} fetches through tunnel ${via}`,
            field,
            tunnel: tn.id,
          };
        }
      }
    }
  }
  for (const g of DATA.groups as any[]) {
    for (const list of g.lists ?? []) {
      const via = String(list.fetchVia ?? "wan");
      const dev = via.startsWith("iface:") ? via.slice(6) : "";
      const taker = dev ? tunnels.find((x: any) => x.device === dev) : undefined;
      if (TUNNELS.some((x: any) => x.id === via) && !tunnels.some((x: any) => x.id === via)) {
        return {
          error: `group ${g.name} fetches a list through tunnel ${via}`,
          field: "tunnels",
          tunnel: null,
        };
      }
      if (taker && !TUNNELS.some((x: any) => x.device === dev)) {
        return {
          error: `group ${g.name} fetches a list through interface ${dev}, which becomes tunnel ${taker.id}'s device: use the tunnel id`,
          field: "tunnels",
          tunnel: null,
        };
      }
    }
  }
  return null;
};

const tunnelNodes = (tn: any) =>
  (tn.sources ?? [])
    .flatMap((src: any, i: number) =>
      [1, 2].map((n) => {
        const name = src.kind === "link" ? "A" : `${src.name ?? "Sub"}-${n}`;
        return {
          src,
          name: src.kind === "link" && n === 2 ? null : name,
          key: `${src.id}:${name}`,
          i,
        };
      }),
    )
    .filter((row: any) => row.name !== null);

const tunnelStatus = (tn: any) =>
  !tn.enable
    ? "off"
    : TUNNEL_STATUS_CYCLE[Math.floor(TUNNEL_TICK / 3) % TUNNEL_STATUS_CYCLE.length];

const DESYNC_MEMORY = new Map<string, any[]>();

const desyncRows = (tn: any): any[] => {
  if (tn.enable === false) return [];
  if (!DESYNC_MEMORY.has(tn.id)) {
    const at = Math.floor(Date.now() / 1000);
    DESYNC_MEMORY.set(tn.id, [
      {
        key: "youtube.com",
        strategy: "quic:3",
        wins: 6,
        losses: 2,
        at: at - 20,
        proto: "quic",
        closed: false,
      },
      {
        key: "instagram.com",
        strategy: "golden:45",
        wins: 2,
        losses: 3,
        at: at - 30,
        proto: "tcp",
        closed: false,
      },
      {
        key: "rutracker.org",
        strategy: "none",
        wins: 0,
        losses: 25,
        at: at - 120,
        proto: "quic",
        closed: true,
      },
      {
        key: "rutracker.org",
        strategy: "silver:3",
        wins: 0,
        losses: 4,
        at: at - 300,
        proto: "tcp",
        closed: false,
      },
      {
        key: "discord.com",
        strategy: "user:discord-split",
        wins: 5,
        losses: 0,
        at: at - 600,
        proto: "tcp",
        closed: false,
      },
      {
        key: "youtube.com",
        strategy: "golden:7",
        wins: 14,
        losses: 1,
        at: at - 3600,
        proto: "tcp",
        closed: false,
      },
      {
        key: "example.org",
        strategy: "none",
        wins: 3,
        losses: 0,
        at: at - 7200,
        proto: "tcp",
        closed: false,
      },
      {
        key: "blocked.example",
        strategy: "none",
        wins: 0,
        losses: 3,
        at: at - 40,
        proto: "tcp",
        closed: false,
      },
      ...manyRows(804, at),
    ]);
  }
  return DESYNC_MEMORY.get(tn.id) as any[];
};

const mockCheck = (tn: any, k: number, status: string) => {
  if (!tn.enable || status === "off") return null;
  const ageS = 20 + k * 75;
  const at = Math.floor(Date.now() / 1000) - ageS;
  const failed = (why: string, code: string, arg?: string) => ({
    ok: false,
    handshakeMs: null,
    firstByteMs: null,
    at,
    ageS,
    why,
    code,
    ...(arg ? { arg } : {}),
  });
  switch (k % 6) {
    case 0:
      return { ok: true, handshakeMs: 42 + k, firstByteMs: 96 + k, at, ageS };
    case 1:
      return { ok: true, handshakeMs: 230, firstByteMs: null, at, ageS };
    case 2:
      return failed("the check URL answered 403, not 204", "check_url", "403");
    case 3:
      return failed("corrupt TLS record", "tls");
    case 4:
      return failed(
        "the check passes but connections do not open (4 failed connects in a row)",
        "unproven",
        "4",
      );
    default:
      return null;
  }
};

const mockTraffic = (k: number) => {
  const mib = 2 ** 20;
  const sums = [
    [1229, 80, 40960, 3072],
    [0, 0, 512, 37],
    [0, 0, 0, 0],
  ][Math.max(0, k) % 3].map((n) => n * mib);
  return { day: { rx: sums[0], tx: sums[1] }, month: { rx: sums[2], tx: sums[3] } };
};

const mockSpeed = (tn: any, k: number, status: string) => {
  if (!tn.bandwidth?.url || !tn.enable || status === "off" || k % 5 === 4) return {};
  const ageS = 340 + k * 4100;
  const mbps = [87.4, 212.6, 6.3, 0][k % 5];
  const least = tn.bandwidth.minMbps ?? (tn.bandwidth.strategy === "qualify" ? 50 : 0);
  return {
    speed: {
      mbps,
      admitted: mbps > 0 && mbps >= least,
      measuredAt: Math.floor(Date.now() / 1000) - ageS,
      ageS,
      ...(mbps === 0 ? { why: "HTTP status 404", code: "bw_status", arg: "404" } : {}),
    },
  };
};

const fallbackUp = (tn: any) => {
  const target = String(tn.desyncFallback ?? "");
  if (target === "") return false;
  const other = TUNNELS.find((x: any) => x.id === target);
  return other ? tunnelStatus(other) === "up" : true;
};

const groupsOn = (tn: any): any[] =>
  DATA.groups.filter((group: any) => group.enable && listOf(group).includes(tn.device));

const routeDown = (src: any) => {
  const via = String(src.fetchVia ?? "");
  const target = via.startsWith("iface:") ? null : TUNNELS.find((x: any) => x.id === via);
  return target && target.enable === false ? `tunnel ${via} is not up` : "";
};

const SWITCHES: Record<string, MockSwitch> = {};

const nodeStateOf = (tn: any, row: any, k: number, status: string, active: string) => {
  if (tn.exclude.includes(row.key)) return "excluded";
  if (row.name === SKIPPED_NODE) return "skipped";
  const sw = SWITCHES[tn.id];
  if (sw?.silent && sw.key === row.key && Date.now() >= sw.at) return "down";
  if (row.key === active && status === "up") return "active";
  return k % 6 === 4 && row.key !== active ? "down" : "reserve";
};

const tunnelState = (tn: any) => {
  const router = tunnelRouter(tn);
  const status = router?.state === "pending" && tn.enable ? "router" : tunnelStatus(tn);
  const rows = tunnelNodes(tn);
  const sw = SWITCHES[tn.id];
  const active = activeNode(sw, rows[0]?.key ?? "", Date.now());
  const nodes: any[] = rows.map((row: any, k: number) => {
    const forced = switchCheck(sw, row.key, Date.now());
    const state = nodeStateOf(tn, row, k, status, active);
    return {
      key: row.key,
      name: row.name,
      source: row.src.kind === "link" ? "link" : row.src.name,
      state,
      since: state === "down" && sw?.key === row.key ? Math.floor(sw.at / 1000) : 0,
      ...(state === "skipped" ? { skipReason: SKIP_REASON } : {}),
      check: forced === undefined ? mockCheck(tn, k, status) : forced,
      ...(forced ? { hand: forced } : {}),
      ...mockSpeed(tn, k, status),
    };
  });
  const first = nodes[0];
  if (TUNNELS[0]?.id === tn.id && first?.state === "active") first.v6 = true;
  return {
    id: tn.id,
    device: tn.device,
    enable: tn.enable !== false,
    status,
    since: Math.floor(Date.now() / 1000) - 60,
    backoffS: status === "backoff" || status === "no_node" ? 12 : 0,
    lastExit: 0,
    uplinkOk: true,
    tcpPort: 0,
    tcpSkipped: [],
    tcpOff: "",
    why: status === "router" ? "waiting for the router" : "",
    ...(router ? { router } : {}),
    ...(tn.desync ? { desyncKeys: desyncRows(tn).length } : {}),
    ...(tn.desync && tn.desyncFallback
      ? { fallback: { target: tn.desyncFallback, up: fallbackUp(tn) } }
      : {}),
    ...(tn.bandwidth?.url && status === "up"
      ? {
          bandwidth: {
            running: true,
            mode: "full",
            spentMiB: 38,
            budgetMiB: tn.bandwidth.budgetMiB ?? 256,
          },
        }
      : {}),
    active: nodes.filter((n: any) => n.state === "active").map((n: any) => n.name),
    groups: [],
    nodes,
    subscriptions: (tn.sources ?? [])
      .filter((src: any) => src.kind === "subscription")
      .map((src: any) => ({
        name: src.name,
        nodes: src.name === "Reborn VPN" ? 0 : 2,
        fetching: false,
        lastOk: src.name === "Reborn VPN" ? 0 : Math.floor(Date.now() / 1000) - 300,
        lastTry: Math.floor(Date.now() / 1000) - 300,
        error:
          src.name === "Reborn VPN"
            ? "the server answered: Please turn on HWID in your app, or find the new one"
            : routeDown(src),
        usage:
          src.name === "Reborn VPN"
            ? null
            : {
                used: 87 * 2 ** 30,
                total: 100 * 2 ** 30,
                expire: Math.floor(Date.now() / 1000) + 2 * 86400,
              },
      })),
    rxBps: status === "up" ? 1200 : 0,
    txBps: status === "up" ? 300 : 0,
    traffic: mockTraffic(TUNNELS.findIndex((x: any) => x.id === tn.id)),
    inbounds: (tn.inbounds ?? []).map((ib: any) => ({
      port: ib.port,
      state: !tn.enable ? "off" : status === "up" ? "up" : "starting",
      why: "",
      rxBps: status === "up" ? 600 : 0,
      txBps: status === "up" ? 150 : 0,
    })),
  };
};

app.get(`${API_BASE}/tunnels`, (c) => c.json({ tunnels: TUNNELS }));

const jsonBody = (c: any) => c.req.json().catch(() => null);
const answer = (c: any, { status, body }: { status: number; body?: object }) =>
  body ? c.json(body, status) : c.body(null, status);

app.get(`${API_BASE}/strategies`, (c) => c.json(strategyRes()));

app.post(`${API_BASE}/strategies`, async (c) =>
  answer(c, STRATEGIES.add((await jsonBody(c))?.strategies)),
);

app.put(`${API_BASE}/strategies/order`, async (c) =>
  answer(c, STRATEGIES.putOrder(await jsonBody(c))),
);

app.post(`${API_BASE}/strategies/parse`, async (c) =>
  answer(c, STRATEGIES.parse((await jsonBody(c))?.text)),
);

app.delete(`${API_BASE}/strategies/:name`, (c) =>
  answer(c, STRATEGIES.remove(c.req.param("name"), DATA.groups)),
);

app.get(`${API_BASE}/strategy-files`, (c) => c.json(STRATEGIES.listFiles()));

app.get(`${API_BASE}/strategy-files/:name`, (c) =>
  answer(c, STRATEGIES.readFile(c.req.param("name"))),
);

app.put(`${API_BASE}/strategy-files/:name`, async (c) =>
  answer(c, STRATEGIES.putFile(c.req.param("name"), (await jsonBody(c))?.data)),
);

app.delete(`${API_BASE}/strategy-files/:name`, (c) =>
  answer(c, STRATEGIES.removeFile(c.req.param("name"))),
);

app.post(`${API_BASE}/strategy-check`, async (c) =>
  answer(c, STRATEGIES.startCheck(await jsonBody(c))),
);

app.get(`${API_BASE}/strategy-check`, (c) => c.json(STRATEGIES.pollCheck()));

app.get(`${API_BASE}/strategy-finds`, (c) => c.json(STRATEGIES.finds()));

app.delete(`${API_BASE}/strategy-check`, (c) => {
  STRATEGIES.stopCheck(Number(c.req.query("id")));
  return c.body(null, 204);
});

app.put(`${API_BASE}/tunnels`, async (c) => {
  const body = await c.req.json();
  const tunnels = Array.isArray(body?.tunnels) ? body.tunnels : [];
  const refusal = tunnelRefusal(tunnels);
  if (refusal) return c.json(refusal, 400);
  const runOf = (tn: any) =>
    JSON.stringify([
      tn.device,
      tn.enable,
      tn.active,
      tn.by,
      tn.interval,
      tn.silence,
      tn.failback,
      tn.select ?? "order",
      tn.interrupt ?? "dead",
      tn.bandwidth,
      tn.checkUrls ?? [],
      tn.checkStatus ?? "",
      tn.selectedCheckInterval ?? 0,
      tn.tolerance ?? 50,
      tn.idleTimeout,
      tn.uplink,
      tn.advanced,
      Boolean(tn.desyncFallback),
    ]);
  const before = new Map(TUNNELS.map((tn: any) => [tn.id, tn]));
  for (const tn of tunnels) {
    const old = before.get(tn.id);
    if (!old || old.device !== tn.device || old.description !== (tn.description ?? "")) {
      ROUTER_WRITTEN[tn.id] = TUNNEL_TICK;
    }
  }
  TUNNELS = tunnels.map((tn: any) => ({
    ...tn,
    description: tn.description ?? "",
    routerPolicies: tn.routerPolicies ?? false,
    ...(tn.device.startsWith("opkgtun")
      ? {
          opkgHealth: tn.opkgHealth ?? before.get(tn.id)?.opkgHealth ?? false,
          opkgHealthDelay: tn.opkgHealthDelay ?? before.get(tn.id)?.opkgHealthDelay ?? 30,
        }
      : {}),
    advanced: {
      ca: "",
      insecure: false,
      timeout: 8,
      kernelTcp: false,
      fingerprint: "",
      ...tn.advanced,
    },
    inbounds: (tn.inbounds ?? []).map((ib: any) => ({
      port: ib.port,
      listen: ib.listen,
      node: ib.node,
      user: ib.user ?? "",
      password: ib.password ?? "",
    })),
    sources: (tn.sources ?? []).map((src: any) => ({
      ...src,
      id: src.id || derivedId(src.link ?? src.url ?? ""),
    })),
  }));
  const restarted = TUNNELS.filter(
    (tn: any) => !before.has(tn.id) || runOf(before.get(tn.id)) !== runOf(tn),
  ).map((tn: any) => tn.device);
  const updateOf = ({ description, opkgHealth, opkgHealthDelay, ...rest }: any) =>
    JSON.stringify(rest);
  const updated = TUNNELS.filter(
    (tn: any) =>
      before.has(tn.id) &&
      runOf(before.get(tn.id)) === runOf(tn) &&
      updateOf(before.get(tn.id)) !== updateOf(tn),
  ).map((tn: any) => tn.device);
  return c.json({ tunnels: TUNNELS, restarted, updated });
});

app.get(`${API_BASE}/tunnels/headers`, (c) => c.json({ headers: TUNNEL_HEADERS }));

app.get(`${API_BASE}/tunnels/state`, (c) => {
  TUNNEL_TICK++;
  return c.json({ tunnels: TUNNELS.map(tunnelState) });
});

app.post(`${API_BASE}/tunnels/preview`, async (c) => {
  const body = await c.req.json();
  const draft = body?.tunnel;
  if (!draft) return c.json({ error: "tunnel is required", field: null, tunnel: null }, 400);
  const rows = tunnelNodes(draft).map((row: any) => ({
    key: row.key,
    name: row.name,
    source: row.src.kind === "link" ? "link" : row.src.name,
    isNew: !(draft.order ?? []).includes(row.key),
    excluded: (draft.exclude ?? []).includes(row.key),
    overCap: false,
    skipReason: row.name === SKIPPED_NODE ? SKIP_REASON : "",
    ...(NODE_INFO[row.name] ? { info: NODE_INFO[row.name] } : {}),
    ...(SPEEDS.has(`${draft.id}|${row.key}`)
      ? { speed: SPEEDS.get(`${draft.id}|${row.key}`) }
      : {}),
  }));
  return c.json({
    total: rows.length,
    matched: rows.filter((r: any) => !r.excluded).length,
    nodes: rows,
    subscriptions: (draft.sources ?? [])
      .filter((src: any) => src.kind === "subscription")
      .map((src: any) => ({ name: src.name, cached: true })),
  });
});

const probeRow = (row: any, k: number) =>
  k % 6 === 2
    ? {
        key: row.key,
        ok: false,
        why: "node refused the TCP connection (nothing listens on that port)",
        code: "tcp_refused",
        handshakeMs: null,
        firstByteMs: null,
      }
    : k % 6 === 5
      ? {
          key: row.key,
          ok: false,
          why: "no answer",
          code: "probe_timeout",
          handshakeMs: null,
          firstByteMs: null,
        }
      : { key: row.key, ok: true, why: "", handshakeMs: 40 + k, firstByteMs: 60 + k };
let probeRun: { rows: any[]; started: number } | null = null;
const PROBE_STEP_MS = 400;

app.get(`${API_BASE}/tunnels/probe`, (c) => {
  if (!probeRun) return c.json({ total: 0, nodes: [] });
  const done = Math.floor((Date.now() - probeRun.started) / PROBE_STEP_MS);
  return c.json({ total: probeRun.rows.length, nodes: probeRun.rows.slice(0, done) });
});

app.post(`${API_BASE}/tunnels/probe`, async (c) => {
  const body = await c.req.json();
  const target = body?.id ? TUNNELS.find((tn: any) => tn.id === body.id) : body?.tunnel;
  if (!target) return c.json({ error: "no tunnel with this id" }, 404);
  if (probeRun) return c.json({ error: "a probe is already running" }, 409);
  const rows = tunnelNodes(target).map(probeRow);
  probeRun = { rows, started: Date.now() };
  await new Promise((resolve) => setTimeout(resolve, Math.max(500, rows.length * PROBE_STEP_MS)));
  probeRun = null;
  return c.json({ nodes: rows });
});

const SPEEDS = new Map<string, unknown>();
let speedRun: { tunnel: string; key: string; started: number } | null = null;
const speedState = () => {
  const ms = speedRun ? Date.now() - speedRun.started : 0;
  if (speedRun && ms > 6000) {
    SPEEDS.set(`${speedRun.tunnel}|${speedRun.key}`, {
      down: 218.4,
      up: 184.2,
      downWhy: "",
      upWhy: "",
      at: Math.floor(Date.now() / 1000),
      server: `${SAVED["app.speedtest.host"]}:5201`,
      ports: SAVED["app.speedtest.ports"],
    });
    speedRun = null;
  }
  const phase = (["preparing", "download", "upload"] as const)[Math.min(2, Math.floor(ms / 2000))];
  return {
    iperf3: true,
    running: speedRun ? { tunnel: speedRun.tunnel, key: speedRun.key, phase } : null,
  };
};

app.get(`${API_BASE}/tunnels/speedtest`, (c) => c.json(speedState()));

app.post(`${API_BASE}/tunnels/speedtest`, async (c) => {
  const body = await c.req.json().catch(() => null);
  if (speedState().running) return c.json({ error: "a speed test is already running" }, 409);
  speedRun = { tunnel: String(body?.id), key: String(body?.key), started: Date.now() };
  return c.json(speedState(), 202);
});

app.delete(`${API_BASE}/tunnels/speedtest`, (c) => {
  speedRun = null;
  return c.json(speedState());
});

app.post(`${API_BASE}/tunnels/:id/nodes/first`, async (c) => {
  const tn = TUNNELS.find((x: any) => x.id === c.req.param("id"));
  const key = String((await jsonBody(c))?.key ?? "");
  const keys = tn ? tunnelNodes(tn).map((row: any) => row.key) : [];
  const now = Date.now();
  const answer = nodeFirst(tn, key, keys, activeNode(SWITCHES[tn?.id], keys[0] ?? "", now), now);
  if (answer.status === 200) tn.order = answer.body.order;
  if (answer.started) SWITCHES[tn.id] = answer.started;
  return c.json(answer.body, answer.status as 200);
});

app.post(`${API_BASE}/tunnels/:id/refresh`, (c) => {
  const tn = TUNNELS.find((x: any) => x.id === c.req.param("id"));
  if (!tn) return c.json({ error: "no such tunnel" }, 404);
  const has = (tn.sources ?? []).some((src: any) => src.kind === "subscription");
  return c.json({ queued: has }, 202);
});

app.post(`${API_BASE}/tunnels/:id/restart`, (c) => {
  const tn = TUNNELS.find((x: any) => x.id === c.req.param("id"));
  if (!tn) return c.json({ error: "no such tunnel" }, 404);
  if (!tn.enable) return c.json({ error: "the tunnel is off" }, 409);
  return c.json({ queued: true }, 202);
});

app.get(`${API_BASE}/tunnels/:id/desync`, (c) => {
  const whole = c.req.query("all") === "1";
  const tn = TUNNELS.find((x: any) => x.id === c.req.param("id"));
  if (!tn) return c.json({ error: "no tunnel with this id" }, 404);
  if (!tn.desync) return c.json({ error: "not a desync tunnel" }, 409);
  if (whole && !tn.enable) return c.json({ error: "the tunnel is not running" }, 503);
  const rows = whole
    ? [...desyncRows(tn)].sort((a, b) => a.key.localeCompare(b.key))
    : desyncRows(tn).slice(0, 32);
  const on = groupsOn(tn);
  const known = STRATEGIES.rows([], true).strategies;
  const plays = (key: string, proto: "tcp" | "quic") => {
    const id = pinnedBy(on, key, proto);
    return id === undefined ? undefined : known.some((s) => s.id === id && !s.code);
  };
  const told = tn.desyncFallback ? desyncView(rows, fallbackUp(tn), NOW(), plays) : rows;
  const keys = told.map((row) => ({ ...row, pinned: pinnedBy(on, row.key, row.proto) }));
  const names = [...new Set<string>(rows.map((row) => row.key))];
  const groups = on.map(({ id, name, rules }) => ({
    id,
    name,
    keys: names.filter((key) =>
      rules.some(({ rule }: any) => rule === key || key.endsWith(`.${rule}`)),
    ),
  }));
  return c.json({ keys, groups, ...(!whole && rows.length >= 32 ? { full: true } : {}) });
});

app.post(`${API_BASE}/tunnels/:id/desync/forget`, async (c) => {
  const tn = TUNNELS.find((x: any) => x.id === c.req.param("id"));
  if (!tn) return c.json({ error: "no tunnel with this id" }, 404);
  if (!tn.desync) return c.json({ error: "not a desync tunnel" }, 409);
  const { key, proto } = await c.req.json();
  if (!/^[a-z0-9.-]{1,253}$/.test(key))
    return c.json({ error: "key must be a name from the memory" }, 400);
  if (proto !== "tcp" && proto !== "quic")
    return c.json({ error: "proto must be tcp or quic" }, 400);
  if (!tn.enable) return c.json({ error: "the tunnel is not running" }, 503);
  const rows = desyncRows(tn);
  const at = rows.findIndex((row) => row.key === key && row.proto === proto);
  if (at < 0) return c.json({ error: "the tunnel does not remember this name" }, 404);
  rows.splice(at, 1);
  return c.body(null, 204);
});

app.post(`${API_BASE}/tunnels/:id/desync/clear`, (c) => {
  const tn = TUNNELS.find((x: any) => x.id === c.req.param("id"));
  if (!tn) return c.json({ error: "no tunnel with this id" }, 404);
  if (!tn.desync) return c.json({ error: "not a desync tunnel" }, 409);
  DESYNC_MEMORY.set(tn.id, []);
  return c.body(null, 204);
});

app.get(`${API_BASE}/system/interfaces`, (c) =>
  c.json({
    interfaces: INTERFACES.interfaces.map((item) => {
      const description = TUNNELS.find((tn: any) => tn.device === item.id)?.description;
      return description ? { ...item, name: description } : item;
    }),
  }),
);

app.get(`${API_BASE}/system/resolvers`, (c) => c.json(RESOLVERS));

const POLICIES = {
  policies: [
    { name: "Policy0", description: "Kids", devices: 3 },
    { name: "Policy1", devices: 1 },
  ],
};

const HOSTS = {
  hosts: [
    {
      mac: "aa:00:00:00:00:01",
      name: "Living room TV",
      ip: "192.168.1.5",
      ip6: ["fd00::5"],
      active: true,
      registered: true,
      policy: "Policy0",
      segment: "br0",
      policyFromSegment: false,
      intercepted: true,
    },
    {
      mac: "aa:00:00:00:00:02",
      name: "Laptop",
      ip: "192.168.1.6",
      ip6: [],
      active: false,
      registered: true,
      policy: "",
      segment: "br0",
      policyFromSegment: false,
      intercepted: true,
    },
    {
      mac: "aa:00:00:00:00:03",
      name: "Phone",
      ip: "192.168.1.7",
      ip6: ["fd00::7", "2001:db8::7"],
      active: true,
      registered: true,
      policy: "Policy0",
      segment: "br0",
      policyFromSegment: false,
      intercepted: true,
    },
    {
      mac: "aa:00:00:00:00:05",
      name: "iPad",
      ip: "192.168.1.51",
      ip6: [],
      active: true,
      registered: true,
      policy: "",
      segment: "br0",
      policyFromSegment: false,
      intercepted: true,
    },
    {
      mac: "aa:00:00:00:00:06",
      name: "Desktop",
      ip: "192.168.1.42",
      ip6: [],
      active: true,
      registered: true,
      policy: "",
      segment: "br0",
      policyFromSegment: false,
      intercepted: true,
    },
    {
      mac: "aa:00:00:00:00:04",
      name: "",
      ip: "192.168.1.8",
      ip6: [],
      active: true,
      registered: false,
      policy: "Policy1",
      segment: "br0",
      policyFromSegment: false,
      intercepted: true,
    },
    {
      mac: "aa:00:00:00:00:07",
      name: "Console",
      ip: "192.168.2.20",
      ip6: [],
      active: true,
      registered: true,
      policy: "Policy0",
      segment: "br1",
      policyFromSegment: true,
      intercepted: false,
    },
  ],
  peers: [{ ip: "10.9.0.2", name: "Phone (WireGuard)" }],
};

app.get(`${API_BASE}/system/policies`, (c) => c.json(POLICIES));

app.get(`${API_BASE}/system/hosts`, (c) => c.json(HOSTS));

app.get(`${API_BASE}/system/pool`, (c) => {
  const now = Math.floor(Date.now() / 1000);
  const samples = Array.from({ length: 288 }, (_, i) => ({
    at: now - (287 - i) * 300,
    entries: Math.round(900 + i + 200 * Math.sin(i / 25)),
  }));
  return c.json({
    entries: samples[287].entries,
    limit: 65536,
    blocks: 9,
    blocksTotal: 511,
    now,
    samples,
    groups: loadGroups()
      .groups.slice(0, 5)
      .map((g: { id: string }, i: number) => ({ id: g.id, entries: Math.round(612 / (i + 1)) })),
  });
});

const SETTINGS_DEFAULTS: Record<string, unknown> = {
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
  "app.dnsProxy.disableStats": false,
  "app.dnsProxy.dropHttps": false,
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
  "app.traffic.disk": true,
  "app.check.url": "http://cp.cloudflare.com/generate_204",
  "app.check.wanUrl": "",
  "app.check.interval": 30,
  "app.check.timeout": 5,
  "app.check.serviceInterval": 300,
  "app.autolist.enabled": false,
  "app.autolist.mode": "candidates",
  "app.autolist.keepSubdomains": false,
  "app.autolist.group": "",
  "app.autolist.failThreshold": 3,
  "app.autolist.failTime": 60,
  "app.autolist.retransThreshold": 3,
  "app.autolist.exclude": [],
  "app.autolist.recheck": false,
  "app.autolist.recheckInterval": 21600,
  "app.autolist.checkInterface": "",
  "app.speedtest.host": "iperf3-vie-at.alwyzon.net",
  "app.speedtest.ports": "5201-5210",
};
const SETTINGS_LIVE = new Set([
  "app.dnsProxy.upstream.address",
  "app.dnsProxy.upstream.port",
  "app.dnsProxy.disableDropAAAA",
  "app.dnsProxy.unmatchedTtl",
  "app.dnsProxy.groupTimeout",
  "app.dnsProxy.disableStats",
  "app.dnsProxy.dropHttps",
  "app.update.check",
  "app.traffic.disk",
  "app.check.url",
  "app.check.wanUrl",
  "app.check.interval",
  "app.check.timeout",
  "app.check.serviceInterval",
  "app.autolist.enabled",
  "app.autolist.mode",
  "app.autolist.keepSubdomains",
  "app.autolist.group",
  "app.autolist.failThreshold",
  "app.autolist.failTime",
  "app.autolist.retransThreshold",
  "app.autolist.exclude",
  "app.autolist.recheck",
  "app.autolist.recheckInterval",
  "app.autolist.checkInterface",
  "app.speedtest.host",
  "app.speedtest.ports",
]);
let SAVED: Record<string, unknown> = structuredClone(SETTINGS_DEFAULTS);
let RUNNING: Record<string, unknown> = structuredClone(SETTINGS_DEFAULTS);
const sameSetting = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const settingsClasses = () =>
  Object.fromEntries(
    Object.keys(SETTINGS_DEFAULTS).map((k) => [k, SETTINGS_LIVE.has(k) ? "live" : "restart"]),
  );
const pendingRestart = () =>
  Object.keys(SAVED).filter((k) => !SETTINGS_LIVE.has(k) && !sameSetting(SAVED[k], RUNNING[k]));

app.get(`${API_BASE}/system/settings`, (c) =>
  c.json({
    settings: SAVED,
    classes: settingsClasses(),
    pendingRestart: pendingRestart(),
    boot: BOOT,
    restarting: RESTARTING,
    webUi: { port: RUNNING["app.httpWeb.host.port"], movedFrom: 0, lanAddress: "192.168.1.1" },
    dnsProxy: dnsProxyState(),
  }),
);

app.get(`${API_BASE}/system/dnsproxy`, (c) => c.json(dnsProxyState()));

function settingRefusal(key: string, value: unknown): string | null {
  if (!(key in SETTINGS_DEFAULTS)) return "not a setting";
  const want = SETTINGS_DEFAULTS[key];
  if (Array.isArray(want)) {
    return Array.isArray(value) && value.every((v) => typeof v === "string")
      ? null
      : "must be a list of strings";
  }
  if (typeof want === "boolean") return typeof value === "boolean" ? null : "must be true or false";
  if (typeof want === "number") {
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
      return "must be a whole number in the setting's range";
    }
    if (key.endsWith(".port") && (value < 1 || value > 65535)) return "a port is 1-65535";
    if (key === "app.check.serviceInterval" && (value < 300 || value > 86400)) {
      return "300 to 86400 seconds";
    }
    return null;
  }
  if (typeof value !== "string") return "must be a string";
  return null;
}

app.put(`${API_BASE}/system/settings`, async (c) => {
  const body = await c.req.json().catch(() => null);
  const changes = body?.settings;
  if (typeof changes !== "object" || changes === null || Array.isArray(changes)) {
    return c.json({ error: 'the body is {"settings": {"<yaml path>": <value>}}' }, 400);
  }
  for (const [key, value] of Object.entries(changes)) {
    const refused = settingRefusal(key, value);
    if (refused) return c.json({ error: refused, field: key }, 400);
  }
  const crossed = settingsTimeoutRefusal(SAVED, changes);
  if (crossed) return c.json(crossed, 400);
  const applied: string[] = [];
  for (const [key, value] of Object.entries(changes)) {
    if (sameSetting(SAVED[key], value)) continue;
    SAVED[key] = value;
    if (SETTINGS_LIVE.has(key)) {
      RUNNING[key] = value;
      applied.push(key);
    }
  }
  return c.json({ applied, pendingRestart: pendingRestart() });
});

app.post(`${API_BASE}/system/restart`, (c) => {
  if (updateBusy()) return c.json({ error: "an update is being installed" }, 409);
  if (RESTARTING) return c.json({ error: "a restart is already under way" }, 409);
  RESTART_UNTIL = Date.now() + 3000;
  RESTARTING = true;
  return c.json({ restarting: true }, 202);
});

const UPDATE_LATEST = {
  version: "0.3.0",
  revision: 1,
  tag: "0.3.0",
  publishedAt: "2026-10-12T10:00:00Z",
  notes: "добавлена проверка обновлений\nисправлено окно устройств",
  asset: { name: "firc_0.3.0-1_entware_mipsel-3.4_kn.ipk", size: 830112 },
};
let UPDATE_CHECKED_AT: number | null = null;
let UPDATE_INSTALLED = { version: "0.2.0", revision: 1 };
let UPDATE_STATE: "idle" | "downloading" | "verifying" | "installing" | "failed" = "idle";
let UPDATE_STARTED = 0;
let UPDATE_CHECKING = false;
const updateBusy = () =>
  UPDATE_STATE === "downloading" || UPDATE_STATE === "verifying" || UPDATE_STATE === "installing";
let UPDATE_RESULT: { version: string; opkgExit: number; finishedAt: number; log: string } | null =
  null;

function updateProgress() {
  if (UPDATE_STATE !== "downloading") return null;
  const total = UPDATE_LATEST.asset.size;
  return {
    bytes: Math.min(total, Math.floor(((Date.now() - UPDATE_STARTED) / 2000) * total)),
    total,
  };
}

function updateStatus() {
  const now = Math.floor(Date.now() / 1000);
  const newer = UPDATE_INSTALLED.version !== UPDATE_LATEST.version;
  return {
    installed: { ...UPDATE_INSTALLED, target: "mipsel-3.4_kn" },
    canInstall: true,
    reason: null,
    check:
      UPDATE_CHECKED_AT === null
        ? null
        : {
            checkedAt: UPDATE_CHECKED_AT,
            ageS: now - UPDATE_CHECKED_AT,
            latest: UPDATE_LATEST,
            newer,
            installable: true,
            reason: null,
            error: null,
          },
    state: UPDATE_STATE,
    progress: updateProgress(),
    error: null,
    result: UPDATE_RESULT,
  };
}

app.get(`${API_BASE}/system/update`, (c) => c.json(updateStatus()));

app.post(`${API_BASE}/system/update/check`, async (c) => {
  if (updateBusy()) return c.json({ error: "an install is under way" }, 409);
  UPDATE_CHECKING = true;
  await new Promise((r) => setTimeout(r, 700));
  UPDATE_CHECKING = false;
  UPDATE_CHECKED_AT = Math.floor(Date.now() / 1000);
  return c.json(updateStatus());
});

app.post(`${API_BASE}/system/update/install`, async (c) => {
  const body = (await c.req.json().catch(() => null)) as { version?: unknown } | null;
  if (typeof body?.version !== "string")
    return c.json({ error: 'body must be {"version": "<tag>"}' }, 400);
  if (RESTARTING) return c.json({ error: "a restart is under way" }, 409);
  if (updateBusy()) return c.json({ error: "an install is under way" }, 409);
  if (UPDATE_CHECKING) return c.json({ error: "a check is under way; try again in a moment" }, 409);
  if (UPDATE_CHECKED_AT === null || body.version !== UPDATE_LATEST.tag)
    return c.json({ error: `check again: the last check did not offer ${body.version}` }, 409);
  if (UPDATE_INSTALLED.version === UPDATE_LATEST.version)
    return c.json({ error: `${body.version} is not newer than ${UPDATE_INSTALLED.version}` }, 400);
  UPDATE_STATE = "downloading";
  UPDATE_STARTED = Date.now();
  setTimeout(() => (UPDATE_STATE = "verifying"), 2000);
  setTimeout(() => (UPDATE_STATE = "installing"), 2500);
  setTimeout(() => {
    RESTART_UNTIL = Date.now() + 3000;
    RESTARTING = true;
    UPDATE_STATE = "idle";
    UPDATE_INSTALLED = { version: UPDATE_LATEST.version, revision: UPDATE_LATEST.revision };
    UPDATE_RESULT = {
      version: UPDATE_LATEST.version,
      opkgExit: 0,
      finishedAt: Math.floor(Date.now() / 1000) + 3,
      log: `Upgrading firc on root from ${UPDATE_INSTALLED.version} to ${UPDATE_LATEST.version}...\n`,
    };
  }, 3500);
  return c.json(
    {
      version: UPDATE_LATEST.version,
      asset: UPDATE_LATEST.asset.name,
      size: UPDATE_LATEST.asset.size,
    },
    202,
  );
});

const CAPTURE_SECONDS = 300;
let CAPTURE: { token: string; endsAt: number } | null = null;
let CAPTURE_LAST: {
  startedAt: number;
  endedAt: number;
  ended: "reached-end" | "stopped";
  leaks: number;
  summary: string[];
} | null = null;

function endCapture(endedAt: number, ended: "reached-end" | "stopped") {
  if (!CAPTURE) return;
  const startedAt = CAPTURE.endsAt - CAPTURE_SECONDS;
  const leaks = EVENTS.filter(
    (e) => e.kind === "bypass" && e.at >= startedAt && e.at <= endedAt,
  ).length;
  CAPTURE_LAST = {
    startedAt,
    endedAt,
    ended,
    leaks,
    summary: [
      `${leaks * 23 + 4} packets read, ${leaks} bypasses reported.`,
      "3 packets carried no server name this reader could take: a hello spanning segments reads the same as a client that sent none.",
    ],
  };
  CAPTURE = null;
}

function captureStatus(withToken: boolean) {
  const now = Math.floor(Date.now() / 1000);
  if (CAPTURE && CAPTURE.endsAt <= now) endCapture(CAPTURE.endsAt, "reached-end");
  const last = CAPTURE_LAST ? { last: CAPTURE_LAST } : {};
  if (!CAPTURE) return { running: false, ...last };
  return {
    running: true,
    endsAt: CAPTURE.endsAt,
    secondsLeft: CAPTURE.endsAt - now,
    ...(withToken ? { token: CAPTURE.token } : {}),
  };
}

app.get(`${API_BASE}/system/capture`, (c) => c.json(captureStatus(false)));

app.post(`${API_BASE}/system/capture`, (c) => {
  if (captureStatus(false).running) return c.json({ error: "a capture is already running" }, 409);
  CAPTURE_LAST = null;
  CAPTURE = {
    token: "0123456789abcdef",
    endsAt: Math.floor(Date.now() / 1000) + CAPTURE_SECONDS,
  };
  return c.json(captureStatus(true));
});

app.delete(`${API_BASE}/system/capture`, (c) => {
  const token = c.req.query("token");
  if (!token) {
    return c.json({ error: "token is required: it is what the start returned" }, 400);
  }
  if (CAPTURE && token !== CAPTURE.token) {
    return c.json({ error: "the running capture is not the one this token names" }, 409);
  }
  endCapture(Math.floor(Date.now() / 1000), "stopped");
  return c.json(captureStatus(false));
});

setInterval(() => {
  if (captureStatus(false).running) pushBypassEvent();
}, 1500);

app.get(`${API_BASE}/system/events`, (c) => {
  const raw = c.req.query("since") ?? "0";
  if (!/^\d+$/.test(raw)) return c.json({ error: "since must be a whole number" }, 400);
  const since = Number(raw);
  const oldest = EVENTS.length > 0 ? EVENTS[0].seq : eventSeq + 1;
  /* A reader at 0 has never asked, so nothing was lost to it. */
  const dropped = since !== 0 && since + 1 < oldest ? oldest - (since + 1) : 0;
  const lines = EVENTS.filter((l) => l.seq > since).slice(0, 1024);
  return c.json({
    events: lines,
    next: lines.length > 0 ? lines[lines.length - 1].seq : since,
    dropped,
    boot: EVENTS_BOOT,
  });
});

type StatKey = {
  name: string;
  client: string;
  hours: number[];
  blocked: number[];
  last: number;
  owner: string;
  ownerBlocked: boolean;
};
const STATS_SINCE = NOW() - 3 * 86400;
const STATS = new Map<string, StatKey>();

function tally(name: string, client: string, owner: string, blocked: boolean, at = NOW()) {
  const id = `${name}|${client}`;
  let k = STATS.get(id);
  if (!k) {
    k = { name, client, hours: [], blocked: [], last: 0, owner: "", ownerBlocked: false };
    STATS.set(id, k);
  }
  k.hours.push(at);
  if (blocked) k.blocked.push(at);
  if (at >= k.last) {
    k.last = at;
    k.owner = owner;
    k.ownerBlocked = blocked;
  }
}

const STATS_SEED: [string, string, number, number, string][] = [
  ["googlevideo.com", "192.168.1.51", 120, 0, ""],
  ["googlevideo.com", "fd00::5", 60, 0, ""],
  ["googlevideo.com", "192.168.1.7", 31, 0, ""],
  ["googlevideo.com", "192.168.1.8", 12, 0, ""],
  ["youtube.com", "192.168.1.42", 70, 0, "g1g1g1g1"],
  ["youtube.com", "192.168.1.7", 42, 0, "g1g1g1g1"],
  ["youtube.com", "192.168.1.51", 29, 0, "g1g1g1g1"],
  ["connectivitycheck.gstatic.com", "fd00::5", 80, 0, ""],
  ["connectivitycheck.gstatic.com", "192.168.1.8", 21, 0, ""],
  ["connectivitycheck.gstatic.com", "192.168.1.7", 35, 0, ""],
  ["ya.ru", "fd00::5", 60, 0, ""],
  ["ya.ru", "192.168.1.8", 39, 0, ""],
  ["ya.ru", "192.168.1.7", 16, 0, ""],
  ["api.telegram.org", "192.168.1.7", 56, 0, ""],
  ["api.telegram.org", "192.168.1.42", 49, 0, ""],
  ["i.ytimg.com", "fd00::5", 50, 0, ""],
  ["i.ytimg.com", "192.168.1.7", 23, 0, ""],
  ["i.ytimg.com", "192.168.1.51", 19, 0, ""],
  ["mc.yandex.ru", "192.168.1.51", 50, 30, "ad5ad5ad"],
  ["mc.yandex.ru", "192.168.1.7", 12, 4, "ad5ad5ad"],
  ["mc.yandex.ru", "fd00::5", 29, 9, "ad5ad5ad"],
  ["ads.doubleclick.net", "192.168.1.51", 40, 40, "ad5ad5ad"],
  ["ads.doubleclick.net", "192.168.1.42", 32, 32, "ad5ad5ad"],
  ["ads.doubleclick.net", "192.168.1.7", 16, 16, "ad5ad5ad"],
  ["github.com", "192.168.1.42", 71, 0, ""],
  ["medium.com", "192.168.1.7", 40, 0, ""],
  ["some-vps.de", "192.168.1.42", 33, 0, ""],
  ["tiny-api.io", "192.168.1.51", 12, 0, ""],
  ["icloud.com", "192.168.1.7", 34, 0, ""],
  ["icloud.com", "192.168.1.51", 29, 0, ""],
  ["graph.facebook.com", "192.168.1.51", 30, 0, "g1g1g1g1"],
  ["graph.facebook.com", "192.168.1.8", 20, 0, "g1g1g1g1"],
  ["mail.yandex.ru", "192.168.1.8", 32, 0, ""],
  ["mail.yandex.ru", "192.168.1.51", 10, 0, ""],
  ["mail.yandex.ru", "192.168.1.7", 10, 0, ""],
  ["tracker.example.com", "192.168.1.7", 30, 30, "ad5ad5ad"],
  ["tracker.example.com", "192.168.1.42", 20, 20, "ad5ad5ad"],
  ["time.apple.com", "192.168.1.7", 22, 0, ""],
  ["app-measurement.com", "192.168.1.51", 14, 10, "7ac7e125"],
  ["web.whatsapp.com", "192.168.1.42", 8, 0, ""],
  ["example.com", "192.168.1.8", 4, 0, ""],
  [
    "5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
    "fd00::5",
    40,
    0,
    "",
  ],
  ["7.1.168.192.in-addr.arpa", "192.168.1.7", 25, 0, ""],
];
for (const [i, [name, client, n, blocked, owner]] of STATS_SEED.entries()) {
  const lastAgo = [0, 600, 1200, 2400, 5 * 3600][i % 5];
  for (let j = 0; j < n; j++) {
    tally(name, client, owner, j < blocked, NOW() - lastAgo - (n - 1 - j) * 97);
  }
}

function statsAnswer(
  device: string[] | null,
  q: string,
  arpa: boolean,
  offset: number,
  limit: number,
) {
  const from = NOW() - 86400;
  const keys = [...STATS.values()].filter(
    (k) =>
      (arpa || !k.name.endsWith(".arpa")) &&
      (!device || device.includes(k.client)) &&
      k.hours.some((at) => at > from),
  );
  const byName = new Map<string, StatKey[]>();
  for (const k of keys) byName.set(k.name, [...(byName.get(k.name) ?? []), k]);
  const count = (k: StatKey) => k.hours.filter((at) => at > from).length;
  const countBlocked = (k: StatKey) => k.blocked.filter((at) => at > from).length;
  const rows = [...byName.entries()].map(([name, ks]) => {
    const latest = ks.reduce((a, b) => (b.last > a.last ? b : a));
    const g = DATA.groups.find((x: any) => x.id === latest.owner);
    const clients = ks
      .map((k) => ({ address: k.client, queries: count(k) }))
      .sort((a, b) => b.queries - a.queries);
    return {
      name,
      queries: clients.reduce((a, c) => a + c.queries, 0),
      blocked: ks.reduce((a, k) => a + countBlocked(k), 0),
      last: latest.last,
      owner: g
        ? {
            id: g.id,
            name: g.name,
            interface: activeOf(g, ACTIVE[g.id]),
            blocked: latest.ownerBlocked,
          }
        : null,
      clients: clients.slice(0, 16),
      clientsTotal: clients.length,
    };
  });
  const matched = rows
    .filter((r) => r.name.includes(q))
    .sort((a, b) => b.queries - a.queries || a.name.localeCompare(b.name));
  return {
    window: 86400,
    now: NOW(),
    since: STATS_SINCE,
    queries: keys.reduce((a, k) => a + count(k), 0),
    blocked: keys.reduce((a, k) => a + countBlocked(k), 0),
    domains: byName.size,
    rows: matched.slice(offset, offset + limit),
    matched: matched.length,
    offset,
  };
}

app.get(`${API_BASE}/system/dnsstats`, (c) => {
  const offset = Number(c.req.query("offset") ?? 0);
  let limit = Number(c.req.query("limit") ?? 50) || 50;
  if (limit > 500) limit = 500;
  if (!Number.isInteger(offset) || offset < 0 || offset + limit > 550) {
    return c.json({ error: "invalid offset: offset + limit is at most 550" }, 400);
  }
  const raw = c.req.query("device");
  const device = raw ? raw.split(",").map((a) => a.toLowerCase()) : null;
  if (device && device.length > 12) {
    return c.json({ error: "device: at most 12 addresses" }, 400);
  }
  const arpa = c.req.query("arpa") === "1";
  const q = (c.req.query("q") ?? "").toLowerCase();
  if (SAVED["app.dnsProxy.disableStats"]) {
    const now = Math.floor(Date.now() / 1000);
    return c.json({
      enabled: false,
      window: 86400,
      now,
      since: now,
      queries: 0,
      blocked: 0,
      domains: 0,
      rows: [],
      matched: 0,
      offset,
    });
  }
  return c.json({ enabled: true, ...statsAnswer(device, q, arpa, offset, limit) });
});

app.get(`${API_BASE}/system/netfilter`, (c) => c.json(NETFILTER));

let AUTOLIST_CHECKED_AT = 0;
const AUTOLIST_ADDED_HOUR = 2;
const autolistAgo = (s: number) => NOW() - s;
const autolistSeed = () => [
  {
    domain: "rutracker.org",
    host: "rutracker.org",
    why: "no-answer",
    fails: 3,
    clients: ["192.168.1.51"],
    lastAt: autolistAgo(120),
    state: "candidate",
    notes: 0,
  },
  {
    domain: "linkedin.com",
    host: "www.linkedin.com",
    why: "reset",
    fails: 5,
    clients: ["192.168.1.42", "192.168.1.7"],
    lastAt: autolistAgo(5),
    state: "candidate",
    notes: 0,
  },
  {
    domain: "some-vps.de",
    host: "cdn.some-vps.de",
    why: "freeze",
    fails: 0,
    clients: ["192.168.1.42"],
    lastAt: autolistAgo(360),
    state: "candidate",
    notes: 0,
  },
  {
    domain: "medium.com",
    host: "medium.com",
    why: "freeze",
    fails: 0,
    clients: ["192.168.1.7"],
    lastAt: autolistAgo(60),
    state: "checking",
    notes: 2,
  },
  {
    domain: "instagram.com",
    host: "www.instagram.com",
    why: "no-connect",
    fails: 0,
    clients: ["192.168.1.51"],
    lastAt: autolistAgo(30),
    state: "candidate",
    notes: 0,
  },
];
let AUTOLIST_CANDS: any[] = autolistSeed();
let AUTOLIST_RESULTS: any[] = [
  {
    host: "cdn.some-vps.de",
    verdict: "blocked",
    why: "freeze",
    bytes: 15360,
    at: autolistAgo(900),
    error: "",
  },
  {
    host: "www.instagram.com",
    verdict: "blocked",
    why: "no-connect",
    bytes: 0,
    at: autolistAgo(40),
    error: "Connection timed out after 30001 milliseconds · wan cp.cloudflare.com: 204",
  },
];
const AUTOLIST_VERDICTS: Record<string, [string, string, number, string]> = {
  "some-vps.de": ["blocked", "freeze", 15360, ""],
  "api.telegram.org": ["open", "", 65536, ""],
  "tiny-api.io": ["short", "", 3072, ""],
  "github.com": ["unknown", "", 0, "no route to host"],
  "www.instagram.com": [
    "blocked",
    "no-connect",
    0,
    "Connection timed out after 30001 milliseconds · wan cp.cloudflare.com: 204",
  ],
};
let AUTOLIST_ADDRESSES: any[] = [
  {
    address: "172.64.150.28",
    proto: "tcp",
    port: 443,
    name: "chat.openai.com",
    ptr: "",
    ptrState: "none",
    outcome: "failed",
    how: "",
    group: "",
    why: "no-answer",
    fails: 4,
    clients: ["192.168.1.5"],
    firstAt: autolistAgo(900),
    lastAt: autolistAgo(120),
    groups: ["g1g1g1g1"],
  },
  {
    address: "34.107.243.93",
    proto: "tcp",
    port: 443,
    name: "",
    ptr: "93.243.107.34.bc.googleusercontent.com",
    ptrState: "name",
    outcome: "failed",
    how: "",
    group: "",
    why: "no-connect",
    fails: 2,
    clients: ["192.168.1.5", "192.168.1.42"],
    firstAt: autolistAgo(1200),
    lastAt: autolistAgo(400),
    groups: ["g1g1g1g1"],
  },
  {
    address: "2606:4700::6810:84e5",
    proto: "tcp",
    port: 443,
    name: "",
    ptr: "",
    ptrState: "pending",
    outcome: "failed",
    how: "",
    group: "",
    why: "reset",
    fails: 1,
    clients: ["192.168.1.7"],
    firstAt: autolistAgo(800),
    lastAt: autolistAgo(800),
    groups: ["g1g1g1g1"],
  },
  {
    address: "149.154.167.51",
    proto: "udp",
    port: 3478,
    name: "stun.example.net",
    ptr: "",
    ptrState: "none",
    outcome: "bypass",
    how: "answer",
    group: "g1g1g1g1",
    why: "",
    fails: 12,
    clients: ["192.168.1.5"],
    firstAt: autolistAgo(1500),
    lastAt: autolistAgo(60),
    groups: ["g1g1g1g1"],
  },
  {
    address: "91.108.56.130",
    proto: "udp",
    port: 443,
    name: "",
    ptr: "edge.example.net",
    ptrState: "name",
    outcome: "bypass",
    how: "ptr",
    group: "g1g1g1g1",
    why: "",
    fails: 3,
    clients: ["192.168.1.42"],
    firstAt: autolistAgo(1000),
    lastAt: autolistAgo(300),
    groups: ["g1g1g1g1"],
  },
];
const AUTOLIST_PROBE_MS = 2500;
let AUTOLIST_RUNNING: string | null = null;
let AUTOLIST_WAN_WARNING = false;
const autolistOn = () => SAVED["app.autolist.enabled"] === true;
const autolistState = () => ({
  enabled: autolistOn(),
  running: autolistOn(),
  mode: SAVED["app.autolist.mode"],
  group: SAVED["app.autolist.group"] || null,
  failures: autolistOn() ? 40 : 0,
  failuresDay: autolistOn() ? 23 : 0,
  ambiguousDay: autolistOn() ? 1 : 0,
  ...(autolistOn() && AUTOLIST_WAN_WARNING
    ? { wanWarning: "the check interface has no route: the WAN check cannot pass" }
    : {}),
  listed: autolistOn() ? AUTOLIST_CANDS.length : 0,
  addedHour: autolistOn() ? AUTOLIST_ADDED_HOUR : 0,
  checking: false,
  checkedAt: AUTOLIST_CHECKED_AT,
  switchedOff: 0,
  switchedOn: 0,
  addresses: autolistOn() ? AUTOLIST_ADDRESSES : [],
  candidates: autolistOn() ? AUTOLIST_CANDS : [],
  probes: {
    usedHour: autolistOn() ? 4 : 0,
    queued: autolistOn() ? 2 : 0,
    running: AUTOLIST_RUNNING,
    results: autolistOn() ? AUTOLIST_RESULTS : [],
  },
});

app.get(`${API_BASE}/system/autolist`, (c) => c.json(autolistState()));

app.post(`${API_BASE}/system/autolist/check`, (c) => {
  if (!autolistOn()) {
    return c.json({ error: "the automatic list is not running" }, 409);
  }
  AUTOLIST_CHECKED_AT = Math.floor(Date.now() / 1000);
  return c.json(autolistState());
});

app.post(`${API_BASE}/system/autolist/candidates/:domain/:action{add|dismiss}`, (c) => {
  if (!autolistOn()) return c.json({ error: "the automatic list is not running" }, 409);
  const domain = c.req.param("domain");
  const action = c.req.param("action");
  const cand = AUTOLIST_CANDS.find((x) => x.domain === domain);
  if (!cand) return c.json({ error: "no such candidate" }, 404);
  if (action === "dismiss") {
    AUTOLIST_CANDS = AUTOLIST_CANDS.filter((x) => x.domain !== domain);
    return c.json(autolistState());
  }
  const group = DATA.groups.find((g: any) => g.id === SAVED["app.autolist.group"]);
  if (!group) return c.json({ error: "the rule could not be added" }, 500);
  if (group.rules.some((r: any) => r.rule === domain)) {
    return c.json({ error: "the domain is already a rule of the group" }, 409);
  }
  group.rules.unshift({
    id: Math.random().toString(16).slice(2, 10).padEnd(8, "0"),
    enable: true,
    rule: domain,
    type: "namespace",
    autolist: cand.host,
  });
  cand.state = "added";
  cand.lastAt = NOW();
  return c.json(autolistState());
});

app.post(`${API_BASE}/system/autolist/addresses/:address/dismiss`, async (c) => {
  if (!autolistOn()) return c.json({ error: "the automatic list is not running" }, 409);
  const address = decodeURIComponent(c.req.param("address"));
  const body = await c.req.json().catch(() => null);
  const before = AUTOLIST_ADDRESSES.length;
  AUTOLIST_ADDRESSES = AUTOLIST_ADDRESSES.filter(
    (x) => !(x.address === address && x.proto === body?.proto && x.port === body?.port),
  );
  if (AUTOLIST_ADDRESSES.length === before) return c.json({ error: "no such address" }, 404);
  return c.json({});
});

app.post(`${API_BASE}/system/autolist/probe`, async (c) => {
  if (!autolistOn()) return c.json({ error: "the automatic list is not running" }, 409);
  const body = await c.req.json().catch(() => null);
  const host = typeof body?.host === "string" ? body.host : "";
  if (!/^[a-z0-9.-]+$/i.test(host)) return c.json({ error: "not a host name" }, 400);
  if (AUTOLIST_RUNNING) return c.json({ error: "another check is running" }, 409);
  if (AUTOLIST_RESULTS.length >= 30) {
    return c.json({ error: "the hourly limit of router checks is used up" }, 429);
  }
  const cand = AUTOLIST_CANDS.find((x) => x.host === host);
  if (cand && cand.state === "candidate") cand.state = "checking";
  AUTOLIST_RUNNING = host;
  setTimeout(() => {
    const [verdict, why, bytes, error] = AUTOLIST_VERDICTS[host] ?? ["open", "", 65536, ""];
    AUTOLIST_RESULTS = [
      { host, verdict, why, bytes, at: NOW(), error },
      ...AUTOLIST_RESULTS.filter((r) => r.host !== host),
    ];
    const c2 = AUTOLIST_CANDS.find((x) => x.host === host);
    if (c2 && c2.state === "checking") c2.state = "candidate";
    if (verdict === "blocked" && !c2) {
      AUTOLIST_CANDS.push({
        domain: SAVED["app.autolist.keepSubdomains"] ? host : host.split(".").slice(-2).join("."),
        host,
        why,
        fails: 0,
        clients: [],
        lastAt: NOW(),
        state: "candidate",
        notes: 0,
      });
    }
    AUTOLIST_RUNNING = null;
  }, AUTOLIST_PROBE_MS);
  return c.json(autolistState(), 202);
});

app.delete(`${API_BASE}/groups/:id/rules/:ruleId`, (c) => {
  const group = DATA.groups.find((g: any) => g.id === c.req.param("id"));
  const at = group?.rules.findIndex((r: any) => r.id === c.req.param("ruleId")) ?? -1;
  if (!group || at < 0) return c.json({ error: "not found" }, 404);
  group.rules.splice(at, 1);
  if (c.req.query("save") === "true") markSaved();
  return c.json({});
});

app.put("/dev/live", async (c) => {
  const body = await c.req.json();
  if (typeof body?.group === "string") {
    if (body.reason) LIVE_REASONS[body.group] = body.reason;
    else delete LIVE_REASONS[body.group];
  }
  if (body?.netfilter && typeof body.netfilter.ok === "boolean") NETFILTER = body.netfilter;
  return c.json({ reasons: LIVE_REASONS, netfilter: NETFILTER });
});

app.put("/dev/dnsproxy", async (c) => {
  const body = await c.req.json();
  if (body?.busy === false) DNS_HOLDER = undefined;
  else if (body?.busy === true) DNS_HOLDER = body.holder ?? null;
  return c.json(dnsProxyState());
});

const CONN_START = Date.now();
let CONN_MODE = "ok";
const YT = { id: "d5d5d5d5", name: "YouTube" };
const DISCORD = { id: "c0c0c0c0", name: "Discord" };
const GITHUB = { id: "9b9b9b9b", name: "GitHub" };
const MEDIA = { id: "e7e7e7e7", name: "Media" };
const SOCIAL = { id: "5c5c5c5c", name: "Social" };
const node = (key: string, name: string) => ({ id: "t1", node: { key, name } });
const CONNS: [Record<string, unknown>, number, number][] = [
  [
    {
      id: 101,
      proto: "udp",
      family: 4,
      client: "192.168.1.5",
      mac: "aa:00:00:00:00:01",
      port: 51820,
      dstPort: 443,
      real: "173.194.57.10",
      fake: "198.18.0.21",
      name: "rr3---sn-4g5e6nz7.googlevideo.com",
      group: YT,
      interface: "tunvless2",
      tunnel: { id: "t3", strategy: "quic:12" },
    },
    2_300_000,
    38_000,
  ],
  [
    {
      id: 102,
      proto: "tcp",
      family: 6,
      client: "fd00::5",
      mac: "aa:00:00:00:00:01",
      port: 50412,
      dstPort: 443,
      real: "2a00:1450:4010:c05::5d",
      fake: "fd18:ab::15",
      name: "rr5---sn-4g5e6nz7.googlevideo.com",
      group: YT,
      interface: "tunvless2",
      tunnel: { id: "t3", strategy: "silver:18" },
    },
    640_000,
    9_000,
  ],
  [
    {
      id: 103,
      proto: "tcp",
      family: 4,
      client: "192.168.1.42",
      mac: "aa:00:00:00:00:06",
      port: 53110,
      dstPort: 443,
      real: "162.159.130.233",
      fake: "198.18.1.12",
      name: "media.discordapp.net",
      group: DISCORD,
      interface: "tunvless0",
      tunnel: node("sub1:DE-2", "Germany 2"),
    },
    720_000,
    12_000,
  ],
  [
    {
      id: 104,
      proto: "tcp",
      family: 4,
      client: "192.168.1.42",
      mac: "aa:00:00:00:00:06",
      port: 53111,
      dstPort: 443,
      real: "162.159.135.232",
      fake: "198.18.1.13",
      name: "gateway.discord.gg",
      group: DISCORD,
      interface: "tunvless0",
      tunnel: node("sub1:NL-1", "Netherlands 1"),
    },
    4_000,
    1_500,
  ],
  [
    {
      id: 105,
      proto: "udp",
      family: 4,
      client: "192.168.1.42",
      mac: "aa:00:00:00:00:06",
      port: 50004,
      dstPort: 50007,
      real: "66.22.196.10",
      fake: "198.18.1.20",
      name: "frankfurt1234.discord.media",
      group: DISCORD,
      interface: "tunvless0",
      tunnel: node("sub1:DE-2", "Germany 2"),
    },
    26_000,
    24_000,
  ],
  [
    {
      id: 106,
      proto: "tcp",
      family: 4,
      client: "192.168.1.42",
      mac: "aa:00:00:00:00:06",
      port: 53200,
      dstPort: 443,
      real: "140.82.121.6",
      fake: "198.18.2.4",
      name: "api.github.com",
      group: GITHUB,
      interface: "nwg1",
    },
    25_000,
    3_000,
  ],
  [
    {
      id: 107,
      proto: "tcp",
      family: 4,
      client: "192.168.1.7",
      mac: "aa:00:00:00:00:03",
      port: 41022,
      dstPort: 443,
      real: "151.101.1.140",
      fake: "198.18.3.9",
      name: "very-long-subdomain-name-for-testing.cdn.static.some-really-long-provider-name.example.com",
      group: MEDIA,
      interface: "tunvless2",
      tunnel: { id: "t3", fallback: true },
    },
    180_000,
    6_000,
  ],
  [
    {
      id: 108,
      proto: "tcp",
      family: 4,
      client: "192.168.1.8",
      mac: "aa:00:00:00:00:04",
      port: 39001,
      dstPort: 443,
      real: "157.240.205.174",
      fake: "198.18.4.2",
      name: "scontent.cdninstagram.com",
      group: SOCIAL,
      interface: "tunvless0",
      tunnel: node("sub1:FI-1", "Finland 1"),
    },
    310_000,
    7_000,
  ],
  [
    {
      id: 109,
      proto: "tcp",
      family: 4,
      client: "192.168.1.8",
      mac: "aa:00:00:00:00:04",
      port: 39002,
      dstPort: 443,
      fake: "198.18.4.3",
      name: "i.instagram.com",
      group: SOCIAL,
      interface: "tunvless0",
      tunnel: { id: "t1" },
    },
    0,
    0,
  ],
  [
    {
      id: 110,
      proto: "tcp",
      family: 6,
      client: "2001:db8::7",
      mac: "aa:00:00:00:00:03",
      port: 44100,
      dstPort: 443,
      real: "2a02:6b8::2:242",
      name: "ya.ru",
    },
    90_000,
    4_000,
  ],
  [
    {
      id: 111,
      proto: "tcp",
      family: 4,
      client: "192.168.1.51",
      mac: "aa:00:00:00:00:05",
      port: 60011,
      dstPort: 8443,
      real: "203.0.113.77",
    },
    12_000,
    2_000,
  ],
  [
    {
      id: 112,
      proto: "udp",
      family: 4,
      client: "192.168.1.6",
      mac: "aa:00:00:00:00:02",
      port: 123,
      dstPort: 123,
      real: "162.159.200.1",
      name: "time.cloudflare.com",
    },
    0,
    0,
  ],
  [
    {
      id: 113,
      proto: "tcp",
      family: 4,
      client: "192.168.1.99",
      port: 51515,
      dstPort: 443,
      real: "104.16.132.229",
      fake: "198.18.5.1",
      name: "cdn.jsdelivr.net",
      group: GITHUB,
      interface: "nwg1",
    },
    48_000,
    2_000,
  ],
  [
    {
      id: 114,
      proto: "tcp",
      family: 4,
      client: "10.9.0.2",
      port: 40100,
      dstPort: 443,
      real: "142.250.74.14",
      fake: "198.18.0.30",
      name: "www.youtube.com",
      group: YT,
      interface: "tunvless2",
      tunnel: { id: "t3", strategy: "golden:7" },
    },
    60_000,
    5_000,
  ],
];

function connectionsAnswer(scope: string) {
  const e = (Date.now() - CONN_START) / 1000;
  const grow = (rate: number, i: number) =>
    Math.round(rate * (e + Math.sin(e / 4 + i)) + rate * 30);
  const rows = CONNS.map(([c, down, up], i) => {
    const row: Record<string, unknown> = { ...c };
    if (c.id !== 112) {
      row.down = 2_000 + grow(down, i);
      row.up = 800 + grow(up, i + 1);
    }
    return row;
  });
  const flap = Math.floor(e / 12);
  if (flap % 2 === 0) {
    rows.push({
      id: 900 + flap,
      proto: "tcp",
      family: 4,
      client: "192.168.1.7",
      mac: "aa:00:00:00:00:03",
      port: 42000 + flap,
      dstPort: 443,
      real: "93.184.216.34",
      fake: "198.18.6.1",
      name: "short.example.com",
      group: MEDIA,
      interface: "tunvless2",
      tunnel: { id: "t3", strategy: "golden:7" },
      down: 5_000 + Math.round(40_000 * (e % 12)),
      up: 900,
    });
  }
  if (CONN_MODE === "many") {
    for (let i = 0; i < 640; i++) {
      rows.push({
        id: 2000 + i,
        proto: i % 3 ? "tcp" : "udp",
        family: 4,
        client: "192.168.1.42",
        mac: "aa:00:00:00:00:06",
        port: 20000 + i,
        dstPort: 443,
        real: `151.101.${i % 250}.${i % 7}`,
        name: `s${i}.static.example.net`,
        group: MEDIA,
        interface: "tunvless0",
        tunnel: node("sub1:FI-1", "Finland 1"),
        down: 100 + i,
        up: 50,
      });
    }
  }
  const firc = rows.filter((r) => r.group).length;
  const past = rows.length - firc;
  const wanted = (scope === "all" ? rows : rows.filter((r) => r.group))
    .sort(
      (a, b) => Number(b.down ?? 0) + Number(b.up ?? 0) - Number(a.down ?? 0) - Number(a.up ?? 0),
    )
    .slice(0, 500);
  return {
    ...(CONN_MODE === "partial" ? { partial: true } : {}),
    firc,
    past,
    shown: wanted.length,
    tookMs: 4 + Math.round(Math.random() * 30),
    at: Date.now() - CONN_START,
    connections: wanted,
  };
}

app.get(`${API_BASE}/system/connections`, (c) => {
  const scope = c.req.query("scope") ?? "firc";
  if (scope !== "firc" && scope !== "all")
    return c.json({ error: "scope is neither firc nor all" }, 400);
  if (CONN_MODE.startsWith("conntrack-")) {
    return c.json({ error: "Operation not permitted", code: CONN_MODE }, 503);
  }
  if (CONN_MODE === "empty")
    return c.json({
      firc: 0,
      past: 0,
      shown: 0,
      tookMs: 3,
      at: Date.now() - CONN_START,
      connections: [],
    });
  return c.json(connectionsAnswer(scope));
});

app.get(`${API_BASE}/system/connections/rule`, (c) => {
  const group = c.req.query("group") ?? "";
  const name = c.req.query("name") ?? "";
  if (!group || !name) return c.json({ error: "group and name are required" }, 400);
  if (name === "gateway.discord.gg") return c.json({ error: "no rule matches" }, 404);
  if (name.endsWith("googlevideo.com"))
    return c.json({ rule: "googlevideo.com", type: "namespace", list: "b1b1b1b1" });
  if (name.includes("discord")) return c.json({ rule: "*discord*", type: "wildcard" });
  if (name === "api.github.com" || name === "cdn.jsdelivr.net")
    return c.json({ rule: name, type: "domain" });
  return c.json({ rule: name.split(".").slice(-2).join("."), type: "namespace" });
});

app.put("/dev/connections", async (c) => {
  const body = await c.req.json();
  if (typeof body?.mode === "string") CONN_MODE = body.mode;
  return c.json({ mode: CONN_MODE });
});

app.put("/dev/autolist", async (c) => {
  const body = await c.req.json();
  if (typeof body?.wanWarning === "boolean") AUTOLIST_WAN_WARNING = body.wanWarning;
  return c.json({ wanWarning: AUTOLIST_WAN_WARNING });
});

app.put("/dev/ifaces", async (c) => {
  const body = await c.req.json();
  for (const [name, s] of Object.entries(body?.states ?? {})) IFACE_STATES[name] = s as any;
  for (const [id, at] of Object.entries(body?.active ?? {})) ACTIVE[id] = at as number;
  return c.json({ states: IFACE_STATES, active: ACTIVE });
});

app.get("*", serveStatic({ root: "./dist" }));

Deno.serve(
  { port: PORT, onListen: () => console.log(`running mock server on port ${PORT}...`) },
  app.fetch,
);
