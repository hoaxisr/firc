import { RULE_TYPES } from "../../types";
import { listName } from "../groups/list-name";
import { strategyLabel } from "../tunnels/desync";

type T = (key: string) => string;

export type Conn = {
  id: number;
  proto: "tcp" | "udp";
  family: 4 | 6;
  client: string;
  mac?: string;
  port: number;
  dstPort: number;
  real?: string;
  fake?: string;
  name?: string;
  group?: { id: string; name: string };
  interface?: string;
  tunnel?: {
    id: string;
    node?: { key: string; name?: string };
    strategy?: string;
    fallback?: boolean;
  };
  up?: number;
  down?: number;
};

export type ConnsRes = {
  firc: number;
  past: number;
  shown: number;
  tookMs: number;
  at: number;
  partial?: boolean;
  connections: Conn[];
};

export type Rate = { down: number | null; up: number | null };

export type Sample = { at: number; conns: Conn[] };
export type Measured = { sample: Sample; speed: Map<string, Rate> };

export type Row = {
  c: Conn;
  key: string;
  rate: Rate;
  domain: string;
  device: string;
  deviceKey: string;
  group: string;
  groupKey: string;
  iface: string;
  way: string;
  wayKey: string;
};

export type FoldBy = "device" | "group" | "domain";
export type SortBy = "speed" | "bytes";

export type Fold = {
  key: string;
  label: string;
  rows: Row[];
  down: number | null;
  up: number | null;
  rateDown: number | null;
  rateUp: number | null;
};

export const connKey = (c: Conn) =>
  [c.id, c.proto, c.client, c.port, c.dstPort, c.fake ?? c.real ?? ""].join("|");

export function oncePerId(conns: Conn[]): Conn[] {
  const seen = new Set<number>();
  return conns.filter((c) => !seen.has(c.id) && seen.add(c.id));
}

const growth = (before: number | undefined, now: number | undefined, seconds: number) =>
  before === undefined || now === undefined || now < before || seconds <= 0
    ? null
    : (now - before) / seconds;

export function rates(prev: Conn[] | null, next: Conn[], seconds: number): Map<string, Rate> {
  const old = new Map((prev ?? []).map((c) => [connKey(c), c]));
  return new Map(
    next.map((c) => {
      const key = connKey(c);
      const p = old.get(key);
      if (!p) return [key, { down: null, up: null }];
      return [key, { down: growth(p.down, c.down, seconds), up: growth(p.up, c.up, seconds) }];
    }),
  );
}

export function measure(prev: Measured | null, res: { at: number; connections: Conn[] }): Measured {
  if (prev && res.at === prev.sample.at) return prev;
  const sample = { at: res.at, conns: res.connections };
  const seconds = prev ? (res.at - prev.sample.at) / 1000 : 0;
  return { sample, speed: rates(prev?.sample.conns ?? null, sample.conns, seconds) };
}

export const TRAFFIC_WINDOW_MS = 300_000;

type Moved = { down: number; up: number };
type Tick = { at: number; seconds: number; moved: Map<string, Moved> };

export type Traffic = {
  last: { at: number; conns: Map<string, Conn>; whole: boolean } | null;
  ticks: Tick[];
  conns: Conn[];
  sums: Map<string, Moved>;
  seconds: number;
};

const grown = (before: number | undefined, now: number | undefined) =>
  now === undefined || before === undefined || now < before ? 0 : now - before;

const withWay = (c: Conn, old: Conn | undefined): Conn => {
  const known = (x: Conn | undefined) =>
    x?.tunnel && (x.tunnel.node || x.tunnel.strategy || x.tunnel.fallback);
  return old && known(old) && !known(c) && c.tunnel?.id === old.tunnel!.id
    ? { ...c, tunnel: old.tunnel }
    : c;
};

export function collect(
  prev: Traffic | null,
  res: { at: number; connections: Conn[] },
  whole: boolean,
): Traffic {
  if (prev?.last?.at === res.at) return prev;
  const newest = prev?.last?.at ?? prev?.ticks.at(-1)?.at ?? 0;
  const base = res.at < newest ? null : prev;
  const last = base?.last ?? null;
  const known = new Map((base?.conns ?? []).map((c) => [connKey(c), c]));
  const conns = new Map(
    res.connections.map((c) => {
      const key = connKey(c);
      return [key, withWay(c, last?.conns.get(key) ?? known.get(key))];
    }),
  );
  let ticks = base?.ticks ?? [];
  if (last) {
    const moved = new Map<string, Moved>();
    for (const [key, c] of conns) {
      const old = last.conns.get(key) ?? (last.whole && whole ? { down: 0, up: 0 } : null);
      if (!old) continue;
      const m = { down: grown(old.down, c.down), up: grown(old.up, c.up) };
      if (m.down + m.up > 0) moved.set(key, m);
    }
    ticks = [...ticks, { at: res.at, seconds: (res.at - last.at) / 1000, moved }];
  }
  ticks = ticks.filter((k) => k.at > res.at - TRAFFIC_WINDOW_MS);
  const sums = new Map<string, Moved>();
  for (const k of ticks)
    for (const [key, m] of k.moved) {
      const s = sums.get(key);
      sums.set(key, { down: (s?.down ?? 0) + m.down, up: (s?.up ?? 0) + m.up });
    }
  return {
    last: { at: res.at, conns, whole },
    ticks,
    conns: [...sums.keys()].map((key) => conns.get(key) ?? known.get(key)!),
    sums,
    seconds: ticks.reduce((s, k) => s + k.seconds, 0),
  };
}

export const pauseTraffic = (tr: Traffic | null): Traffic | null => tr && { ...tr, last: null };

const SECOND_LEVEL = new Set(["com", "co", "net", "org", "gov", "edu", "ac", "mil"]);

const isAddress = (s: string) => s.includes(":") || /^[\d.]+$/.test(s);

export function siteOf(domain: string): string {
  if (isAddress(domain)) return domain;
  const labels = domain.toLowerCase().split(".");
  const n = labels.length;
  const short = n >= 3 && labels[n - 1].length === 2 && SECOND_LEVEL.has(labels[n - 2]);
  return labels.slice(short ? -3 : -2).join(".");
}

function wayOf(c: Conn, iface: string, t: T): [string, string] {
  if (!c.group && c.fake) return ["gone", t("its group is gone")];
  if (!c.group) return ["past", t("usual route")];
  const tun = c.tunnel;
  if (tun?.node) return [`n:${tun.id}:${tun.node.key}`, tun.node.name || tun.node.key];
  if (tun?.strategy === "none") return ["s:none", t("Without a strategy")];
  if (tun?.strategy) return [`s:${tun.strategy}`, strategyLabel(tun.strategy, t)];
  if (tun?.fallback) return [`f:${tun.id}`, t("Fallback")];
  return [`i:${c.interface ?? ""}`, iface];
}

export const isPast = (c: Conn) => !c.group && !c.fake;

export function toRows(
  conns: Conn[],
  speed: Map<string, Rate>,
  names: Map<string, string>,
  macs: Map<string, string>,
  t: T,
  ifaces = new Map<string, string>(),
): Row[] {
  return conns.map((c) => {
    const key = connKey(c);
    const mac = c.mac?.toLowerCase();
    const iface = ifaces.get(c.interface ?? "") ?? c.interface ?? "";
    const [wayKey, way] = wayOf(c, iface, t);
    return {
      c,
      key,
      rate: speed.get(key) ?? { down: null, up: null },
      domain: c.name ?? c.real ?? c.fake ?? "",
      device: names.get(c.client.toLowerCase()) ?? (mac && macs.get(mac)) ?? c.client,
      deviceKey: mac ?? c.client.toLowerCase(),
      group: c.group?.name ?? t("no group"),
      groupKey: c.group?.id ?? (c.fake ? "gone" : "past"),
      iface,
      way,
      wayKey,
    };
  });
}

const addUp = (a: number | null, b: number | null | undefined) =>
  b === null || b === undefined ? a : (a ?? 0) + b;

export function fold(rows: Row[], by: FoldBy): Fold[] {
  const folds = new Map<string, Fold>();
  for (const r of rows) {
    const [key, label] =
      by === "device"
        ? [r.deviceKey, r.device]
        : by === "group"
          ? [r.groupKey, r.group]
          : [siteOf(r.domain), siteOf(r.domain)];
    let f = folds.get(key);
    if (!f) {
      f = { key, label, rows: [], down: null, up: null, rateDown: null, rateUp: null };
      folds.set(key, f);
    }
    f.rows.push(r);
    f.down = addUp(f.down, r.c.down);
    f.up = addUp(f.up, r.c.up);
    f.rateDown = addUp(f.rateDown, r.rate.down);
    f.rateUp = addUp(f.rateUp, r.rate.up);
  }
  return [...folds.values()];
}

export function matchesConn(r: Row, query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return [
    r.domain,
    r.device,
    r.c.client,
    r.c.real,
    r.c.fake,
    r.c.group?.name,
    r.way,
    r.iface,
    r.c.interface,
  ].some((s) => s?.toLowerCase().includes(q));
}

const speedOf = (rate: Rate) =>
  rate.down === null && rate.up === null ? -1 : (rate.down ?? 0) + (rate.up ?? 0);

export const bytesOf = (c: { down?: number; up?: number }) => (c.down ?? 0) + (c.up ?? 0);

export function sortRows<R extends { rate: Rate; c: Conn }>(rows: R[], by: SortBy): R[] {
  const value = by === "speed" ? (r: R) => speedOf(r.rate) : (r: R) => bytesOf(r.c);
  return [...rows].sort((a, b) => value(b) - value(a));
}

export function sortFolds(folds: Fold[], by: SortBy): Fold[] {
  const value =
    by === "speed"
      ? (f: Fold) => speedOf({ down: f.rateDown, up: f.rateUp })
      : (f: Fold) => (f.down ?? 0) + (f.up ?? 0);
  return [...folds].sort((a, b) => value(b) - value(a));
}

export function keepOrder<X>(prev: string[], next: X[], key: (x: X) => string): X[] {
  const at = new Map(prev.map((k, i) => [k, i]));
  const kept = next.filter((x) => at.has(key(x))).sort((a, b) => at.get(key(a))! - at.get(key(b))!);
  return [...kept, ...next.filter((x) => !at.has(key(x)))];
}

export type DNode = {
  id: string;
  col: number;
  keys: string[];
  label: string;
  detail: string;
  more: number;
  value: number;
  down: number;
  up: number;
  count: number;
  y: number;
  h: number;
};

export type DLink = {
  id: string;
  from: DNode;
  to: DNode;
  value: number;
  down: number;
  up: number;
  count: number;
  y1: number;
  y2: number;
  w: number;
};

export type Pick = { cols: [number, number]; keys: [string[], string[]] };

const COLUMNS: ((r: Row) => [string, string, string])[] = [
  (r) => [r.deviceKey, r.device, r.c.client],
  (r) => [r.groupKey, r.group, r.c.group?.id ?? ""],
  (r) => [r.wayKey, r.way, r.c.tunnel?.id ?? r.c.interface ?? ""],
];

export const colKey = (r: Row, col: number) => COLUMNS[col](r)[0];

export function picked(r: Row, pick: Pick): boolean {
  return pick.cols.every((col, i) => pick.keys[i].includes(colKey(r, col)));
}

const sameSet = (a: string[], b: string[]) => {
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((k) => y.has(k));
};

export function isPick(l: DLink, pick: Pick | null): boolean {
  return (
    pick !== null &&
    pick.cols[0] === l.from.col &&
    sameSet(pick.keys[0], l.from.keys) &&
    sameSet(pick.keys[1], l.to.keys)
  );
}

const LEAD = 1.25;

function settle(nodes: DNode[], before: string[]): DNode[] {
  const known = new Set(before);
  const v = keepOrder(
    before,
    [...nodes].sort((a, b) => b.value - a.value),
    (n) => n.id,
  );
  for (let i = 1; i < v.length; i++) {
    for (let j = i; j > 0; j--) {
      const lead = known.has(v[j].id) && known.has(v[j - 1].id) ? LEAD : 1;
      if (v[j].value <= v[j - 1].value * lead) break;
      [v[j - 1], v[j]] = [v[j], v[j - 1]];
    }
  }
  return v;
}

export function layoutDiagram(
  rows: Row[],
  max: number,
  height: number,
  gap: number,
  before: string[] = [],
): { nodes: DNode[]; links: DLink[] } {
  const moving = rows
    .map((r) => ({ r, down: r.rate.down ?? 0, up: r.rate.up ?? 0 }))
    .filter((m) => m.down + m.up > 0);
  if (moving.length === 0) return { nodes: [], links: [] };
  const total = moving.reduce((s, m) => s + m.down + m.up, 0);

  const columns = COLUMNS.map((of, col) => {
    const byKey = new Map<string, DNode>();
    for (const m of moving) {
      const [key, label, detail] = of(m.r);
      let n = byKey.get(key);
      if (!n) {
        n = {
          id: `${col}:${key}`,
          col,
          keys: [key],
          label,
          detail,
          more: 0,
          value: 0,
          down: 0,
          up: 0,
          count: 0,
          y: 0,
          h: 0,
        };
        byKey.set(key, n);
      }
      n.value += m.down + m.up;
      n.down += m.down;
      n.up += m.up;
      n.count += 1;
    }
    const sorted = settle([...byKey.values()], before);
    if (sorted.length <= max) return sorted;
    const rest = sorted.slice(max - 1);
    const keys = rest.flatMap((n) => n.keys).sort();
    const more: DNode = {
      id: `${col}:more:${keys.join(",")}`,
      col,
      keys,
      label: "",
      detail: "",
      more: rest.length,
      value: rest.reduce((s, n) => s + n.value, 0),
      down: rest.reduce((s, n) => s + n.down, 0),
      up: rest.reduce((s, n) => s + n.up, 0),
      count: rest.reduce((s, n) => s + n.count, 0),
      y: 0,
      h: 0,
    };
    return [...sorted.slice(0, max - 1), more];
  });

  const scale = Math.min(...columns.map((c) => (height - gap * (c.length - 1)) / total));
  for (const c of columns) {
    let y = 0;
    for (const n of c) {
      n.y = y;
      n.h = n.value * scale;
      y += n.h + gap;
    }
  }

  const nodeOf = (col: number, r: Row) =>
    columns[col].find((n) => n.keys.includes(colKey(r, col)))!;
  const links: DLink[] = [];
  for (const col of [0, 1]) {
    const byPair = new Map<string, DLink>();
    for (const m of moving) {
      const from = nodeOf(col, m.r);
      const to = nodeOf(col + 1, m.r);
      const id = `${from.id}>${to.id}`;
      let l = byPair.get(id);
      if (!l) {
        l = { id, from, to, value: 0, down: 0, up: 0, count: 0, y1: 0, y2: 0, w: 0 };
        byPair.set(id, l);
      }
      l.value += m.down + m.up;
      l.down += m.down;
      l.up += m.up;
      l.count += 1;
    }
    const pairs = [...byPair.values()];
    for (const l of pairs) l.w = l.value * scale;
    const order = (n: DNode) => columns[n.col].indexOf(n);
    const out = new Map<DNode, number>();
    for (const l of [...pairs].sort((a, b) => order(a.to) - order(b.to))) {
      l.y1 = l.from.y + (out.get(l.from) ?? 0);
      out.set(l.from, (out.get(l.from) ?? 0) + l.w);
    }
    const into = new Map<DNode, number>();
    for (const l of [...pairs].sort((a, b) => order(a.from) - order(b.from))) {
      l.y2 = l.to.y + (into.get(l.to) ?? 0);
      into.set(l.to, (into.get(l.to) ?? 0) + l.w);
    }
    links.push(...pairs.sort((a, b) => order(a.from) - order(b.from) || order(a.to) - order(b.to)));
  }
  return { nodes: columns.flat(), links };
}

export type RuleAnswer = { rule: string; type: string; list?: string };

export function failureText(code: string, t: T): string {
  if (code === "conntrack-denied") return t("The router did not let firc read its connections.");
  if (code === "conntrack-timeout") return t("The router did not give its connections in time.");
  if (code === "conntrack-overflow")
    return t("The router has too many connections for firc to read.");
  if (code === "conntrack-failed") return t("firc could not read the router's connections.");
  if (code === "unreachable") return t("firc does not answer.");
  return t("firc could not show the connections.");
}

export function ruleQuery(c: Conn): string | null {
  if (!c.group || !c.name) return null;
  return `/system/connections/rule?${new URLSearchParams({ group: c.group.id, name: c.name })}`;
}

export function ruleView(
  a: RuleAnswer,
  lists: { id: string; url: string }[],
): { rule: string; type: string; list: string | null } {
  const type = RULE_TYPES.find((r) => r.value === a.type)?.label ?? a.type;
  if (!a.list) return { rule: a.rule, type, list: null };
  const url = lists.find((l) => l.id === a.list)?.url;
  return { rule: a.rule, type, list: url ? listName(url) : a.list };
}
