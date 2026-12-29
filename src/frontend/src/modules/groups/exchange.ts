import { DNS, isSynthetic } from "../../data/iface-choices";
import {
  DEFAULT_RESOLVE,
  syncIdle,
  type Group,
  type GroupList,
  type Rule,
  type RuleStrategy,
  type StrategyProto,
} from "../../types";
import { randomId } from "../../utils/random-id";
import { groupsFromFile, oldListsOf, withoutStale, type OldLists } from "./groups-data";
import { ifaceList, ifaceValue } from "./iface-list";
import { ruleKey } from "./overlap";

export type FileStrategy = { name: string; text: string; files: string[] };
export type FileDecoy = { name: string; data: string };
export type FileGroup = Group & { full: boolean };
export type Exchange = {
  groups: FileGroup[];
  strategies: FileStrategy[];
  files: FileDecoy[];
  oldLists: OldLists;
};

export type Picks = ReadonlySet<string>;

export const OWN = "user:";
export const groupKey = (g: number) => `g${g}`;
export const ruleKeyOf = (g: number, r: number) => `g${g}/r${r}`;
export const listKeyOf = (g: number, l: number) => `g${g}/l${l}`;
export const strategyKey = (name: string) => `s:${name}`;

export function pick(picks: Picks, keys: readonly string[], on: boolean): Picks {
  const next = new Set(picks);
  const parents = new Set<string>();
  for (const key of keys) {
    const at = key.startsWith("g") ? key.indexOf("/") : -1;
    if (at > 0) parents.add(key.slice(0, at));
    if (on) next.add(key);
    else next.delete(key);
  }
  if (on) for (const parent of parents) next.add(parent);
  else {
    const kept = new Set(
      [...next].flatMap((key) => (key.includes("/") ? [key.slice(0, key.indexOf("/"))] : [])),
    );
    for (const parent of parents) if (!kept.has(parent)) next.delete(parent);
  }
  return next;
}

export function counted(picks: Picks) {
  const keys = [...picks];
  const strategies = keys.filter((key) => key.startsWith("s:")).length;
  const items = keys.filter((key) => key.startsWith("g") && key.includes("/")).length;
  return { groups: keys.length - strategies - items, items, strategies };
}

const isOwn = (id: string | undefined): id is string => id?.startsWith(OWN) === true;

function repinned(
  pin: RuleStrategy | undefined,
  to: (id: string, proto: StrategyProto) => string | undefined,
): { pin?: RuleStrategy; lost: boolean } {
  const next: RuleStrategy = {};
  let lost = false;
  for (const proto of ["tcp", "quic"] as const) {
    const id = pin?.[proto];
    if (id === undefined) continue;
    const mapped = to(id, proto);
    if (mapped === undefined) lost = true;
    else next[proto] = mapped;
  }
  return Object.keys(next).length > 0 ? { pin: next, lost } : { lost };
}

export const ownPins = (rule: Pick<Rule, "strategy">): string[] =>
  [rule.strategy?.tcp, rule.strategy?.quic].filter(isOwn).map((id) => id.slice(OWN.length));

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

const records = (value: unknown): Record<string, unknown>[] =>
  (Array.isArray(value) ? value : []).map(record).filter((item) => item !== null);

const STRATEGY_NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const DECOY_NAME = /^(?!0x)[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;
const DECOY_MAX = 8192;
const STRATEGIES_MAX = 64;
const DECOYS_MAX = 32;
const INTERVAL_MAX = 4294967295;

export function bytesOf(data: string): string {
  try {
    return atob(data);
  } catch {
    return "";
  }
}

function decoyFits(data: string): boolean {
  const { length } = bytesOf(data);
  return length > 0 && length <= DECOY_MAX;
}

const kindOf = (group: Pick<Group, "interface">) => {
  const list = ifaceList(group);
  return list.length === 1 && isSynthetic(list[0]) ? list[0] : "";
};

function bare(group: Group): Group {
  return {
    ...group,
    devices: { allow: [], deny: [] },
    resolve: kindOf(group) === DNS ? group.resolve : DEFAULT_RESOLVE(),
    check: undefined,
    rules: group.rules.map(({ autolist: _a, autolistByDomain: _b, ...rule }) => rule),
  };
}

const intervalFits = (n = -1) => Number.isInteger(n) && n >= 0 && n <= INTERVAL_MAX;

export function readExchange(fileName: string, text: string): Exchange {
  const raw = record(JSON.parse(text)) ?? {};
  const told = records(raw.groups).map((group) => "devices" in group);
  if (fileName.toLowerCase().endsWith(".mtrickle")) told.reverse();
  const seen = new Set<string>();
  const once = (name: string) => !seen.has(name) && !!seen.add(name);
  const parsed =
    raw.groups === undefined && Array.isArray(raw.strategies) ? [] : groupsFromFile(fileName, text);
  const groups = parsed.map((read, i) => {
    const group = told[i] ? read : bare(read);
    const rules = new Set<string>();
    return {
      ...group,
      rules: group.rules.filter(
        (rule) =>
          rule.rule.trim() !== "" && !rules.has(identityOf(rule)) && !!rules.add(identityOf(rule)),
      ),
      lists: group.lists
        .filter((list) => urlOf(list) !== "" && once(urlOf(list)))
        .map((list) => (intervalFits(list.interval) ? list : { ...list, interval: 86400 })),
      full: told[i],
    };
  });
  seen.clear();
  const files = records(raw.files).flatMap(({ name, data }) =>
    typeof name === "string" &&
    typeof data === "string" &&
    DECOY_NAME.test(name) &&
    decoyFits(data) &&
    once(name)
      ? [{ name, data }]
      : [],
  );
  seen.clear();
  const strategies = records(raw.strategies).flatMap(({ name, text, files }) =>
    typeof name === "string" && typeof text === "string" && STRATEGY_NAME.test(name) && once(name)
      ? [
          {
            name,
            text,
            files: (Array.isArray(files) ? files : []).filter((f) => typeof f === "string"),
          },
        ]
      : [],
  );
  return {
    groups,
    strategies: strategies.slice(0, STRATEGIES_MAX),
    files: files.slice(0, DECOYS_MAX),
    oldLists: oldListsOf(text),
  };
}

function groupRecord(group: Group, full: boolean, rules: object[], lists: object[]) {
  const kind = kindOf(group);
  return {
    name: group.name,
    interface: full ? group.interface : kind,
    enable: group.enable,
    ...(full ? { devices: group.devices } : {}),
    ...(full || kind === DNS ? { resolve: group.resolve } : {}),
    cloudflare: group.cloudflare,
    ...(full && group.check ? { check: group.check } : {}),
    ...(group.block ? { block: group.block } : {}),
    ...(group.icon ? { icon: group.icon } : {}),
    rules,
    lists,
  };
}

function ruleRecord(rule: Rule, full: boolean, taken: ReadonlySet<string>) {
  const { pin } = repinned(rule.strategy, (id) =>
    !isOwn(id) || taken.has(id.slice(OWN.length)) ? id : undefined,
  );
  return {
    enable: rule.enable,
    type: rule.type,
    rule: rule.rule,
    ...(rule.proto ? { proto: rule.proto } : {}),
    ...(rule.ports ? { ports: rule.ports } : {}),
    ...(rule.answer ? { answer: rule.answer } : {}),
    ...(rule.comment ? { comment: rule.comment } : {}),
    ...(full && rule.autolist ? { autolist: rule.autolist } : {}),
    ...(full && rule.autolistByDomain ? { autolistByDomain: true } : {}),
    ...(pin ? { strategy: pin } : {}),
  };
}

export function writeExchange(
  groups: Group[],
  picks: Picks,
  own: FileStrategy[],
  decoys: FileDecoy[],
  full: boolean,
): { groups: object[]; strategies?: FileStrategy[]; files?: FileDecoy[] } {
  const strategies = own.filter(({ name }) => picks.has(strategyKey(name)));
  const taken = new Set(strategies.map(({ name }) => name));
  const named = new Set(strategies.flatMap(({ files }) => files));
  const files = decoys.filter(({ name }) => named.has(name));
  return {
    groups: groups.flatMap((source, g) => {
      if (!picks.has(groupKey(g))) return [];
      const group = withoutStale(source);
      return [
        groupRecord(
          group,
          full,
          group.rules
            .filter((_, r) => picks.has(ruleKeyOf(g, r)))
            .map((rule) => ruleRecord(rule, full, taken)),
          group.lists
            .filter((_, l) => picks.has(listKeyOf(g, l)))
            .map(({ url, interval, fetchVia }) => ({
              url,
              interval,
              ...(full ? { fetchVia } : {}),
            })),
        ),
      ];
    }),
    ...(strategies.length > 0 ? { strategies } : {}),
    ...(files.length > 0 ? { files } : {}),
  };
}

export type Mode = "add" | "replace";
export type Here = {
  interfaces: ReadonlySet<string>;
  tunnels: ReadonlySet<string>;
  desync: ReadonlySet<string>;
};

const titled = (name: string) => name.trim().toLowerCase();

type Named = Pick<Group, "name" | "interface">;

const alike = (mine: Named, group: Named) =>
  titled(group.name) !== "" && titled(mine.name) === titled(group.name);

export function matchesOf(mine: readonly Named[], groups: readonly Named[]): number[] {
  const used = new Set<number>();
  return groups.map((group) => {
    const at = mine.findIndex(
      (own, i) => !used.has(i) && alike(own, group) && kindOf(own) === kindOf(group),
    );
    if (at >= 0) used.add(at);
    return at;
  });
}

export const worksOtherwise = (mine: readonly Named[], group: Named): boolean => {
  const namesakes = mine.filter((own) => alike(own, group));
  return namesakes.length > 0 && namesakes.every((own) => kindOf(own) !== kindOf(group));
};

export const identityOf = (rule: Rule) => `${ruleKey(rule)}:${rule.answer ?? ""}`;
export const urlOf = (list: Pick<GroupList, "url">) => list.url.trim();

export function keptInterface(group: Pick<Group, "interface">, here: Here): string | string[] {
  const list = [...new Set(ifaceList(group))];
  const kept = list.filter((id) => (isSynthetic(id) ? list.length === 1 : here.interfaces.has(id)));
  return kept.length === 0 ? "" : ifaceValue(kept);
}

export const needsTarget = (
  mine: readonly Group[],
  file: Exchange,
  picks: Picks,
  here: Here,
): boolean => {
  const at = matchesOf(mine, file.groups);
  return file.groups.some(
    (group, g) => picks.has(groupKey(g)) && at[g] < 0 && keptInterface(group, here) === "",
  );
};

function keptVia(list: GroupList, here: Here): string {
  const via = list.fetchVia;
  const known = via.startsWith("iface:")
    ? here.interfaces.has(via.slice("iface:".length))
    : via === "group" || here.tunnels.has(via);
  return known ? via : "wan";
}

export type Merged = { groups: Group[]; fresh: string[]; touched: string[]; unpinned: number };

export type MergeWith = {
  picks: Picks;
  modes: ReadonlyMap<string, Mode>;
  target: string | string[];
  pins: ReadonlyMap<string, string>;
  canPin: (id: string, proto: StrategyProto) => boolean;
  here: Here;
};

export function mergeExchange(mine: readonly Group[], file: Exchange, how: MergeWith): Merged {
  const { picks, modes, here } = how;
  const carried = new Set(file.strategies.map(({ name }) => OWN + name));
  const used = new Set(
    mine.flatMap((g) => [g.id, ...g.rules.map((r) => r.id), ...g.lists.map((l) => l.id)]),
  );
  const freshId = () => {
    let id = randomId();
    while (used.has(id)) id = randomId();
    used.add(id);
    return id;
  };
  const matches = matchesOf(mine, file.groups);
  const taken = file.groups.flatMap((told, g) => {
    if (!picks.has(groupKey(g))) return [];
    const kept = keptInterface(told, here);
    const source = told.full && kept === "" ? { ...bare(told), full: false } : told;
    return [
      {
        source,
        at: matches[g],
        kept,
        rules: source.rules.filter((_, r) => picks.has(ruleKeyOf(g, r))),
        lists: source.lists.filter((_, l) => picks.has(listKeyOf(g, l))),
      },
    ];
  });

  const groups = [...mine];
  const fresh: string[] = [];
  const touched = new Set<string>();
  for (const { source, at, kept } of taken) {
    const was = groups[at];
    if (!was || modes.get(was.id) !== "replace") continue;
    touched.add(was.id);
    groups[at] = {
      ...was,
      ...(source.full
        ? {
            enable: source.enable,
            icon: source.icon,
            interface: kept,
            devices: source.devices,
            resolve: source.resolve,
            cloudflare: source.cloudflare,
            check: source.check,
            block: source.block,
          }
        : {}),
      rules: [],
      lists: [],
    };
  }

  const urls = new Set(groups.flatMap((group) => group.lists.map(urlOf)));
  let unpinned = 0;
  for (const { source, at, kept, rules, lists } of taken) {
    const { full, ...told } = source;
    const group: Group =
      at < 0
        ? {
            ...told,
            id: freshId(),
            resolver: undefined,
            interface: kept === "" ? how.target : kept,
            resolve: { ...source.resolve },
            rules: [],
            lists: [],
          }
        : groups[at];
    const pinnable = ifaceList(group).some((id) => here.desync.has(id));
    const pinHere = (id: string, proto: StrategyProto) => {
      const to = how.pins.get(id) ?? (isOwn(id) && (!full || carried.has(id)) ? undefined : id);
      return to !== undefined && pinnable && how.canPin(to, proto) ? to : undefined;
    };
    const known = new Set(group.rules.map(identityOf));
    const newRules = rules.flatMap((rule): Rule[] => {
      if (known.has(identityOf(rule))) return [];
      known.add(identityOf(rule));
      const { strategy, strategyError: _error, ...rest } = rule;
      const { pin, lost } = repinned(strategy, pinHere);
      if (lost) unpinned++;
      return [{ ...rest, id: freshId(), ...(pin ? { strategy: pin } : {}) }];
    });
    const newLists = lists.flatMap((list): GroupList[] => {
      const url = urlOf(list);
      if (urls.has(url)) return [];
      urls.add(url);
      return [
        mine[at]?.lists.find((old) => urlOf(old) === url) ?? {
          id: freshId(),
          url,
          interval: list.interval,
          fetchVia: keptVia(list, here),
          lastUpdate: 0,
          rulesTotal: 0,
          sync: syncIdle(),
        },
      ];
    });
    const next = {
      ...group,
      rules: [...group.rules, ...newRules],
      lists: [...group.lists, ...newLists],
    };
    if (at < 0) {
      fresh.push(next.id);
      groups.push(next);
    } else if (newRules.length > 0 || newLists.length > 0) {
      touched.add(next.id);
      groups[at] = next;
    }
  }
  return { groups, fresh, touched: [...touched], unpinned };
}
