import { answerMode, BLOCK, DNS, HOSTS, takesAnswers } from "../../data/iface-choices";
import {
  configFrom,
  DEFAULT_RESOLVE,
  RULE_TYPES,
  ruleIsName,
  ruleTypeLabel,
  syncIdle,
  type Group,
  type Rule,
} from "../../types";
import { randomId } from "../../utils/random-id";
import { cleanComment } from "../../utils/rule-comment";
import { sortRules, type SortDirection } from "../../utils/rule-sorter";
import { hasGroupResolver } from "./resolve-choice";

export type YieldToMain = () => Promise<void>;

export function groupsFromFile(fileName: string, text: string): Group[] {
  const foreign = fileName.toLowerCase().endsWith(".mtrickle");
  const raw = JSON.parse(text);
  for (const group of Array.isArray(raw?.groups) ? raw.groups : []) {
    if (group && typeof group === "object") group.interface ??= "";
    for (const rule of Array.isArray(group?.rules) ? group.rules : []) {
      if (!rule || typeof rule !== "object") continue;
      const comment = cleanComment(foreign ? rule.name : rule.comment);
      if (comment === undefined || (foreign && comment === rule.rule)) delete rule.comment;
      else rule.comment = comment;
    }
  }
  const groups = configFrom(raw).groups ?? [];
  return foreign ? groups.reverse() : groups;
}

export type OldLists = { count: number; urls: string[] };

export function oldListsOf(text: string): OldLists {
  const raw = JSON.parse(text);
  const urls: string[] = [];
  let count = 0;
  for (const group of Array.isArray(raw?.groups) ? raw.groups : []) {
    if (!group || typeof group !== "object" || !("list" in group) || "lists" in group) continue;
    const list = group.list;
    if (list === null || list === undefined) continue;
    if (urls.length < 3) urls.push(typeof list?.url === "string" ? list.url.slice(0, 200) : "?");
    count++;
  }
  return { count, urls };
}

export function cloneGroupWithNewIds(group: Group): Group {
  return {
    ...group,
    id: randomId(),
    resolve: { ...(group.resolve ?? DEFAULT_RESOLVE()) },
    resolver: undefined,
    rules: group.rules.map((rule) => ({
      ...rule,
      id: randomId(),
    })),
    lists: (group.lists ?? []).map((list) => ({
      id: randomId(),
      url: list.url,
      interval: list.interval,
      fetchVia: list.fetchVia,
      lastUpdate: 0,
      rulesTotal: 0,
      sync: syncIdle(),
    })),
  };
}

export async function prependRules(
  group: Group,
  rules: Rule[],
  yieldToMain?: YieldToMain,
  chunkSize = 300,
) {
  for (let end = rules.length; end > 0; end -= chunkSize) {
    const start = Math.max(0, end - chunkSize);
    const chunk = rules.slice(start, end);

    group.rules.unshift(...chunk);

    if (yieldToMain && start > 0) {
      await yieldToMain();
    }
  }
}

export function sortGroupRules(group: Group, direction: SortDirection) {
  const sorted = sortRules(group.rules, direction);
  group.rules.splice(0, group.rules.length, ...sorted);
}

export function restoreGroupRulesOrder(group: Group, ruleIds: string[]) {
  const ruleMap = new Map(group.rules.map((rule) => [rule.id, rule]));
  const orderedRules = ruleIds
    .map((id) => ruleMap.get(id))
    .filter((rule): rule is Rule => Boolean(rule));

  if (!orderedRules.length) return false;

  const orderedRuleIds = new Set(orderedRules.map((rule) => rule.id));
  const remainingRules = group.rules.filter((rule) => !orderedRuleIds.has(rule.id));

  group.rules.splice(0, group.rules.length, ...orderedRules, ...remainingRules);
  return true;
}

export function withoutStaleBlock<T extends { interface: string | string[]; block?: unknown }>(
  group: T,
): T {
  if (group.interface === BLOCK) return group;
  const { block: _block, ...rest } = group;
  return rest as T;
}

export function withoutStaleFallback<T extends { interface: string | string[]; resolve?: object }>(
  group: T,
): T {
  if (group.resolve === undefined || hasGroupResolver(group)) return group;
  const { fallback: _fallback, ...resolve } = group.resolve as { fallback?: unknown };
  return { ...group, resolve };
}

function onlyIface(iface: string | string[], name: string) {
  return iface === name || (Array.isArray(iface) && iface.length === 1 && iface[0] === name);
}

export function fetchesNothingThroughItself(iface: string | string[]) {
  return [BLOCK, DNS, HOSTS].some((name) => onlyIface(iface, name));
}

export function takesDscp(group: { interface: string | string[] }) {
  return !fetchesNothingThroughItself(group.interface);
}

export function ruleTypesFor(
  group: { interface: string | string[] },
  t: (key: string) => string,
  current = "",
) {
  const hosts = answerMode(group) === "hosts";
  return RULE_TYPES.filter(
    ({ value }) =>
      value === current || (hosts ? ruleIsName(value) : value !== "dscp" || takesDscp(group)),
  ).map(({ value }) => ({ value, label: ruleTypeLabel(value, t) }));
}

export function effectiveFetchVia(iface: string | string[], list: { fetchVia?: string }) {
  const via = list.fetchVia ?? "wan";
  return via === "group" && fetchesNothingThroughItself(iface) ? "wan" : via;
}

export function withoutStaleRouting<
  T extends {
    interface: string | string[];
    cloudflare?: boolean;
    lists?: { fetchVia?: string }[];
  },
>(group: T): T {
  if (!fetchesNothingThroughItself(group.interface)) return group;
  const { cloudflare: _cloudflare, lists, ...rest } = group;
  if (lists === undefined) return rest as T;
  return {
    ...rest,
    lists: lists.map((list) => (list.fetchVia === "group" ? { ...list, fetchVia: "wan" } : list)),
  } as T;
}

export function refusedListRows<R extends { key: string; fetchVia: string }>(
  error: string,
  rows: R[],
  missing: (row: R) => boolean,
): string[] {
  const named = /^group ".*" fetches a list through tunnel (\S+), which is not there$/s.exec(error);
  const hit = named ? rows.filter((row) => row.fetchVia === named[1]) : [];
  return (hit.length > 0 ? hit : rows.filter(missing)).map((row) => row.key);
}

export function withoutStaleAnswers<
  T extends { interface: string | string[]; rules?: { answer?: string; type?: string }[] },
>(group: T): T {
  if (group.rules === undefined) return group;
  const keeps = takesAnswers(group);
  return {
    ...group,
    rules: group.rules.map((rule) => {
      if (rule.answer === undefined || (keeps && ruleIsName(rule.type ?? ""))) return rule;
      const { answer: _answer, ...rest } = rule;
      return rest;
    }),
  };
}

export function withoutStaleStrategies<
  T extends {
    interface: string | string[];
    rules?: { strategy?: object; strategyError?: string; type?: string }[];
  },
>(group: T): T {
  if (group.rules === undefined) return group;
  const keeps = answerMode(group) === "routed";
  return {
    ...group,
    rules: group.rules.map((rule) => {
      if (rule.strategy === undefined && rule.strategyError === undefined) return rule;
      const { strategy, strategyError: _error, ...rest } = rule;
      return strategy !== undefined && keeps && ruleIsName(rule.type ?? "")
        ? { ...rest, strategy }
        : rest;
    }),
  };
}

export function lostByMove(
  rules: { answer?: string; type?: string; strategy?: object; strategyError?: string }[],
  from: { interface: string | string[] },
  to: { interface: string | string[] },
) {
  const kept = (group: { interface: string | string[] }) =>
    withoutStaleStrategies(withoutStaleAnswers({ interface: group.interface, rules })).rules;
  const before = kept(from);
  const after = kept(to);
  const lost = (["answer", "strategy"] as const).map((field) => ({
    field,
    rows: before.flatMap((rule, i) => (rule[field] && !after[i][field] ? [i] : [])),
  }));
  return {
    rules: new Set(lost.flatMap(({ rows }) => rows)).size,
    fields: lost.flatMap(({ field, rows }) => (rows.length > 0 ? [field] : [])),
  };
}

export function withoutStale<
  T extends {
    interface: string | string[];
    block?: unknown;
    resolve?: object;
    cloudflare?: boolean;
    lists?: { fetchVia?: string }[];
    rules?: { answer?: string; type?: string; strategy?: object; strategyError?: string }[];
  },
>(group: T): T {
  return withoutStaleStrategies(
    withoutStaleAnswers(withoutStaleRouting(withoutStaleFallback(withoutStaleBlock(group)))),
  );
}
