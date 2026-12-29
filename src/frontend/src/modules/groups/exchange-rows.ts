import { RULE_TYPES, type Group, type Rule } from "../../types";
import { counted } from "../../utils/plural";
import { strategyLabel } from "../tunnels/desync";
import { counted as inPicks, type Picks } from "./exchange";

type T = (key: string) => string;

const joined = (parts: (string | false)[]) =>
  parts.filter(Boolean).join(", ").replace(/(\d) /g, "$1\u00a0");

const typeLabel = (type: string) => RULE_TYPES.find((o) => o.value === type)?.label ?? type;

export function ruleNote(rule: Rule, t: T): string {
  const pins = [rule.strategy?.tcp, rule.strategy?.quic]
    .filter((id) => id !== undefined)
    .map((id) => t("strategy {name}").replace("{name}", () => strategyLabel(id, t)));
  return [
    typeLabel(rule.type),
    rule.ports ? `${rule.proto} ${rule.ports}` : rule.proto,
    rule.answer && `→ ${rule.answer}`,
    ...new Set(pins),
    !rule.enable && t("off"),
  ]
    .filter(Boolean)
    .join(" · ");
}

export function sizeNote({ rules, lists }: { rules: number; lists: number }, t: T, locale: string) {
  const parts = [
    rules > 0 && counted(rules, locale, t("{n} rule"), t("{n} rules (2-4)"), t("{n} rules")),
    lists > 0 && counted(lists, locale, t("{n} list"), t("{n} lists (2-4)"), t("{n} lists")),
  ];
  return joined(parts) || t("empty");
}

export const titleOf = (group: Pick<Group, "name">, t: T) => group.name.trim() || t("untitled");

export const urlText = (url: string) => url.trim().replace(/^https:\/\//, "");

export function tickedNote(picks: Picks, t: T, locale: string): string {
  const { groups, items, strategies } = inPicks(picks);
  const parts = [
    counted(groups, locale, t("{n} group"), t("{n} groups (2-4)"), t("{n} groups")),
    counted(
      items,
      locale,
      t("{n} rule or list"),
      t("{n} rules and lists (2-4)"),
      t("{n} rules and lists"),
    ),
    counted(strategies, locale, t("{n} strategy"), t("{n} strategies (2-4)"), t("{n} strategies")),
  ];
  return t("Ticked: {parts}").replace("{parts}", () => joined(parts));
}
