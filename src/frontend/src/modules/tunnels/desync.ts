import type { DesyncGroup, DesyncKey, StrategySet } from "../../types";
import { counted } from "../../utils/plural";

export type PinFault = "" | "gone" | "refused";

export function strategyLabel(id: string, t: (key: string) => string): string {
  if (id === "none") return t("none");
  const at = id.indexOf(":");
  const kind = id.slice(0, at);
  const rest = id.slice(at + 1);
  if (kind === "user") return rest;
  const word =
    kind === "golden"
      ? t("Golden #{n}")
      : kind === "silver"
        ? t("Silver #{n}")
        : kind === "quic"
          ? t("QUIC #{n}")
          : "";
  return at > 0 && word ? word.replace("{n}", rest) : id;
}

export function rowVerdict(
  row: DesyncKey,
  t: (key: string) => string,
  fault: PinFault = "",
): string {
  if (row.pinned === "") return t("the groups pin it differently");
  if (row.pinned === "none") return t("pinned: no strategy");
  if (row.pinned) {
    const label = strategyLabel(row.pinned, t);
    const told =
      fault === "gone"
        ? t("pinned: {strategy}, there is no such strategy")
        : fault === "refused"
          ? t("pinned: {strategy}, the router cannot use it")
          : t("pinned: {strategy}");
    return told.replace("{strategy}", () => label);
  }
  if (row.closed) return t("closed, via TCP");
  if (row.via === "fallback") {
    return row.learning ? t("learning, via fallback") : t("no strategy");
  }
  if (row.wins === 0) return t("did not open");
  return strategyLabel(row.strategy, t);
}

export function unopened(rows: DesyncKey[]): DesyncKey[] {
  const names = new Set(rows.filter(({ learning }) => learning).map(({ key }) => key));
  return rows
    .filter(
      ({ pinned, closed, via, wins }) =>
        pinned === undefined && !closed && (via === "fallback" || (!via && wins === 0)),
    )
    .sort((a, b) => b.at - a.at)
    .filter(({ key }) => !names.has(key) && names.add(key));
}

export function offerFor(rows: DesyncKey[], tunnel: string) {
  const site = unopened(rows)[0].key;
  const overTcp = rows.some(
    ({ key, proto, pinned, via, wins }) =>
      key === site &&
      proto === "tcp" &&
      (pinned !== undefined || via === "desync" || (!via && wins > 0)),
  );
  const set: StrategySet = overTcp ? "quic" : "quick";
  return { site, set, tunnel };
}

export function unopenedText(
  lost: DesyncKey[],
  cut: boolean,
  t: (key: string) => string,
  locale: string,
): string {
  const [one, few, many] = lost.some(({ via }) => via === "fallback")
    ? [
        t("No strategy: {n} domain, it goes through the fallback"),
        t("No strategy: {n} domains, they go through the fallback (2-4)"),
        t("No strategy: {n} domains, they go through the fallback"),
      ]
    : [
        t("No strategy: {n} domain"),
        t("No strategy: {n} domains (2-4)"),
        t("No strategy: {n} domains"),
      ];
  return cut
    ? many.replace("{n}", `${lost.length}+`)
    : counted(lost.length, locale, one, few, many);
}

export function groupedRows(groups: DesyncGroup[], rows: DesyncKey[]) {
  const matched = new Set(groups.flatMap((group) => group.keys));
  const result = groups.map((group) => {
    const keys = new Set(group.keys);
    return { id: group.id, name: group.name, rows: rows.filter((row) => keys.has(row.key)) };
  });
  const other = rows.filter((row) => !matched.has(row.key));
  if (other.length) result.push({ id: "", name: "", rows: other });
  return result;
}
