import type { RuleStrategy, StrategyRow } from "../../types";
import { strategyLabel } from "./desync";

type T = (key: string) => string;

export type StrategyProto = "tcp" | "quic";

export type StrategyOption = {
  value: string;
  label: string;
  disabled?: boolean;
  hint?: string;
  missing?: boolean;
};

export const AUTO = "auto";

const RANK: Record<string, number> = { none: 0, golden: 1, silver: 2, user: 3, quic: 1 };

function offered(row: StrategyRow, proto: StrategyProto): boolean {
  if (row.kind === "none") return true;
  return proto === "quic" ? row.kind === "quic" : row.kind !== "quic";
}

function byKindThenNumber(a: StrategyOption, b: StrategyOption): number {
  const ka = RANK[a.value.split(":")[0]] ?? 9;
  const kb = RANK[b.value.split(":")[0]] ?? 9;
  if (ka !== kb) return ka - kb;
  return a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: "base" });
}

export function strategyOptions(
  rows: readonly StrategyRow[],
  proto: StrategyProto,
  selected: string,
  t: T,
): StrategyOption[] {
  const listed = rows
    .filter((row) => offered(row, proto))
    .map((row) => ({
      value: row.id || `file:${row.name}`,
      label: row.id ? strategyLabel(row.id, t) : row.name,
      ...(row.error || !row.id ? { disabled: true, hint: row.error } : {}),
    }))
    .sort(byKindThenNumber);
  const options: StrategyOption[] = [{ value: AUTO, label: t("Auto") }, ...listed];
  if (selected !== AUTO && !options.some((o) => o.value === selected)) {
    options.push({ value: selected, label: strategyLabel(selected, t), missing: true });
  }
  return options;
}

export function searchOptions(options: readonly StrategyOption[], query: string): StrategyOption[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  return options.filter(
    (o) =>
      o.value === AUTO ||
      o.value === "none" ||
      words.every((w) => o.label.toLowerCase().includes(w)),
  );
}

export function pinWith(
  pin: RuleStrategy | undefined,
  proto: StrategyProto,
  value: string,
): RuleStrategy | undefined {
  const next: RuleStrategy = { ...pin };
  if (value === AUTO) delete next[proto];
  else next[proto] = value;
  return next.tcp === undefined && next.quic === undefined ? undefined : next;
}

export function pinText(pin: RuleStrategy | undefined, t: T): string {
  const parts = (["tcp", "quic"] as const)
    .filter((proto) => pin?.[proto])
    .map((proto) => `${proto.toUpperCase()}: ${strategyLabel(pin![proto]!, t)}`);
  return parts.length ? parts.join(" · ") : t("Strategy: auto");
}
