import type { DesyncGroup, DesyncKey, StrategyEntry } from "../../types";

export type StrategyLookup = (id: string | undefined) => StrategyEntry | undefined;

export function strategyLabel(id: number, t: (key: string) => string, proto = "tcp"): string {
  if (id === 0) return t("none");
  const quic = proto === "quic";
  return t(quic ? "QUIC #{n}" : "Golden #{n}").replace("{n}", String(id));
}

function isD2Row(row: DesyncKey): boolean {
  return (
    row.engine === "desync2" ||
    (row.engine === undefined && row.strategyId?.startsWith("d2:") === true)
  );
}

export function rowStrategyLabel(
  row: DesyncKey,
  t: (key: string) => string,
  lookup?: StrategyLookup,
): string {
  if (isD2Row(row)) {
    const strategyId = row.strategyId ?? "";
    const looked = strategyId ? lookup?.(strategyId)?.name : undefined;
    return row.strategyName || looked || strategyId;
  }
  const id = typeof row.id === "number" ? row.id : undefined;
  if (id === 0) return t("none");
  const strategyId = row.strategyId ?? "";
  if (id === undefined) {
    const looked = strategyId ? lookup?.(strategyId)?.name : undefined;
    return row.strategyName || looked || strategyId || t("none");
  }
  if (row.strategyName) return row.strategyName;
  const looked = strategyId ? lookup?.(strategyId)?.name : undefined;
  if (looked) return looked;
  return strategyLabel(id, t, row.proto);
}

export function rowVerdict(
  row: DesyncKey,
  t: (key: string) => string,
  lookup?: StrategyLookup,
): string {
  if (row.via === "fallback") {
    return row.learning ? t("learning, via fallback") : t("no strategy");
  }
  if (row.closed) return t("closed, via TCP");
  if (row.wins === 0) return t("did not open");
  return rowStrategyLabel(row, t, lookup);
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
