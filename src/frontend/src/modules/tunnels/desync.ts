import type { DesyncGroup, DesyncKey, DesyncKeyD1, DesyncKeyD2, StrategyEntry } from "../../types";

export type StrategyLookup = (id: string | undefined) => StrategyEntry | undefined;

export function strategyLabel(id: number, t: (key: string) => string, proto = "tcp"): string {
  if (id === 0) return t("none");
  const quic = proto === "quic";
  return t(quic ? "QUIC #{n}" : "Golden #{n}").replace("{n}", String(id));
}

export function isD2Row(row: DesyncKey): boolean {
  return (
    row.engine === "desync2" ||
    (row.engine === undefined && row.strategyId?.startsWith("d2:") === true)
  );
}

export function rowEngine(row: DesyncKey): "desync1" | "desync2" {
  return isD2Row(row) ? "desync2" : "desync1";
}

/* Stable identity for keyed lists: D1 and D2 rows for the same name/protocol coexist. */
export function desyncRowIdentity(row: DesyncKey): string {
  const engine = rowEngine(row);
  const id = !isD2Row(row) && typeof row.id === "number" ? String(row.id) : "";
  return [row.key, row.proto, engine, row.strategyId ?? "", id].join("\u0000");
}

/*
 * X-04 normalization: D2 rows never carry an `id` key (not 0, not null). D1 rows keep
 * their numeric slot id (including the no-op 0) and optional identity fields unchanged.
 */
export function normalizeDesyncRow(row: DesyncKey): DesyncKey {
  if (isD2Row(row)) {
    const { id: _dropped, ...rest } = row as DesyncKey & { id?: unknown };
    return {
      ...rest,
      engine: "desync2",
      strategyId: row.strategyId ?? "",
      strategyName: row.strategyName ?? "",
    } as DesyncKeyD2;
  }
  return row as DesyncKeyD1;
}

export function normalizeDesyncRows(rows: readonly DesyncKey[]): DesyncKey[] {
  return rows.map(normalizeDesyncRow);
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
