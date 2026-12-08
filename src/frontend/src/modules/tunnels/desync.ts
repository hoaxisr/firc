import type { DesyncKey } from "../../types";

export function strategyLabel(id: number, t: (key: string) => string, proto = "tcp"): string {
  if (id === 0) return t("none");
  const quic = proto === "quic";
  return t(quic ? "QUIC #{n}" : "Golden #{n}").replace("{n}", String(id));
}

export function rowVerdict(row: DesyncKey, t: (key: string) => string): string {
  if (row.via === "fallback") {
    return row.learning ? t("learning, via fallback") : t("no strategy");
  }
  if (row.closed) return t("closed, via TCP");
  if (row.wins === 0) return t("did not open");
  return strategyLabel(row.id, t, row.proto);
}
