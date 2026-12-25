type Plays = (key: string, proto: "tcp" | "quic") => boolean | undefined;

export function desyncView(
  rows: any[],
  up: boolean,
  now: number,
  plays: Plays = () => undefined,
): any[] {
  const won = new Set(rows.filter((r) => r.proto === "tcp" && r.wins > 0).map((r) => r.key));
  let n = 0;
  return rows.map((row) => {
    if (row.wins > 0) return { ...row, via: "desync", learning: false, retryAt: 0 };
    if (!up) return row;
    const { key, proto } = row;
    const yields =
      proto === "quic" && plays(key, "quic") === undefined && (plays(key, "tcp") ?? won.has(key));
    if (yields && row.closed) return row;
    const learning = n++ % 2 === 1;
    if (yields && !learning) return { ...row, closed: true };
    const retryAt = learning ? 0 : now + 1200;
    return { ...row, closed: false, via: "fallback", learning, retryAt };
  });
}

export function pinnedBy(groups: any[], key: string, proto: string): string | undefined {
  const pins = groups.flatMap(({ rules }) => {
    const rule = rules.find((r: any) => r.enable !== false && r.rule === key);
    return rule ? [rule.strategy?.[proto] ?? ""] : [];
  });
  return new Set(pins).size > 1 ? "" : pins[0] || undefined;
}
