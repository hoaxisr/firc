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

const WORDS =
  "video cdn img static api news shop forum mail music maps cloud play media blog wiki game store chat docs";
const DOMAINS = "youtube.com discord.com example.com example.net example.org primer.test";

export function manyRows(n: number, now: number): any[] {
  const words = WORDS.split(" ");
  const domains = DOMAINS.split(" ");
  let seed = 7;
  const pick = (max: number) => (seed = (seed * 16807) % 2147483647) % max;
  return Array.from({ length: n }, (_, i) => {
    const quic = pick(4) === 0;
    const lost = pick(9) === 0;
    const own = !quic && pick(5) === 0;
    return {
      key: `${words[pick(words.length)]}${i + 1}.${domains[pick(domains.length)]}`,
      strategy: lost
        ? "none"
        : own
          ? "user:discord-split"
          : quic
            ? `quic:${1 + pick(25)}`
            : pick(4) === 0
              ? `silver:${1 + pick(18)}`
              : `golden:${1 + pick(45)}`,
      wins: lost ? 0 : 1 + pick(90),
      losses: pick(9),
      at: now - 7300 - i * 95,
      proto: quic ? "quic" : "tcp",
      closed: quic && lost,
    };
  });
}
