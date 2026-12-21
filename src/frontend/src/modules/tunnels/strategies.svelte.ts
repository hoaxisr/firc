import type { StrategiesRes, StrategyRow } from "../../types";
import { fetcher } from "../../utils/fetcher";

export const strategies = $state({ rows: [] as StrategyRow[], loaded: false, failed: false });

let pending: Promise<void> | null = null;
let queued: Promise<void> | null = null;

function fetchRows(): Promise<void> {
  const run: Promise<void> = fetcher
    .get<StrategiesRes>("/strategies", { quiet: true })
    .then((answer) => {
      strategies.rows = answer.strategies ?? [];
      strategies.loaded = true;
      strategies.failed = false;
    })
    .catch(() => {
      strategies.failed = true;
    })
    .finally(() => {
      if (pending === run) pending = null;
    });
  pending = run;
  return run;
}

export function loadStrategies(force = false): Promise<void> {
  if (!pending) return strategies.loaded && !force ? Promise.resolve() : fetchRows();
  if (!force) return pending;
  queued ??= pending.then(() => {
    queued = null;
    return fetchRows();
  });
  return queued;
}

export async function addStrategy(name: string, text: string): Promise<void> {
  await fetcher.post("/strategies", { name, text }, { quiet: true });
  await loadStrategies(true);
}

export async function removeStrategy(name: string): Promise<void> {
  await fetcher.delete(`/strategies/${encodeURIComponent(name)}`, { quiet: true });
  await loadStrategies(true);
}
