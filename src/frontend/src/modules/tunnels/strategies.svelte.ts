import type { StrategiesRes, StrategyRow } from "../../types";
import { fetcher } from "../../utils/fetcher";

export const strategies = $state({ rows: [] as StrategyRow[], loaded: false, failed: false });

let pending: Promise<void> | null = null;

export function loadStrategies(force = false): Promise<void> {
  if (strategies.loaded && !force) return Promise.resolve();
  pending ??= fetcher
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
      pending = null;
    });
  return pending;
}
