import { t } from "../../data/locale.svelte";

import type {
  DesyncKey,
  StrategiesRes,
  StrategyFile,
  StrategyFilesRes,
  StrategyOrder,
  StrategyRow,
} from "../../types";
import { fetcher, HttpError } from "../../utils/fetcher";
import { rowVerdict } from "./desync";
import { fileReason, orderOf, orderReason, pinFault, placed, refusalReason } from "./strategies";

export const strategies = $state({
  rows: [] as StrategyRow[],
  order: undefined as StrategyOrder | undefined,
  running: false,
  loaded: false,
  failed: false,
});

export const strategyFiles = $state({
  list: [] as StrategyFile[],
  loaded: false,
  failed: false,
  watched: false,
});

const FILE_MAX = 8192;

let pending: Promise<void> | null = null;
let queued: Promise<void> | null = null;
let filesWanted = false;
let rowMisses = 0;
let fileMisses = 0;

export const strategiesFresh = () => rowMisses === 0 && fileMisses === 0;

export const faultOf = (row: DesyncKey) =>
  strategies.loaded && !strategies.failed ? pinFault(row, strategies.rows) : "";

export const verdictOf = (row: DesyncKey) => rowVerdict(row, t, faultOf(row));

export const ownRows = () =>
  strategies.rows
    .filter((row) => row.kind === "user")
    .map((row) => `${row.name}/${row.code ?? ""}`)
    .join("\n");

async function fetchRows(asked: boolean): Promise<void> {
  const seen = ordersDone;
  try {
    const answer = await fetcher.read<StrategiesRes>("/strategies");
    strategies.rows = answer.strategies ?? [];
    strategies.order = answer.order;
    settle(seen);
    strategies.running = answer.running === true;
    strategies.loaded = true;
    strategies.failed = false;
    rowMisses = 0;
  } catch {
    strategies.failed = ++rowMisses > 1 || asked || !strategies.loaded;
  }
}

async function fetchFiles(asked: boolean): Promise<void> {
  try {
    const answer = await fetcher.read<StrategyFilesRes>("/strategy-files");
    strategyFiles.list = answer.files ?? [];
    strategyFiles.loaded = true;
    strategyFiles.failed = false;
    fileMisses = 0;
  } catch {
    strategyFiles.failed = ++fileMisses > 1 || asked || !strategyFiles.loaded;
  }
}

async function fetchLists(): Promise<void> {
  const asked = filesWanted;
  const files = asked || strategyFiles.watched || fileMisses > 0;
  filesWanted = false;
  const before = ownRows();
  await Promise.all([fetchRows(asked), files && fetchFiles(asked)]);
  if (!files && strategyFiles.loaded && ownRows() !== before) await fetchFiles(asked);
}

function start(): Promise<void> {
  const run: Promise<void> = fetchLists().finally(() => {
    if (pending === run) pending = null;
  });
  pending = run;
  return run;
}

export function loadStrategies(force = false, files = false): Promise<void> {
  filesWanted ||= files;
  if (!pending) return strategies.loaded && !force ? Promise.resolve() : start();
  if (!force) return pending;
  queued ??= pending.then(() => {
    queued = null;
    return start();
  });
  return queued;
}

let writes: Promise<unknown> = Promise.resolve();

function serial(job: () => Promise<void>): Promise<void> {
  const run = writes.then(job, job);
  writes = run.catch(() => {});
  return run;
}

const change = (request: () => Promise<unknown>) =>
  serial(async () => {
    try {
      await request();
    } finally {
      await loadStrategies(true, true);
    }
  });

export const addStrategies = (list: { name: string; text: string }[]) =>
  change(() => fetcher.post("/strategies", { strategies: list }, { quiet: true }));

export const removeStrategy = (name: string) =>
  change(() => fetcher.delete(`/strategies/${encodeURIComponent(name)}`, { quiet: true }));

type Wish = { order?: StrategyOrder };

export const ordering = $state({ wanted: null as Wish | null, failed: "" });

export const shownOrder = () => (ordering.wanted ? ordering.wanted.order : strategies.order);

const ownNames = () =>
  strategies.rows.filter((row) => row.kind === "user" && row.id).map((row) => row.name);

let orderQueued: Promise<void> | null = null;
let ordersDone = 0;
let confirmed: { wish: Wish; at: number } | null = null;

function settle(seen: number) {
  if (!confirmed || seen < confirmed.at) return;
  if (ordering.wanted === confirmed.wish) ordering.wanted = null;
  confirmed = null;
}

async function sendOrder(): Promise<void> {
  orderQueued = null;
  const wish = ordering.wanted;
  if (!wish) return;
  const body = wish.order ? orderOf(placed(ownNames(), wish.order)) : { above: [], below: [] };
  try {
    await fetcher.put("/strategies/order", body, { quiet: true });
    ordering.failed = "";
    confirmed = { wish, at: ++ordersDone };
  } catch (error) {
    if (ordering.wanted === wish) ordering.wanted = null;
    ordering.failed = orderFailure(error);
  }
  await loadStrategies(true);
}

export function saveOrder(order?: StrategyOrder): Promise<void> {
  ordering.wanted = { order };
  ordering.failed = "";
  orderQueued ??= serial(sendOrder);
  return orderQueued;
}

export async function uploadStrategyFile(name: string, file: Blob): Promise<void> {
  if (file.size < 1 || file.size > FILE_MAX) {
    const error = `a file is 1 to ${FILE_MAX} bytes`;
    throw new HttpError(JSON.stringify({ error, code: "size", arg: String(file.size) }), 400);
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const data = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
  await change(() =>
    fetcher.put(`/strategy-files/${encodeURIComponent(name)}`, { data }, { quiet: true }),
  );
}

export const removeStrategyFile = (name: string) =>
  change(() => fetcher.delete(`/strategy-files/${encodeURIComponent(name)}`, { quiet: true }));

const worded = (reason: typeof refusalReason) => (error: unknown, tunnel?: string) =>
  error instanceof HttpError ? reason(error.message, t, tunnel) : t("Request failed");

export const strategyFailure = worded(refusalReason);
export const fileFailure = worded(fileReason);
const orderFailure = worded(orderReason);
