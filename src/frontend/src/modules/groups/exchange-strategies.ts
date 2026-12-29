import {
  addStrategies,
  fileFailure,
  loadStrategies,
  strategies,
  strategyFailure,
  strategyFiles,
} from "../tunnels/strategies.svelte";

import type { StrategyParseRes, StrategyProto } from "../../types";
import { fetcher, HttpError } from "../../utils/fetcher";
import {
  isRefused,
  missingFileNote,
  offered,
  oneReason,
  reasonText,
  refusalOf,
  refusalReason,
} from "../tunnels/strategies";
import { bytesOf, OWN, type Exchange, type FileDecoy, type FileStrategy } from "./exchange";

type T = (key: string) => string;

const NAME_MAX = 32;
const DECOYS_MAX = 32;
const TEXT_MAX = 16384;

export type Verdict =
  | { kind: "new"; as: string; upload: string[]; proto: StrategyProto }
  | { kind: "same"; id: string }
  | { kind: "twin"; of: string }
  | { kind: "no"; why: string };

export type Judged = {
  rows: Map<string, Verdict>;
  free: number;
  freeQuic: number;
  freeFiles: number;
};

export async function loadOwn(): Promise<void> {
  await loadStrategies(true, true);
  if (strategies.failed || strategyFiles.failed) throw new Error("the strategies were not read");
}

export const ownWithFiles = (): FileStrategy[] =>
  strategies.rows
    .filter((row) => row.kind === "user" && !isRefused(row))
    .map(({ name, text }) => ({
      name,
      text,
      files: strategyFiles.list.filter((f) => f.usedBy.includes(name)).map((f) => f.name),
    }));

const pathOf = (name: string) => `/strategy-files/${encodeURIComponent(name)}`;

export async function readDecoys(names: Iterable<string>): Promise<FileDecoy[]> {
  const decoys: FileDecoy[] = [];
  for (const name of new Set(names)) {
    const { data } = await fetcher.read<{ data: string }>(pathOf(name));
    decoys.push({ name, data });
  }
  return decoys;
}

async function isAnother({ name, data }: FileDecoy): Promise<boolean> {
  if (!strategyFiles.list.some((f) => f.name === name)) return false;
  try {
    const [mine] = await readDecoys([name]);
    return bytesOf(mine.data) !== bytesOf(data);
  } catch (error) {
    if (error instanceof HttpError && error.status === 404) return true;
    throw error;
  }
}

function freeName(name: string, taken: ReadonlySet<string>): string {
  let free = name;
  for (let n = 2; taken.has(free); n++) {
    const tail = `-${n}`;
    free = name.slice(0, NAME_MAX - tail.length) + tail;
  }
  return free;
}

export async function judge(file: Exchange, t: T): Promise<Judged> {
  await loadOwn();
  const decoys = new Map(file.files.map((decoy) => [decoy.name, decoy]));
  const others = new Set<string>();
  for (const name of new Set(file.strategies.flatMap(({ files }) => files))) {
    const decoy = decoys.get(name);
    if (decoy && (await isAnother(decoy))) others.add(name);
  }
  const here = (name: string) => strategyFiles.list.some((f) => f.name === name);
  const taken = new Set(strategies.rows.map(({ name }) => name));
  const byText = new Map<string, string>();
  const judged: Judged = {
    rows: new Map(),
    free: Infinity,
    freeQuic: Infinity,
    freeFiles: DECOYS_MAX - strategyFiles.list.length,
  };

  const verdictOf = async ({ name, text, files }: FileStrategy): Promise<Verdict> => {
    const no = (why: string): Verdict => ({ kind: "no", why });
    const other = files.find((f) => others.has(f));
    if (other) {
      return no(t("The router has another file named {arg}").replace("{arg}", () => other));
    }
    if (new TextEncoder().encode(text).length > TEXT_MAX) {
      return no(oneReason("text_long", String(TEXT_MAX), "", t));
    }
    const twin = byText.get(text.trim());
    if (twin !== undefined) return { kind: "twin", of: twin };
    let answer: StrategyParseRes;
    try {
      answer = await fetcher.post<StrategyParseRes>("/strategies/parse", { text }, { quiet: true });
    } catch (error) {
      if (error instanceof HttpError && error.status === 400) {
        return no(refusalReason(error.message, t));
      }
      throw error;
    }
    judged.free = answer.free;
    judged.freeQuic = answer.freeQuic;
    const [found, ...more] = answer.found;
    if (!found || more.length > 0) return no(t("The text holds several strategies"));
    if (found.state === "refused") {
      return no(reasonText(found.code, found.arg, found.error, t));
    }
    const missing = found.state === "file" ? found.arg : missingFileNote(found.notes)?.arg;
    const wanted = missing ? [...new Set([...files, missing])].filter((f) => !here(f)) : [];
    if (found.state === "file" && missing && !decoys.has(missing)) {
      return no(reasonText("file", missing, found.error, t));
    }
    const upload = wanted.filter((f) => decoys.has(f));
    if (found.same && upload.length === 0) return { kind: "same", id: found.same };
    byText.set(text.trim(), name);
    const as = freeName(name, taken);
    taken.add(as);
    return { kind: "new", as, upload, proto: found.proto };
  };

  for (const strategy of file.strategies) {
    judged.rows.set(strategy.name, await verdictOf(strategy));
  }
  return judged;
}

const newOnes = ({ rows }: Judged, picked: Iterable<string>) =>
  [...picked].flatMap((name) => {
    const row = rows.get(name);
    return row?.kind === "new" ? [{ name, ...row }] : [];
  });

const uploadsOf = (list: { upload: string[] }[]) => [...new Set(list.flatMap((s) => s.upload))];

export function roomFault(judged: Judged, picked: Iterable<string>, t: T): string {
  const list = newOnes(judged, picked);
  const quic = list.filter(({ proto }) => proto === "quic").length;
  const over = (room: number, n: number, text: string) =>
    n > room ? text.replace("{free}", String(Math.max(0, room))).replace("{n}", String(n)) : "";
  return (
    over(judged.free, list.length, t("There is room for {free} more strategies, {n} are ticked")) ||
    over(
      judged.freeQuic,
      quic,
      t("There is room for {free} more QUIC strategies, {n} are ticked"),
    ) ||
    over(
      judged.freeFiles,
      uploadsOf(list).length,
      t("There is room for {free} more files, the ticked strategies need {n}"),
    )
  );
}

export async function addPicked(
  file: Exchange,
  judged: Judged,
  picked: Iterable<string>,
): Promise<string> {
  const list = newOnes(judged, picked);
  if (list.length === 0) return "";
  for (const name of uploadsOf(list)) {
    const data = file.files.find((f) => f.name === name)?.data;
    try {
      await fetcher.put(pathOf(name), { data }, { quiet: true });
    } catch (error) {
      if (error instanceof HttpError && refusalOf(error.message).code === "shipped") continue;
      return `${name}: ${fileFailure(error)}`;
    }
  }
  const texts = new Map(file.strategies.map(({ name, text }) => [name, text]));
  try {
    await addStrategies(list.map(({ name, as }) => ({ name: as, text: texts.get(name) ?? "" })));
    return "";
  } catch (error) {
    const refusal = error instanceof HttpError ? refusalOf(error.message) : undefined;
    const { code, arg, name: about } = refusal ?? {};
    const again = code === "same" && arg ? list.find(({ as }) => as === about) : undefined;
    if (again && arg) {
      const of = list.find(({ as }) => OWN + as === arg)?.name;
      judged.rows.set(again.name, of ? { kind: "twin", of } : { kind: "same", id: arg });
      return addPicked(file, judged, picked);
    }
    return `${about ? `${about}: ` : ""}${strategyFailure(error)}`;
  }
}

export function pinsOf(judged: Judged, picked: Iterable<string>): Map<string, string> {
  const chosen = new Set(picked);
  const pins = new Map<string, string>();
  const idOf = (name: string): string | undefined => {
    const row = judged.rows.get(name);
    if (row?.kind === "same") return row.id;
    if (row?.kind === "twin") return idOf(row.of);
    return row?.kind === "new" && chosen.has(name) ? OWN + row.as : undefined;
  };
  for (const name of judged.rows.keys()) {
    const id = idOf(name);
    if (id !== undefined) pins.set(OWN + name, id);
  }
  return pins;
}

export function pinCheck(judged: Judged | null): (id: string, proto: StrategyProto) => boolean {
  const added = new Map(
    [...(judged?.rows.values() ?? [])].flatMap((row) =>
      row.kind === "new" ? [[OWN + row.as, row.proto] as const] : [],
    ),
  );
  return (id, proto) =>
    added.get(id) === proto ||
    strategies.rows.some((row) => row.id === id && !isRefused(row) && offered(row, proto));
}
