import type { StrategyCheckCell, StrategyCheckRes, StrategyCheckSite } from "../../types";
import { counted } from "../../utils/plural";

type T = (key: string) => string;

export type CellView = {
  tone: "good" | "warn" | "bad" | "idle" | "wait" | "run";
  text: string;
};

const DASH = "–";

const share = (used: number, total: number, t: T) =>
  t("{used} of {total}")
    .replace("{used}", () => String(used))
    .replace("{total}", () => String(total));

export function cellView(
  { state, opened, tried }: StrategyCheckCell,
  site: StrategyCheckSite,
  running: boolean,
  t: T,
): CellView {
  if (site.state !== "closed" && site.state !== "wait") return { tone: "idle", text: DASH };
  if (state === "unsent" && opened === 0) return { tone: "warn", text: t("not applied") };
  if (state === "noconn" && opened === 0) return { tone: "idle", text: t("not answering") };
  if (running && state === "wait") return { tone: "wait", text: t("waits for its check") };
  if (running && state === "run") {
    return { tone: "run", text: tried > 0 ? share(opened, tried, t) : t("being checked") };
  }
  if (tried === 0) return { tone: "idle", text: t("not checked") };
  if (opened === 0) return { tone: "bad", text: t("did not open it") };
  return { tone: opened >= 2 ? "good" : "warn", text: share(opened, tried, t) };
}

export function unsentText(check: StrategyCheckRes | null, t: T): string {
  const some = check?.rows.some(({ cells }) =>
    cells.some(
      (cell, i) =>
        cell.state === "unsent" && cell.opened === 0 && check.sites[i]?.state === "closed",
    ),
  );
  return some
    ? t(
        "Not applied: the strategy does not fit this site or the path to it, or the router could not send the packets",
      )
    : "";
}

export function siteView({ state }: StrategyCheckSite, running: boolean, t: T): CellView {
  switch (state) {
    case "open":
      return { tone: "warn", text: t("opens anyway") };
    case "silent":
      return { tone: "warn", text: t("not answering") };
    case "no_address":
      return { tone: "warn", text: t("no address found") };
    case "no_dns":
      return { tone: "warn", text: t("DNS did not answer") };
    case "closed":
      return { tone: "idle", text: t("closed") };
    default:
      return running
        ? { tone: "run", text: t("being checked") }
        : { tone: "idle", text: t("the site was not checked") };
  }
}

export function foundText(total: number, fit: number, t: T, locale: string): string {
  const head = counted(
    total,
    locale,
    t("Found {n} strategy"),
    t("Found {n} strategies (2-4)"),
    t("Found {n} strategies"),
  );
  if (fit === 0) return `${head}, ${t("none fits")}`;
  const many = t("{n} fit");
  return `${head}, ${counted(fit, locale, t("{n} fits"), many, many)}`;
}

export function progressText(ready: number, total: number, t: T, locale: string): string {
  return counted(
    ready,
    locale,
    t("Checking: {n} of {total} is done"),
    t("Checking: {n} of {total} are done (2-4)"),
    t("Checking: {n} of {total} are done"),
  ).replace("{total}", String(total));
}

export type CheckOutcome = Pick<StrategyCheckRes, "state" | "sites"> & {
  works: number;
  total: number;
  judged: number;
};

function checkEnd(state: StrategyCheckRes["state"], t: T): string {
  switch (state) {
    case "stopped":
      return t("The check was stopped, {judged} of {total} were tried");
    case "timeout":
      return t("The check ran out of time, {judged} of {total} were tried");
    case "uplink_changed":
      return t(
        "The check broke off: the desync tunnel was turned off or its uplink changed, {judged} of {total} were tried",
      );
    default:
      return t("The check broke off, {judged} of {total} were tried");
  }
}

export function resultText(o: CheckOutcome, t: T, locale: string): string {
  const put = (text: string) =>
    text.replace("{judged}", String(o.judged)).replace("{total}", String(o.total));
  if (o.state !== "done") {
    const head = put(checkEnd(o.state, t));
    if (o.works === 0) return head;
    const many = t("{n} work");
    return `${head}. ${counted(o.works, locale, t("{n} works"), many, many)}`;
  }
  if (o.judged === 0) {
    if (!o.sites.every((site) => site.state === "open")) {
      return t("Nothing could be checked, the reasons are in the table");
    }
    return o.sites.length === 1
      ? t(
          "{site} opens without a strategy too. Choose another site, one that does not open",
        ).replace("{site}", () => o.sites[0].host)
      : t(
          "The chosen sites open without a strategy too. Choose another site, one that does not open",
        );
  }
  if (o.total === 1) {
    return o.works > 0 ? t("The strategy works") : t("The strategy does not help");
  }
  const many = t("{n} of {total} work");
  const head = (
    o.works === 0
      ? t("None of {total} helps")
      : counted(o.works, locale, t("{n} of {total} works"), many, many)
  ).replace("{total}", String(o.judged));
  const left = o.total - o.judged;
  if (left === 0) return head;
  return `${head}, ${t("{n} more could not be checked").replace("{n}", String(left))}`;
}

export function estimateText(seconds: number, t: T): string {
  if (seconds <= 60) {
    return t("The check takes about a minute and does not touch the running tunnel");
  }
  return t("The check takes about {n} min and does not touch the running tunnel").replace(
    "{n}",
    String(Math.ceil(seconds / 60)),
  );
}

export function leftText(seconds: number, t: T): string {
  if (seconds <= 0) return "";
  if (seconds <= 50) {
    return t("About {n} s left").replace("{n}", String(Math.ceil(seconds / 10) * 10));
  }
  return t("About {n} min left").replace("{n}", String(Math.ceil(seconds / 60)));
}

export function untickText(over: number, free: number, t: T, locale: string): string {
  return counted(
    over,
    locale,
    t("At most 32 own strategies can be kept, free places: {free}. Take away {n} tick"),
    t("At most 32 own strategies can be kept, free places: {free}. Take away {n} ticks (2-4)"),
    t("At most 32 own strategies can be kept, free places: {free}. Take away {n} ticks"),
  ).replace("{free}", String(free));
}

export function otherKind(check: StrategyCheckRes, t: T): string {
  if (check.mode !== "find") return t("Another check is running");
  return t("A search for {site} is running").replace("{site}", () => check.sites[0]?.host ?? "");
}

export function otherText(check: StrategyCheckRes, t: T): string {
  if (check.mode !== "find" || check.total === 0) return otherKind(check, t);
  return t("A search for {site} is running: {done} of {total}")
    .replace("{site}", () => check.sites[0]?.host ?? "")
    .replace("{done}", String(check.done))
    .replace("{total}", String(check.total));
}

const foundSoFar = (text: string, found: number, t: T) =>
  found > 0 ? `${text}, ${t("{n} found").replace("{n}", String(found))}` : text;

export const searchLine = (check: StrategyCheckRes, found: number, t: T) =>
  foundSoFar(otherText(check, t), found, t);

export const searchEnded = (check: StrategyCheckRes, found: number, t: T) =>
  foundSoFar(
    t("The search for {site} has ended").replace("{site}", () => check.sites[0]?.host ?? ""),
    found,
    t,
  );

function searchEnd({ state, end }: StrategyCheckRes, t: T): string {
  if (state === "stopped") return t("The search was stopped");
  if (state === "timeout") return t("The search ran out of time");
  if (state === "uplink_changed") {
    return t("The search broke off: the desync tunnel was turned off or its uplink changed");
  }
  if (state !== "done") return t("The search broke off");
  if (end === "unsent") return t("The router could not send ten strategies in a row");
  return end === "turned"
    ? t("The site stopped answering even to what worked before")
    : t("The site does not answer, connections to it do not open");
}

export function searchResult(check: StrategyCheckRes, found: number, t: T): string {
  const { state, end, done, total } = check;
  const { host, state: site } = check.sites[0];
  if (state === "done" && site === "open") {
    return t(
      "{site} opens without a strategy too. Choose another site, one that does not open",
    ).replace("{site}", () => host);
  }
  if (state === "done" && site === "no_address") {
    return t("No address was found for {site}. Check the name of the site").replace(
      "{site}",
      () => host,
    );
  }
  if (state === "done" && site === "no_dns") {
    return t("Could not ask for the address of {site}: no DNS over HTTPS server answered").replace(
      "{site}",
      () => host,
    );
  }
  if (state === "done" && end === "enough") {
    return foundSoFar(t("Strategies of 10 different kinds were found, that is enough"), found, t);
  }
  if (state === "done" && end === "none") {
    const all = t("All {total} were tried").replace("{total}", String(total));
    return found > 0 ? foundSoFar(all, found, t) : `${all}, ${t("none helped")}`;
  }
  const why = searchEnd(check, t);
  if (total === 0 || site !== "closed") return why;
  const tried = t("{done} of {total} were tried")
    .replace("{done}", String(done))
    .replace("{total}", String(total));
  return foundSoFar(`${why}. ${tried}`, found, t);
}

export function alikeText(n: number, t: T, locale: string): string {
  return counted(
    n,
    locale,
    t("{n} more similar strategy"),
    t("{n} more similar strategies (2-4)"),
    t("{n} more similar strategies"),
  );
}
