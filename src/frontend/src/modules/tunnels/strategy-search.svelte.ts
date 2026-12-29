import { strategies, strategyFailure } from "./strategies.svelte";
import { hostOf } from "./strategy-check.svelte";
import { ask, StrategyRun } from "./strategy-run.svelte";

import { changes } from "../../data/changes";
import type { StrategyCheckRes, StrategyFindsRes, StrategyFound, StrategySet } from "../../types";
import { slows } from "./strategies";

const DIALOG_MS = 1000;
const BLOCK_MS = 3000;
const IDLE_MS = 10000;
const SITE_KEY = "strategy-find-site";
const SEEN_KEY = "strategy-find-seen";
const FIRST_SITE = "youtube.com";
const OWN_MAX = 64;
const OWN_QUIC_MAX = 21;
const TICKED = 3;
const NO_FINDS: StrategyFindsRes = { id: 0, site: "", set: "", found: [] };

export type Find = StrategyFound & { family: number; opened: number; tried: number; ms: number };
export type FindFamily = { family: number; rows: Find[]; hidden: number; open: boolean };
export type SearchTunnel = { id: string; name: string; enable: boolean };
export type SearchWatch = "off" | "block" | "dialog";

function remembered(key: string): string {
  try {
    return localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function remember(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {}
}

type Fields = Pick<StrategyFindsRes, "site" | "set">;

const usableOwn = () => strategies.rows.filter((row) => row.kind === "user" && !row.code);

export class StrategySearch extends StrategyRun {
  site = $state.raw(remembered(SITE_KEY) || FIRST_SITE);
  set = $state.raw<StrategySet>("quick");
  finds = $state.raw<StrategyFindsRes>(NO_FINDS);
  tunnel = $state.raw("");
  finding = $state.raw(false);
  #front = $state.raw<SearchWatch>("off");
  #open = $state.raw<number[]>([]);
  #added = $state.raw(false);
  #seen = $state.raw(Number(remembered(SEEN_KEY)));
  #read = "";
  #asked = $state.raw("");
  #given: Fields = { site: this.site, set: this.set };
  #covered: { site: string; set: StrategySet; given: Fields } | null = null;
  #numbers = new Map<string, number>();

  get news(): boolean {
    return this.#front !== "dialog" && this.ended && this.check!.id !== this.#seen;
  }

  get idle(): boolean {
    return !(this.running || this.busy || this.adding);
  }

  get canStart(): boolean {
    return this.idle && !this.other && this.site.trim() !== "";
  }

  get unread(): boolean {
    return this.ended && this.finds.id === this.check!.id && !this.finds.set;
  }

  get apart(): boolean {
    const { check, finds } = this;
    const site = check?.sites[0].host ?? finds.site;
    if (!site || this.running) return false;
    const tunnel = (check ?? finds).tunnel ?? "";
    const set = finds.set || this.set;
    return hostOf(this.site) !== site || this.set !== set || this.tunnel !== tunnel;
  }

  get free(): number {
    return OWN_MAX - usableOwn().length;
  }

  get freeQuic(): number {
    const { length } = usableOwn().filter((row) => row.proto === "quic");
    return Math.max(0, Math.min(this.free, OWN_QUIC_MAX - length));
  }

  get found(): Find[] {
    const saved = new Map(
      strategies.rows.filter((row) => row.kind === "user").map((row) => [row.text, row.id]),
    );
    return this.finds.found.map((find) => {
      const same = find.same || saved.get(find.text);
      return {
        ...find,
        proto: this.finds.set === "quic" ? "quic" : "tcp",
        n: this.#numbers.get(find.text)!,
        state: same ? "known" : "ok",
        same,
      };
    });
  }

  get #sorted(): { family: number; all: Find[] }[] {
    const families = new Map<number, Find[]>();
    const best = this.found.sort(
      (a, b) =>
        Number(slows(a)) - Number(slows(b)) || b.opened - a.opened || a.ms - b.ms || a.n - b.n,
    );
    for (const find of best) {
      families.set(find.family, [...(families.get(find.family) ?? []), find]);
    }
    return [...families].map(([family, all]) => ({ family, all }));
  }

  get families(): FindFamily[] {
    return this.#sorted.map(({ family, all }) => {
      const open = this.#open.includes(family);
      const shown = all.filter(({ n }, i) => i === 0 || n in this.marks || n in this.names);
      return { family, rows: open ? all : shown, hidden: all.length - shown.length, open };
    });
  }

  get chosen(): Find[] {
    const sorted = this.#sorted;
    const auto = new Set(
      sorted
        .map(({ all }) => all[0])
        .filter((find) => find.state === "ok" && !slows(find))
        .slice(0, TICKED)
        .map((find) => find.n),
    );
    return sorted
      .flatMap(({ all }) => all)
      .filter(({ n, state }) => state === "ok" && (this.marks[n] ?? (!this.#added && auto.has(n))));
  }

  toggle(n: number) {
    if (this.found.find((find) => find.n === n)?.state !== "ok") return;
    this.marks = { ...this.marks, [n]: !this.chosen.some((find) => find.n === n) };
    this.forgive(n);
  }

  unfold(family: number) {
    this.#open = this.#open.includes(family)
      ? this.#open.filter((x) => x !== family)
      : [...this.#open, family];
  }

  protected recount = async (): Promise<void> => {};

  async add(): Promise<string[] | null> {
    const names = await super.add();
    if (names) this.#added = true;
    return names;
  }

  open(offer?: { site: string; set: StrategySet; tunnel: string }) {
    this.finding = true;
    this.problem = null;
    this.failure = null;
    if (!offer) return this.#uncover();
    if (this.running) return;
    this.#covered ??= { site: this.site, set: this.set, given: this.#given };
    this.site = offer.site;
    this.set = offer.set;
    this.tunnel = offer.tunnel;
    this.#given = { site: "", set: "" };
  }

  #uncover() {
    if (!this.#covered) return;
    const { site, set, given } = this.#covered;
    [this.site, this.set, this.#given, this.#covered] = [site, set, given, null];
    this.#follow();
  }

  openLast() {
    this.open();
    const { host, quic } = this.check!.sites[0];
    this.site = host;
    this.set = this.finds.set || (quic ? "quic" : "quick");
    this.tunnel = this.check!.tunnel ?? "";
    this.#given = { site: this.site, set: this.set };
  }

  close() {
    this.finding = false;
    this.problem = null;
    this.failure = null;
  }

  keepTo(tunnels: SearchTunnel[]) {
    const on = tunnels.filter(({ enable }) => enable);
    if (this.running || !this.tunnel || on.some(({ id }) => id === this.tunnel)) return;
    this.tunnel = on[0]?.id ?? "";
  }

  refusal(tunnels: SearchTunnel[]): string {
    if (!this.problem) return "";
    return strategyFailure(this.problem, tunnels.find(({ id }) => id === this.#asked)?.name);
  }

  watch(front: SearchWatch) {
    if (front === this.#front) return;
    this.#front = front;
    this.#see();
    this.#read = "";
    this.outdate();
    void this.look();
  }

  async refresh(): Promise<void> {
    this.#read = "";
    await this.look();
  }

  protected get asleep(): boolean {
    const hidden = typeof document !== "undefined" && document.visibilityState === "hidden";
    return this.#front === "off" || hidden;
  }

  protected get wait(): number {
    if (this.#front === "off") return 0;
    if (this.#front === "dialog" && (this.running || this.other)) return DIALOG_MS;
    if (this.running) return BLOCK_MS;
    return changes.live && !this.missed ? 0 : IDLE_MS;
  }

  protected async read(now: StrategyCheckRes) {
    const key = [now.id, now.state, now.found].join();
    if (this.#front !== "dialog" || key === this.#read) return () => this.#take(now);
    const finds = await ask<StrategyFindsRes>("/strategy-finds");
    return () => {
      this.#read = key;
      this.#take(now, finds);
    };
  }

  #take(now: StrategyCheckRes, finds?: StrategyFindsRes) {
    const hunt = now.mode === "find" && now.state !== "idle";
    const id = hunt ? now.id : finds?.id;
    if (id && id !== this.finds.id) this.#begin(id);
    const mine = this.running && this.check!.id === now.id;
    if (hunt) this.show(now);
    else if (this.running) this.#lose();
    if (this.running || mine) this.tunnel = now.tunnel ?? "";
    this.other = !hunt && now.state === "running" ? now : null;
    if (finds?.id === this.finds.id) this.#adopt(finds);
    else if (finds && hunt) this.#read = "";
    else if (finds && !this.finds.set) this.finds = NO_FINDS;
    this.#see();
  }

  #see() {
    if (this.#front !== "dialog" || !this.ended || this.check!.id === this.#seen) return;
    this.#seen = this.check!.id;
    remember(SEEN_KEY, String(this.#seen));
  }

  #lose() {
    this.show({ ...this.check!, state: "failed", found: this.finds.found.length });
  }

  #begin(id: number) {
    this.show(null);
    this.#numbers.clear();
    this.#open = [];
    this.#added = false;
    this.marks = {};
    this.names = {};
    this.failure = null;
    this.edits++;
    this.finds = { ...NO_FINDS, id };
  }

  #follow() {
    const { site, set } = this.#given;
    if (!this.finds.set) return;
    if (this.running || this.site === site) this.site = this.finds.site;
    if (this.running || this.set === set) this.set = this.finds.set;
    this.#given = { site: this.site, set: this.set };
  }

  #adopt(finds: StrategyFindsRes) {
    const fresh = !this.finds.set;
    for (const { text } of finds.found) {
      if (!this.#numbers.has(text)) this.#numbers.set(text, this.#numbers.size + 1);
    }
    this.finds = finds;
    if (fresh) this.#follow();
  }

  async start(): Promise<void> {
    const site = hostOf(this.site);
    if (!this.canStart || !site) return;
    const set = this.set;
    const through = this.tunnel ? { tunnel: this.tunnel } : {};
    this.site = site;
    remember(SITE_KEY, site);
    this.failure = null;
    this.#asked = this.tunnel;
    await this.act(async () => {
      const id = await this.request({ sites: [site], find: set, ...through });
      if (!id) return;
      this.#covered = null;
      const wait = { host: site, state: "wait" as const, opened: 0, tried: 0 };
      const none = { found: 0, done: 0, total: 0, leftS: 0, pick: [], rows: [] };
      this.#take(
        { id, mode: "find", state: "running", ...through, sites: [wait], ...none },
        { id, site, set, ...through, found: [] },
      );
      this.renew();
    });
  }
}

export const search = new StrategySearch();
