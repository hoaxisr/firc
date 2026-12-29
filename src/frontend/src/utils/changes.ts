import { readEvents } from "./sse";

export type Part =
  | "groups"
  | "tunnels"
  | "autolist"
  | "journal"
  | "capture"
  | "speedtest"
  | "strategies"
  | "settings";

type Ms = number | (() => number);

export type Watch = {
  part: Part;
  read: () => unknown;
  first?: boolean;
  pollMs?: Ms;
  tickMs?: Ms;
  hiddenMs?: number;
  gapMs?: number;
};

type Entry = Watch & {
  busy: boolean;
  again: boolean;
  failed: boolean;
  timer?: ReturnType<typeof setTimeout>;
};

export const OPEN_MS = 3_000;
export const SILENT_MS = 22_000;
export const RETRY_MS = 10_000;

const wait = (ms: number) => new Promise((done) => setTimeout(done, ms));
const now = (ms: Ms | undefined) => (typeof ms === "function" ? ms() : (ms ?? 0));

export class Changes {
  live = false;
  heardAt = 0;
  liveAt = 0;
  #open: (signal: AbortSignal) => Promise<Response>;
  #entries = new Set<Entry>();
  #started = false;
  #visible = true;
  #unread = false;
  #stream: AbortController | null = null;
  #silence: ReturnType<typeof setTimeout> | undefined;
  #retry: ReturnType<typeof setTimeout> | undefined;

  constructor(open: (signal: AbortSignal) => Promise<Response>) {
    this.#open = open;
  }

  start(visible = true) {
    this.#started = true;
    this.#visible = visible;
    if (visible) void this.#connect();
    this.#arm();
  }

  stop() {
    this.#started = false;
    this.#disconnect();
    this.#arm();
  }

  setVisible(visible: boolean) {
    if (visible === this.#visible) return;
    this.#visible = visible;
    if (!this.#started) return;
    this.#disconnect();
    this.#unread = visible;
    if (visible) void this.#connect();
    this.#arm();
  }

  watch(watch: Watch): () => void {
    const entry: Entry = { ...watch, busy: false, again: false, failed: false };
    this.#entries.add(entry);
    if (entry.first) void this.#run(entry);
    else this.#armOne(entry);
    return () => {
      this.#entries.delete(entry);
      clearTimeout(entry.timer);
    };
  }

  read(part: Part) {
    for (const entry of this.#entries) if (entry.part === part) void this.#run(entry);
  }

  rearm(part: Part) {
    for (const entry of this.#entries) if (entry.part === part) this.#armOne(entry);
  }

  #every(entry: Entry): number {
    if (!this.#started) return 0;
    if (!this.#visible) return now(entry.hiddenMs);
    return now(this.live ? entry.tickMs : entry.pollMs);
  }

  #arm() {
    for (const entry of this.#entries) this.#armOne(entry);
  }

  #armOne(entry: Entry, spent = 0) {
    if (entry.busy) return;
    clearTimeout(entry.timer);
    if (!this.#entries.has(entry)) return;
    const every = this.#every(entry);
    const again =
      entry.failed && this.#started && this.#visible ? now(entry.pollMs) || RETRY_MS : 0;
    const ms = Math.min(every || Infinity, again || Infinity);
    if (ms === Infinity) return;
    entry.timer = setTimeout(() => void this.#run(entry), Math.max(0, ms - spent));
  }

  async #run(entry: Entry): Promise<void> {
    if (entry.busy) {
      entry.again = true;
      return;
    }
    entry.busy = true;
    entry.again = false;
    clearTimeout(entry.timer);
    try {
      entry.failed = (await entry.read()) === false;
    } catch {
      entry.failed = true;
    }
    if (entry.gapMs) await wait(entry.gapMs);
    entry.busy = false;
    if (entry.again && this.#started && this.#visible && this.#entries.has(entry))
      return this.#run(entry);
    this.#armOne(entry, entry.gapMs);
  }

  #readAll() {
    this.#unread = false;
    for (const entry of this.#entries) void this.#run(entry);
  }

  #heard = () => {
    this.heardAt = Date.now();
    this.#listen(SILENT_MS);
  };

  #listen(ms: number) {
    clearTimeout(this.#silence);
    this.#silence = setTimeout(() => this.#lost(), ms);
  }

  #disconnect() {
    clearTimeout(this.#silence);
    clearTimeout(this.#retry);
    this.#stream?.abort();
    this.#stream = null;
    this.live = false;
  }

  #lost() {
    const due = this.live || this.#unread;
    this.#disconnect();
    this.#retry = setTimeout(() => void this.#connect(), RETRY_MS);
    if (!due) return;
    this.#readAll();
    this.#arm();
  }

  async #connect(): Promise<void> {
    this.#disconnect();
    const stream = new AbortController();
    this.#stream = stream;
    this.#listen(OPEN_MS);
    try {
      const response = await this.#open(stream.signal);
      const heard = () => {
        if (stream === this.#stream) this.#heard();
      };
      for await (const { data } of readEvents(response, heard)) {
        if (stream !== this.#stream) return;
        this.#take(data);
      }
    } catch {}
    if (stream === this.#stream) this.#lost();
  }

  #take(data: string) {
    if (!this.live) {
      this.live = true;
      this.liveAt = Date.now();
      this.#readAll();
      this.#arm();
      return;
    }
    const changed: unknown = JSON.parse(data).changed;
    if (!Array.isArray(changed)) return;
    for (const entry of this.#entries) if (changed.includes(entry.part)) void this.#run(entry);
  }
}
