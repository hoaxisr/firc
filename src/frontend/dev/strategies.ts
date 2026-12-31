import type {
  StrategiesRes,
  StrategyCheckBase,
  StrategyCheckCell,
  StrategyCheckRes,
  StrategyFile,
  StrategyFilesRes,
  StrategyFindsRes,
  StrategyFound,
  StrategyNote,
  StrategyOrder,
  StrategyPart,
  StrategyProto,
  StrategyRow,
  StrategySet,
  StrategyStats,
} from "../src/types.ts";

export type MockOwn = {
  name: string;
  text: string;
  stats?: StrategyStats;
  unloaded?: boolean;
};

type MockAnswer = { status: 200 | 201 | 202 | 204 | 400 | 404 | 409 | 503; body?: object };
type MockTunnel = { id: string; enable: boolean; desync?: boolean };
type MockFind = { family: number; stages: string[]; opened: number; ms: number };
type PinningGroup = { name?: string; rules?: { strategy?: { tcp?: string; quic?: string } }[] };
type Refusal = { code: string; arg: string; error: string };
type Read = Partial<Refusal> & {
  state: StrategyFound["state"];
  proto: StrategyProto;
  parts: StrategyPart[];
  notes?: StrategyNote[];
  ident: string;
  uses: string[];
};

const TAG = "--lua-desync=";
const NAME = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const FILE_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;
const PASTE_MAX = 65536;
const TEXT_MAX = 16384;
const ADD_MAX = 512 * 1024;
const SPLIT_MAX = 128;
const OWN_MAX = 64;
const OWN_QUIC_MAX = 21;
const FILES_MAX = 32;
const FILE_MAX = 8192;
const NOTES_MAX = 8;

const SITES = [
  "google.com",
  "4pda.to",
  "vk.com",
  "w3.org",
  "icloud.com",
  "yandex.ru",
  "www.microsoft.com",
  "max.ru",
  "open.spotify.com",
];
const EVERY_CUT = "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1";

const SHIPPED: Record<string, string> = {
  reasm_data: "",
  fake_default_tls: "www.microsoft.com",
  tls_clienthello_www_google_com: "www.google.com",
  tls_clienthello_vk_com: "vk.com",
  tls_clienthello_gosuslugi_ru: "gosuslugi.ru",
  fake_default_quic: "",
  quic_initial: "",
  quic_initial2: "",
  quic_initial4: "",
  quic_initial_facebook_com: "",
  quic_initial_facebook_com_quiche: "",
  quic_initial_rutracker_org: "",
  quic_initial_rutracker_org_kyber_1: "",
  quic_initial_vk_com: "",
  zero_256: "",
};

const HANDSHAKE: Record<string, string> = {
  syndata: "syndata",
  send: "syncopy",
  pktmod: "ackhide",
  wssize: "window",
  oob: "urgent",
};

const CUTS: Record<string, string> = {
  multisplit: "split",
  multidisorder: "disorder",
  fakedsplit: "fakedsplit",
  fakeddisorder: "fakeddisorder",
};

const KNOWN_OPTIONS = [
  TAG,
  "--blob=",
  "--lua-init=",
  "--filter-tcp=",
  "--filter-udp=",
  "--filter-l7=",
  "--payload=",
  "--out-range=",
];

const range = (n: number) => Array.from({ length: n }, (_, i) => i + 1);

function goldenStages(n: number): string[] {
  const site = SITES[Math.floor((n - 1) / 5)];
  const fake = `fake:blob=reasm_data:tls_mod=sni=${site}`;
  return [
    [`${fake}:tcp_ts=-1000`, "multisplit:pos=1,midsld"],
    [`${fake}:tcp_ts=-1000`, `multisplit:pos=${EVERY_CUT}`],
    [`${fake}:tcp_seq=1000000`, "multisplit:pos=1,midsld,1220"],
    [`${fake}:tcp_ts=-1000`, "multidisorder:pos=2,midsld:seqovl=1"],
    [`hostfakesplit:host=${site}:tcp_ts=-1000`],
  ][(n - 1) % 5];
}

function silverStages(n: number): string[] {
  if (n === 17) return ["oob:urp=midsld"];
  if (n === 18) return ["wssize:wsize=1:scale=1:warm", "multidisorder:pos=1,midsld"];
  if (n === 19) return ["fake:blob=zero64:tcp_ts=-600000:tcp_ts_up", "multidisorder:pos=1,midsld"];
  if (n === 20) return ["multidisorder:pos=1,midsld"];
  const site = SITES[Math.floor((n - 1) / 2)];
  return n % 2
    ? [`hostfakesplit:host=${site}:tcp_md5`]
    : [`fake:blob=reasm_data:tls_mod=sni=${site}:tcp_md5`, "fakedsplit:pos=midsld"];
}

const BUILTIN = [
  ...range(45).map((n) => ({
    id: `golden:${n}`,
    kind: "golden" as const,
    stages: goldenStages(n),
  })),
  ...range(20).map((n) => ({
    id: `silver:${n}`,
    kind: "silver" as const,
    stages: silverStages(n),
  })),
];

const part = (kind: string, arg: string | number = ""): StrategyPart => ({
  kind,
  arg: String(arg),
});
const noise = (each: number, first: number) => part("noise", `${each},${first}`);
const decoy = (times: number) => [
  part("fake", "www.google.com"),
  ...(times > 1 ? [part("times", times)] : []),
];
const QUIC: StrategyPart[][] = [
  [noise(1, 1)],
  [noise(2, 2)],
  [noise(3, 3)],
  [noise(4, 4)],
  [noise(6, 1)],
  [noise(1, 1), part("reaches")],
  [noise(2, 1), part("reaches")],
  decoy(1),
  decoy(2),
  decoy(4),
  [part("pad", 64)],
  [part("pad", 256)],
  [part("split", "sni+1")],
  [part("split", "midsld")],
  [part("split", "sni+1,endhost-1")],
  [part("reverse")],
  [part("hostlast")],
  [part("split", "sni+1"), part("reverse")],
  [part("split", "midsld"), part("hostlast")],
  [noise(2, 2), part("split", "sni+1")],
  [noise(2, 2), part("pad", 256)],
  [noise(4, 4), part("split", "midsld")],
  [...decoy(2), part("split", "sni+1")],
  [...decoy(2), part("reverse")],
  [part("fake"), part("times", 6)],
];

const FAKE_VK = "fake:blob=tls_clienthello_vk_com";
const CUT = "multisplit:pos=1,midsld";
const FINDS: MockFind[] = [
  { family: 1, stages: [`${FAKE_VK}:ip_ttl=3`, CUT], opened: 2, ms: 610 },
  { family: 2, stages: ["multidisorder:pos=1,midsld:seqovl=5"], opened: 3, ms: 340 },
  { family: 3, stages: goldenStages(5), opened: 3, ms: 120 },
  { family: 1, stages: [`${FAKE_VK}:ip_ttl=5`, CUT], opened: 3, ms: 480 },
  { family: 1, stages: [`${FAKE_VK}:ip_ttl=7`, CUT], opened: 2, ms: 450 },
  { family: 4, stages: ["hostfakesplit:host=ya.ru:tcp_md5"], opened: 3, ms: 1290 },
  { family: 12, stages: ["wssize:wsize=1:scale=6", CUT], opened: 3, ms: 90 },
  { family: 5, stages: ["fakedsplit:pos=host:tcp_md5"], opened: 3, ms: 720 },
  { family: 6, stages: ["fakeddisorder:pos=midsld:tcp_md5"], opened: 3, ms: 210 },
  { family: 7, stages: ["multisplit:pos=2:seqovl=680"], opened: 3, ms: 530 },
  { family: 8, stages: ["multidisorder:pos=2,host"], opened: 2, ms: 900 },
  { family: 9, stages: [`${FAKE_VK}:tcp_md5`, "multidisorder:pos=2"], opened: 3, ms: 150 },
  { family: 10, stages: [`${FAKE_VK}:tcp_md5`, "fakedsplit:pos=midsld"], opened: 3, ms: 660 },
  { family: 11, stages: ["multisplit:pos=host:badsum"], opened: 3, ms: 95 },
];
const quicFind = (family: number, decoy: string, opened: number, ms: number): MockFind => ({
  family,
  stages: [`fake:blob=${decoy}`],
  opened,
  ms,
});
const QUIC_FINDS: MockFind[] = [
  quicFind(1, "quic_initial:repeats=6", 3, 420),
  quicFind(1, "quic_initial:repeats=2", 2, 380),
  quicFind(2, "quic_initial2:repeats=6", 3, 510),
  quicFind(3, "quic_initial4:repeats=11", 2, 470),
  quicFind(4, "quic_initial_facebook_com:repeats=6", 3, 260),
  quicFind(5, "quic_initial_facebook_com_quiche:repeats=6", 3, 610),
  quicFind(6, "quic_initial_rutracker_org:repeats=2", 2, 350),
  quicFind(7, "quic_initial_rutracker_org_kyber_1:repeats=6", 3, 330),
  quicFind(8, "quic_initial_vk_com:repeats=6", 3, 290),
  quicFind(9, "fake_default_quic:repeats=16", 2, 740),
];
const QUICK_FINDS = 7;
const SET_TOTAL: Record<StrategySet, number> = { quick: 331, full: 3045, quic: 105 };
const SET_SECONDS: Record<StrategySet, number> = { quick: 420, full: 5400, quic: 180 };
const SET_FINDS: Record<StrategySet, MockFind[]> = {
  quick: FINDS.slice(0, QUICK_FINDS),
  full: FINDS,
  quic: QUIC_FINDS,
};
const FIND_POLLS = 18;
const UPLINK = "uplink.example";
const HOST = /^([a-z0-9-]+\.)+[a-z0-9-]+$/i;

const no = (
  status: 400 | 404 | 409 | 503,
  code: string,
  arg: string,
  error: string,
  extra = {},
) => ({
  status,
  body: { error, code, arg, ...extra },
});

const waiting = (): StrategyCheckBase => ({ state: "wait", opened: 0, tried: 0 });

const bytes = (text: string) => new TextEncoder().encode(text).length;

export class MockStrategies {
  own: MockOwn[];
  #files: { name: string; size: number; at: number; data?: string }[];
  #unreadable: string[];
  #now: () => number;
  #tunnels: () => MockTunnel[];
  #check: StrategyCheckRes | null = null;
  #plan: (() => void)[] = [];
  #hunt = 0;
  #site = "";
  #set: StrategySet | "" = "";
  #found: MockFind[] = [];
  #through: { tunnel?: string } = {};
  #order: StrategyOrder | null = null;

  constructor(init: {
    own: MockOwn[];
    files: { name: string; size: number; at: number }[];
    unreadable?: string[];
    now: () => number;
    tunnels?: () => MockTunnel[];
  }) {
    this.own = init.own;
    this.#files = init.files;
    this.#unreadable = init.unreadable ?? [];
    this.#now = init.now;
    this.#tunnels = init.tunnels ?? (() => []);
  }

  #read(section: string): Read {
    const tokens = section.split(/\s+/).filter(Boolean);
    const stages = tokens.filter((tk) => tk.startsWith(TAG)).map((tk) => tk.slice(TAG.length));
    const proto: StrategyProto = tokens.some((tk) =>
      /^--(filter-udp=443|filter-l7=quic|payload=quic_initial)$/.test(tk),
    )
      ? "quic"
      : "tcp";
    const ident = `${proto}\n${stages.join("\n")}`;
    const read: Read = { state: "ok", proto, parts: [], ident, uses: [] };
    const refuse = (code: string, arg: string, error: string): Read => ({
      ...read,
      state: code === "file" ? "file" : "refused",
      code,
      arg,
      error,
    });
    if (tokens.some((tk) => tk.startsWith("--dpi-desync"))) {
      return refuse("nfqws1", "", "this is an nfqws1 strategy, nfqws2 needs --lua-desync");
    }
    if (stages.length === 0) return refuse("no_tls", "", "no --lua-desync=");
    const udp = tokens.find((tk) => tk.startsWith("--filter-udp="));
    if (udp && udp !== "--filter-udp=443") {
      return refuse("argument", udp, `${udp}: not a port of QUIC`);
    }
    if (tokens.includes("--filter-tcp=80")) return refuse("http", "", "a strategy for HTTP");
    const incoming = tokens.find((tk) => tk.startsWith("--in-range="));
    if (incoming) {
      const arg = incoming.split("=")[0];
      return refuse("incoming", arg, `${arg}: a stage for incoming packets`);
    }
    const aliases = new Map(
      tokens
        .filter((tk) => tk.startsWith("--blob="))
        .map((tk) => tk.slice("--blob=".length).split(":@"))
        .map(([name, path = name]) => [name, path.split(/[/\\]/).at(-1) ?? name]),
    );
    const shipped = (file: string) => file.replace(/\.bin$/, "") in SHIPPED;
    const absent = (file: string) =>
      !this.#unreadable.includes(file) && !this.#files.some((f) => f.name === file);
    const without: StrategyNote[] = [];
    for (const [i, stage] of stages.entries()) {
      const [kind, ...list] = stage.split(":");
      const args = new Map(list.map((a) => a.split(/=(.*)/s).slice(0, 2) as [string, string]));
      const cut = CUTS[kind];
      const optional = args.has("optional");
      if (proto === "quic" && kind === "fake") {
        read.parts.push(part("fake"));
        if (args.has("repeats")) read.parts.push(part("times", args.get("repeats")));
        const blob = args.get("blob") ?? "";
        const file = aliases.get(blob) ?? blob;
        if (!shipped(file)) read.uses.push(file);
        continue;
      }
      if (proto === "quic") {
        if (kind === "udplen") read.parts.push(part("pad", args.get("increment") ?? "2"));
        if (kind === "send" && args.has("ipfrag")) {
          const back = args.has("ipfrag_disorder");
          read.parts.push(part(back ? "fragback" : "frag", args.get("ipfrag_pos_udp") ?? "8"));
        }
        continue;
      }
      if (kind === "fake") {
        const blob = args.get("blob");
        if (!blob) return refuse("value", "blob=", `stage ${i + 1}: fake without blob=`);
        const file = aliases.get(blob) ?? blob;
        const sni = args.get("tls_mod")?.match(/sni=([^,]+)/)?.[1];
        if (shipped(file)) {
          read.parts.push({ kind: "fake", arg: sni ?? SHIPPED[file.replace(/\.bin$/, "")] });
          continue;
        }
        if (optional && absent(file)) {
          without.push({ code: "skip_blob", arg: file });
          continue;
        }
        read.uses.push(file);
        read.parts.push({ kind: "fake", arg: sni ?? "" });
      } else if (kind === "hostfakesplit") {
        read.parts.push({ kind: "hostfake", arg: args.get("host") ?? "" });
      } else if (cut) {
        read.parts.push({ kind: cut, arg: args.get("pos") ?? "2" });
        if (!args.has("seqovl")) continue;
        read.parts.push({ kind: "overlap", arg: "" });
        const pattern = args.get("seqovl_pattern");
        const file = pattern && (aliases.get(pattern) ?? pattern);
        if (!file || shipped(file)) continue;
        if (optional && absent(file)) without.push({ code: "zero_blob", arg: file });
        else read.uses.push(file);
      } else if (kind === "tcpseg" || kind === "drop") {
        read.parts.push({ kind: "raw", arg: kind });
      } else if (kind in HANDSHAKE) {
        read.parts.push(part(kind === "wssize" && args.has("warm") ? "warm" : HANDSHAKE[kind]));
      } else if (kind === "synack") {
        return refuse("handshake", kind, `stage ${i + 1}: ${kind} acts on the handshake`);
      } else {
        return refuse("function", kind, `stage ${i + 1}: ${kind} is not supported`);
      }
    }
    const broken = read.uses.find((name) => this.#unreadable.includes(name));
    if (broken) {
      return refuse("io", broken, `could not read the file ${broken}: Input/output error`);
    }
    const missing = read.uses.find(absent);
    if (missing) return refuse("file", missing, `needs the file ${missing}`);
    if (read.parts.length === 0 && proto === "quic") {
      return refuse("no_quic", stages[0].split(":")[0], "no stage acts on the quic initial");
    }
    if (read.parts.length === 0) return refuse("no_tls", "", "no stage acts on the tls hello");
    const notes = this.#notes(tokens, without);
    return notes.length ? { ...read, notes } : read;
  }

  #notes(tokens: string[], without: StrategyNote[]): StrategyNote[] {
    const all: StrategyNote[] = [];
    const note = (code: string, arg = "") => all.push({ code, arg });
    const nameOf = (tk: string) => (tk.startsWith("--") ? tk.split("=")[0] : tk).slice(0, 48);
    const isList = (tk: string) => /^--(hostlist|ipset)/.test(tk);
    const ports = tokens.find((tk) => tk.startsWith("--filter-tcp="))?.split("=")[1];
    const stages = tokens.filter((tk) => tk.startsWith(TAG)).join(":");
    const ttl = /:ip_ttl=(\d+)/.exec(stages)?.[1];
    for (const tk of tokens.filter(isList)) note("every_name", nameOf(tk));
    if (ports && !ports.split(",").includes("443")) note("any_port", ports);
    all.push(...without);
    if (/:badsum(:|$)/.test(stages)) note("badsum");
    if (ttl) note("ttl", ttl);
    for (const tk of tokens) {
      if (!isList(tk) && !KNOWN_OPTIONS.some((p) => tk.startsWith(p))) note("ignored", nameOf(tk));
    }
    if (all.length <= NOTES_MAX) return all;
    const kept = all.slice(0, NOTES_MAX - 1);
    return [...kept, { code: "more", arg: String(all.length - kept.length) }];
  }

  #sameAs(ident: string): string | undefined {
    return (
      BUILTIN.find((b) => `tcp\n${b.stages.join("\n")}` === ident)?.id ??
      this.own.filter((o) => this.#read(o.text).ident === ident).map((o) => `user:${o.name}`)[0]
    );
  }

  #freeNames(n: number): string[] {
    const names: string[] = [];
    for (let i = 1; names.length < n; i++) {
      if (!this.own.some((o) => o.name === `strategy-${i}`)) names.push(`strategy-${i}`);
    }
    return names;
  }

  #split(text: string): StrategyFound[] {
    const sections = text
      .split(/(?:^|\s)--new(?=\s|$)/)
      .map((s) => s.trim())
      .filter((s) => /--(lua|dpi)-desync/.test(s));
    const names = this.#freeNames(sections.length);
    const seen = new Map<string, number>();
    return sections.map((section, i) => {
      const { ident, uses, ...read } = this.#read(section);
      const first = read.state === "ok" ? seen.get(ident) : undefined;
      if (read.state === "ok" && !first) seen.set(ident, i + 1);
      const same = read.state === "ok" && !first ? this.#sameAs(ident) : undefined;
      const file = this.#files.find((f) => uses.includes(f.name));
      return {
        n: i + 1,
        name: names[i],
        text: sections.length === 1 ? text : section,
        ...read,
        ...(same ? { state: "known" as const, same } : {}),
        ...(first
          ? {
              state: "refused" as const,
              code: "same",
              arg: String(first),
              error: `same strategy as number ${first}`,
            }
          : {}),
        ...(file ? { file: { name: file.name, at: file.at } } : {}),
      };
    });
  }

  #saved(text: string): Read {
    const { length } = this.#split(text);
    const read = this.#read(text);
    if (length < 2) return read;
    const error = `holds ${length} strategies, add it in the WebUI`;
    return { ...read, state: "refused", code: "several", arg: String(length), error };
  }

  #usable(proto?: StrategyProto): number {
    return this.own.filter((o) => {
      const read = this.#saved(o.text);
      return NAME.test(o.name) && !read.code && (!proto || read.proto === proto);
    }).length;
  }

  parse(text: unknown): MockAnswer {
    if (typeof text !== "string") return no(400, "value", "text", "text must be a string");
    if (bytes(text) > PASTE_MAX)
      return no(400, "text_long", String(PASTE_MAX), "the text is over 65536 bytes");
    const found = this.#split(text);
    if (found.length === 0) return no(400, "no_tls", "", "no --lua-desync=");
    if (found.length > SPLIT_MAX)
      return no(400, "text_long", String(SPLIT_MAX), "over 128 strategies");
    const free = OWN_MAX - this.#usable();
    const freeQuic = Math.min(free, OWN_QUIC_MAX - this.#usable("quic"));
    return { status: 200, body: { found, free, freeQuic } };
  }

  add(list: unknown): MockAnswer {
    if (
      !Array.isArray(list) ||
      list.length === 0 ||
      list.some((s) => typeof s?.name !== "string" || typeof s?.text !== "string")
    ) {
      return no(400, "value", "strategies", "strategies is a list of name and text");
    }
    const all = list as { name: string; text: string }[];
    if (all.reduce((sum, s) => sum + bytes(s.text), 0) > ADD_MAX) {
      return no(400, "text_long", String(ADD_MAX), "the texts are over 512 KB together");
    }
    const seen = new Map<string, string>();
    for (const { name, text } of all) {
      const at = { name };
      if (!NAME.test(name)) return no(400, "name", name, `not a strategy name: ${name}`, at);
      if (bytes(text) > TEXT_MAX)
        return no(400, "text_long", String(TEXT_MAX), "text over the limit of 16384 bytes", at);
      const found = this.#split(text);
      if (found.length === 0) return no(400, "no_tls", "", "no --lua-desync=", at);
      const { code, arg = "", error = "" } = this.#saved(text);
      if (code) return no(400, code, arg, error, at);
      const { same } = found[0];
      if (this.own.some((o) => o.name === name) || [...seen.values()].includes(name)) {
        return no(409, "taken", name, `a strategy already exists: ${name}`, at);
      }
      const { ident } = this.#read(text);
      const twin = same ?? (seen.has(ident) ? `user:${seen.get(ident)}` : undefined);
      if (twin) return no(409, "same", twin, `same strategy as ${twin}`, at);
      seen.set(ident, name);
    }
    const over = this.#usable() + all.length - OWN_MAX;
    if (over > 0) return no(409, "room", String(over), `${over} over the limit of ${OWN_MAX}`);
    const quic = all.filter(({ text }) => this.#read(text).proto === "quic").length;
    const extra = quic && this.#usable("quic") + quic - OWN_QUIC_MAX;
    if (extra > 0) {
      const error = `${extra} over the limit of ${OWN_QUIC_MAX} for quic`;
      return no(409, "quic_room", String(extra), error);
    }
    this.own.push(...all.map(({ name, text }) => ({ name, text })));
    return { status: 201, body: { added: all.map(({ name }) => ({ id: `user:${name}` })) } };
  }

  rows(groups: PinningGroup[], running: boolean): StrategiesRes {
    const builtin = (id: string, kind: StrategyRow["kind"], text: string): StrategyRow => ({
      id,
      kind,
      name: "",
      text,
      parts: this.#read(text.replace(/^/gm, TAG)).parts,
    });
    return {
      running,
      strategies: [
        { id: "none", kind: "none", name: "", text: "", parts: [] },
        ...BUILTIN.map((b) => builtin(b.id, b.kind, b.stages.join("\n"))),
        ...QUIC.map((parts, i) => ({
          id: `quic:${i + 1}`,
          kind: "quic" as const,
          name: "",
          text: "",
          parts,
        })),
        ...this.own.map((o) => this.#ownRow(o, groups, running)),
      ],
      ...(this.#order ? { order: this.#complete(this.#order) } : {}),
    };
  }

  #complete(order: StrategyOrder): StrategyOrder {
    const names = this.own.map((o) => o.name).filter((name) => NAME.test(name));
    const told = new Set([...order.above, ...order.below]);
    return {
      above: [...names.filter((name) => !told.has(name)).sort(), ...order.above],
      below: [...order.below],
    };
  }

  putOrder(body: unknown): MockAnswer {
    const { above, below } = (body ?? {}) as Partial<StrategyOrder>;
    const list = (value: unknown) =>
      Array.isArray(value) && value.every((name) => typeof name === "string");
    if (!list(above) || !list(below)) {
      return no(400, "value", "order", "order is above and below, lists of names");
    }
    const seen = new Set<string>();
    for (const name of [...above!, ...below!]) {
      if (!NAME.test(name)) return no(400, "name", name, `not a strategy name: ${name}`);
      if (seen.has(name)) return no(400, "twice", name, `${name} stands twice in the order`);
      if (!this.own.some((o) => o.name === name)) {
        return no(400, "unknown", name, `no strategy named ${name}`);
      }
      seen.add(name);
    }
    this.#order =
      above!.length || below!.length ? { above: [...above!], below: [...below!] } : null;
    return { status: 204 };
  }

  #ownRow(o: MockOwn, groups: PinningGroup[], running: boolean): StrategyRow {
    const { code, arg, error, notes, parts, proto } = this.#saved(o.text);
    const row = {
      id: `user:${o.name}`,
      kind: "user" as const,
      proto,
      name: o.name,
      text: o.text,
    };
    if (!NAME.test(o.name)) {
      return { ...row, id: "", text: "", error: "not a strategy name", code: "name", arg: o.name };
    }
    const pinning = this.#pinning(o.name, groups);
    return {
      ...row,
      parts: code ? [] : parts,
      ...(notes ? { notes } : {}),
      ...(code ? { code, arg, error } : {}),
      ...(pinning.length ? { groups: pinning } : {}),
      stats: running && !code && o.stats ? o.stats : { tried: 0, won: 0, names: [] },
    };
  }

  #pinning(name: string, groups: PinningGroup[]): string[] {
    return groups
      .filter((g) =>
        (g.rules ?? []).some(({ strategy: pin }) => [pin?.tcp, pin?.quic].includes(`user:${name}`)),
      )
      .map((g) => g.name ?? "");
  }

  remove(name: string, groups: PinningGroup[]): MockAnswer {
    const pinning = this.#pinning(name, groups);
    if (pinning.length > 0) {
      const names = pinning.join(", ");
      return no(409, "used", names, `strategy ${name} is pinned by groups ${names}`);
    }
    const at = this.own.findIndex((o) => o.name === name);
    if (at < 0) return { status: 404, body: { error: `no strategy named ${name}` } };
    this.own.splice(at, 1);
    if (this.#order) {
      const kept = (list: string[]) => list.filter((n) => n !== name);
      const above = kept(this.#order.above);
      const below = kept(this.#order.below);
      this.#order = above.length || below.length ? { above, below } : null;
    }
    return { status: 204 };
  }

  #usedBy(file: string): string[] {
    return this.own.filter((o) => this.#read(o.text).uses.includes(file)).map((o) => o.name);
  }

  listFiles(): StrategyFilesRes {
    return {
      files: this.#files.map(
        ({ name, size, at }): StrategyFile => ({ name, size, at, usedBy: this.#usedBy(name) }),
      ),
    };
  }

  readFile(name: string): MockAnswer {
    const file = this.#files.find((f) => f.name === name);
    if (!file) return { status: 404, body: { error: `no file named ${name}` } };
    return { status: 200, body: { data: file.data ?? btoa("\0".repeat(file.size)) } };
  }

  putFile(name: string, data: unknown): MockAnswer {
    if (!FILE_NAME.test(name)) return no(400, "name", name, `not a file name: ${name}`);
    let size = 0;
    try {
      size = atob(String(data ?? "")).length;
    } catch {
      return no(400, "value", "data", "data is not base64");
    }
    if (size < 1 || size > FILE_MAX) {
      return no(400, "size", String(size), `a file is 1 to ${FILE_MAX} bytes`);
    }
    if (name.replace(/\.bin$/, "") in SHIPPED) {
      return no(409, "shipped", name, `${name} ships with firc`);
    }
    const old = this.#files.find((f) => f.name === name);
    const usedBy = old ? this.#usedBy(name) : [];
    if (usedBy.length > 0)
      return no(409, "used", usedBy.join(", "), `${name} is in use`, { usedBy });
    if (!old && this.#files.length >= FILES_MAX) {
      return no(409, "files_full", "", `over the limit of ${FILES_MAX} files`);
    }
    this.loseFile(name);
    this.#files.push({ name, size, at: this.#now(), data: String(data) });
    return { status: 204 };
  }

  removeFile(name: string): MockAnswer {
    if (!this.#files.some((f) => f.name === name)) {
      return { status: 404, body: { error: `no file named ${name}` } };
    }
    const usedBy = this.#usedBy(name);
    if (usedBy.length > 0)
      return no(409, "used", usedBy.join(", "), `${name} is in use`, { usedBy });
    this.loseFile(name);
    return { status: 204 };
  }

  loseFile(name: string) {
    this.#files = this.#files.filter((f) => f.name !== name);
  }

  finds(): StrategyFindsRes {
    const names = this.#freeNames(this.#found.length);
    return {
      id: this.#hunt,
      site: this.#site,
      set: this.#set,
      ...this.#through,
      found: this.#found.map(({ family, stages, opened, ms }, i) => {
        const port = this.#set === "quic" ? "--filter-udp=443 " : "";
        const text = port + stages.map((stage) => TAG + stage).join(" ");
        const { ident, parts } = this.#read(text);
        const same = this.#sameAs(ident);
        const name = same ? "" : names[i];
        return { text, parts, name, family, opened, tried: 3, ms, ...(same ? { same } : {}) };
      }),
    };
  }

  startCheck(
    body: {
      sites?: unknown;
      text?: unknown;
      pick?: unknown;
      builtin?: unknown;
      find?: unknown;
      tunnel?: unknown;
    } | null,
  ): MockAnswer {
    if (this.#check?.state === "running") {
      return {
        status: 409,
        body: { error: "a check is running", code: "running", id: this.#check.id },
      };
    }
    const { sites, text, builtin, find, tunnel } = body ?? {};
    let pick = body?.pick;
    if (!Array.isArray(sites) || sites.length < 1 || sites.length > 5) {
      return no(400, "value", "sites", "1 to 5 sites");
    }
    for (const [i, host] of sites.entries()) {
      if (!HOST.test(host)) return no(400, "value", host, "not a site name");
      if (sites.findIndex((x) => x.toLowerCase() === host.toLowerCase()) < i) {
        return no(400, "value", host, "the site is named twice");
      }
    }
    const ready = this.#tunnels().filter((tn) => tn.enable && tn.desync);
    const way = tunnel === undefined ? ready[0] : ready.find(({ id }) => id === tunnel);
    if (tunnel !== undefined && !way) {
      return no(400, "value", "tunnel", "tunnel is an enabled desync tunnel");
    }
    const through = way ? { tunnel: way.id } : {};
    if (sites.includes("noroute.example")) {
      return no(503, "no_uplink", "tunvless1", "the route of the desync tunnel is not ready");
    }
    if (sites.includes("nodoh.example")) {
      return no(503, "no_doh", "", "DNS over HTTPS is not running");
    }
    if (find !== undefined) return this.#startFind(sites, find, through);
    let found: Pick<StrategyFound, "n" | "proto" | "state" | "code" | "arg" | "error">[];
    let ids: string[] | undefined;
    if (builtin !== undefined) {
      if (!Array.isArray(builtin) || builtin.length === 0 || text !== undefined || pick) {
        return no(400, "value", "builtin", "builtin goes alone");
      }
      const known = [...BUILTIN.map((b) => b.id), ...QUIC.map((_, i) => `quic:${i + 1}`)];
      const bad = builtin.find((id, i) => !known.includes(id) || builtin.indexOf(id) < i);
      if (bad !== undefined) return no(400, "value", String(bad), "not a bundled strategy");
      ids = builtin;
      found = builtin.map((id: string, i) => ({
        n: i + 1,
        proto: id.startsWith("quic:") ? "quic" : "tcp",
        state: "known",
      }));
      pick = found.map((c) => c.n);
    } else {
      const read = this.parse(text);
      if (read.status !== 200) return read;
      found = (read.body as { found: StrategyFound[] }).found;
    }
    if (!Array.isArray(pick) || pick.length === 0) {
      return no(400, "value", "pick", "pick names strategies that can run");
    }
    for (const n of pick) {
      const c = found.find((one) => one.n === n);
      if (!c) return no(400, "value", "pick", "the text has no strategy of this number");
      if (c.state !== "ok" && c.state !== "known") return no(400, c.code!, c.arg!, c.error!);
    }
    const protoOf = (n: number) => found[n - 1].proto;
    const kinds = (["tcp", "quic"] as const).filter((k) => pick.some((n) => protoOf(n) === k));
    const check: StrategyCheckRes = {
      id: (this.#check?.id ?? 0) + 1,
      state: "running",
      mode: "check",
      ...through,
      done: 0,
      total: sites.length * (3 * kinds.length + pick.length),
      leftS: 0,
      sites: sites.map((host) => ({
        host,
        ...Object.fromEntries(kinds.map((k) => [k, waiting()])),
      })),
      pick,
      rows: pick.map((n) => ({
        n,
        ...(ids ? { id: ids[n - 1] } : {}),
        proto: protoOf(n),
        cells: sites.map((): StrategyCheckCell => ({ state: "wait", opened: 0, tried: 0 })),
      })),
    };
    this.#check = check;
    this.#plan = kinds.flatMap((k) =>
      [...check.sites.keys()].map((i) => () => this.#baseline(check, i, k)),
    );
    return { status: 202, body: { id: check.id } };
  }

  #startFind(sites: string[], find: unknown, through: { tunnel?: string }): MockAnswer {
    if (find !== "quick" && find !== "full" && find !== "quic") {
      return no(400, "value", "find", "quick, full or quic");
    }
    if (sites.length !== 1) return no(400, "value", "sites", "a search takes one site");
    const proto: StrategyProto = find === "quic" ? "quic" : "tcp";
    const check: StrategyCheckRes = {
      id: (this.#check?.id ?? 0) + 1,
      state: "running",
      mode: "find",
      ...through,
      done: 0,
      total: 0,
      leftS: 0,
      sites: [{ host: sites[0], [proto]: waiting() }],
      pick: [],
      rows: [],
    };
    this.#check = check;
    [this.#hunt, this.#site, this.#set, this.#found] = [check.id, sites[0], find, []];
    this.#through = through;
    const finish = (end: StrategyCheckRes["end"]) => {
      check.end = end;
      this.#plan = [];
    };
    const search = () => {
      check.total = SET_TOTAL[find];
      this.#baseline(check, 0, proto);
      const { host } = check.sites[0];
      const { state } = check.sites[0][proto]!;
      if (state !== "closed") return finish(state === "silent" ? "silent" : "none");
      const due = host === "none.example" && find !== "full" ? [] : SET_FINDS[find];
      this.#plan = range(FIND_POLLS).map((poll) => () => {
        check.done = Math.round((check.total * poll) / FIND_POLLS);
        this.#found = due.slice(0, find === "quick" ? Math.floor(poll / 2) : poll);
        const families = new Set(this.#found.map((f) => f.family).filter((f) => f !== 3));
        if (families.size === 10) finish("enough");
        else if (host === "turned.example" && poll === 11) finish("turned");
        else if (host === "unsent.example" && poll === 10) finish("unsent");
        else if (host === UPLINK && poll === 8) this.#cut(check);
        else if (poll === FIND_POLLS) finish("none");
      });
    };
    this.#plan = [() => {}, search];
    return { status: 202, body: { id: check.id } };
  }

  #cut(check: StrategyCheckRes) {
    check.state = "uplink_changed";
    this.#plan = [];
  }

  #baseline(check: StrategyCheckRes, i: number, proto: StrategyProto) {
    const site = check.sites[i];
    const base = site[proto]!;
    const rows = check.rows.filter((row) => row.proto === proto);
    if (site.host === "nowhere.example" || site.host === "nodns.example") {
      base.state = site.host === "nodns.example" ? "no_dns" : "no_address";
      check.total -= 3;
    } else {
      check.done += 3;
      const answer = {
        "example.com":
          proto === "tcp"
            ? { state: "open" as const, opened: 1, tried: 1 }
            : { state: "silent" as const },
        "silent.example": { state: "silent" as const },
        "tcponly.example": proto === "quic" ? { state: "silent" as const } : undefined,
      }[site.host];
      Object.assign(base, answer ?? { state: "closed", tried: 3 });
    }
    if (base.state !== "closed") {
      check.total -= rows.length;
      return;
    }
    for (const row of rows) this.#plan.push(() => this.#attempt(check, row, i));
  }

  #attempt(check: StrategyCheckRes, row: StrategyCheckRes["rows"][number], i: number) {
    const opened = [
      [3, 3],
      [3, 0],
      [0, 0],
      [2, 3],
      [1, 0],
    ][(row.n - 1) % 5][i % 2];
    const cell = row.cells[i];
    check.done++;
    const host = check.sites[i].host;
    if (host === "strict.example" || host === "flaky.example") {
      cell.state = host === "strict.example" ? "unsent" : "noconn";
      return;
    }
    if (opened === 0) {
      Object.assign(cell, { state: "end", tried: 1 });
      return;
    }
    Object.assign(cell, { state: "run", opened: 1, tried: 1 });
    if (host === UPLINK) return this.#cut(check);
    check.total += 2;
    const again = (tried: number) => () => {
      check.done++;
      const state = tried === 3 ? "end" : "run";
      Object.assign(cell, { state, opened: Math.min(opened, tried), tried });
    };
    this.#plan.unshift(again(2), again(3));
  }

  pollCheck(): StrategyCheckRes {
    const check = this.#check;
    if (!check) {
      return {
        id: 0,
        state: "idle",
        mode: "check",
        done: 0,
        total: 0,
        leftS: 0,
        sites: [],
        pick: [],
        rows: [],
      };
    }
    if (check.state === "running") {
      this.#plan.shift()?.();
      if (this.#plan.length === 0 && check.state === "running") check.state = "done";
      check.leftS =
        check.mode === "find" && this.#set
          ? check.total && Math.round((SET_SECONDS[this.#set] * this.#plan.length) / FIND_POLLS)
          : this.#plan.length;
    }
    if (check.mode === "find") check.found = this.#found.length;
    return structuredClone(check);
  }

  stopCheck(id: number) {
    if (this.#check?.id === id && this.#check.state === "running") {
      this.#check.state = "stopped";
      this.#plan = [];
    }
  }
}
