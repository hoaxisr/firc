import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import type { Group, StrategyRow } from "../../src/types";

const {
  strategyOptions,
  searchOptions,
  pinWith,
  pinText,
  strategyGroups,
  describe: describeParts,
  describeId,
  reasonText,
  noteText,
  statusOf,
  allSites,
  refusalReason,
  fileReason,
  missingFileNote,
  fileToUpload,
} = await import("../../src/modules/tunnels/strategies.ts");
const { withoutStale } = await import("../../src/modules/groups/groups-data.ts");

const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
const en = (key: string) => key;

const row = (id: string, kind: StrategyRow["kind"], extra: Partial<StrategyRow> = {}) =>
  ({ id, kind, name: kind === "user" ? id.slice(5) : "", text: "", ...extra }) as StrategyRow;

const ROWS: StrategyRow[] = [
  row("none", "none"),
  row("golden:10", "golden"),
  row("golden:2", "golden"),
  row("golden:1", "golden"),
  row("silver:10", "silver"),
  row("silver:3", "silver"),
  row("quic:12", "quic"),
  row("quic:2", "quic"),
  row("user:zeta", "user"),
  row("user:alpha", "user"),
];

const sentOf = (groups: Group[]) => ({ groups: groups.map(withoutStale) });

describe("the file a strategy can be given", () => {
  const note = (code: string, arg = "x.bin") => ({ code, arg });
  const candidate = (extra: object) =>
    ({ n: 1, state: "ok", name: "a", text: "", ...extra }) as any;

  it("a skipped or zeroed optional file is found among the notes, other notes are not files", () => {
    for (const code of ["skip_blob", "zero_blob"]) {
      assert.deepStrictEqual(missingFileNote([note("ttl", "4"), note(code)]), note(code));
    }
    assert.strictEqual(missingFileNote([note("skip_payload"), note("ignored")]), undefined);
    assert.strictEqual(missingFileNote(undefined), undefined);
  });

  it("the needed file goes first, then a missing optional one, then the one to replace", () => {
    const file = { name: "here.bin", at: 5 };
    const notes = [note("skip_blob", "maybe.bin")];
    const of = (extra: object) => fileToUpload(candidate(extra));
    assert.strictEqual(of({ state: "file", arg: "must.bin", notes, file }), "must.bin");
    assert.strictEqual(of({ notes, file }), "maybe.bin");
    assert.strictEqual(of({ state: "known", notes }), "maybe.bin");
    assert.strictEqual(of({ file }), "here.bin");
    assert.strictEqual(of({ state: "refused", code: "same", arg: "1", notes }), "");
    assert.strictEqual(of({}), "");
  });
});

describe("strategy options", () => {
  it("label each kind by name, Auto first, never a raw id", () => {
    const tcp = strategyOptions(ROWS, "tcp", "auto", tr, "ru");
    assert.deepStrictEqual(
      tcp.map((o) => [o.value, o.label]),
      [
        ["auto", "Авто"],
        ["none", "нет"],
        ["golden:1", "Golden №1"],
        ["golden:2", "Golden №2"],
        ["golden:10", "Golden №10"],
        ["silver:3", "Silver №3"],
        ["silver:10", "Silver №10"],
        ["user:alpha", "alpha"],
        ["user:zeta", "zeta"],
      ],
    );
  });

  it("offer QUIC only none and its numbered rows", () => {
    const quic = strategyOptions(ROWS, "quic", "auto", en, "en");
    assert.deepStrictEqual(
      quic.map((o) => [o.value, o.label]),
      [
        ["auto", "Auto"],
        ["none", "none"],
        ["quic:2", "QUIC #2"],
        ["quic:12", "QUIC #12"],
      ],
    );
  });

  it("offer an own strategy only where it can play", () => {
    const rows = [
      row("user:tls", "user", { proto: "tcp" }),
      row("user:udp", "user", { proto: "quic" }),
      row("quic:3", "quic"),
    ];
    const offered = (proto: "tcp" | "quic") =>
      strategyOptions(rows, proto, "auto", en, "en").map((o) => o.value);
    assert.deepStrictEqual(offered("tcp"), ["auto", "user:tls"]);
    assert.deepStrictEqual(offered("quic"), ["auto", "quic:3", "user:udp"]);
  });

  it("put every golden before any silver whatever the answer order", () => {
    const rows = [row("silver:1", "silver"), row("golden:45", "golden"), row("golden:9", "golden")];
    assert.deepStrictEqual(
      strategyOptions(rows, "tcp", "auto", en, "en").map((o) => o.value),
      ["auto", "golden:9", "golden:45", "silver:1"],
    );
  });

  it("disable an unusable own file and a nameless one, each with its reason in Russian", () => {
    const rows = [
      row("user:bad", "user", { error: "needs the file x.bin", code: "file", arg: "x.bin" }),
      row("", "user", { name: "Bad Name", error: "not a strategy name", code: "name" }),
    ];
    const opts = strategyOptions(rows, "tcp", "auto", tr, "ru");
    assert.deepStrictEqual(
      opts.map((o) => [o.value, o.disabled ?? false, o.hint ?? ""]),
      [
        ["auto", false, ""],
        ["user:bad", true, "Нужен файл x.bin"],
        [
          "file:Bad Name",
          true,
          "Имя не подходит: можно a–z, 0–9, «-» и «_», не больше 32 символов, первой буква или цифра",
        ],
      ],
    );
    assert.strictEqual(opts.at(-1)?.label, "Bad Name");
  });

  it("carry the description of a strategy under its name", () => {
    const parts = [{ kind: "fake", arg: "vk.com" }];
    const opts = strategyOptions([row("golden:1", "golden", { parts })], "tcp", "auto", tr, "ru");
    assert.deepStrictEqual(
      opts.map((o) => o.subline),
      [undefined, "поддельное приветствие vk.com"],
    );
  });

  it("keep a pinned id the list lacks, marked missing", () => {
    const opts = strategyOptions([row("none", "none")], "tcp", "user:gone", en, "en");
    const gone = opts.find((o) => o.value === "user:gone");
    assert.deepStrictEqual([gone?.label, gone?.missing], ["gone", true]);
  });
});

describe("strategy search", () => {
  const opts = strategyOptions(ROWS, "tcp", "auto", tr, "ru");

  it("match the shown label, any case", () => {
    assert.deepStrictEqual(
      searchOptions(opts, "SILVER").map((o) => o.value),
      ["auto", "none", "silver:3", "silver:10"],
    );
  });

  it("match every word of the query", () => {
    assert.deepStrictEqual(
      searchOptions(opts, "golden 1").map((o) => o.value),
      ["auto", "none", "golden:1", "golden:10"],
    );
  });

  it("match the number sign the label shows", () => {
    assert.deepStrictEqual(
      searchOptions(opts, "№1").map((o) => o.value),
      ["auto", "none", "golden:1", "golden:10", "silver:10"],
    );
  });

  it("match the words of the description too", () => {
    const parts = [{ kind: "disorder", arg: "2" }];
    const rows = [row("golden:1", "golden"), row("golden:2", "golden", { parts })];
    assert.deepStrictEqual(
      searchOptions(strategyOptions(rows, "tcp", "auto", tr, "ru"), "обратном").map((o) => o.value),
      ["auto", "golden:2"],
    );
  });

  it("a number matches the number of a strategy, not a byte or a site of a description", () => {
    const split = [{ kind: "split", arg: "1,midsld,1220" }];
    const w3 = [{ kind: "fake", arg: "w3.org" }];
    const rows = [
      row("golden:3", "golden", { parts: split }),
      row("golden:12", "golden", { parts: w3 }),
      row("golden:13", "golden", { parts: w3 }),
      row("silver:12", "silver"),
      row("user:strategy-12", "user"),
    ];
    const all = strategyOptions(rows, "tcp", "auto", tr, "ru");
    const found = (query: string) => searchOptions(all, query).map((o) => o.value);
    assert.deepStrictEqual(found("12"), ["auto", "golden:12", "silver:12", "user:strategy-12"]);
    assert.deepStrictEqual(found("golden 3"), ["auto", "golden:3"]);
    assert.deepStrictEqual(found("№13"), ["auto", "golden:13"]);
    assert.deepStrictEqual(found("#13"), ["auto", "golden:13"]);
    assert.deepStrictEqual(found("w3.org 12"), ["auto", "golden:12"]);
  });

  it("an empty query keeps every option", () => {
    assert.strictEqual(searchOptions(opts, "  ").length, opts.length);
  });
});

describe("a rule's pin", () => {
  it("Auto removes the protocol's key", () => {
    const pin = pinWith({ tcp: "golden:3", quic: "quic:1" }, "quic", "auto");
    assert.deepStrictEqual(pin, { tcp: "golden:3" });
    assert.strictEqual("quic" in (pin ?? {}), false);
  });

  it("Auto on the last protocol removes the pin", () => {
    assert.strictEqual(pinWith({ tcp: "golden:3" }, "tcp", "auto"), undefined);
  });

  it("a pick sets only its protocol", () => {
    assert.deepStrictEqual(pinWith(undefined, "tcp", "none"), { tcp: "none" });
    assert.deepStrictEqual(pinWith({ tcp: "none" }, "quic", "quic:4"), {
      tcp: "none",
      quic: "quic:4",
    });
  });

  it("the closed picker names what is pinned", () => {
    assert.strictEqual(pinText(undefined, tr), "Стратегия: авто");
    assert.strictEqual(pinText({ tcp: "golden:3" }, tr), "TCP: Golden №3");
    assert.strictEqual(pinText({ tcp: "user:mine", quic: "none" }, en), "TCP: mine · QUIC: none");
  });
});

describe("the save shape", () => {
  const group = (iface: string, rules: unknown[]) =>
    ({
      id: "0a000001",
      name: "g",
      interface: iface,
      enable: true,
      devices: { allow: [], deny: [] },
      rules,
    }) as unknown as Group;

  it("drops strategyError and keeps the pin", () => {
    const [g] = sentOf([
      group("tunvless1", [
        {
          id: "0b000001",
          enable: true,
          rule: "a.example",
          type: "domain",
          strategy: { tcp: "user:gone" },
          strategyError: "strategy user:gone does not exist",
        },
      ]),
    ]).groups;
    assert.deepStrictEqual(g.rules[0], {
      id: "0b000001",
      enable: true,
      rule: "a.example",
      type: "domain",
      strategy: { tcp: "user:gone" },
    });
  });

  it("drops the pin of a rule that became a subnet", () => {
    const [g] = sentOf([
      group("tunvless1", [
        {
          id: "0b000002",
          enable: true,
          rule: "10.0.0.0/8",
          type: "subnet",
          strategy: { tcp: "none" },
        },
        {
          id: "0b000004",
          enable: true,
          rule: "fd00::/8",
          type: "subnet6",
          strategy: { quic: "quic:1" },
        },
      ]),
    ]).groups;
    assert.deepStrictEqual(
      g.rules.map((r: object) => "strategy" in r),
      [false, false],
    );
  });

  it("drops the pin in a group that answers or asks by itself", () => {
    const sent = sentOf(
      ["block", "dns", "hosts", "blackhole"].map((iface) =>
        group(iface, [
          {
            id: "0b000003",
            enable: true,
            rule: "a.example",
            type: "domain",
            strategy: { tcp: "none" },
          },
        ]),
      ),
    ).groups;
    assert.deepStrictEqual(
      sent.map((g) => "strategy" in g.rules[0]),
      [false, false, false, false],
    );
  });
});

describe("strategy groups", () => {
  it("split the rows into built-ins for sites, for QUIC and own ones, numbers in order", () => {
    const groups = strategyGroups([
      ...ROWS,
      row("", "user", { name: "Bad Name", error: "not a strategy name" }),
      row("user:strategy-10", "user"),
      row("user:strategy-2", "user"),
    ]);
    assert.deepStrictEqual(
      groups.sites.map((r) => r.id),
      ["golden:1", "golden:2", "golden:10", "silver:3", "silver:10"],
    );
    assert.deepStrictEqual(
      groups.quic.map((r) => r.id),
      ["quic:2", "quic:12"],
    );
    assert.deepStrictEqual(
      groups.own.map((r) => r.name),
      ["alpha", "Bad Name", "strategy-2", "strategy-10", "zeta"],
    );
  });
});

describe("the notes of a strategy", () => {
  const NOTES: [string, string, RegExp, RegExp][] = [
    ["every_name", "--hostlist", /for every site/, /всех сайтов/],
    ["any_port", "8443,2053", /any port/, /любом порту/],
    ["auto", "circular:fails=3", /in turn/, /сам перебирает/],
    ["split_numbers", "", /strategy of its own/, /отдельная стратегия/],
    ["other_packets", "luaexec:code=1", /for other data/, /других данных/],
    ["never_runs", "multisplit:pos=9", /never runs/, /никогда/],
    ["first_only", "-d10", /^The range/, /^Диапазон/],
    ["skip_payload", "http_req", /of the kind/, /данных вида/],
    ["skip_range", "-s0", /is not in it/, /не входит/],
    ["skip_blob", "tls_max", /optional.*left out/, /необязательное.*пропущено/],
    ["zero_blob", "tls_max", /zeros/, /нули/],
    ["init_ignored", "my.lua", /script/, /Скрипт/],
    ["one_marker", "pos=1,midsld", /only the first one/, /только первое$/],
    ["no_effect", "midhost", /changes nothing/, /ни на что не влияет/],
    ["ignored", "--qnum", /^--qnum is not used$/, /^--qnum не учитывается$/],
    ["rest_ignored", "", /after --/, /после --/],
    ["section_skipped", "3", /^Part 3/, /^Часть 3/],
    ["syn", "", /drop the connection/, /обрывают/],
    ["badsum", "", /fake data for real/, /поддельные данные за настоящие/],
    ["ttl", "4", /hops/, /узлов сети/],
    ["full_ttl", "ip_autottl=-2,3-20", /is not known there/, /расстояние до сайта/],
    ["more", "12", /^and 12 more$/, /^и ещё 12$/],
  ];

  it("every code has the text that says what it means, in both languages, and no other has", () => {
    for (const [t, column] of [
      [en, 2],
      [tr, 3],
    ] as const) {
      const texts = NOTES.map(([code, arg]) => [code, noteText({ code, arg }, t)]);
      for (const note of NOTES) {
        const saying = texts.filter(([, text]) => note[column].test(text)).map(([code]) => code);
        assert.deepStrictEqual(saying, [note[0]]);
      }
    }
  });

  it("what is told once for several actions does not say one", () => {
    for (const code of ["skip_payload", "skip_range", "skip_blob"]) {
      assert.doesNotMatch(noteText({ code, arg: "x" }, en), /\bone\b|\baction\b/i, code);
      assert.doesNotMatch(noteText({ code, arg: "x" }, tr), /одно|действие/i, code);
    }
  });

  it("every text names its argument and leaves no placeholder", () => {
    for (const [code, arg] of NOTES) {
      for (const text of [noteText({ code, arg }, en), noteText({ code, arg }, tr)]) {
        assert.ok(text.includes(arg), `${code}: ${text}`);
        assert.doesNotMatch(text, /[{}]/, code);
      }
      assert.doesNotMatch(noteText({ code, arg }, en), /[а-яё]/i, code);
    }
  });

  it("a note that came without an argument does not say undefined", () => {
    for (const code of [...NOTES.map(([code]) => code), "brand_new"]) {
      assert.doesNotMatch(noteText({ code } as any, tr), /undefined|[{}]/, code);
    }
  });

  it("a code of a newer daemon shows as it came", () => {
    assert.strictEqual(noteText({ code: "brand_new", arg: "x=1" }, tr), "brand_new: x=1");
    assert.strictEqual(noteText({ code: "brand_new", arg: "" }, tr), "brand_new");
  });

  it("an argument with a dollar sign is shown as it is", () => {
    assert.ok(noteText({ code: "ignored", arg: "--x$&y" }, tr).startsWith("--x$&y "));
  });

  it("the rest is counted", () => {
    assert.strictEqual(noteText({ code: "more", arg: "5" }, tr), "и ещё 5");
    assert.strictEqual(noteText({ code: "more", arg: "5" }, en), "and 5 more");
  });
});

describe("a strategy in words", () => {
  const ru1 = (kind: string, arg = "") => describeParts([{ kind, arg }], tr, "ru");

  it("every part kind has a Russian text", () => {
    assert.strictEqual(ru1("fake", "vk.com"), "поддельное приветствие vk.com");
    assert.strictEqual(ru1("fake"), "поддельное приветствие");
    assert.strictEqual(describeParts([{ kind: "fake", arg: "" }], en, "en"), "fake hello");
    assert.strictEqual(ru1("split", "midsld"), "разрез в домене сайта");
    assert.strictEqual(ru1("disorder", "2"), "разрез в начале, в обратном порядке");
    assert.strictEqual(ru1("hostfake", "google.com"), "поддельный домен google.com внутри запроса");
    assert.strictEqual(ru1("hostfake"), "поддельный домен внутри запроса");
    assert.strictEqual(
      ru1("fakedsplit", "midsld"),
      "разрез в домене сайта, между частями подделки",
    );
    assert.strictEqual(
      ru1("fakeddisorder", "1"),
      "разрез в начале, между частями подделки, в обратном порядке",
    );
    assert.strictEqual(ru1("overlap"), "с перекрытием");
    assert.strictEqual(ru1("raw", "tcpseg"), "tcpseg");
  });

  it("an unknown kind shows what the daemon sent", () => {
    assert.strictEqual(ru1("newkind", "a=1"), "newkind a=1");
    assert.strictEqual(ru1("newkind"), "newkind");
  });

  it("names each place of the cut once, in the order of the list", () => {
    assert.strictEqual(
      ru1("split", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"),
      "разрез в начале, перед доменом сайта и в домене сайта",
    );
    assert.strictEqual(
      ru1("split", "1,midsld,1220"),
      "разрез в начале, в домене сайта и после байта 1220",
    );
    assert.strictEqual(ru1("split", "-10"), "разрез в конце");
    assert.strictEqual(ru1("split", "extlen+3"), "разрез extlen+3");
  });

  it("a cut at an edge of the site name is beside the name, one past the edge is in it", () => {
    assert.strictEqual(ru1("split", "host"), "разрез перед доменом сайта");
    assert.strictEqual(ru1("split", "host-5"), "разрез перед доменом сайта");
    assert.strictEqual(ru1("split", "host+0"), "разрез перед доменом сайта");
    assert.strictEqual(ru1("split", "host+1"), "разрез в домене сайта");
    assert.strictEqual(ru1("split", "endhost"), "разрез после домена сайта");
    assert.strictEqual(ru1("split", "endhost+2"), "разрез после домена сайта");
    assert.strictEqual(ru1("split", "endhost-1"), "разрез в домене сайта");
    assert.strictEqual(ru1("split", "sld,endsld"), "разрез в домене сайта");
  });

  it("a QUIC part has a text in both languages, with the right plural", () => {
    const en1 = (kind: string, arg = "") => describeParts([{ kind, arg }], en, "en");
    for (const [kind, arg, russian, english] of [
      ["noise", "1,1", "мусорный пакет перед первым", "a junk packet before the first one"],
      ["noise", "2,1", "2 мусорных пакета перед первым", "2 junk packets before the first one"],
      ["noise", "6,1", "6 мусорных пакетов перед первым", "6 junk packets before the first one"],
      [
        "noise",
        "1,3",
        "по мусорному пакету перед каждым из первых 3",
        "a junk packet before each of the first 3",
      ],
      [
        "noise",
        "2,2",
        "по 2 мусорных пакета перед каждым из первых 2",
        "2 junk packets before each of the first 2",
      ],
      [
        "noise",
        "5,4",
        "по 5 мусорных пакетов перед каждым из первых 4",
        "5 junk packets before each of the first 4",
      ],
      ["reaches", "", "мусор доходит до сайта", "the junk reaches the site"],
      ["times", "2", "2 раза", "2 times"],
      ["times", "5", "5 раз", "5 times"],
      ["pad", "64", "пакет длиннее на 64 байта", "the packet is 64 bytes longer"],
      ["pad", "256", "пакет длиннее на 256 байт", "the packet is 256 bytes longer"],
      ["pad", "-3", "пакет короче на 3 байта", "the packet is 3 bytes shorter"],
      ["pad", "-8", "пакет короче на 8 байт", "the packet is 8 bytes shorter"],
      [
        "frag",
        "88",
        "двумя IP-фрагментами, разрез после байта 88",
        "in two IP fragments, cut after byte 88",
      ],
      [
        "fragback",
        "8",
        "двумя IP-фрагментами, разрез после байта 8, второй идёт первым",
        "in two IP fragments, cut after byte 8, the second one first",
      ],
      ["reverse", "", "куски в обратном порядке", "the pieces in reverse order"],
      ["hostlast", "", "кусок с доменом сайта последним", "the piece with the site name goes last"],
      [
        "syndata",
        "",
        "данные в первом пакете соединения",
        "data in the first packet of the connection",
      ],
      [
        "syncopy",
        "",
        "поддельная копия первого пакета соединения",
        "a decoy copy of the first packet of the connection",
      ],
      [
        "ackhide",
        "",
        "пакет подтверждения соединения скрыт",
        "the packet that confirms the connection is hidden",
      ],
      ["window", "", "сайт отвечает мелкими кусками", "the site answers in small pieces"],
      [
        "warm",
        "",
        "сначала короткое пробное соединение, затем основное с того же порта",
        "a short trial connection first, then the real one from the same port",
      ],
      ["urgent", "", "лишний срочный байт в запросе", "an extra urgent byte in the hello"],
    ]) {
      assert.strictEqual(ru1(kind, arg), russian);
      assert.strictEqual(en1(kind, arg), english);
    }
  });

  it("the QUIC marker of the name start is told apart from its middle", () => {
    assert.strictEqual(ru1("split", "sni+1"), "разрез после первой буквы домена");
    assert.strictEqual(
      ru1("split", "sni+1,endhost-1"),
      "разрез после первой буквы домена и перед последней",
    );
    assert.strictEqual(ru1("split", "midsld"), "разрез в домене сайта");
    assert.strictEqual(ru1("split", "sni"), "разрез перед доменом сайта");
    assert.strictEqual(ru1("split", "sni+2"), "разрез в домене сайта");
  });

  it("puts the parts in stage order and has no text for none", () => {
    const parts = [
      { kind: "fake", arg: "www.google.com" },
      { kind: "disorder", arg: "1,midsld" },
      { kind: "overlap", arg: "" },
    ];
    assert.strictEqual(
      describeParts(parts, tr, "ru"),
      "поддельное приветствие www.google.com, разрез в начале и в домене сайта, в обратном порядке, с перекрытием",
    );
    assert.strictEqual(
      describeParts(parts, en, "en"),
      "fake hello of www.google.com, cut at the beginning and in the site name, in reverse order, with an overlap",
    );
    assert.strictEqual(describeParts([], tr, "ru"), "");
    assert.strictEqual(describeParts(undefined, tr, "ru"), "");
  });

  it("the memory card finds the same words by the id", () => {
    const rows = [row("golden:3", "golden", { parts: [{ kind: "fake", arg: "vk.com" }] })];
    assert.strictEqual(describeId("golden:3", rows, tr, "ru"), "поддельное приветствие vk.com");
    assert.strictEqual(describeId("golden:4", rows, tr, "ru"), "");
  });
});

describe("the reason of a refusal", () => {
  const RU: [string, string, string][] = [
    ["incoming", "--in-range", "Меняет входящие пакеты. firc так не умеет"],
    ["handshake", "synack", "Меняет установление соединения так, как firc не умеет (synack)"],
    ["function", "luaexec", "Функция luaexec в firc не поддерживается"],
    ["argument", "ip_id=rnd", "Не подходит параметр ip_id=rnd"],
    ["file", "tls_sochi.bin", "Нужен файл tls_sochi.bin"],
    ["nfqws1", "", "Это стратегия nfqws1. Нужна для nfqws2, с параметром --lua-desync"],
    ["breaks", "ip_ttl=64", "Соединения перестали бы открываться (ip_ttl=64)"],
    ["no_tls", "", "Здесь нет стратегии для сайтов по HTTPS"],
    ["no_quic", "multisplit", "Для QUIC multisplit ничего не делает"],
    [
      "no_uplink",
      "tunvless1",
      "Маршрут десинк-туннеля tunvless1 на роутере ещё не готов. Попробуйте чуть позже",
    ],
    ["no_doh", "", "На роутере не работает DNS over HTTPS, без него сайт не проверить"],
    ["http", "", "Только для сайтов без шифрования (порт 80). firc так не умеет"],
    ["gap", "3", "В номерах strategy= пропуск: 3"],
    ["number", "strategy=65", "Не подходит номер strategy=65"],
    ["stages", "16", "Слишком много действий в одной стратегии, можно не больше 16"],
    ["hex_long", "", "Строка 0x… слишком длинная, загрузите её файлом"],
    ["value", "pos=x", "Не подходит значение pos=x"],
    ["text_long", "65536", "Слишком много текста или стратегий за один раз, предел: 65536"],
    [
      "several",
      "2",
      "В файле несколько стратегий (2). Удалите его и вставьте текст через «Добавить»",
    ],
    ["other", "", "firc не может это выполнить: why"],
    [
      "name",
      "Bad",
      "Имя не подходит: можно a–z, 0–9, «-» и «_», не больше 32 символов, первой буква или цифра",
    ],
    ["taken", "mine", "Имя mine уже занято"],
    ["same", "golden:3", "Такая же уже есть: Golden №3"],
    ["room", "2", "Можно хранить не больше 64 своих стратегий, лишних: 2"],
    ["quic_room", "1", "Своих стратегий для QUIC может быть не больше 21, лишних: 1"],
    ["used", "one, two", "Сначала удалите стратегии, которым нужен этот файл: one, two"],
    ["shipped", "zero_256", "Файл zero_256 входит в firc, заменить его нельзя"],
    ["size", "9000", "Размер файла должен быть от 1 до 8192 байт"],
    ["files_full", "", "Можно хранить не больше 32 файлов"],
    ["io", "", "Роутер не смог это прочитать или записать: why"],
    ["running", "", "Идёт другая проверка"],
  ];

  it("every code has a Russian text with its argument", () => {
    for (const [code, arg, text] of RU) {
      assert.strictEqual(reasonText(code, arg, "why", tr), text, code);
    }
  });

  it("no code of the daemon's closed set is missing here", () => {
    const closed =
      "incoming handshake function argument file nfqws1 breaks no_tls no_quic no_doh no_uplink http gap number " +
      "stages hex_long value text_long several other name taken same room quic_room used shipped size files_full io running";
    assert.deepStrictEqual([...new Set(RU.map(([code]) => code))].sort(), closed.split(" ").sort());
  });

  it("a missing argument leaves no empty brackets or tail", () => {
    for (const [code] of RU) {
      const text = reasonText(code, "", "why", tr);
      assert.doesNotMatch(text, /\(\)|\{|: $|\s$| {2}|не $/, code);
    }
    assert.strictEqual(
      reasonText("breaks", undefined, "why", tr),
      "Соединения перестали бы открываться",
    );
  });

  it("an unknown code or none shows the daemon's text", () => {
    assert.strictEqual(
      reasonText("brand_new", "x", "the daemon's words", tr),
      "the daemon's words",
    );
    assert.strictEqual(reasonText("", "", "the daemon's words", tr), "the daemon's words");
  });
});

describe("the status of an own strategy", () => {
  const own = (extra: Partial<StrategyRow> = {}) => row("user:mine", "user", extra);
  const stats = (tried: number, won: number, names: string[] = []) => ({
    stats: { tried, won, names },
  });
  const ru2 = (extra: Partial<StrategyRow>, running = true) =>
    statusOf(own(extra), running, tr, "ru");

  it("a win is green and names three sites and the rest by number", () => {
    assert.deepStrictEqual(ru2(stats(9, 5, ["a.ru", "b.ru", "c.ru", "d.ru"])), {
      tone: "good",
      text: "Открывает: a.ru, b.ru, c.ru и ещё 2",
    });
    assert.deepStrictEqual(ru2(stats(3, 2, ["a.ru", "b.ru"])), {
      tone: "good",
      text: "Открывает: a.ru, b.ru",
    });
    assert.strictEqual(ru2(stats(3, 2)).text, "Открывает сайтов: 2");
  });

  it("results without a win are red, in the right form of the noun", () => {
    const text = (n: number) => ru2(stats(n, 0)).text;
    assert.strictEqual(ru2(stats(4, 0)).tone, "bad");
    assert.strictEqual(text(1), "Пробовалась на 1 сайте, он не открылся");
    assert.strictEqual(text(2), "Пробовалась на 2 сайтах, ни один не открылся");
    assert.strictEqual(text(5), "Пробовалась на 5 сайтах, ни один не открылся");
    assert.strictEqual(text(11), "Пробовалась на 11 сайтах, ни один не открылся");
    assert.strictEqual(text(21), "Пробовалась на 21 сайте, ни один не открылся");
    assert.strictEqual(
      statusOf(own(stats(1, 0)), true, en, "en").text,
      "Tried on 1 site, it did not open",
    );
  });

  it("no result is grey", () => {
    assert.deepStrictEqual(ru2(stats(0, 0)), {
      tone: "idle",
      text: "За последние сутки не пробовалась",
    });
  });

  it("without a running tunnel it says where results come from, whatever it had", () => {
    assert.deepStrictEqual(ru2(stats(3, 2, ["a.ru"]), false), {
      tone: "idle",
      text: "Результаты видны, когда туннель включён",
    });
  });

  it("a file that cannot be used is amber with the reason, tunnel or not", () => {
    const bad = { error: "needs the file x.bin", code: "file", arg: "x.bin" };
    for (const running of [true, false]) {
      assert.deepStrictEqual(ru2({ ...bad, ...stats(3, 2, ["a.ru"]) }, running), {
        tone: "warn",
        text: "Нужен файл x.bin",
      });
    }
  });

  it("a saved file over the limit speaks of its own text, not of a paste", () => {
    const long = { code: "text_long", arg: "16384", error: "text over the limit of 16384 bytes" };
    assert.strictEqual(
      ru2(long).text,
      "Текст стратегии слишком длинный, можно не больше 16384 байт",
    );
  });

  it("only pinned is grey and says its results do not count", () => {
    assert.deepStrictEqual(ru2({ groups: ["Discord"], ...stats(0, 0) }), {
      tone: "idle",
      text: "Закреплена в группе «Discord», результаты по закреплённым не считаются",
    });
    assert.strictEqual(
      ru2({ groups: ["Discord", "Игры"] }).text,
      "Закреплена в группах «Discord», «Игры», результаты по закреплённым не считаются",
    );
  });

  it("the pin is added to every other line", () => {
    const pinned = { groups: ["Discord"] };
    const text = (extra: Partial<StrategyRow>, running = true) =>
      ru2({ ...pinned, ...extra }, running).text;
    assert.strictEqual(
      text(stats(1, 1, ["a.ru"])),
      "Открывает: a.ru. Закреплена в группе «Discord»",
    );
    assert.strictEqual(
      text(stats(4, 0)),
      "Пробовалась на 4 сайтах, ни один не открылся. Закреплена в группе «Discord»",
    );
    assert.strictEqual(
      text({}, false),
      "Результаты видны, когда туннель включён. Закреплена в группе «Discord»",
    );
    assert.strictEqual(
      text({ code: "file", arg: "x.bin", error: "e" }),
      "Нужен файл x.bin. Закреплена в группе «Discord»",
    );
    assert.strictEqual(
      ru2({ groups: [""], ...stats(1, 1, ["a.ru"]) }).text,
      "Открывает: a.ru. Закреплена в группе «без названия»",
    );
  });
});

describe("the sites of an opened row", () => {
  const sites = (won: number, names: string[]) =>
    allSites(row("user:mine", "user", { stats: { tried: 60, won, names } }), tr);
  const many = Array.from({ length: 32 }, (_, i) => `s${i}.ru`);

  it("a list shorter than the count is called the latest and says how many are left out", () => {
    assert.strictEqual(sites(50, many), `Последние сайты: ${many.join(", ")} и ещё 18`);
    assert.strictEqual(sites(9, ["a.ru", "b.ru"]), "Последние сайты: a.ru, b.ru и ещё 7");
  });

  it("only a complete list is called all the sites", () => {
    assert.strictEqual(
      sites(4, ["a.ru", "b.ru", "c.ru", "d.ru"]),
      "Все сайты: a.ru, b.ru, c.ru, d.ru",
    );
  });

  it("says nothing when the status already names every site, or there are no names", () => {
    assert.strictEqual(sites(3, ["a.ru", "b.ru", "c.ru"]), "");
    assert.strictEqual(sites(5, []), "");
    assert.strictEqual(allSites(row("user:mine", "user"), tr), "");
  });
});

describe("a refused request", () => {
  it("names the groups that pin the strategy by the code, not by the English text", () => {
    assert.strictEqual(
      refusalReason('{"error":"reworded","code":"used","arg":"Streaming, Games"}', tr),
      "Стратегия закреплена, сначала уберите её из правил групп: Streaming, Games",
    );
    assert.strictEqual(
      refusalReason('{"error":"reworded","code":"used","arg":""}', tr),
      "Стратегия закреплена, сначала уберите её из правил групп",
    );
  });

  it("never puts the name of the strategy where an argument belongs", () => {
    const refused = (code: string) =>
      refusalReason(`{"error":"why","code":"${code}","arg":"","name":"mine"}`, tr);
    for (const code of "function argument value breaks file gap number stages handshake room used same".split(
      " ",
    )) {
      assert.doesNotMatch(refused(code), /mine/, code);
    }
    assert.strictEqual(refused("function"), "Использует функцию, которая в firc не поддерживается");
  });

  it("over the limit of one strategy says so, and over all of them says the whole", () => {
    const long = (extra: string) =>
      refusalReason(`{"error":"e","code":"text_long","arg":"16384"${extra}}`, tr);
    assert.strictEqual(
      long(',"name":"mine"'),
      "Текст стратегии слишком длинный, можно не больше 16384 байт",
    );
    assert.strictEqual(long(""), "Слишком много текста или стратегий за один раз, предел: 16384");
  });

  it("is worded by its code, and a taken name is named even without an argument", () => {
    assert.strictEqual(
      refusalReason('{"error":"e","code":"taken","arg":"","name":"mine"}', tr),
      "Имя mine уже занято",
    );
    assert.strictEqual(
      refusalReason('{"error":"e","code":"room","arg":"1"}', tr),
      "Можно хранить не больше 64 своих стратегий, лишних: 1",
    );
  });

  it("names the tunnel it was about, and does without a name when there is none", () => {
    const refusal = '{"error":"e","code":"value","arg":"tunnel"}';
    assert.strictEqual(
      refusalReason(refusal, tr, "Второй"),
      "Туннель Второй выключен или удалён, подбор не начат",
    );
    assert.strictEqual(
      refusalReason(refusal, tr),
      "Десинк-туннель выключен или удалён, подбор не начат",
    );
    assert.strictEqual(
      refusalReason('{"error":"e","code":"room","arg":"1"}', tr, "Второй"),
      "Можно хранить не больше 64 своих стратегий, лишних: 1",
    );
  });

  it("without a code or JSON shows what came", () => {
    assert.strictEqual(
      refusalReason('{"error":"tunnels are not running"}', tr),
      "tunnels are not running",
    );
    assert.strictEqual(refusalReason("Bad Gateway", tr), "Bad Gateway");
    assert.strictEqual(refusalReason('{"x":1}', tr), '{"x":1}');
  });

  it("of a file names the strategies that use it, and the rule for file names", () => {
    assert.strictEqual(
      fileReason('{"error":"in use","code":"used","arg":"one, two","usedBy":["one","two"]}', tr),
      "Сначала удалите стратегии, которым нужен этот файл: one, two",
    );
    assert.strictEqual(
      fileReason('{"error":"e","code":"name","arg":"имя.bin"}', tr),
      "Имя файла не подходит: можно латинские буквы, цифры, «.», «_» и «-», не больше 64 символов",
    );
    assert.strictEqual(
      fileReason('{"error":"e","code":"size","arg":"9000"}', tr),
      "Размер файла должен быть от 1 до 8192 байт",
    );
  });
});
