import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };

const {
  cellView,
  siteView,
  foundText,
  progressText,
  resultText,
  estimateText,
  leftText,
  untickQuicText,
  untickText,
  otherText,
  otherKind,
  unsentText,
  searchLine,
  searchResult,
  lastSearch,
  nextSet,
  alikeText,
} = await import("../../src/modules/tunnels/strategy-check-text.ts");

const tr = (key: string) => {
  assert.ok(key in ru, `no Russian for ${key}`);
  return (ru as Record<string, string>)[key];
};
const en = (key: string) => key.replace(" (2-4)", "");

const base = (state: string) => ({ state, opened: 0, tried: 3 }) as any;
const site = (state: string, host = "a.ru") => ({ host, tcp: base(state) }) as any;
const quic = (state: string, host = "a.ru") => ({ host, quic: base(state) }) as any;
const cell = (state: string, opened = 0, tried = 0) => ({ state, opened, tried }) as any;

describe("the words of the strategy check", () => {
  it("a cell says how often it opened, or why there is no number", () => {
    const closed = base("closed");
    const said = (c: any, running = false) => {
      const { tone, text } = cellView(c, closed, running, tr);
      return [tone, text];
    };
    assert.deepStrictEqual(said(cell("end", 3, 3)), ["good", "3 из 3"]);
    assert.deepStrictEqual(said(cell("end", 2, 3)), ["good", "2 из 3"]);
    assert.deepStrictEqual(said(cell("end", 1, 3)), ["warn", "1 из 3"]);
    assert.deepStrictEqual(said(cell("end", 0, 1)), ["bad", "не открыла"]);
    assert.deepStrictEqual(said(cell("unsent")), ["warn", "не применилась"]);
    assert.deepStrictEqual(said(cell("noconn")), ["idle", "не отвечает"]);
    assert.deepStrictEqual(said(cell("noconn", 0, 2)), ["idle", "не отвечает"]);
    assert.deepStrictEqual(said(cell("noconn", 2, 2)), ["good", "2 из 2"]);
    assert.deepStrictEqual(said(cell("unsent", 2, 2)), ["good", "2 из 2"]);
    assert.deepStrictEqual(said(cell("unsent", 1, 2)), ["warn", "1 из 2"]);
    assert.deepStrictEqual(said(cell("unsent", 0, 2)), ["warn", "не применилась"]);
    assert.deepStrictEqual(said(cell("noconn", 1, 2)), ["warn", "1 из 2"]);
    assert.deepStrictEqual(said(cell("noconn", 1, 2), true), ["warn", "1 из 2"]);
    assert.deepStrictEqual(said(cell("wait"), true), ["wait", "ждёт проверки"]);
    assert.deepStrictEqual(said(cell("run"), true), ["run", "проверяется"]);
    assert.deepStrictEqual(said(cell("run", 1, 1), true), ["run", "1 из 1"]);
    assert.deepStrictEqual(said(cell("wait")), ["idle", "не проверена"]);
    assert.deepStrictEqual(said(cell("run", 1, 1)), ["warn", "1 из 1"]);
    assert.deepStrictEqual(said(cell("run")), ["idle", "не проверена"]);
  });

  it("a strategy that was not applied names both reasons, and only when a cell says so", () => {
    const said = (cells: any[], t = tr) =>
      unsentText(
        { sites: [site("closed"), site("open")], rows: [{ n: 1, proto: "tcp", cells }] } as any,
        t,
      );
    assert.strictEqual(
      said([cell("unsent"), cell("wait")]),
      "Не применилась: стратегия не подходит этому сайту или пути до него, либо роутер не смог отправить пакеты",
    );
    assert.strictEqual(
      said([cell("unsent"), cell("wait")], en),
      "Not applied: the strategy does not fit this site or the path to it, or the router could not send the packets",
    );
    assert.strictEqual(cellView(cell("unsent"), base("closed"), false, en).text, "not applied");
    assert.strictEqual(said([cell("noconn"), cell("wait")]), "");
    assert.strictEqual(said([cell("unsent", 2, 2), cell("wait")]), "");
    assert.strictEqual(said([cell("end", 0, 1), cell("unsent")]), "");
    assert.strictEqual(unsentText(null, tr), "");
    const mixed = { host: "a.ru", tcp: base("open"), quic: base("closed") };
    const rows = [{ n: 1, proto: "quic", cells: [cell("unsent")] }];
    assert.notStrictEqual(unsentText({ sites: [mixed], rows } as any, tr), "");
    assert.strictEqual(
      unsentText({ sites: [mixed], rows: [{ ...rows[0], proto: "tcp" }] } as any, tr),
      "",
    );
  });

  it("a cell of a site that is not checked holds a dash, whatever the check does", () => {
    for (const state of ["open", "silent", "no_address", "no_dns"]) {
      for (const running of [true, false]) {
        assert.strictEqual(cellView(cell("wait"), base(state), running, tr).text, "–", state);
      }
    }
  });

  it("the row without a strategy says how each site behaves", () => {
    const said = (state: string, running = true) => siteView(site(state), "tcp", running, tr).text;
    assert.strictEqual(said("closed"), "закрыт");
    assert.strictEqual(said("open"), "открывается и так");
    assert.strictEqual(said("silent"), "не отвечает");
    assert.strictEqual(said("unsent"), "роутер не смог отправить");
    assert.strictEqual(said("no_address"), "адрес не найден");
    assert.strictEqual(said("no_dns"), "DNS не ответил");
    assert.strictEqual(said("wait"), "проверяется");
    assert.strictEqual(said("wait", false), "не проверен");
  });

  it("over QUIC a site that stays closed may just have no HTTP/3", () => {
    const said = (state: string) => siteView(quic(state), "quic", true, tr).text;
    assert.strictEqual(said("closed"), "закрыт или без HTTP/3");
    assert.strictEqual(said("silent"), "без HTTP/3");
    assert.strictEqual(said("open"), "открывается и так");
    assert.strictEqual(said("no_address"), "адрес не найден");
    assert.strictEqual(said("wait"), "проверяется");
  });

  it("what was found is counted with the right Russian endings", () => {
    const said = (n: number, fit: number) => foundText(n, fit, tr, "ru");
    assert.strictEqual(said(5, 3), "Нашли 5 стратегий, подходят 3");
    assert.strictEqual(said(1, 1), "Нашли 1 стратегию, подходит 1");
    assert.strictEqual(said(22, 21), "Нашли 22 стратегии, подходит 21");
    assert.strictEqual(said(12, 0), "Нашли 12 стратегий, ни одна не подходит");
    assert.strictEqual(foundText(1, 1, en, "en"), "Found 1 strategy, 1 fits");
    assert.strictEqual(foundText(5, 3, en, "en"), "Found 5 strategies, 3 fit");
  });

  it("the progress counts the ready ones", () => {
    const said = (n: number, total: number) => progressText(n, total, tr, "ru");
    assert.strictEqual(said(1, 3), "Проверяем: 1 из 3 готова");
    assert.strictEqual(said(2, 3), "Проверяем: 2 из 3 готовы");
    assert.strictEqual(said(0, 105), "Проверяем: 0 из 105 готово");
    assert.strictEqual(said(11, 105), "Проверяем: 11 из 105 готово");
  });

  const result = (extra: object) =>
    resultText(
      {
        state: "done",
        works: 0,
        total: 3,
        judged: 3,
        sites: [site("closed"), site("closed", "b.ru")],
        ...extra,
      } as any,
      tr,
      "ru",
    );

  it("a finished check says how many work", () => {
    assert.strictEqual(result({ works: 2 }), "Работают 2 из 3");
    assert.strictEqual(result({ works: 1 }), "Работает 1 из 3");
    assert.strictEqual(result({}), "Не подошла ни одна из 3");
    assert.strictEqual(result({ works: 1, total: 1 }), "Стратегия работает");
    assert.strictEqual(result({ total: 1 }), "Стратегия не подошла");
  });

  it("when nothing works over QUIC the site may just have no HTTP/3", () => {
    const sites = [{ ...site("closed"), ...quic("closed") }];
    const why = "Возможно, у сайта просто нет HTTP/3";
    assert.strictEqual(result({ sites }), `Не подошла ни одна из 3. ${why}`);
    assert.strictEqual(result({ sites, total: 1 }), `Стратегия не подошла. ${why}`);
    assert.strictEqual(
      result({ sites, judged: 1 }),
      `Не подошла ни одна из 1, ещё 2 проверить не удалось. ${why}`,
    );
    assert.strictEqual(result({ sites, works: 1 }), "Работает 1 из 3");
    assert.strictEqual(
      result({ sites: [{ ...site("closed"), ...quic("silent") }] }),
      "Не подошла ни одна из 3",
    );
  });

  it("only strategies with a verdict are counted, and the rest is named", () => {
    assert.strictEqual(
      result({ judged: 1 }),
      "Не подошла ни одна из 1, ещё 2 проверить не удалось",
    );
    assert.strictEqual(
      result({ judged: 1, works: 1 }),
      "Работает 1 из 1, ещё 2 проверить не удалось",
    );
    const said = (o: object) =>
      resultText({ state: "done", total: 3, sites: [site("closed")], ...o } as any, en, "en");
    assert.strictEqual(
      said({ judged: 2, works: 0 }),
      "None of 2 helps, 1 more could not be checked",
    );
    assert.strictEqual(said({ judged: 2, works: 2 }), "2 of 2 work, 1 more could not be checked");
  });

  it("sites that open anyway prove nothing and another one is asked for", () => {
    const open = [site("open"), site("open", "b.ru")];
    assert.strictEqual(
      result({ sites: open, judged: 0 }),
      "Выбранные сайты открываются и без стратегии. Выберите другой сайт, который у вас не открывается",
    );
    assert.strictEqual(
      result({ sites: [site("open")], judged: 0 }),
      "a.ru открывается и без стратегии. Выберите другой сайт, который у вас не открывается",
    );
    const none = "Проверить не получилось, причины в таблице";
    assert.strictEqual(result({ sites: [site("open"), site("silent")], judged: 0 }), none);
    assert.strictEqual(result({ judged: 0 }), none);
    const mixed = { ...site("open"), ...quic("silent") };
    assert.strictEqual(result({ sites: [mixed], judged: 0 }), none);
    assert.match(result({ sites: [{ ...mixed, ...quic("open") }], judged: 0 }), /^a\.ru открыв/);
  });

  it("a check that did not end by itself says so and how many were tried", () => {
    assert.strictEqual(
      result({ state: "stopped", works: 1, judged: 2 }),
      "Проверка остановлена, проверено 2 из 3. Работает 1",
    );
    assert.strictEqual(
      result({ state: "stopped", judged: 0, sites: [site("wait")] }),
      "Проверка остановлена, проверено 0 из 3",
    );
    assert.strictEqual(
      result({ state: "timeout", judged: 2 }),
      "Проверка не уложилась в срок, проверено 2 из 3",
    );
    assert.strictEqual(
      result({ state: "failed", works: 2, judged: 2 }),
      "Проверка прервалась, проверено 2 из 3. Работают 2",
    );
    assert.strictEqual(
      result({ state: "uplink_changed", works: 1, judged: 2 }),
      "Проверка прервалась: десинк-туннель выключили или сменился его выход, проверено 2 из 3. Работает 1",
    );
  });

  it("the time before the start and the time left are rounded up", () => {
    const before = (s: number) => estimateText(s, tr);
    assert.strictEqual(before(15), "Проверка займёт около минуты и не затронет работающий туннель");
    assert.strictEqual(before(60), before(15));
    assert.strictEqual(before(61), "Проверка займёт около 2 мин и не затронет работающий туннель");
    assert.strictEqual(leftText(0, tr), "");
    assert.strictEqual(leftText(21, tr), "Осталось около 30 с");
    assert.strictEqual(leftText(55, tr), "Осталось около 1 мин");
    assert.strictEqual(leftText(61, tr), "Осталось около 2 мин");
  });

  it("too many ticks say how many to take away", () => {
    const said = (over: number, free: number) => untickText(over, free, tr, "ru");
    const lead = "Можно хранить не больше 64 своих стратегий, свободно";
    assert.strictEqual(said(1, 2), `${lead} 2. Снимите 1 галочку`);
    assert.strictEqual(said(3, 0), `${lead} 0. Снимите 3 галочки`);
    assert.strictEqual(said(76, 29), `${lead} 29. Снимите 76 галочек`);
    assert.strictEqual(
      untickText(2, 1, en, "en"),
      "At most 64 own strategies can be kept, free places: 1. Take away 2 ticks",
    );
  });

  it("too many ticks for QUIC say so apart", () => {
    const said = (over: number, free: number) => untickQuicText(over, free, tr, "ru");
    const lead = "Своих стратегий для QUIC может быть не больше 21, свободно";
    assert.strictEqual(said(1, 7), `${lead} 7. Снимите 1 галочку`);
    assert.strictEqual(said(2, 0), `${lead} 0. Снимите 2 галочки`);
    assert.strictEqual(said(5, 1), `${lead} 1. Снимите 5 галочек`);
    assert.strictEqual(
      untickQuicText(2, 1, en, "en"),
      "At most 21 own strategies can be for QUIC, free places: 1. Take away 2 ticks",
    );
  });

  it("another check and a running search are told apart", () => {
    const check = { sites: [site("closed", "rutracker.org")], done: 120, total: 331 } as any;
    assert.strictEqual(otherText(check, tr), "Идёт другая проверка");
    assert.strictEqual(
      otherText({ ...check, mode: "find" }, tr),
      "Идёт подбор для rutracker.org: 120 из 331",
    );
    assert.strictEqual(otherKind(check, tr), "Идёт другая проверка");
    assert.strictEqual(otherKind({ ...check, mode: "find" }, tr), "Идёт подбор для rutracker.org");
  });

  const hunt = (extra: object = {}) =>
    ({
      mode: "find",
      state: "running",
      done: 120,
      total: 331,
      sites: [site("closed", "rutracker.org")],
      ...extra,
    }) as any;

  it("a running search says its site, how far it is and how many it found", () => {
    assert.strictEqual(
      searchLine(hunt(), 3, tr),
      "Идёт подбор для rutracker.org: 120 из 331, найдено 3",
    );
    assert.strictEqual(
      searchLine(hunt(), 3, en),
      "A search for rutracker.org is running: 120 of 331, 3 found",
    );
    assert.strictEqual(
      searchLine(hunt({ done: 0, total: 0 }), 0, tr),
      "Идёт подбор для rutracker.org",
    );
    assert.strictEqual(otherText(hunt({ done: 0, total: 0 }), tr), "Идёт подбор для rutracker.org");
  });

  it("each end of a search has words of its own", () => {
    const said = (found: number, extra: object, t = tr) =>
      searchResult(hunt({ state: "done", found, ...extra }), t);
    const all = { done: 331 };
    assert.strictEqual(said(0, { ...all, end: "none" }), "Прошли все 331, ничего не подошло");
    assert.strictEqual(said(2, { ...all, end: "none" }), "Прошли все 331, найдено 2");
    assert.strictEqual(
      said(12, { end: "enough" }),
      "Нашлись стратегии 10 разных видов, этого достаточно, найдено 12",
    );
    assert.strictEqual(
      said(3, { end: "turned" }),
      "Сайт перестал отвечать даже на то, что раньше работало. Проверено 120 из 331, найдено 3",
    );
    assert.strictEqual(
      said(1, { end: "unsent" }),
      "Роутер не смог отправить десять стратегий подряд. Проверено 120 из 331, найдено 1",
    );
    assert.strictEqual(
      said(0, { end: "unsent", sites: [site("unsent")] }),
      "Роутер не смог ничего отправить этому сайту",
    );
    assert.strictEqual(
      said(0, { end: "silent" }),
      "Сайт не отвечает, соединения с ним не открываются. Проверено 120 из 331",
    );
    assert.strictEqual(
      said(3, { state: "stopped" }),
      "Подбор остановлен. Проверено 120 из 331, найдено 3",
    );
    assert.strictEqual(
      said(0, { state: "timeout" }),
      "Подбор не уложился в срок. Проверено 120 из 331",
    );
    assert.strictEqual(said(0, { state: "failed" }), "Подбор прервался. Проверено 120 из 331");
    assert.strictEqual(
      said(3, { state: "uplink_changed" }),
      "Подбор прервался: десинк-туннель выключили или сменился его выход. Проверено 120 из 331, найдено 3",
    );
    assert.strictEqual(said(0, { state: "stopped", done: 0, total: 0 }), "Подбор остановлен");
    assert.strictEqual(said(0, { ...all, end: "none" }, en), "All 331 were tried, none helped");
  });

  it("a QUIC search is told by its QUIC column, and a site that never answers may have no HTTP/3", () => {
    const said = (state: string, end: string, found = 0, t = tr) =>
      searchResult(
        hunt({ state: "done", end, found, done: 105, total: 105, sites: [quic(state, "a.ru")] }),
        t,
      );
    const why = "a.ru не отвечает по QUIC. Возможно, у сайта просто нет HTTP/3, ищите по HTTPS";
    assert.strictEqual(said("silent", "silent"), why);
    assert.strictEqual(said("closed", "none"), why);
    assert.strictEqual(
      said("closed", "none", 0, en),
      "a.ru does not answer over QUIC. The site may just have no HTTP/3, search over HTTPS",
    );
    assert.strictEqual(said("closed", "silent"), why);
    assert.strictEqual(
      said("closed", "silent", 4),
      "Сайт не отвечает, соединения с ним не открываются. Проверено 105 из 105, найдено 4",
    );
    assert.strictEqual(said("closed", "none", 2), "Прошли все 105, найдено 2");
    assert.strictEqual(
      said("open", "none"),
      "a.ru открывается и без стратегии. Выберите другой сайт, который у вас не открывается",
    );
    assert.strictEqual(said("no_address", "none"), "Адрес a.ru не найден. Проверьте имя сайта");
    assert.strictEqual(said("unsent", "unsent"), "Роутер не смог ничего отправить этому сайту");
    assert.strictEqual(
      searchResult(
        hunt({ state: "stopped", found: 1, done: 40, total: 105, sites: [quic("closed", "a.ru")] }),
        tr,
      ),
      "Подбор остановлен. Проверено 40 из 105, найдено 1",
    );
  });

  it("the next search is by the other protocol or by the full set, else there is none", () => {
    const next = (set: any, sites: any[], extra: object = {}) =>
      nextSet(hunt({ state: "done", end: "none", found: 0, sites, ...extra }), set);
    assert.strictEqual(next("quick", [site("closed", "a.ru")]), "full");
    assert.strictEqual(next("quick", [site("closed", "a.ru")], { found: 1 }), "");
    assert.strictEqual(next("full", [site("closed", "a.ru")]), "");
    assert.strictEqual(next("quic", [quic("silent", "a.ru")], { end: "silent" }), "quick");
    assert.strictEqual(next("quic", [quic("closed", "a.ru")]), "quick");
    for (const set of ["quick", "full"]) {
      assert.strictEqual(next(set, [site("open", "a.ru")]), "quic", set);
    }
    assert.strictEqual(next("quic", [quic("open", "a.ru")]), "");
    assert.strictEqual(next("quick", [site("open", "a.ru")], { state: "failed" }), "");
    assert.strictEqual(next("quick", [site("silent", "a.ru")], { end: "silent" }), "");
    assert.strictEqual(next("quick", [{ host: "a.ru" }], { state: "failed" }), "");
  });

  it("a search cut before its first try has no column, and is told by its state", () => {
    const said = (state: string) =>
      searchResult(hunt({ state, found: 0, done: 0, total: 0, sites: [{ host: "a.ru" }] }), tr);
    assert.strictEqual(said("failed"), "Подбор прервался");
    assert.strictEqual(
      said("uplink_changed"),
      "Подбор прервался: десинк-туннель выключили или сменился его выход",
    );
  });

  it("the last search is named by its site, and by QUIC when it was one", () => {
    assert.strictEqual(lastSearch("a.ru", false, tr), "Прошлый подбор для a.ru");
    assert.strictEqual(lastSearch("a.ru", true, tr), "Прошлый подбор для a.ru по QUIC");
    assert.strictEqual(lastSearch("a.ru", true, en), "The last search for a.ru over QUIC");
  });

  it("the last search names its tunnel when it is told", () => {
    assert.strictEqual(
      lastSearch("a.ru", false, tr, "Второй"),
      "Прошлый подбор для a.ru через туннель Второй",
    );
    assert.strictEqual(
      lastSearch("a.ru", true, en, "Second"),
      "The last search for a.ru over QUIC through the tunnel Second",
    );
  });

  it("a site that opens anyway or has no address ends the search with that", () => {
    const said = (state: string, end: string) =>
      searchResult(hunt({ state: "done", end, sites: [site(state, "a.ru")] }), tr);
    assert.strictEqual(
      said("open", "none"),
      "a.ru открывается по HTTPS и без стратегии. Поищите по QUIC или выберите другой сайт, который у вас не открывается",
    );
    assert.strictEqual(said("no_address", "none"), "Адрес a.ru не найден. Проверьте имя сайта");
    assert.strictEqual(
      said("no_dns", "none"),
      "Не удалось узнать адрес a.ru: ни один сервер DNS over HTTPS не ответил",
    );
    assert.strictEqual(
      said("silent", "silent"),
      "Сайт не отвечает, соединения с ним не открываются",
    );
  });

  it("finds of one kind are counted with the right endings", () => {
    const said = (n: number) => alikeText(n, tr, "ru");
    assert.deepStrictEqual(
      [said(1), said(3), said(5)],
      ["ещё 1 похожая", "ещё 3 похожие", "ещё 5 похожих"],
    );
    assert.strictEqual(alikeText(1, en, "en"), "1 more similar strategy");
    assert.strictEqual(alikeText(4, en, "en"), "4 more similar strategies");
  });
});
