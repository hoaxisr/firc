import { expect, test, type Page } from "@playwright/test";

import { addButton, calm, setup, spill } from "./pages/StrategiesPage";
import { tunnel } from "./pages/TunnelsPage";

type Options = Parameters<typeof setup>[1];

async function open(page: Page, options: Options = {}) {
  const ui = await setup(page, { locale: "ru", steps: 0, ...options });
  const { section, dialog } = ui;
  return {
    ...ui,
    find: section.locator("[data-strategies-find]"),
    site: dialog.locator("input.site"),
    main: dialog.locator("[data-find-button]"),
    summary: dialog.locator("[data-search-summary]"),
    said: dialog.locator("[data-said]"),
    notes: dialog.locator(".notes"),
    line: section.locator("[data-search-line]"),
    name: (n: number) => ui.candidate(n).locator("input.name"),
  };
}

type Ui = Awaited<ReturnType<typeof open>>;

async function search(ui: Ui, host = "rutracker.org", set = "Быстро") {
  await ui.find.click();
  await ui.site.fill(host);
  await ui.dialog.getByRole("radio", { name: set }).check();
  await ui.main.click();
  await expect(ui.main).toHaveText("Остановить");
}

const elsewhere = (ui: Ui, find = "quick") => ui.begin({ sites: ["rutracker.org"], find });

test.describe("The dialog that finds strategies", () => {
  test("the time is a range before the start and the daemon's own after it", async ({ page }) => {
    const ui = await open(page);
    await ui.find.click();
    await expect(ui.site).toBeFocused();
    await expect(ui.site).toHaveValue("youtube.com");
    await expect(ui.dialog.getByRole("radio", { name: /^Быстро/ })).toBeChecked();
    await expect(ui.dialog.locator(".set")).toHaveText([
      /^\s*HTTPS \(TCP\)\s*$/,
      /^\s*QUIC \(HTTP\/3\)\s*около 100 стратегий, примерно от 1 до 6 минут$/,
      /^\s*Быстро\s*известные стратегии, примерно от 1 до 12 минут$/,
      /^\s*Полностью\s*тысячи вариантов, примерно от 11 минут до 2 часов$/,
    ]);
    await expect(ui.notes).toHaveText("Работающий туннель это не затрагивает");
    await ui.site.fill("https://RuTracker.org/forum");
    await ui.dialog.getByRole("radio", { name: "Полностью" }).check();
    await ui.site.press("Enter");
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org");
    expect(ui.asked("POST", "/strategy-check").map((r) => r.body)).toEqual([
      { sites: ["rutracker.org"], find: "full", tunnel: "dsy" },
    ]);
    await expect(ui.site).toBeDisabled();
    const seen = ui.asked("GET", "/strategy-check").length;
    await expect.poll(() => ui.asked("GET", "/strategy-check").length).toBeGreaterThan(seen + 1);
    await expect(ui.notes).not.toContainText("Осталось");
    ui.advance(1 + 9);
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 1523 из 3045, найдено 9");
    await expect(ui.notes.locator("> div")).toHaveText([
      "Осталось около 45 мин",
      "Работающий туннель это не затрагивает",
      "Окно можно закрыть, подбор продолжится",
      "Чтобы добавить найденное, остановите подбор",
    ]);
  });

  test("the finds come best first, alike ones under one line, three ticked, and are added", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(1 + 8);
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 147 из 331, найдено 4");
    expect(await ui.order()).toEqual([3, 2, 4]);
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "true");
    await expect(ui.notes).toContainText("Чтобы добавить найденное, остановите подбор");
    ui.advance(10);
    await expect(ui.summary).toHaveText("Прошли все 331, найдено 7");
    expect(await ui.order()).toEqual([3, 2, 4, 6, 7]);
    await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(0);
    await expect(ui.candidate(3)).toContainText("Такая же уже есть: Golden №5");
    await expect(ui.tick(3)).toBeDisabled();
    await expect(ui.tick(3)).not.toBeChecked();
    for (const n of [2, 4, 6]) await expect(ui.tick(n)).toBeChecked();
    await expect(ui.candidate(2).locator("td.c")).toHaveText(/^\s*3 из 3\s*340 мс\s*$/);
    const fold = ui.candidate(4).getByRole("button", { name: "ещё 2 похожие" });
    await expect(fold).toHaveAttribute("aria-expanded", "false");
    await fold.click();
    await expect(fold).toHaveAttribute("aria-expanded", "true");
    expect(await ui.order()).toEqual([3, 2, 4, 5, 1, 6, 7]);
    await expect(ui.tick(5)).not.toBeChecked();
    await expect(ui.candidate(5).locator("td.c")).toHaveText(/^\s*2 из 3\s*450 мс\s*$/);
    await ui.tick(6).press("Space");
    await ui.name(2).fill("best");
    await expect(ui.notes.locator("> div")).toHaveText([
      "После добавления туннель перезапустится, открытые через него соединения прервутся",
      "Домены без стратегии попробуют её при следующем заходе",
    ]);
    await calm(page);
    await ui.dialog.getByRole("button", { name: "Добавить 2" }).click();
    await expect(ui.dialog).toHaveCount(0);
    expect(ui.asked("POST", "/strategies")[0].body.strategies.map((s: any) => s.name)).toEqual([
      "best",
      "strategy-4",
    ]);
    await expect(ui.section.getByRole("button", { name: "best", exact: true })).toBeFocused();
    await expect(ui.section.getByRole("status")).toHaveText("Добавлено: best, strategy-4");
    await ui.find.click();
    await expect(ui.tick(2)).toBeDisabled();
    await expect(ui.candidate(2)).toContainText("Такая же уже есть: best");
    await expect(ui.tick(6)).not.toBeChecked();
  });

  test("a tick and a name changed during the search stay when better finds come", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(1 + 4);
    await expect(ui.tick(2)).toBeChecked();
    expect(await ui.order()).toEqual([2, 1]);
    await ui.tick(2).press("Space");
    await ui.name(1).fill("mine");
    ui.advance(14);
    await expect(ui.summary).toHaveText("Прошли все 331, найдено 7");
    expect(await ui.order()).toEqual([3, 2, 4, 1, 6, 7]);
    await expect(ui.tick(2)).not.toBeChecked();
    await expect(ui.name(1)).toHaveValue("mine");
    await expect(ui.name(1)).toBeFocused();
  });

  for (const folded of [false, true]) {
    test(`closing leaves the search running, and the block tells of it, opens and stops it${folded ? ", folded" : ""}`, async ({
      page,
    }) => {
      const ui = await open(page, { folded });
      await search(ui);
      ui.advance(1 + 6);
      await expect(ui.summary).toContainText("найдено 3");
      await page.keyboard.press("Escape");
      await expect(ui.dialog).toHaveCount(0);
      await expect(ui.find).toBeFocused();
      await expect(ui.line).toContainText("Идёт подбор для rutracker.org: 110 из 331, найдено 3");
      ui.advance(2);
      await expect(ui.line).toContainText("147 из 331, найдено 4");
      expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);

      await ui.enter();
      await expect(ui.line).toContainText("Идёт подбор для rutracker.org: 147 из 331, найдено 4");
      await ui.line.getByRole("button", { name: "Открыть" }).click();
      await expect(ui.site).toHaveValue("rutracker.org");
      expect(await ui.order()).toEqual([3, 2, 4]);
      await expect(ui.main).toBeFocused();
      await page.keyboard.press("Escape");

      await ui.line.getByRole("button", { name: "Остановить" }).click();
      await expect(ui.line).toContainText("Подбор для rutracker.org закончен, найдено 4");
      await expect(ui.line.getByRole("button")).toHaveText(["Открыть"]);
      expect(ui.asked("DELETE", "/strategy-check").map((r) => r.path)).toEqual([
        "/strategy-check?id=1",
      ]);
      await ui.line.getByRole("button", { name: "Открыть" }).click();
      await expect(ui.summary).toHaveText("Подбор остановлен. Проверено 147 из 331, найдено 4");
      await expect(ui.dialog.getByRole("button", { name: "Добавить 2" })).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(ui.line).toHaveCount(0);
    });
  }

  test("a second tab shows the search with its site and set and can stop it", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "rutracker.org", "Полностью");
    ui.advance(1 + 9);
    const second = await page.context().newPage();
    const other = await open(second, { daemon: ui.daemon });
    await expect(other.line).toContainText("1523 из 3045, найдено 9");
    await other.line.getByRole("button", { name: "Открыть" }).click();
    await expect(other.site).toHaveValue("rutracker.org");
    await expect(other.dialog.getByRole("radio", { name: "Полностью" })).toBeChecked();
    await calm(second);
    await other.main.click();
    await expect(other.summary).toHaveText("Подбор остановлен. Проверено 1523 из 3045, найдено 9");
    await second.close();
    await expect(ui.summary).toHaveText("Подбор остановлен. Проверено 1523 из 3045, найдено 9");
  });

  for (const [host, set, text] of [
    ["none.example", "Быстро", "Прошли все 331, ничего не подошло"],
    [
      "rutracker.org",
      "Полностью",
      "Нашлись стратегии 10 разных видов, этого достаточно, найдено 13",
    ],
    [
      "turned.example",
      "Быстро",
      "Сайт перестал отвечать даже на то, что раньше работало. Проверено 202 из 331, найдено 5",
    ],
    [
      "unsent.example",
      "Быстро",
      "Роутер не смог отправить десять стратегий подряд. Проверено 184 из 331, найдено 5",
    ],
    ["silent.example", "Быстро", "Сайт не отвечает, соединения с ним не открываются"],
    [
      "example.com",
      "Быстро",
      "example.com открывается по HTTPS и без стратегии. Поищите по QUIC или выберите другой сайт, который у вас не открывается",
    ],
    ["nowhere.example", "Быстро", "Адрес nowhere.example не найден. Проверьте домен"],
    [
      "nodns.example",
      "Быстро",
      "Не удалось узнать адрес nodns.example: ни один сервер DNS over HTTPS не ответил",
    ],
    [
      "uplink.example",
      "Быстро",
      "Подбор прервался: десинк-туннель выключили или сменился его выход. Проверено 147 из 331, найдено 4",
    ],
  ]) {
    test(`the end of a search is told in its own words, ${host}`, async ({ page }) => {
      const ui = await open(page);
      await search(ui, host, set);
      ui.advance(30);
      await expect(ui.summary).toHaveText(text);
      await expect(ui.said).toHaveText(text);
      await expect(ui.main).toHaveText("Подобрать снова");
      await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(
        ["none.example", "example.com"].includes(host) ? 1 : 0,
      );
    });
  }

  for (const [state, text] of [
    ["timeout", "Подбор не уложился в срок. Проверено 147 из 331, найдено 4"],
    ["failed", "Подбор прервался. Проверено 147 из 331, найдено 4"],
  ]) {
    test(`a search cut short keeps its finds, ${state}`, async ({ page }) => {
      const ui = await open(page);
      await search(ui);
      ui.advance(1 + 8);
      ui.daemon.shown = { ...ui.daemon.shown, state };
      await expect(ui.summary).toHaveText(text);
      await expect(ui.dialog.getByRole("button", { name: "Добавить 2" })).toHaveAttribute(
        "aria-disabled",
        "false",
      );
    });
  }

  test("an empty quick search offers the full one for the same site", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "none.example");
    ui.advance(30);
    const offer = ui.dialog.locator("[data-next-search]");
    await expect(offer).toContainText("примерно от 11 минут до 2 часов");
    await calm(page);
    await offer.getByRole("button", { name: "Подобрать полностью" }).click();
    await expect(ui.main).toHaveText("Остановить");
    await expect(ui.main).toBeFocused();
    await expect(offer).toHaveCount(0);
    expect(ui.asked("POST", "/strategy-check")[1].body).toEqual({
      sites: ["none.example"],
      find: "full",
      tunnel: "dsy",
    });
  });

  test("the full search goes to the site that was searched, not to the one typed since", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui, "none.example");
    ui.advance(30);
    const offer = ui.dialog.locator("[data-next-search]");
    await expect(offer).toBeVisible();
    await ui.site.fill("other.example");
    await calm(page);
    await offer.getByRole("button", { name: "Подобрать полностью" }).click();
    await expect(ui.main).toHaveText("Остановить");
    await expect(ui.site).toHaveValue("none.example");
    expect(ui.asked("POST", "/strategy-check")[1].body.sites).toEqual(["none.example"]);
  });

  test("the full search is not offered as ready while something else runs", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "none.example");
    ui.advance(30);
    const full = ui.dialog.getByRole("button", { name: "Подобрать полностью" });
    await expect(full).toHaveAttribute("aria-disabled", "false");
    await expect(full).not.toHaveClass(/inactive/);
    ui.daemon.shown = { ...ui.daemon.shown, id: 9, mode: "check", state: "running" };
    await expect(full).toHaveAttribute("aria-disabled", "true", { timeout: 15000 });
    await expect(full).toHaveClass(/inactive/);
  });

  test("the focus goes to the main button when what held it is gone", async ({ page }) => {
    const ui = await open(page);
    ui.begin({ sites: ["a.ru"], text: "--lua-desync=multisplit:pos=9", pick: [1] });
    await ui.find.click();
    await ui.dialog.getByRole("button", { name: "Остановить её" }).press("Enter");
    await expect(ui.dialog.locator("[data-other-check]")).toHaveCount(0);
    await expect(ui.main).toBeFocused();
    await ui.site.focus();
    elsewhere(ui);
    await expect(ui.main).toHaveText("Остановить", { timeout: 15000 });
    await expect(ui.main).toBeFocused();
  });

  test("the focus goes to the main button when another short search takes the offer away", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui, "none.example");
    ui.advance(30);
    await ui.dialog.getByRole("button", { name: "Подобрать полностью" }).focus();
    ui.begin({ sites: ["nowhere.example"], find: "quick" });
    ui.advance(30);
    await expect(ui.summary).toContainText("Адрес nowhere.example не найден", { timeout: 15000 });
    await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(0);
    await expect(ui.main).toBeFocused();
  });

  for (const [why, options, due] of [
    ["it is due", {}, true],
    ["the tunnel does not run", { running: false }, false],
    ["there is no room", { own: 63 }, false],
  ] as const) {
    test(`the restart after an add is told only when it will come, ${why}`, async ({ page }) => {
      const own = Array.from({ length: "own" in options ? options.own : 0 }, (_, i) => ({
        name: `s${i}`,
        text: `--lua-desync=multisplit:pos=${100 + i}`,
      }));
      const ui = await open(page, { ...options, own });
      const note = "После добавления туннель перезапустится";
      await search(ui);
      ui.advance(1 + 8);
      await expect(ui.candidate(4)).toBeVisible();
      await expect(ui.notes).not.toContainText(note);
      ui.advance(30);
      await expect(ui.summary).toHaveText("Прошли все 331, найдено 7");
      if (!due) return expect(ui.notes).not.toContainText(note);
      await expect(ui.notes).toContainText(note);
      for (const n of [2, 4, 6]) await ui.tick(n).press("Space");
      await expect(ui.notes).not.toContainText(note);
    });
  }

  const two = [
    tunnel("dsy1", "tunvless1", { desync: true, description: "Провайдер" }),
    tunnel("dsy2", "tunvless2", { desync: true }),
  ];

  async function overQuic(ui: Ui, host: string) {
    await ui.find.click();
    await ui.site.fill(host);
    await ui.dialog.getByRole("radio", { name: "QUIC (HTTP/3)" }).check();
    await calm(ui.dialog.page());
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
  }

  test("QUIC has one set, and its search says so to the router", async ({ page }) => {
    const ui = await open(page);
    await ui.find.click();
    const protocol = ui.dialog.getByRole("radiogroup", { name: "Протокол" });
    const how = ui.dialog.getByRole("radiogroup", { name: "Как искать" });
    await expect(protocol.getByRole("radio", { name: "HTTPS (TCP)" })).toBeChecked();
    await expect(how).toBeVisible();
    await protocol.getByRole("radio", { name: "QUIC (HTTP/3)" }).check();
    await expect(how).toHaveCount(0);
    await protocol.getByRole("radio", { name: "HTTPS (TCP)" }).check();
    await expect(how.getByRole("radio", { name: "Быстро" })).toBeChecked();
    await protocol.getByRole("radio", { name: "QUIC (HTTP/3)" }).check();
    await ui.site.fill("rutracker.org");
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check").map((r) => r.body)).toEqual([
      { sites: ["rutracker.org"], find: "quic", tunnel: "dsy" },
    ]);
    ui.advance(1 + 9);
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 53 из 105, найдено 9");
    await expect(protocol.getByRole("radio", { name: "QUIC (HTTP/3)" })).toBeChecked();
  });

  test("QUIC finds over the free places are not added until enough are unticked", async ({
    page,
  }) => {
    const own = Array.from({ length: 13 }, (_, i) => ({
      name: `q-${i}`,
      text: `--filter-udp=443 --lua-desync=udplen:increment=${100 + i}`,
    }));
    const ui = await open(page, { own });
    await overQuic(ui, "rutracker.org");
    ui.advance(30);
    await expect(ui.summary).toHaveText("Прошли все 105, найдено 10");
    const free = ui.dialog.locator('input[type="checkbox"]:not(:checked)');
    await expect(free).toHaveCount(6);
    for (let left = 6; left > 1; left--) await free.first().press("Space");
    await expect(addButton(ui)).toHaveText("Добавить 8");
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "false");
    await free.first().press("Space");
    await expect(ui.dialog.locator("[data-too-many-quic]")).toHaveText(
      "Своих стратегий для QUIC может быть не больше 21, свободно 8. Снимите 1 галочку",
    );
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "true");
    await ui.tick(5).press("Space");
    await calm(page);
    await ui.dialog.getByRole("button", { name: "Добавить 8" }).click();
    await expect(ui.dialog).toHaveCount(0);
    const sent = ui.asked("POST", "/strategies")[0].body.strategies;
    expect(sent.map((s: any) => s.text.startsWith("--filter-udp=443 "))).toEqual(
      Array(8).fill(true),
    );
  });

  for (const host of ["tcponly.example", "none.example"]) {
    test(`a site without HTTP/3 is told so, ${host}`, async ({ page }) => {
      const ui = await open(page);
      await overQuic(ui, host);
      ui.advance(30);
      await expect(ui.summary).toHaveText(
        `${host} не отвечает по QUIC. Возможно, у сайта просто нет HTTP/3, ищите по HTTPS`,
      );
      await ui.site.fill("typed.example");
      await calm(page);
      await ui.dialog.getByRole("button", { name: "Подобрать по HTTPS" }).click();
      await expect(ui.main).toHaveText("Остановить");
      expect(ui.asked("POST", "/strategy-check")[1].body).toEqual({
        sites: [host],
        find: "quick",
        tunnel: "dsy",
      });
      await expect(ui.dialog.getByRole("radio", { name: "HTTPS (TCP)" })).toBeChecked();
    });
  }

  test("a find that slows the site says so and is ticked only by hand", async ({ page }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(30);
    await expect(ui.candidate(7).locator("[data-slows]")).toHaveText("замедляет загрузку");
    await expect(ui.dialog.locator("[data-slows]")).toHaveCount(1);
    await expect(ui.tick(7)).not.toBeChecked();
    await expect(ui.tick(7)).toBeEnabled();
    await ui.tick(7).press("Space");
    await expect(addButton(ui)).toHaveText("Добавить 4");
  });

  test("with two desync tunnels the dialog names the one it searches through", async ({ page }) => {
    const ui = await open(page, { tunnels: two });
    const through = ui.dialog.locator("[data-through]");
    await ui.find.click();
    await expect(through).toHaveText("Через туннель Провайдер");
    await ui.site.fill("none.example");
    ui.begin({ sites: ["none.example"], find: "quick", tunnel: "dsy2" });
    await ui.main.click();
    await expect(through).toHaveText("Через туннель tunvless2");
    ui.advance(30);
    const full = ui.dialog.getByRole("button", { name: "Подобрать полностью" });
    await expect(full).toBeVisible();
    await calm(page);
    await full.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check").at(-1)!.body.tunnel).toBe("dsy2");
    ui.advance(30);
    await page.keyboard.press("Escape");
    await ui.find.click();
    await expect(through).toHaveText("Через туннель Провайдер");
  });

  test("an ended search is opened with the tunnel it went through", async ({ page }) => {
    const ui = await open(page, { tunnels: two });
    ui.begin({ sites: ["a.ru"], find: "quick", tunnel: "dsy2" });
    ui.advance(30);
    await expect(ui.line).toContainText("Подбор для a.ru закончен", { timeout: 15000 });
    await ui.line.getByRole("button", { name: "Открыть" }).click();
    await expect(ui.dialog.locator("[data-through]")).toHaveText("Через туннель tunvless2");
    await calm(page);
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[0].body.tunnel).toBe("dsy2");
  });

  test("the first tunnel that is on is taken, and a lone one is not named", async ({ page }) => {
    const [first, second] = two;
    const ui = await open(page, { tunnels: [{ ...first, enable: false }, second] });
    await ui.find.click();
    await expect(ui.dialog.locator("[data-through]")).toHaveText("Через туннель tunvless2");
    const next = await page.context().newPage();
    const lone = await open(next, { tunnels: [second] });
    await lone.find.click();
    await expect(lone.site).toBeVisible();
    await expect(lone.dialog.locator("[data-through]")).toHaveCount(0);
  });

  test("a tunnel turned off meanwhile is told in words and nothing runs", async ({ page }) => {
    const tunnels = structuredClone(two);
    const ui = await open(page, { tunnels });
    await ui.find.click();
    tunnels[0].enable = false;
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "Туннель Провайдер выключен или удалён, подбор не начат",
    );
    await expect(ui.main).toHaveText("Подобрать");
    await expect(ui.summary).toHaveCount(0);
    await expect(ui.dialog.locator("[data-through]")).toHaveText("Через туннель tunvless2");
    expect(ui.asked("POST", "/strategy-check")).toHaveLength(1);
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[1].body.tunnel).toBe("dsy2");
  });

  test("a tunnel deleted in another browser is not offered", async ({ page }) => {
    const tunnels = structuredClone(two);
    const ui = await open(page, { tunnels });
    await expect(ui.find).toBeVisible();
    tunnels.shift();
    ui.states.shift();
    await page.waitForResponse("**/tunnels/state");
    await ui.find.click();
    await expect(ui.site).toBeVisible();
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[0].body.tunnel).toBe("dsy2");
  });

  test("a lone tunnel the page still holds is not asked for again once refused", async ({
    page,
  }) => {
    const tunnels = structuredClone([two[1]]);
    const ui = await open(page, { tunnels });
    await ui.find.click();
    tunnels[0].enable = false;
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toBeVisible();
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[1].body).toEqual({
      sites: ["youtube.com"],
      find: "quick",
    });
  });

  const offer = (page: Page, site: string, set: string, tunnelId: string) =>
    page.evaluate(
      async ([site, set, tunnel]) => {
        const path = "/src/modules/tunnels/strategy-search.svelte.ts";
        const { search } = await import(path);
        search.open({ site, set, tunnel });
      },
      [site, set, tunnelId],
    );

  test("an offer over an ended search keeps its finds under their own site", async ({ page }) => {
    const ui = await open(page, { tunnels: two });
    await search(ui, "a.example");
    ui.advance(30);
    await expect(ui.summary).toHaveText("Прошли все 331, найдено 7");
    await expect(ui.main).toHaveText("Подобрать снова");
    await expect(addButton(ui)).toHaveClass(/\bprimary\b/);
    await expect(ui.main).not.toHaveClass(/\bprimary\b/);
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await offer(page, "b.example", "quic", "dsy2");
    await expect(ui.site).toHaveValue("b.example");
    await expect(ui.dialog.locator("[data-through]")).toHaveText("Через туннель tunvless2");
    const apart = "Прошлый подбор для a.example через туннель Провайдер. Прошли все 331, найдено 7";
    await expect(ui.summary).toHaveText(apart);
    await expect(ui.said).toHaveText(apart);
    await expect(ui.main).toHaveText("Подобрать");
    await expect(ui.main).toHaveClass(/\bprimary\b/);
    await expect(addButton(ui)).toHaveText("Добавить 3");
    await expect(addButton(ui)).not.toHaveClass(/\bprimary\b/);
    await calm(page);
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[1].body).toEqual({
      sites: ["b.example"],
      find: "quic",
      tunnel: "dsy2",
    });
    ui.advance(30);
    await expect(ui.summary).toHaveText("Прошли все 105, найдено 10");
    await ui.site.fill("c.example");
    await expect(ui.summary).toHaveText(
      "Прошлый подбор для b.example по QUIC. Прошли все 105, найдено 10",
    );
    const ended = ui.daemon.shown;
    ui.daemon.shown = { ...ended, state: "failed", sites: [{ host: "b.example" }] };
    await expect(ui.summary).toHaveText("Прошлый подбор для b.example по QUIC. Подбор прервался", {
      timeout: 15000,
    });
    ui.daemon.shown = ended;
    await ui.site.fill("b.example");
    await expect(ui.summary).toHaveText("Прошли все 105, найдено 10", { timeout: 15000 });
    await expect(ui.main).toHaveText("Подобрать снова");
  });

  for (const [set, button, told] of [
    [
      "Быстро",
      "Подобрать полностью для none.example",
      "Прошлый подбор для none.example. Прошли все 331, ничего не подошло",
    ],
    [
      "QUIC (HTTP/3)",
      "Подобрать по HTTPS для none.example",
      "none.example не отвечает по QUIC. Возможно, у сайта просто нет HTTP/3, ищите по HTTPS",
    ],
  ]) {
    test(`the next search names its site when the field holds another, ${set}`, async ({
      page,
    }) => {
      const ui = await open(page);
      await search(ui, "none.example", set);
      ui.advance(30);
      const next = ui.dialog.locator("[data-next-search]").getByRole("button");
      await expect(next).toHaveText(button.replace(" для none.example", ""));
      await ui.site.fill("b.example");
      await expect(next).toHaveText(button);
      await expect(ui.summary).toHaveText(told);
    });
  }

  test("finds still on their way are not told as none", async ({ page }) => {
    const ui = await open(page);
    ui.begin({ sites: ["a.example"], find: "quic" });
    ui.advance(30);
    let answer!: () => void;
    ui.daemon.answer = (_, path) =>
      path === "/strategy-finds"
        ? new Promise((resolve) => {
            answer = () => resolve({ status: 200, body: ui.daemon.mock.finds() });
          })
        : null;
    await expect(ui.line).toContainText("закончен, найдено 10", { timeout: 15000 });
    await ui.line.getByRole("button", { name: "Открыть" }).click();
    await expect(ui.site).toHaveValue("a.example");
    await expect(ui.dialog.getByRole("radio", { name: "QUIC (HTTP/3)" })).toBeChecked();
    await expect(ui.summary).toHaveText("Прошли все 105, найдено 10");
    await expect(ui.said).toHaveText("Прошли все 105, найдено 10");
    await expect(ui.dialog.locator("[data-candidate]")).toHaveCount(0);
    await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(0);
    answer();
    await expect(ui.dialog.locator("[data-candidate]")).toHaveCount(9);
  });

  test("an empty search offers the next one only once its finds are read", async ({ page }) => {
    const ui = await open(page);
    ui.begin({ sites: ["none.example"], find: "quic" });
    ui.advance(30);
    let answer!: () => void;
    ui.daemon.answer = (_, path) =>
      path === "/strategy-finds"
        ? new Promise((resolve) => {
            answer = () => resolve({ status: 200, body: ui.daemon.mock.finds() });
          })
        : null;
    await expect(ui.line).toContainText("закончен", { timeout: 15000 });
    await ui.line.getByRole("button", { name: "Открыть" }).click();
    await expect(ui.summary).toContainText("не отвечает по QUIC");
    await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(0);
    answer();
    await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(1);
  });

  test("a refused tunnel does not come back with the next search", async ({ page }) => {
    const tunnels = structuredClone(two);
    const ui = await open(page, { tunnels });
    await offer(page, "none.example", "quick", "dsy2");
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    ui.advance(30);
    const next = ui.dialog.locator("[data-next-search]").getByRole("button");
    await expect(next).toBeVisible();
    await calm(page);
    tunnels[1].enable = false;
    await next.click();
    await expect(ui.dialog.getByRole("alert")).toBeVisible();
    await expect(ui.dialog.locator("[data-through]")).toHaveText("Через туннель Провайдер");
    await next.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(
      ui
        .asked("POST", "/strategy-check")
        .slice(1)
        .map((r) => r.body),
    ).toEqual([
      { sites: ["none.example"], find: "full", tunnel: "dsy2" },
      { sites: ["none.example"], find: "full", tunnel: "dsy1" },
    ]);
  });

  test("a refusal that comes late leaves the tunnel of a newer offer alone", async ({ page }) => {
    const tunnels = structuredClone([...two, tunnel("dsy3", "tunvless3", { desync: true })]);
    const ui = await open(page, { tunnels });
    let answer!: () => void;
    ui.daemon.answer = (method, path, body) =>
      method === "POST" && path === "/strategy-check"
        ? new Promise((resolve) => {
            answer = () => resolve(ui.daemon.mock.startCheck(body));
          })
        : null;
    await ui.find.click();
    tunnels[0].enable = false;
    await ui.main.click();
    await expect.poll(() => ui.asked("POST", "/strategy-check").length).toBe(1);
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await offer(page, "b.example", "quick", "dsy3");
    answer();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "Туннель Провайдер выключен или удалён, подбор не начат",
    );
    await expect(ui.dialog.locator("[data-through]")).toHaveText("Через туннель tunvless3");
  });

  test("a refusal that comes after the dialog was closed is told in the block", async ({
    page,
  }) => {
    const tunnels = structuredClone(two);
    const ui = await open(page, { tunnels });
    let answer!: () => void;
    ui.daemon.answer = (method, path, body) =>
      method === "POST" && path === "/strategy-check"
        ? new Promise((resolve) => {
            answer = () => resolve(ui.daemon.mock.startCheck(body));
          })
        : null;
    await ui.find.click();
    tunnels[0].enable = false;
    await ui.main.click();
    await expect.poll(() => ui.asked("POST", "/strategy-check").length).toBe(1);
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    answer();
    await expect(ui.section.getByRole("alert")).toHaveText(
      "Туннель Провайдер выключен или удалён, подбор не начат",
    );
  });

  for (const [find, set, button, told] of [
    ["quick", "full", "Подобрать полностью", "Прошли все 331, ничего не подошло"],
    [
      "quic",
      "quick",
      "Подобрать по HTTPS",
      "none.example не отвечает по QUIC. Возможно, у сайта просто нет HTTP/3, ищите по HTTPS",
    ],
  ]) {
    test(`the next search goes through the tunnel the dialog names, ${find}`, async ({ page }) => {
      const ui = await open(page, { tunnels: two });
      ui.begin({ sites: ["none.example"], find, tunnel: "dsy2" });
      ui.advance(30);
      await ui.find.click();
      const through = ui.dialog.locator("[data-through]");
      await expect(ui.site).toHaveValue("none.example");
      await expect(through).toHaveText("Через туннель Провайдер");
      await expect(ui.summary).toHaveText(
        `Прошлый подбор для none.example через туннель tunvless2. ${told}`,
      );
      const next = ui.dialog.locator("[data-next-search]").getByRole("button");
      await expect(next).toHaveText(`${button} для none.example`);
      await calm(page);
      await next.click();
      await expect(ui.main).toHaveText("Остановить");
      await expect(through).toHaveText("Через туннель Провайдер");
      expect(ui.asked("POST", "/strategy-check").map((r) => r.body)).toEqual([
        { sites: ["none.example"], find: set, tunnel: "dsy1" },
      ]);
    });
  }

  test("finds older than the last check name their tunnel too", async ({ page }) => {
    const ui = await open(page, { tunnels: two });
    ui.begin({ sites: ["a.example"], find: "quick", tunnel: "dsy2" });
    ui.advance(30);
    ui.begin({ sites: ["b.example"], text: "--lua-desync=multisplit:pos=9", pick: [1] });
    ui.advance(30);
    await ui.find.click();
    await expect(ui.summary).toHaveText(
      "Прошлый подбор для a.example через туннель tunvless2: найдено 7",
    );
  });

  for (const [how, through, told] of [
    ["off", ["Через туннель Провайдер"], "Прошлый подбор для a.ru через туннель tunvless2. "],
    ["deleted", [], "Прошлый подбор для a.ru. "],
  ] as const) {
    test(`finds of a tunnel that is ${how} are searched for again through another`, async ({
      page,
    }) => {
      const tunnels = structuredClone(two);
      const ui = await open(page, { tunnels });
      ui.begin({ sites: ["a.ru"], find: "quick", tunnel: "dsy2" });
      ui.advance(30);
      if (how === "off") tunnels[1].enable = false;
      else tunnels.pop();
      await ui.enter();
      await ui.line.getByRole("button", { name: "Открыть" }).click({ timeout: 15000 });
      await expect(ui.dialog.locator("[data-through]")).toHaveText([...through]);
      await expect(ui.summary).toHaveText(`${told}Прошли все 331, найдено 7`);
      await expect(ui.main).toHaveText("Подобрать");
      await calm(page);
      await ui.main.click();
      await expect(ui.main).toHaveText("Остановить");
      expect(ui.asked("POST", "/strategy-check").map((r) => r.body)).toEqual([
        { sites: ["a.ru"], find: "quick", tunnel: "dsy1" },
      ]);
    });
  }

  test("a site that opens over HTTPS is offered a search over QUIC", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "example.com");
    ui.advance(30);
    const next = ui.dialog.locator('[data-next-search="quic"]').getByRole("button");
    await expect(next).toHaveText("Подобрать по QUIC");
    await ui.site.fill("typed.example");
    await expect(next).toHaveText("Подобрать по QUIC для example.com");
    await calm(page);
    await next.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[1].body).toEqual({
      sites: ["example.com"],
      find: "quic",
      tunnel: "dsy",
    });
    await expect(ui.dialog.getByRole("radio", { name: "QUIC (HTTP/3)" })).toBeChecked();
  });

  test("a full search is not repeated before its finds say it was full", async ({ page }) => {
    const ui = await open(page);
    ui.begin({ sites: ["a.example"], find: "full" });
    ui.advance(30);
    let answer!: () => void;
    ui.daemon.answer = (_, path) =>
      path === "/strategy-finds"
        ? new Promise((resolve) => {
            answer = () => resolve({ status: 200, body: ui.daemon.mock.finds() });
          })
        : null;
    await expect(ui.line).toContainText("закончен, найдено 13", { timeout: 15000 });
    await ui.line.getByRole("button", { name: "Открыть" }).click();
    await expect(ui.main).toHaveAttribute("aria-disabled", "true");
    await ui.site.press("Enter");
    await calm(page);
    expect(ui.asked("POST", "/strategy-check")).toEqual([]);
    answer();
    await expect(ui.main).toHaveAttribute("aria-disabled", "false");
    await expect(ui.dialog.getByRole("radio", { name: "Полностью" })).toBeChecked();
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    expect(ui.asked("POST", "/strategy-check")[0].body.find).toBe("full");
  });

  test("the way of an HTTPS search is kept while QUIC is looked at", async ({ page }) => {
    const ui = await open(page);
    await ui.find.click();
    const radio = (name: string) => ui.dialog.getByRole("radio", { name });
    await radio("Полностью").check();
    await radio("QUIC (HTTP/3)").check();
    await radio("HTTPS (TCP)").check();
    await expect(radio("Полностью")).toBeChecked();
  });

  test("an empty full search has nothing more to offer", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "rutracker.org", "Полностью");
    ui.advance(1);
    ui.daemon.shown = { ...ui.daemon.shown, state: "done", end: "none", done: 3045 };
    await expect(ui.summary).toHaveText("Прошли все 3045, ничего не подошло");
    await expect(ui.dialog.locator("[data-next-search]")).toHaveCount(0);
  });

  test("a running check is told here and stopped only on a press", async ({ page }) => {
    const ui = await open(page);
    ui.begin({ sites: ["a.ru"], text: "--lua-desync=multisplit:pos=9", pick: [1] });
    await ui.find.click();
    const other = ui.dialog.locator("[data-other-check]");
    await expect(other).toContainText("Идёт другая проверка");
    await expect(ui.main).toHaveAttribute("aria-disabled", "true");
    await ui.site.press("Enter");
    await ui.main.click({ force: true });
    expect(ui.asked("POST", "/strategy-check")).toEqual([]);
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
    const halt = other.getByRole("button", { name: "Остановить её" });
    await expect(halt).toHaveAttribute("aria-disabled", "false");
    await halt.click();
    await expect(other).toHaveCount(0);
    await expect(ui.main).toHaveAttribute("aria-disabled", "false");
  });

  test("the add dialog tells of a running search and leaves it alone", async ({ page }) => {
    const ui = await open(page);
    elsewhere(ui);
    ui.advance(1 + 8);
    await ui.add.click();
    await ui.field.fill("--lua-desync=multisplit:pos=9");
    const other = ui.dialog.locator("[data-other-check]");
    await expect(other).toContainText("Идёт подбор для rutracker.org: 147 из 331");
    await expect(ui.dialog.locator("[data-check-button]")).toHaveAttribute("aria-disabled", "true");
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.line).toContainText("147 из 331");
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
  });

  test("a start refused by a search begun elsewhere shows that search", async ({ page }) => {
    const ui = await open(page);
    await ui.find.click();
    await ui.site.fill("other.example");
    elsewhere(ui, "full");
    ui.advance(1);
    await ui.main.click();
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 3 из 3045");
    await expect(ui.site).toHaveValue("rutracker.org");
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
  });

  test("a refused start and a bad site are told, and the block does not repeat the refusal", async ({
    page,
  }) => {
    const ui = await open(page);
    await ui.find.click();
    await ui.site.fill("not a site");
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "Это не домен. Введите, например, youtube.com",
    );
    await expect(ui.site).toBeFocused();
    expect(ui.asked("POST", "/strategy-check")).toEqual([]);
    await ui.site.fill("nodoh.example");
    await expect(ui.dialog.getByRole("alert")).toHaveCount(0);
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "На роутере не работает DNS over HTTPS, без него сайт не проверить",
    );
    await ui.site.fill("noroute.example");
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "Маршрут десинк-туннеля tunvless1 на роутере ещё не готов. Попробуйте чуть позже",
    );
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.section.getByRole("alert")).toHaveCount(0);
  });

  for (const folded of [false, true]) {
    test(`a stop the router refuses is told in the block${folded ? ", folded" : ""}`, async ({
      page,
    }) => {
      const ui = await open(page, { folded });
      elsewhere(ui);
      ui.advance(1 + 8);
      ui.daemon.answer = (method) =>
        method === "DELETE" ? { status: 500, body: { error: "it did not work" } } : null;
      await ui.line.getByRole("button", { name: "Остановить" }).click();
      await expect(ui.section.getByRole("alert")).toContainText("it did not work");
      await expect(ui.line).toContainText("Идёт подбор");
    });
  }

  test("a stop on its way greys the button, in the dialog and in the block", async ({ page }) => {
    const ui = await open(page);
    let stop!: () => void;
    ui.daemon.answer = (method) =>
      method === "DELETE"
        ? new Promise((resolve) => (stop = () => resolve({ status: 500, body: { error: "no" } })))
        : null;
    await search(ui);
    ui.advance(3);
    await calm(page);
    await expect(ui.main).toHaveAttribute("aria-disabled", "false");
    await expect(ui.main).not.toHaveClass(/inactive/);
    await ui.main.click();
    await expect(ui.main).toHaveAttribute("aria-disabled", "true");
    await expect(ui.main).toHaveClass(/inactive/);
    stop();
    await expect(ui.main).toHaveAttribute("aria-disabled", "false");
    await page.keyboard.press("Escape");
    const button = ui.line.getByRole("button", { name: "Остановить" });
    await expect(button).toHaveAttribute("aria-disabled", "false");
    await button.click();
    await expect(button).toHaveAttribute("aria-disabled", "true");
    await button.click({ force: true });
    expect(ui.asked("DELETE", "/strategy-check")).toHaveLength(2);
    stop();
    await expect(button).toHaveAttribute("aria-disabled", "false");
  });

  test("a search that ends out of sight is spoken once in the block, not while it runs", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(1 + 6);
    await page.keyboard.press("Escape");
    const spoken = ui.section.locator('[aria-live="polite"]');
    await expect(ui.line).toContainText("110 из 331");
    await expect(spoken).toHaveText("");
    ui.advance(30);
    await expect(spoken).toHaveText("Подбор для rutracker.org закончен, найдено 7");
  });

  test("a stop in the block by keyboard leaves the focus on what opens the finds", async ({
    page,
  }) => {
    const ui = await open(page);
    elsewhere(ui);
    ui.advance(1 + 8);
    await ui.line.getByRole("button", { name: "Остановить" }).press("Enter");
    await expect(ui.line.getByRole("button")).toHaveText(["Открыть"]);
    await expect(ui.line.getByRole("button", { name: "Открыть" })).toBeFocused();
  });

  for (const folded of [false, true]) {
    test(`an add refused after the dialog was closed is told in the block${folded ? ", folded" : ""}`, async ({
      page,
    }) => {
      const ui = await open(page, { folded });
      await search(ui);
      ui.advance(30);
      await expect(ui.summary).toHaveText("Прошли все 331, найдено 7");
      let answer!: () => void;
      ui.daemon.answer = (method, path, body) =>
        method === "POST" && path === "/strategies"
          ? new Promise((resolve) => {
              answer = () => {
                ui.daemon.mock.own.push({
                  name: "strategy-4",
                  text: "--lua-desync=multisplit:pos=77",
                });
                resolve(ui.daemon.mock.add(body.strategies));
              };
            })
          : null;
      await calm(page);
      await ui.dialog.getByRole("button", { name: "Добавить 3" }).click();
      await expect.poll(() => ui.asked("POST", "/strategies").length).toBe(1);
      await page.keyboard.press("Escape");
      await expect(ui.dialog).toHaveCount(0);
      answer();
      const alert = ui.section.locator("[data-add-refused]");
      await expect(alert).toHaveText("Стратегии не добавлены. Имя strategy-4 уже занято");
      await expect(ui.dialog).toHaveCount(0);
      await ui.find.click();
      await expect(alert).toHaveCount(0);
    });
  }

  test("an added find whose strategy is deleted elsewhere can be ticked again", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(30);
    await expect(ui.summary).toHaveText("Прошли все 331, найдено 7");
    await calm(page);
    await ui.dialog.getByRole("button", { name: "Добавить 3" }).click();
    await expect(ui.dialog).toHaveCount(0);
    await ui.find.click();
    await expect(ui.candidate(2)).toContainText("Такая же уже есть");
    await expect(ui.tick(2)).toBeDisabled();
    ui.daemon.mock.own.splice(0);
    await expect(ui.tick(2)).toBeEnabled({ timeout: 15000 });
    await expect(ui.candidate(2)).not.toContainText("Такая же уже есть");
  });

  for (const front of ["dialog", "block"]) {
    test(`a router that restarts during a search does not leave it running, ${front}`, async ({
      page,
    }) => {
      const ui = await open(page);
      await search(ui);
      ui.advance(1 + 8);
      await expect(ui.summary).toContainText("найдено 4");
      if (front === "block") {
        await page.keyboard.press("Escape");
        await expect(ui.line).toContainText("Идёт подбор");
      }
      const none = { done: 0, total: 0, leftS: 0, sites: [], pick: [], rows: [] };
      ui.daemon.answer = (method, path) => {
        if (method !== "GET") return null;
        if (path === "/strategy-check") {
          return { status: 200, body: { id: 0, mode: "check", state: "idle", ...none } };
        }
        return path === "/strategy-finds"
          ? { status: 200, body: { id: 0, site: "", set: "", found: [] } }
          : null;
      };
      if (front === "block") {
        await expect(ui.line).toContainText("Подбор для rutracker.org закончен");
        await expect(ui.line.getByRole("button")).toHaveText(["Открыть"]);
        return;
      }
      await expect(ui.summary).toHaveText("Подбор прервался. Проверено 147 из 331, найдено 4");
      await expect(ui.main).toHaveText("Подобрать снова");
      expect(await ui.order()).toEqual([3, 2, 4]);
    });
  }

  test("a page that comes back to the front looks at once", async ({ page }) => {
    const ui = await open(page);
    await expect.poll(() => ui.asked("GET", "/strategy-check").length).toBeGreaterThan(0);
    const show = (state: string) =>
      page.evaluate((value) => {
        Object.defineProperty(document, "visibilityState", { value, configurable: true });
        document.dispatchEvent(new Event("visibilitychange"));
      }, state);
    await show("hidden");
    await page.waitForTimeout(3500);
    const before = ui.asked("GET", "/strategy-check").length;
    await show("visible");
    await expect
      .poll(() => ui.asked("GET", "/strategy-check").length, { timeout: 2000 })
      .toBeGreaterThan(before);
  });

  test("the progress is spoken by tenths and finds, not at every step", async ({ page }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(2);
    await expect(ui.summary).toContainText("18 из 331");
    await expect(ui.said).toHaveAttribute("role", "status");
    await expect(ui.said).toHaveText("Проверено: 0%");
    ui.advance(1);
    await expect(ui.summary).toContainText("37 из 331");
    await expect(ui.said).toHaveText("Проверено: 10%, найдено 1");
    ui.daemon.shown = { ...ui.daemon.shown, done: 40 };
    await expect(ui.summary).toContainText("40 из 331");
    await expect(ui.said).toHaveText("Проверено: 10%, найдено 1");
  });

  test("a router that stops answering is told and spoken, and no time is promised", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(1 + 8);
    await expect(ui.notes).toContainText("Осталось около");
    await expect(ui.said).toHaveText("Проверено: 40%, найдено 4");
    ui.daemon.answer = (method, path) =>
      method === "GET" && path === "/strategy-check"
        ? { status: 502, body: { error: "bad gateway" } }
        : null;
    const word = "Роутер не отвечает, продолжаем спрашивать";
    await expect(ui.notes).toContainText(word, { timeout: 15000 });
    await expect(ui.notes).not.toContainText("Осталось");
    await expect(ui.said).toHaveText(word);
    ui.daemon.answer = null;
    await expect(ui.notes).not.toContainText(word);
    await expect(ui.notes).toContainText("Осталось около");
    await expect(ui.said).toHaveText("Проверено: 40%, найдено 4");
  });

  test("a second press right after the start does not stop the search", async ({ page }) => {
    const ui = await open(page);
    await ui.find.click();
    await ui.main.evaluate((button) => {
      new MutationObserver((_, seen) => {
        if (button.textContent?.trim() !== "Остановить") return;
        seen.disconnect();
        setTimeout(() => (button as HTMLElement).click(), 100);
      }).observe(button, { subtree: true, childList: true, characterData: true });
    });
    await ui.main.click();
    await expect(ui.main).toHaveText("Остановить");
    await calm(page);
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
    await ui.main.click();
    await expect(ui.summary).toContainText("Подбор остановлен");
  });

  for (const folded of [false, true]) {
    test(`from the button to the added row by keyboard alone${folded ? ", from a folded block" : ""}`, async ({
      page,
    }) => {
      const ui = await open(page, { folded });
      await ui.find.focus();
      await page.keyboard.press("Enter");
      await expect(ui.site).toBeFocused();
      const reach = async (target: ReturnType<Page["locator"]>) => {
        for (let i = 0; i < 40; i++) {
          if (await target.evaluate((el) => el === document.activeElement)) return;
          await page.keyboard.press("Tab");
        }
        throw new Error("not reached with Tab");
      };
      await reach(ui.dialog.getByRole("radio", { name: "Быстро" }));
      await page.keyboard.press("ArrowDown");
      await expect(ui.dialog.getByRole("radio", { name: "Полностью" })).toBeChecked();
      await reach(ui.main);
      await page.keyboard.press("Enter");
      await expect(ui.main).toHaveText("Остановить");
      await expect(ui.main).toBeFocused();
      ui.advance(30);
      await expect(ui.main).toHaveText("Подобрать снова");
      await reach(ui.candidate(4).getByRole("button", { name: "ещё 2 похожие" }));
      await page.keyboard.press("Space");
      await expect(ui.candidate(5)).toBeVisible();
      await calm(page);
      await reach(addButton(ui));
      await page.keyboard.press("Enter");
      await expect(ui.dialog).toHaveCount(0);
      const { name } = ui.asked("POST", "/strategies")[0].body.strategies[0];
      await expect(ui.section.getByRole("button", { name, exact: true })).toBeFocused();
    });
  }

  for (const locale of ["ru", "en"]) {
    test(`320 px hold the block and every state of the dialog, ${locale}`, async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 640 });
      const ui = await open(page, { locale, phone: true });
      const wide = () =>
        page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      const host = `${"a".repeat(60)}.example`;
      expect(await wide()).toBe(0);
      await ui.find.click();
      expect(await spill(page)).toEqual([]);
      await ui.site.fill(host);
      await ui.main.click();
      ui.advance(1 + 8);
      await expect(ui.candidate(4)).toBeVisible();
      await page.addStyleTag({ content: ".ring.spin { animation: none !important; }" });
      expect(await spill(page)).toEqual([]);
      await page.keyboard.press("Escape");
      await expect(ui.line).toContainText(host);
      expect(await wide()).toBe(0);
      const [first, last] = await Promise.all([ui.find.boundingBox(), ui.add.boundingBox()]);
      expect(first!.y).toBe(last!.y);
      const right = (await ui.section.boundingBox())!;
      for (const button of await ui.section.getByRole("button").all()) {
        const box = (await button.boundingBox())!;
        expect(box.x + box.width).toBeLessThanOrEqual(right.x + right.width);
      }
      await ui.line.locator("[data-search-open]").click();
      ui.advance(30);
      await expect(ui.candidate(6)).toBeVisible();
      await ui.candidate(4).locator(".fold").click();
      await ui.candidate(4).locator("summary").click();
      expect(await spill(page)).toEqual([]);
      await expect(ui.main).toBeInViewport({ ratio: 1 });
      ui.daemon.shown = { ...ui.daemon.shown, found: 0 };
      ui.daemon.answer = (_, path) =>
        path === "/strategy-finds"
          ? { status: 200, body: { ...ui.daemon.mock.finds(), found: [] } }
          : null;
      await ui.site.fill("b.example");
      await expect(ui.dialog.locator("[data-next-search]")).toContainText(host, {
        timeout: 15000,
      });
      expect(await spill(page)).toEqual([]);
    });
  }
});
