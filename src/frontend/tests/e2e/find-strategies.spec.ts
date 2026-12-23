import { expect, test, type Page } from "@playwright/test";

import { addButton, calm, setup, spill } from "./pages/StrategiesPage";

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
      /^\s*Быстро\s*известные стратегии, примерно от 1 до 12 минут$/,
      /^\s*Полностью\s*тысячи вариантов, примерно от 11 минут до 2 часов$/,
    ]);
    await expect(ui.notes).toHaveText("Работающий туннель это не затрагивает");
    await ui.site.fill("https://RuTracker.org/forum");
    await ui.dialog.getByRole("radio", { name: "Полностью" }).check();
    await ui.site.press("Enter");
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org");
    expect(ui.asked("POST", "/strategy-check").map((r) => r.body)).toEqual([
      { sites: ["rutracker.org"], find: "full" },
    ]);
    await expect(ui.site).toBeDisabled();
    const seen = ui.asked("GET", "/strategy-check").length;
    await expect.poll(() => ui.asked("GET", "/strategy-check").length).toBeGreaterThan(seen + 1);
    await expect(ui.notes).not.toContainText("Осталось");
    ui.advance(1 + 9);
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 1250 из 2500, найдено 9");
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
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 120 из 270, найдено 4");
    expect(await ui.order()).toEqual([3, 2, 4]);
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "true");
    await expect(ui.notes).toContainText("Чтобы добавить найденное, остановите подбор");
    ui.advance(10);
    await expect(ui.summary).toHaveText("Прошли все 270, найдено 6");
    expect(await ui.order()).toEqual([3, 2, 4, 6]);
    await expect(ui.dialog.locator("[data-in-full]")).toHaveCount(0);
    await expect(ui.candidate(3)).toContainText("Такая же уже есть: Golden №5");
    await expect(ui.tick(3)).toBeDisabled();
    await expect(ui.tick(3)).not.toBeChecked();
    for (const n of [2, 4, 6]) await expect(ui.tick(n)).toBeChecked();
    await expect(ui.candidate(2).locator("td.c")).toHaveText(/^\s*3 из 3\s*340 мс\s*$/);
    const fold = ui.candidate(4).getByRole("button", { name: "ещё 2 похожие" });
    await expect(fold).toHaveAttribute("aria-expanded", "false");
    await fold.click();
    await expect(fold).toHaveAttribute("aria-expanded", "true");
    expect(await ui.order()).toEqual([3, 2, 4, 5, 1, 6]);
    await expect(ui.tick(5)).not.toBeChecked();
    await expect(ui.candidate(5).locator("td.c")).toHaveText(/^\s*2 из 3\s*450 мс\s*$/);
    await ui.tick(6).press("Space");
    await ui.name(2).fill("best");
    await expect(ui.notes).toHaveText(
      "После добавления туннель перезапустится, открытые через него соединения прервутся",
    );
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
    await expect(ui.summary).toHaveText("Прошли все 270, найдено 6");
    expect(await ui.order()).toEqual([3, 2, 4, 1, 6]);
    await expect(ui.tick(2)).not.toBeChecked();
    await expect(ui.name(1)).toHaveValue("mine");
    await expect(ui.name(1)).toBeFocused();
  });

  test("closing leaves the search running, and the block tells of it, opens and stops it", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(1 + 6);
    await expect(ui.summary).toContainText("найдено 3");
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.find).toBeFocused();
    await expect(ui.line).toContainText("Идёт подбор для rutracker.org: 90 из 270, найдено 3");
    ui.advance(2);
    await expect(ui.line).toContainText("120 из 270, найдено 4");
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);

    await ui.enter();
    await expect(ui.line).toContainText("Идёт подбор для rutracker.org: 120 из 270, найдено 4");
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
    await expect(ui.summary).toHaveText("Подбор остановлен. Проверено 120 из 270, найдено 4");
    await expect(ui.dialog.getByRole("button", { name: "Добавить 2" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(ui.line).toHaveCount(0);
  });

  test("a second tab shows the search with its site and set and can stop it", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "rutracker.org", "Полностью");
    ui.advance(1 + 9);
    const second = await page.context().newPage();
    const other = await open(second, { daemon: ui.daemon });
    await expect(other.line).toContainText("1250 из 2500, найдено 9");
    await other.line.getByRole("button", { name: "Открыть" }).click();
    await expect(other.site).toHaveValue("rutracker.org");
    await expect(other.dialog.getByRole("radio", { name: "Полностью" })).toBeChecked();
    await calm(second);
    await other.main.click();
    await expect(other.summary).toHaveText("Подбор остановлен. Проверено 1250 из 2500, найдено 9");
    await second.close();
    await expect(ui.summary).toHaveText("Подбор остановлен. Проверено 1250 из 2500, найдено 9");
  });

  for (const [host, set, text] of [
    ["none.example", "Быстро", "Прошли все 270, ничего не подошло"],
    [
      "rutracker.org",
      "Полностью",
      "Нашлись стратегии 10 разных видов, этого достаточно, найдено 13",
    ],
    [
      "turned.example",
      "Быстро",
      "Сайт перестал отвечать даже на то, что раньше работало. Проверено 165 из 270, найдено 5",
    ],
    [
      "unsent.example",
      "Быстро",
      "Роутер не смог отправить десять стратегий подряд. Проверено 150 из 270, найдено 5",
    ],
    ["silent.example", "Быстро", "Сайт не отвечает, соединения с ним не открываются"],
    [
      "example.com",
      "Быстро",
      "example.com открывается и без стратегии. Выберите другой сайт, который у вас не открывается",
    ],
    ["nowhere.example", "Быстро", "Адрес nowhere.example не найден. Проверьте имя сайта"],
    [
      "nodns.example",
      "Быстро",
      "Не удалось узнать адрес nodns.example: ни один сервер DNS over HTTPS не ответил",
    ],
    [
      "uplink.example",
      "Быстро",
      "Подбор прервался: десинк-туннель выключили или сменился его выход. Проверено 120 из 270, найдено 4",
    ],
  ]) {
    test(`the end of a search is told in its own words, ${host}`, async ({ page }) => {
      const ui = await open(page);
      await search(ui, host, set);
      ui.advance(30);
      await expect(ui.summary).toHaveText(text);
      await expect(ui.said).toHaveText(text);
      await expect(ui.main).toHaveText("Подобрать снова");
      await expect(ui.dialog.locator("[data-in-full]")).toHaveCount(
        host === "none.example" ? 1 : 0,
      );
    });
  }

  for (const [state, text] of [
    ["timeout", "Подбор не уложился в срок. Проверено 120 из 270, найдено 4"],
    ["failed", "Подбор прервался. Проверено 120 из 270, найдено 4"],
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
    const offer = ui.dialog.locator("[data-in-full]");
    await expect(offer).toContainText("примерно от 11 минут до 2 часов");
    await calm(page);
    await offer.getByRole("button", { name: "Подобрать полностью" }).click();
    await expect(ui.main).toHaveText("Остановить");
    await expect(ui.main).toBeFocused();
    await expect(offer).toHaveCount(0);
    expect(ui.asked("POST", "/strategy-check")[1].body).toEqual({
      sites: ["none.example"],
      find: "full",
    });
  });

  test("the full search goes to the site that was searched, not to the one typed since", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui, "none.example");
    ui.advance(30);
    const offer = ui.dialog.locator("[data-in-full]");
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
    await expect(ui.dialog.locator("[data-in-full]")).toHaveCount(0);
    await expect(ui.main).toBeFocused();
  });

  for (const [why, options, due] of [
    ["it is due", {}, true],
    ["the tunnel does not run", { running: false }, false],
    ["there is no room", { own: 31 }, false],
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
      await expect(ui.summary).toHaveText("Прошли все 270, найдено 6");
      if (!due) return expect(ui.notes).not.toContainText(note);
      await expect(ui.notes).toContainText(note);
      for (const n of [2, 4, 6]) await ui.tick(n).press("Space");
      await expect(ui.notes).not.toContainText(note);
    });
  }

  test("an empty full search has nothing more to offer", async ({ page }) => {
    const ui = await open(page);
    await search(ui, "rutracker.org", "Полностью");
    ui.advance(1);
    ui.daemon.shown = { ...ui.daemon.shown, state: "done", end: "none", done: 2500 };
    await expect(ui.summary).toHaveText("Прошли все 2500, ничего не подошло");
    await expect(ui.dialog.locator("[data-in-full]")).toHaveCount(0);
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
    await expect(other).toContainText("Идёт подбор для rutracker.org: 120 из 270");
    await expect(ui.dialog.locator("[data-check-button]")).toHaveAttribute("aria-disabled", "true");
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.line).toContainText("120 из 270");
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
  });

  test("a start refused by a search begun elsewhere shows that search", async ({ page }) => {
    const ui = await open(page);
    await ui.find.click();
    await ui.site.fill("other.example");
    elsewhere(ui, "full");
    ui.advance(1);
    await ui.main.click();
    await expect(ui.summary).toHaveText("Идёт подбор для rutracker.org: 3 из 2500");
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
      "Это не имя сайта. Введите, например, youtube.com",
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

  test("a stop the router refuses is told in the block", async ({ page }) => {
    const ui = await open(page);
    elsewhere(ui);
    ui.advance(1 + 8);
    ui.daemon.answer = (method) =>
      method === "DELETE" ? { status: 500, body: { error: "it did not work" } } : null;
    await ui.line.getByRole("button", { name: "Остановить" }).click();
    await expect(ui.section.getByRole("alert")).toContainText("it did not work");
    await expect(ui.line).toContainText("Идёт подбор");
  });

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
    await expect(ui.line).toContainText("90 из 270");
    await expect(spoken).toHaveText("");
    ui.advance(30);
    await expect(spoken).toHaveText("Подбор для rutracker.org закончен, найдено 6");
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

  test("an add refused after the dialog was closed is told in the block", async ({ page }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(30);
    await expect(ui.summary).toHaveText("Прошли все 270, найдено 6");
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

  test("an added find whose strategy is deleted elsewhere can be ticked again", async ({
    page,
  }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(30);
    await expect(ui.summary).toHaveText("Прошли все 270, найдено 6");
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
      await expect(ui.summary).toHaveText("Подбор прервался. Проверено 120 из 270, найдено 4");
      await expect(ui.main).toHaveText("Подобрать снова");
      expect(await ui.order()).toEqual([3, 2, 4]);
    });
  }

  test("a page that comes back to the front looks at once", async ({ page }) => {
    const ui = await open(page);
    await expect.poll(() => ui.asked("GET", "/strategy-check").length).toBeGreaterThan(0);
    const before = ui.asked("GET", "/strategy-check").length;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await expect
      .poll(() => ui.asked("GET", "/strategy-check").length, { timeout: 2000 })
      .toBeGreaterThan(before);
  });

  test("the progress is spoken by tenths and finds, not at every step", async ({ page }) => {
    const ui = await open(page);
    await search(ui);
    ui.advance(2);
    await expect(ui.summary).toContainText("15 из 270");
    await expect(ui.said).toHaveAttribute("role", "status");
    await expect(ui.said).toHaveText("Проверено: 0%");
    ui.advance(1);
    await expect(ui.summary).toContainText("30 из 270");
    await expect(ui.said).toHaveText("Проверено: 10%, найдено 1");
    ui.daemon.shown = { ...ui.daemon.shown, done: 40 };
    await expect(ui.summary).toContainText("40 из 270");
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

  test("from the button to the added row by keyboard alone", async ({ page }) => {
    const ui = await open(page);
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
    });
  }
});
