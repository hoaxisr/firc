import { expect, test, type Page } from "@playwright/test";

import { addButton, calm, setup, spill, type Json, type Ui } from "./pages/StrategiesPage";
import { TunnelsPage } from "./pages/TunnelsPage";

const PASTE = `--filter-tcp=443 --filter-l7=tls --hostlist=/opt/etc/nfqws2/user.list
--lua-desync=fake:blob=tls_clienthello_www_google_com:tcp_md5 --lua-desync=multisplit:pos=1,midsld
--new
--lua-desync=multidisorder:pos=1,midsld:seqovl=5
--new
--lua-desync=hostfakesplit:host=ya.ru:tcp_md5
--new
--blob=tls_sochi:@/opt/etc/nfqws2/tls_sochi.bin --lua-desync=fake:blob=tls_sochi:tcp_md5 --lua-desync=multidisorder:pos=2
--new
--in-range=-s1 --lua-desync=multisplit:pos=2
--new
--filter-udp=443 --lua-desync=multisplit:pos=1
--new
--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000`;

const cuts = (n: number) =>
  Array.from({ length: n }, (_, i) => `--lua-desync=multisplit:pos=${i + 10}`).join(" --new ");

async function paste(ui: Ui, text = PASTE) {
  await ui.add.click();
  await ui.field.fill(text);
  await expect(ui.candidate(1)).toBeVisible();
}

async function finish(ui: Ui, label = "Check again") {
  ui.daemon.steps = 1000;
  await ui.main
    .page()
    .waitForFunction(
      (text) => document.querySelector("[data-check-button]")?.textContent?.trim() === text,
      label,
      { polling: "raf" },
    );
}

const cellsOf = (ui: Ui, n: number) => ui.candidate(n).locator("td.c");

test.describe("The dialog that adds strategies", () => {
  test("a pasted config says in Russian what of it can run, and saves nothing", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    await ui.add.click();
    await expect(ui.dialog).toContainText("Добавить стратегии");
    await expect(
      ui.dialog.getByLabel("Вставьте всё, что нашли: одну стратегию или целый конфиг nfqws2"),
    ).toBeFocused();
    await expect(ui.dialog.locator("[data-check-site]")).toHaveText([
      /^youtube\.com/,
      /^rutracker\.org/,
    ]);
    await ui.field.fill(PASTE);
    await expect(ui.summary).toHaveText("Нашли 7 стратегий, подходят 3");
    await expect(ui.candidate(1)).toContainText(
      "поддельное приветствие www.google.com, разрез в начале и в домене сайта",
    );
    await expect(ui.candidate(1).locator("input.name")).toHaveValue("strategy-1");
    await expect(ui.candidate(4)).toContainText("Нужен файл tls_sochi.bin");
    await expect(ui.candidate(5)).toContainText("Стратегия №5");
    await expect(ui.candidate(5)).toContainText("Меняет входящие пакеты. firc так не умеет");
    await expect(ui.candidate(6)).toContainText("Для QUIC multisplit ничего не делает");
    await expect(ui.candidate(7)).toContainText("Такая же уже есть: Golden №5");
    for (const n of [1, 2, 3]) await expect(ui.tick(n)).toBeChecked();
    for (const n of [4, 5, 6, 7]) {
      await expect(ui.tick(n)).toBeDisabled();
      await expect(ui.tick(n)).not.toBeChecked();
    }
    await expect(ui.dialog).toContainText(
      "Проверка займёт около минуты и не затронет работающий туннель",
    );
    await expect(ui.dialog).toContainText(
      "После добавления туннель перезапустится, открытые через него соединения прервутся",
    );
    await expect(ui.dialog.getByRole("button", { name: "Добавить без проверки" })).toBeVisible();
    await expect(ui.main).toHaveText("Проверить");
    expect(ui.asked("POST", "/strategies")).toEqual([]);
  });

  test("a repeat inside the paste names the strategy it repeats, by its new name too", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui, `${cuts(2)} --new --lua-desync=multisplit:pos=11`);
    await expect(ui.candidate(3)).toContainText("Такая же есть в этом списке: strategy-2");
    await expect(ui.tick(3)).toBeDisabled();
    await ui.candidate(2).locator("input.name").fill("eleven");
    await expect(ui.candidate(3)).toContainText("Такая же есть в этом списке: eleven");
  });

  test("a repeat of a built-in one points at the row by the number shown there", async ({
    page,
  }) => {
    const golden = "--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000";
    const ui = await setup(page, { locale: "ru" });
    await paste(ui, `${golden} --new ${golden}`);
    await expect(ui.candidate(1)).toContainText("Такая же уже есть: Golden №5");
    await expect(ui.candidate(2)).toContainText("Такая же есть в этом списке: Стратегия №1");
    await expect(ui.candidate(2)).not.toContainText("strategy-1");
    await expect(ui.candidate(2).locator(".bad")).toHaveCount(0);
  });

  test("the text and what was ignored of it open on demand", async ({ page }) => {
    const ui = await setup(page);
    await paste(ui);
    const raw = ui.candidate(1).locator("pre");
    await expect(raw).toBeHidden();
    await ui.candidate(1).locator("summary").click();
    await expect(raw).toContainText("--hostlist=/opt/etc/nfqws2/user.list");
    await expect(ui.candidate(1)).toContainText(
      "Note: The list of sites or addresses (--hostlist) is not used, the strategy is for every site",
    );
    await expect(ui.candidate(1).getByRole("listitem")).toHaveCount(0);
  });

  test("the notes of a saved strategy are told in its own check too, several as a list", async ({
    page,
  }) => {
    const text = "--qnum=200 --hostlist=/x --lua-desync=multisplit:pos=3";
    const ui = await setup(page, { locale: "ru", own: [{ name: "mine", text }] });
    await ui.section.locator("[data-strategy-check]").click();
    await ui.dialog.locator("summary").click();
    await expect(ui.dialog).toContainText("Примечания:");
    await expect(ui.dialog.getByRole("listitem")).toHaveText([
      "Список сайтов или адресов (--hostlist) не учитывается, стратегия действует для всех сайтов",
      "--qnum не учитывается",
    ]);
  });

  test("a check fills the table, then the best go up ticked and are added under their names", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru", steps: 0 });
    await paste(ui);
    await ui.candidate(1).locator("input.name").fill("best");
    await ui.main.click();
    await expect(ui.summary).toHaveText("Проверяем: 0 из 3 готово");
    await expect(ui.main).toHaveText("Остановить");
    await expect(ui.dialog).toContainText("Работающий туннель это не затрагивает");
    await expect(addButton(ui)).toHaveText("Добавить");
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "true");
    expect(ui.asked("POST", "/strategy-check")[0].body).toEqual({
      sites: ["youtube.com", "rutracker.org"],
      text: PASTE,
      pick: [1, 2, 3],
    });
    ui.daemon.steps = 1;
    await expect(ui.base).toContainText("закрыт");
    ui.daemon.steps = 1000;
    await expect(ui.summary).toHaveText("Работают 2 из 3");
    await expect(cellsOf(ui, 1)).toHaveText(["3 из 3", "3 из 3"]);
    await expect(cellsOf(ui, 2)).toHaveText(["3 из 3", "не открыла"]);
    await expect(cellsOf(ui, 3)).toHaveText(["не открыла", "не открыла"]);
    await expect(cellsOf(ui, 5)).toHaveText(["–", "–"]);
    await expect(ui.tick(1)).toBeChecked();
    await expect(ui.tick(2)).toBeChecked();
    await expect(ui.tick(3)).not.toBeChecked();
    expect(await ui.order()).toEqual([1, 2, 3, 4, 5, 6, 7]);
    await expect(ui.main).toHaveText("Проверить снова");
    await expect(ui.dialog).toContainText(
      "После добавления туннель перезапустится, открытые через него соединения прервутся",
    );
    await calm(page);
    await ui.dialog.getByRole("button", { name: "Добавить 2" }).click();
    await expect(ui.dialog).toHaveCount(0);
    const own = ui.section.locator("[data-strategies-own] [data-strategy-row]");
    await expect(own).toHaveCount(2);
    await expect(ui.section.getByRole("button", { name: "best", exact: true })).toBeFocused();
    await expect(ui.section.getByRole("status")).toHaveText("Добавлено: best, strategy-2");
    expect(ui.asked("POST", "/strategies")[0].body.strategies.map((s: Json) => s.name)).toEqual([
      "best",
      "strategy-2",
    ]);
  });

  test("one of three is amber, unticked, and can be ticked by hand", async ({ page }) => {
    const ui = await setup(page);
    await paste(ui, cuts(5));
    await ui.main.click();
    await expect(cellsOf(ui, 5)).toHaveText(["1 of 3", "did not open it"]);
    await expect(cellsOf(ui, 5).nth(0)).toHaveClass(/warn/);
    await expect(ui.tick(5)).not.toBeChecked();
    expect(await ui.order()).toEqual([1, 4, 2, 5, 3]);
    await ui.candidate(5).locator("label").click();
    await expect(ui.dialog.getByRole("button", { name: "Add 4" })).toBeVisible();
  });

  test("an added strategy is in the block and offered by the rule picker without a reload", async ({
    page,
  }) => {
    const ui = await setup(page);
    await paste(ui, "--lua-desync=multisplit:pos=77");
    await ui.dialog.getByRole("button", { name: "Add without a check" }).click();
    await expect(ui.dialog).toHaveCount(0);
    expect(ui.asked("POST", "/strategies")[0].body).toEqual({
      strategies: [{ name: "strategy-1", text: "--lua-desync=multisplit:pos=77" }],
    });
    await expect(ui.section.locator('[data-strategy-row="user:strategy-1"]')).toBeVisible();
    await new TunnelsPage(page).tab("Groups").click();
    await page.locator(".group").first().locator("[data-collapsible-trigger]").click();
    const rule = page.locator(".group").first().locator(".rule").first();
    await rule.locator("[data-rule-strategy]").click();
    await rule.locator("[data-strategy-tcp] [data-select-trigger]").click();
    await expect(page.locator('[data-select-item][data-value="user:strategy-1"]')).toHaveCount(1);
  });

  test("an upload makes the strategy usable at once and offers to replace the file", async ({
    page,
  }) => {
    page.on("filechooser", () => {});
    const ui = await setup(page, { locale: "ru" });
    await paste(ui);
    await ui.candidate(2).locator("label").click();
    const choose = async (name: string) => {
      const button = ui.candidate(4).getByRole("button", { name });
      await button.focus();
      const chooser = page.waitForEvent("filechooser");
      await page.keyboard.press("Enter");
      await (
        await chooser
      ).setFiles({
        name: "any.dat",
        mimeType: "application/octet-stream",
        buffer: Buffer.from([1, 2]),
      });
    };
    await choose("Загрузить файл tls_sochi.bin");
    await expect(ui.tick(4)).toBeChecked();
    await expect(ui.tick(2)).not.toBeChecked();
    await expect(ui.candidate(4)).toContainText("Файл tls_sochi.bin: загружен вами 21.09.2026");
    await expect(ui.summary).toHaveText("Нашли 7 стратегий, подходят 4");
    const replace = ui.candidate(4).getByRole("button", { name: "Заменить файл tls_sochi.bin" });
    await expect(replace).toBeFocused();
    await choose("Заменить файл tls_sochi.bin");
    await expect
      .poll(() => ui.asked("PUT", "/strategy-files/tls_sochi.bin").map((r) => r.body))
      .toEqual([{ data: "AQI=" }, { data: "AQI=" }]);
  });

  test("a strategy that plays without its optional file offers the upload and no fault", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    const optional = "--lua-desync=fake:blob=extra.bin:optional --lua-desync=multisplit:pos=3";
    await paste(ui, `${optional} --new ${cuts(1)}`);
    const row = ui.candidate(1);
    await expect(row).toHaveAttribute("data-state", "ok");
    await expect(ui.tick(1)).toBeChecked();
    await expect(ui.summary).toHaveText("Нашли 2 стратегии, подходят 2");
    const line = row.locator(".line.file");
    await expect(line).toContainText(
      "Файла extra.bin нет: всё необязательное, чему он нужен, пропущено",
    );
    await expect(line).not.toHaveClass(/warn/);
    await expect(row.getByRole("alert")).toHaveCount(0);
    await expect(ui.candidate(2).getByRole("button")).toHaveCount(0);
    const upload = row.getByRole("button", { name: "Загрузить файл extra.bin" });
    await expect(upload).toHaveText("Загрузить");
    const chooser = page.waitForEvent("filechooser");
    await upload.click();
    await (
      await chooser
    ).setFiles({ name: "x", mimeType: "application/octet-stream", buffer: Buffer.from([1, 2]) });
    await expect(line).toContainText("Файл extra.bin: загружен вами 21.09.2026");
    await expect(row.getByRole("button", { name: "Заменить файл extra.bin" })).toBeVisible();
    await expect(row).not.toContainText("Файла extra.bin нет");
    await expect(ui.tick(1)).toBeChecked();
    expect(ui.asked("PUT", "/strategy-files/extra.bin").map((r) => r.body)).toEqual([
      { data: "AQI=" },
    ]);
    expect(ui.asked("POST", "/strategies/parse")).toHaveLength(2);
  });

  test("the check of a saved strategy leaves the upload of its optional file to the row", async ({
    page,
  }) => {
    const text = "--lua-desync=fake:blob=extra.bin:optional --lua-desync=multisplit:pos=3";
    const ui = await setup(page, { own: [{ name: "mine", text }] });
    await expect(
      ui.section.getByRole("button", { name: "Upload the file extra.bin" }),
    ).toBeVisible();
    await ui.section.getByRole("button", { name: "Check the strategy mine" }).click();
    await expect(ui.candidate(1)).toBeVisible();
    await expect(ui.candidate(1).getByRole("button")).toHaveCount(0);
  });

  test("a file that a saved strategy needs is not replaced, and the row names that strategy", async ({
    page,
  }) => {
    const needs = "--lua-desync=fake:blob=tls_sochi.bin";
    const ui = await setup(page, {
      locale: "ru",
      own: [{ name: "mine", text: needs }],
      files: [{ name: "tls_sochi.bin", size: 5, at: 1790000000 }],
    });
    await paste(ui);
    await expect(ui.candidate(4)).toContainText("загружен вами 21.09.2026");
    const chooser = page.waitForEvent("filechooser");
    await ui.candidate(4).getByRole("button", { name: "Заменить файл tls_sochi.bin" }).click();
    await (
      await chooser
    ).setFiles({ name: "x", mimeType: "application/octet-stream", buffer: Buffer.from([1]) });
    await expect(ui.candidate(4).getByRole("alert")).toHaveText(
      "Сначала удалите стратегии, которым нужен этот файл: mine",
    );
  });

  test("a file the router cannot read is told in the row, which cannot be ticked or uploaded to", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru", unreadable: ["broken.bin"] });
    await paste(ui, `--lua-desync=fake:blob=broken.bin --new ${cuts(1)}`);
    const row = ui.candidate(1);
    await expect(row).toContainText(
      "Роутер не смог это прочитать или записать: could not read the file broken.bin: Input/output error",
    );
    await expect(ui.tick(1)).toBeDisabled();
    await expect(row.getByRole("button")).toHaveCount(0);
    await expect(ui.summary).toContainText("подходит 1");
  });

  test("a refused file is told in the row of a strategy that is already saved too", async ({
    page,
  }) => {
    const text = "--lua-desync=fake:blob=mine.bin";
    const ui = await setup(page, {
      locale: "ru",
      own: [{ name: "one", text }],
      files: [{ name: "mine.bin", size: 5, at: 1790000000 }],
    });
    await paste(ui, text);
    await expect(ui.candidate(1)).toHaveAttribute("data-state", "known");
    const chooser = page.waitForEvent("filechooser");
    await ui.candidate(1).getByRole("button", { name: "Заменить" }).click();
    await (
      await chooser
    ).setFiles({
      name: "x.bin",
      mimeType: "application/octet-stream",
      buffer: Buffer.from("abc"),
    });
    await expect(ui.candidate(1).getByRole("alert")).toContainText("one");
  });

  test("when every site opens without a strategy another one is asked for", async ({ page }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui);
    for (const host of ["youtube.com", "rutracker.org"]) {
      await ui.dialog.getByRole("button", { name: `Не проверять на ${host}` }).click();
    }
    await expect(ui.main).toHaveAttribute("aria-disabled", "true");
    const site = ui.dialog.getByLabel("Ещё сайт");
    await expect(site).toBeFocused();
    await site.fill("https://example.com/page");
    await ui.main.click();
    await expect(ui.dialog.locator("[data-check-site]")).toHaveText([/^example\.com/]);
    await expect(ui.summary).toHaveText(
      "example.com открывается и без стратегии. Выберите другой сайт, который у вас не открывается",
    );
    await expect(ui.base).toContainText("открывается и так");
    await expect(cellsOf(ui, 1)).toHaveText(["–"]);
    for (const n of [1, 2, 3]) await expect(ui.tick(n)).toBeChecked();
    await expect(site).toBeFocused();
    await expect(site).toHaveClass(/wanted/);
    await expect(addButton(ui)).toHaveText("Добавить 3");
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "false");
    await expect(ui.dialog.locator("button.primary")).toHaveCount(0);
    await site.fill("youtube.com");
    await site.press("Enter");
    await ui.dialog.getByRole("button", { name: "Не проверять на example.com" }).click();
    await expect(site).not.toHaveClass(/wanted/);
    await expect(ui.main).toHaveClass(/primary/);
  });

  test("a field in use is not left when every site turns out to open", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await page.evaluate(() => localStorage.setItem("strategy-sites", '["example.com"]'));
    await paste(ui);
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    await ui.field.focus();
    await finish(ui);
    await page.waitForTimeout(300);
    await expect(ui.field).toBeFocused();
  });

  test("a silent site, one without an address and a strategy that was not applied are no failures of it", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui);
    for (const host of ["silent.example", "nowhere.example"]) {
      await ui.dialog.getByLabel("Ещё сайт").fill(host);
      await ui.dialog.getByLabel("Ещё сайт").press("Enter");
    }
    ui.daemon.answer = (method, path) => {
      if (method !== "GET" || path !== "/strategy-check") return null;
      let now = ui.daemon.mock.pollCheck();
      while (now.state === "running") now = ui.daemon.mock.pollCheck();
      if (now.rows[2]) {
        now.rows[2].cells[0] = { state: "unsent", opened: 0, tried: 0 };
        now.rows[2].cells[1] = { state: "noconn", opened: 0, tried: 0 };
        now.rows[1].cells[0] = { state: "end", opened: 0, tried: 1 };
        now.rows[0].cells = now.rows[2].cells;
      }
      return { status: 200, body: now };
    };
    await ui.main.click();
    await expect(ui.base.locator("td.c")).toHaveText([
      "закрыт",
      "закрыт",
      "не отвечает",
      "адрес не найден",
    ]);
    await expect(cellsOf(ui, 3)).toHaveText(["не применилась", "не отвечает", "–", "–"]);
    await expect(ui.summary).toHaveText("Не подошла ни одна из 1, ещё 2 проверить не удалось");
    const why = ui.dialog.getByText(/^Не применилась: стратегия не подходит этому сайту/);
    await expect(why).toBeVisible();
    ui.daemon.answer = null;
    await calm(page);
    await ui.main.click();
    await expect(why).toHaveCount(0);
    await finish(ui, "Проверить снова");
    await expect(why).toHaveCount(0);
  });

  test("what is no site is refused at the field, and the check does not start with it", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui);
    const site = ui.dialog.getByLabel("Ещё сайт");
    await site.fill("1.2.3.4");
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "Это не домен. Введите, например, youtube.com",
    );
    await expect(site).toBeFocused();
    await expect(site).toHaveAttribute("aria-invalid", "true");
    expect(ui.asked("POST", "/strategy-check")).toEqual([]);
  });

  test("a refused add keeps the dialog, marks the row in words and puts the focus there", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui);
    ui.daemon.mock.own.push({ name: "strategy-2", text: "--lua-desync=multisplit:pos=99" });
    ui.daemon.answer = (method, path) =>
      method === "GET" && path === "/strategies"
        ? { status: 200, body: { strategies: [], running: true } }
        : null;
    await ui.dialog.getByRole("button", { name: "Добавить без проверки" }).click();
    const alert = ui.candidate(2).getByRole("alert");
    await expect(alert).toHaveText("Имя strategy-2 уже занято");
    const name = ui.candidate(2).locator("input.name");
    await expect(name).toBeFocused();
    await expect(name).toHaveAccessibleDescription("Имя strategy-2 уже занято");
    await expect(name).toHaveAttribute("aria-invalid", "true");
    await expect(name).toHaveValue("strategy-2");
    await expect(ui.field).toHaveValue(PASTE);
    await name.fill("other");
    await expect(alert).toHaveCount(0);
    await ui.dialog.getByRole("button", { name: "Добавить без проверки" }).click();
    await expect(ui.dialog).toHaveCount(0);
  });

  test("an add refused for a strategy saved elsewhere says so once and goes to its row", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui, cuts(2));
    ui.daemon.mock.own.push({ name: "zz", text: cuts(1) });
    await addButton(ui).click();
    await expect(ui.candidate(1)).toHaveAttribute("data-state", "known");
    await expect(ui.candidate(1).getByText("Такая же уже есть: zz")).toHaveCount(1);
    await expect(ui.candidate(1).locator("summary")).toBeFocused();
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "false");
  });

  test("a bad name is marked while it is typed and blocks the add", async ({ page }) => {
    const ui = await setup(page, { locale: "ru", own: [{ name: "mine", text: cuts(1) }] });
    await paste(ui);
    const add = ui.dialog.getByRole("button", { name: "Добавить без проверки" });
    await ui.candidate(1).locator("input.name").fill("Моя");
    await expect(ui.candidate(1).getByRole("alert")).toContainText("Имя не подходит");
    await expect(add).toHaveAttribute("aria-disabled", "true");
    await ui.candidate(1).locator("input.name").fill("mine");
    await expect(ui.candidate(1).getByRole("alert")).toHaveText("Имя mine уже занято");
    await ui.candidate(1).locator("input.name").fill("mine-2");
    await expect(ui.candidate(1).getByRole("alert")).toHaveCount(0);
    await expect(add).toHaveAttribute("aria-disabled", "false");
  });

  const QUIC =
    "--filter-udp=443 --lua-desync=fake:blob=fake_default_quic:repeats=6 --lua-desync=udplen:increment=8";

  test("a QUIC strategy is marked, checked against its own row and added", async ({ page }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui, `${cuts(1)} --new ${QUIC}`);
    const badge = (n: number) => ui.candidate(n).locator("[data-quic]");
    await expect(badge(1)).toHaveCount(0);
    await expect(badge(2)).toHaveText("QUIC");
    await expect(ui.candidate(2)).toContainText(
      "поддельное приветствие, 6 раз, пакет длиннее на 8 байт",
    );
    await ui.dialog.getByLabel("Ещё сайт").fill("example.com");
    await ui.dialog.getByLabel("Ещё сайт").press("Enter");
    await ui.main.click();
    await finish(ui, "Проверить снова");
    await expect(ui.base).toHaveCount(2);
    await expect(ui.base.nth(0).locator("td.c")).toHaveText([
      "закрыт",
      "закрыт",
      "открывается и так",
    ]);
    await expect(ui.base.nth(0).locator("[data-quic]")).toHaveCount(0);
    await expect(ui.base.nth(1).locator("[data-quic]")).toHaveCount(1);
    await expect(ui.base.nth(1).locator("td.c")).toHaveText([
      "закрыт или без HTTP/3",
      "закрыт или без HTTP/3",
      "без HTTP/3",
    ]);
    await expect(cellsOf(ui, 2)).toHaveText(["3 из 3", "не открыла", "–"]);
    await ui.candidate(2).locator("input.name").fill("udp");
    await calm(page);
    await addButton(ui).click();
    await expect(ui.section.locator('[data-strategy-row="user:udp"] [data-quic]')).toHaveCount(1);
    await expect(
      ui.section.locator('[data-strategy-row="user:strategy-1"] [data-quic]'),
    ).toHaveCount(0);
  });

  test("a paste of QUIC only has no row for HTTPS", async ({ page }) => {
    const ui = await setup(page);
    await paste(ui, QUIC);
    await ui.main.click();
    await finish(ui);
    await expect(ui.base).toHaveCount(1);
    await expect(ui.base).toHaveAttribute("data-check-baseline", "quic");
  });

  test("more QUIC ticks than its places say how many to take away", async ({ page }) => {
    const udp = (n: number) => `--filter-udp=443 --lua-desync=udplen:increment=${n}`;
    const own = Array.from({ length: 20 }, (_, i) => ({ name: `q-${i}`, text: udp(20 + i) }));
    const ui = await setup(page, { locale: "ru", own });
    await paste(ui, [udp(1), udp(2), udp(3), cuts(1)].join(" --new "));
    await expect(ui.dialog.locator("[data-too-many]")).toHaveCount(0);
    await expect(ui.dialog.locator("[data-too-many-quic]")).toHaveText(
      "Своих стратегий для QUIC может быть не больше 21, свободно 1. Снимите 2 галочки",
    );
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "true");
    for (const n of [1, 2]) await ui.candidate(n).locator("label").first().click();
    await expect(ui.dialog.locator("[data-too-many-quic]")).toHaveCount(0);
    await addButton(ui).click();
    await expect(ui.dialog).toHaveCount(0);
    expect(ui.asked("POST", "/strategies")[0].body.strategies).toHaveLength(2);
  });

  test("more ticks than free places say how many to take away", async ({ page }) => {
    const own = Array.from({ length: 62 }, (_, i) => ({
      name: `own-${i}`,
      text: `--lua-desync=multisplit:pos=${i + 500}`,
    }));
    const ui = await setup(page, { locale: "ru", own });
    await paste(ui, cuts(7));
    const add = ui.dialog.getByRole("button", { name: "Добавить без проверки" });
    await expect(ui.dialog.locator("[data-too-many]")).toHaveText(
      "Можно хранить не больше 64 своих стратегий, свободно 2. Снимите 5 галочек",
    );
    await expect(add).toHaveAttribute("aria-disabled", "true");
    await add.click({ force: true });
    await page.waitForTimeout(200);
    expect(ui.asked("POST", "/strategies")).toEqual([]);
    await ui.dialog.getByRole("button", { name: "Снять все" }).click();
    await ui.candidate(3).locator("label").click();
    await expect(ui.dialog.locator("[data-too-many]")).toHaveCount(0);
    await expect(add).toHaveAttribute("aria-disabled", "false");
  });

  test("a double click starts the check and does not stop it", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click({ clickCount: 2, delay: 300 });
    await expect(ui.base).toBeVisible();
    await page.waitForTimeout(500);
    await expect(ui.main).toHaveText("Stop");
    expect(ui.asked("POST", "/strategy-check").length).toBe(1);
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
  });

  test("Stop, Check and Check again share one place, and Add never comes under them", async ({
    page,
  }) => {
    for (const width of [1280, 390]) {
      const ui = await setup(page, { steps: 0 });
      await paste(ui, cuts(3));
      await page.setViewportSize({ width, height: 844 });
      const box = async (which: ReturnType<Page["locator"]>) => (await which.boundingBox())!;
      const right = async () => {
        const { x, width: w } = await box(ui.main);
        return Math.round(x + w);
      };
      await calm(page);
      const edge = await right();
      expect(edge).toBeGreaterThan(width / 2);
      await ui.main.click();
      await expect(ui.main).toHaveText("Stop");
      expect(await right()).toBe(edge);
      const stop = await box(ui.main);
      await finish(ui);
      expect(await right()).toBe(edge);
      const add = await box(addButton(ui));
      const apart =
        add.x + add.width <= stop.x ||
        stop.x + stop.width <= add.x ||
        add.y + add.height <= stop.y ||
        stop.y + stop.height <= add.y;
      expect(apart).toBe(true);
      await page.unrouteAll({ behavior: "ignoreErrors" });
    }
  });

  test("a press meant for Stop neither adds nor starts again when the check ends under it", async ({
    page,
  }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.main).toHaveText("Stop");
    const { x, y, width, height } = (await ui.main.boundingBox())!;
    const at = [x + width / 2, y + height / 2] as const;
    await calm(page);
    await page.mouse.move(...at);
    await page.mouse.down();
    await finish(ui);
    await calm(page);
    await page.mouse.up();
    await page.waitForTimeout(300);
    const starts = () => ui.asked("POST", "/strategy-check").length;
    expect([starts(), ui.asked("POST", "/strategies").length]).toEqual([1, 0]);
    await expect(ui.dialog).toBeVisible();
    await page.mouse.click(...at);
    await expect.poll(starts).toBe(2);
  });

  test("a click or Enter right after the end does nothing, a moment later it counts", async ({
    page,
  }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.main).toHaveText("Stop");
    await calm(page);
    await finish(ui);
    await page.keyboard.press("Enter");
    await addButton(ui).click();
    await page.waitForTimeout(300);
    expect(ui.asked("POST", "/strategy-check").length).toBe(1);
    expect(ui.asked("POST", "/strategies")).toEqual([]);
    await expect(ui.dialog).toBeVisible();
    await calm(page);
    await addButton(ui).click();
    await expect(ui.dialog).toHaveCount(0);
  });

  test("Enter held down on Check starts one check and does not stop it", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.focus();
    for (let i = 0; i < 40; i++) {
      await page.keyboard.down("Enter");
      await page.waitForTimeout(35);
    }
    await page.keyboard.up("Enter");
    await expect(ui.main).toHaveText("Stop");
    expect(ui.asked("POST", "/strategy-check").length).toBe(1);
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
  });

  test("Enter held down on a check that is refused asks once", async ({ page }) => {
    const ui = await setup(page);
    await paste(ui);
    ui.daemon.answer = (method, path) =>
      method === "POST" && path === "/strategy-check"
        ? { status: 400, body: { error: "x", code: "value", arg: "sites" } }
        : null;
    await ui.main.focus();
    for (let i = 0; i < 20; i++) {
      await page.keyboard.down("Enter");
      await page.waitForTimeout(35);
    }
    await page.keyboard.up("Enter");
    expect(ui.asked("POST", "/strategy-check").length).toBe(1);
  });

  test("Tab held down walks through the buttons and out again", async ({ page }) => {
    const ui = await setup(page);
    await paste(ui, cuts(1));
    await ui.dialog.locator("details > summary").focus();
    const seen: string[] = [];
    for (let i = 0; i < 4; i++) {
      await page.keyboard.down("Tab");
      seen.push(
        await page.evaluate(() => {
          const { dataset } = document.activeElement as HTMLElement;
          return "addButton" in dataset ? "add" : "checkButton" in dataset ? "check" : "other";
        }),
      );
    }
    await page.keyboard.up("Tab");
    expect(seen).toEqual(["add", "check", "other", "other"]);
  });

  for (const [what, leave] of [
    ["Tab", (page: Page) => page.keyboard.press("Shift+Tab")],
    ["Enter on a dim button", (page: Page) => page.locator("[data-add-button]").press("Enter")],
    [
      "a press dragged away",
      async (page: Page) => {
        await page.locator("[data-check-button]").hover();
        await page.mouse.down();
        await page.mouse.move(5, 5);
        await page.mouse.up();
      },
    ],
  ] as const) {
    test(`after ${what} the first click without a pointer counts`, async ({ page }) => {
      const ui = await setup(page, { steps: 0 });
      await paste(ui);
      await ui.main.click();
      await expect(ui.main).toHaveText("Stop");
      await calm(page);
      await ui.main.focus();
      await leave(page);
      await finish(ui);
      await calm(page);
      await addButton(ui).evaluate((el: HTMLElement) => el.click());
      await expect.poll(() => ui.asked("POST", "/strategies").length).toBe(1);
    });
  }

  test("Space pressed on Stop and let go after the end starts nothing", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.main).toHaveText("Stop");
    await calm(page);
    await page.keyboard.down("Space");
    await finish(ui);
    await calm(page);
    await page.keyboard.up("Space");
    await page.waitForTimeout(300);
    const starts = () => ui.asked("POST", "/strategy-check").length;
    expect(starts()).toBe(1);
    await page.keyboard.press("Space");
    await expect.poll(starts).toBe(2);
  });

  test("Tab let go does not forget the Space that was pressed on Stop", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.main).toHaveText("Stop");
    await calm(page);
    await addButton(ui).focus();
    await page.keyboard.down("Tab");
    await expect(ui.main).toBeFocused();
    await page.keyboard.down("Space");
    await page.keyboard.up("Tab");
    await finish(ui);
    await calm(page);
    await page.keyboard.up("Space");
    await page.waitForTimeout(300);
    expect(ui.asked("POST", "/strategy-check").length).toBe(1);
  });

  for (const [what, refused] of [
    ["is answered", false],
    ["is refused", true],
  ] as const) {
    test(`an add that ${what} after its dialog was closed leaves the next dialog alone`, async ({
      page,
    }) => {
      const ui = await setup(page, {
        locale: "ru",
        steps: 0,
        own: [{ name: "mine", text: "--lua-desync=multisplit:pos=3" }],
      });
      await paste(ui, cuts(1));
      let answer!: () => void;
      ui.daemon.answer = (method, path, body) =>
        method === "POST" && path === "/strategies"
          ? new Promise((resolve) => {
              answer = () => {
                if (refused) {
                  ui.daemon.mock.own.push({ name: "strategy-1", text: cuts(9).slice(-30) });
                }
                resolve(ui.daemon.mock.add(body.strategies));
              };
            })
          : null;
      await addButton(ui).click();
      await expect.poll(() => ui.asked("POST", "/strategies").length).toBe(1);
      await page.keyboard.press("Escape");
      await expect(ui.dialog).toHaveCount(0);
      await ui.section.getByRole("button", { name: "Проверить стратегию mine" }).click();
      await ui.main.click();
      await expect(ui.base).toBeVisible();
      answer();
      const row = ui.section.locator('[data-strategy-row="user:strategy-1"]');
      await expect(row).toHaveCount(1);
      await page.waitForTimeout(300);
      await expect(ui.dialog).toContainText("Проверка стратегии mine");
      expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
      await page.keyboard.press("Escape");
      const alert = ui.section.locator("[data-add-refused]");
      if (!refused) return expect(alert).toHaveCount(0);
      await expect(alert).toHaveText("Стратегии не добавлены. Имя strategy-1 уже занято");
      await expect(alert).toHaveAttribute("role", "alert");
      await ui.add.click();
      await expect(alert).toHaveCount(0);
    });
  }

  test("places taken or freed elsewhere are counted without a new letter in the text", async ({
    page,
  }) => {
    const text = (n: number) => `--lua-desync=multisplit:pos=${n + 500}`;
    const own = Array.from({ length: 62 }, (_, i) => ({ name: `own-${i}`, text: text(i) }));
    const ui = await setup(page, { locale: "ru", own });
    await paste(ui, cuts(2));
    const many = ui.dialog.locator("[data-too-many]");
    await expect(many).toHaveCount(0);
    ui.daemon.mock.own.push({ name: "late", text: text(99) });
    await expect(many).toContainText("свободно 1. Снимите 1 галочку", { timeout: 15000 });
    ui.daemon.mock.own.pop();
    await expect(many).toHaveCount(0, { timeout: 15000 });
    await expect(addButton(ui)).toHaveAttribute("aria-disabled", "false");
  });

  test("a stopped check keeps what is ready and can go on to an add", async ({ page }) => {
    const ui = await setup(page, { locale: "ru", steps: 4 });
    await paste(ui);
    await ui.main.click();
    await expect(cellsOf(ui, 1).nth(0)).toHaveText("3 из 3");
    ui.daemon.steps = 0;
    await ui.main.click();
    await expect(ui.summary).toHaveText("Проверка остановлена, проверено 1 из 3. Работает 1");
    await expect(ui.main).toBeFocused();
    await expect(ui.dialog.getByRole("button", { name: "Добавить 1" })).toBeVisible();
    await expect(addButton(ui)).toHaveClass(/primary/);
    expect(ui.asked("DELETE", "/strategy-check").map((r) => r.path)).toEqual([
      "/strategy-check?id=1",
    ]);
  });

  for (const [state, text] of [
    ["stopped", "Проверка остановлена, проверено 2 из 3. Работает 1"],
    ["done", "Работает 1 из 1, ещё 2 проверить не удалось"],
  ]) {
    test(`an unfinished try counts as checked only when the check was cut, ${state}`, async ({
      page,
    }) => {
      const ui = await setup(page, { locale: "ru", steps: 0 });
      await paste(ui);
      await ui.main.click();
      await expect(ui.main).toHaveText("Остановить");
      const cell = (state: string, opened: number, tried: number) => ({ state, opened, tried });
      const wait = cell("wait", 0, 0);
      ui.daemon.shown = {
        ...ui.daemon.shown,
        state,
        sites: ["youtube.com", "rutracker.org"].map((host) => ({
          host,
          tcp: cell("closed", 0, 3),
        })),
        rows: [
          { n: 1, proto: "tcp", cells: [cell("end", 3, 3), wait] },
          { n: 2, proto: "tcp", cells: [cell("noconn", 0, 1), wait] },
          { n: 3, proto: "tcp", cells: [wait, wait] },
        ],
      };
      await expect(ui.summary).toHaveText(text);
    });
  }

  test("a new letter in the text stops the check and drops its results", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    await ui.field.press("End");
    await ui.field.press("Space");
    await expect(ui.base).toHaveCount(0);
    await expect(ui.main).toHaveText("Check");
    await expect.poll(() => ui.asked("DELETE", "/strategy-check").length).toBe(1);
  });

  test("closing with a check running stops it and gives the focus back", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(ui.dialog).toHaveCount(0);
    await expect.poll(() => ui.asked("DELETE", "/strategy-check").length).toBe(1);
    await expect(ui.add).toBeFocused();
    const polls = ui.asked("GET", "/strategy-check").length;
    await page.waitForTimeout(2500);
    expect(ui.asked("GET", "/strategy-check").length).toBe(polls);
  });

  test("a check of another page is shown, blocks a second one and is stopped by its number", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru", steps: 0 });
    ui.begin({ sites: ["a.ru"], text: cuts(2), pick: [1, 2] });
    await paste(ui);
    const other = ui.dialog.locator("[data-other-check]");
    await expect(other).toContainText("Идёт другая проверка");
    await expect(ui.main).toHaveAttribute("aria-disabled", "true");
    await expect(ui.base).toHaveCount(0);
    await other.getByRole("button", { name: "Остановить её" }).press("Enter");
    await expect(other).toHaveCount(0);
    expect(ui.asked("DELETE", "/strategy-check")[0].path).toBe("/strategy-check?id=1");
    await expect(ui.main).toBeFocused();
    await expect(ui.main).toHaveAttribute("aria-disabled", "false");
  });

  test("while another check runs the focus is left where the user put it", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    ui.begin({ sites: ["a.ru"], text: cuts(2), pick: [1, 2] });
    await paste(ui);
    await expect(ui.dialog.locator("[data-other-check]")).toBeVisible();
    await page.evaluate(() => (document.activeElement as HTMLElement).blur());
    const polls = ui.asked("GET", "/strategy-check").length;
    await expect
      .poll(() => ui.asked("GET", "/strategy-check").length, { timeout: 10000 })
      .toBeGreaterThan(polls + 2);
    expect(await page.evaluate(() => document.activeElement === document.body)).toBe(true);
  });

  test("a page that comes back to the front asks about its check at once", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    const before = ui.asked("GET", "/strategy-check").length;
    await page.evaluate(async () => {
      for (let i = 0; i < 6; i++) {
        document.dispatchEvent(new Event("visibilitychange"));
        await new Promise((resolve) => setTimeout(resolve, 60));
      }
    });
    expect(ui.asked("GET", "/strategy-check").length - before).toBeGreaterThanOrEqual(6);
  });

  test("a router whose tunnel has no route yet refuses the check by its name", async ({ page }) => {
    const ui = await setup(page, { locale: "ru" });
    await page.evaluate(() => localStorage.setItem("strategy-sites", '["noroute.example"]'));
    await ui.enter();
    await paste(ui);
    await ui.main.click();
    await expect(ui.dialog.getByRole("alert")).toHaveText(
      "Маршрут десинк-туннеля tunvless1 на роутере ещё не готов. Попробуйте чуть позже",
    );
    await expect(ui.main).toHaveText("Проверить");
  });

  test("a router that stops answering is told in place of the time left", async ({ page }) => {
    const ui = await setup(page, { locale: "ru", steps: 1 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.dialog.locator(".notes > div")).toHaveText([
      /^Осталось около \d+ (с|мин)$/,
      "Работающий туннель это не затрагивает",
    ]);
    let lost = true;
    ui.daemon.answer = (method, path) =>
      lost && method === "GET" && path === "/strategy-check"
        ? { status: 502, body: { error: "bad gateway" } }
        : null;
    const word = "Роутер не отвечает, продолжаем спрашивать";
    await expect(ui.dialog.locator(".notes")).toContainText(word, { timeout: 15000 });
    await expect(ui.dialog.locator(".notes")).not.toContainText("Осталось");
    await expect(ui.dialog.locator("[data-said]")).toHaveText(word);
    lost = false;
    await expect(ui.dialog.locator(".notes")).not.toContainText(word);
  });

  test("without a running desync tunnel no restart is promised", async ({ page }) => {
    const ui = await setup(page, { running: false });
    await paste(ui);
    await expect(ui.dialog.locator(".notes")).toContainText("The check takes about a minute");
    await expect(ui.dialog).not.toContainText("the tunnel restarts");
  });

  test("a check begun elsewhere after the dialog was opened shows on the refused start", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru", steps: 0 });
    await paste(ui);
    ui.begin({ sites: ["a.ru"], text: cuts(2), pick: [1, 2] });
    await ui.main.click();
    await expect(ui.dialog.locator("[data-other-check]")).toContainText("Идёт другая проверка");
    expect(ui.asked("DELETE", "/strategy-check")).toEqual([]);
    ui.daemon.steps = 1000;
    await expect(ui.dialog.locator("[data-other-check]")).toHaveCount(0);
    await expect(ui.main).toHaveAttribute("aria-disabled", "false");
  });

  test("a running search is told with its site and progress and can be stopped", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    let state = "running";
    ui.daemon.answer = (method, path) => {
      if (!path.startsWith("/strategy-check")) return null;
      if (method === "DELETE") {
        state = "stopped";
        return { status: 204 };
      }
      const site = { host: "rutracker.org", tcp: { state: "closed", opened: 0, tried: 3 } };
      return {
        status: 200,
        body: {
          id: 5,
          mode: "find",
          state,
          done: 120,
          total: 331,
          leftS: 200,
          sites: [site],
          pick: [],
          rows: [],
        },
      };
    };
    await ui.add.click();
    const other = ui.dialog.locator("[data-other-check]");
    await expect(other).toContainText("Идёт подбор для rutracker.org: 120 из 331");
    await expect(ui.dialog.locator("[data-other-said]")).toHaveText(
      "Идёт подбор для rutracker.org",
    );
    await expect(ui.dialog.locator("[data-other-said]")).toHaveAttribute("role", "status");
    await ui.field.fill(PASTE);
    await expect(ui.dialog.locator("[data-said]")).toHaveText("Нашли 7 стратегий, подходят 3");
    await other.getByRole("button", { name: "Остановить", exact: true }).click();
    await expect(other).toHaveCount(0);
    expect(ui.asked("DELETE", "/strategy-check")[0].path).toBe("/strategy-check?id=5");
  });

  test("a saved strategy is checked in the same dialog without the field, the names and the add", async ({
    page,
  }) => {
    const text = "--lua-desync=multisplit:pos=3";
    const ui = await setup(page, {
      locale: "ru",
      own: [
        { name: "mine", text },
        { name: "broken", text: "--lua-desync=fake:tcp_ts=1" },
      ],
    });
    const check = ui.section.getByRole("button", { name: "Проверить стратегию mine" });
    await expect(
      ui.section.getByRole("button", { name: "Проверить стратегию broken" }),
    ).toHaveCount(0);
    await check.click();
    await expect(ui.dialog).toContainText("Проверка стратегии mine");
    await expect(ui.main).toBeFocused();
    await expect(ui.field).toHaveCount(0);
    await expect(ui.dialog.locator("input[type=checkbox], input.name")).toHaveCount(0);
    await ui.main.press("Enter");
    await expect(cellsOf(ui, 1)).toHaveText(["3 из 3", "3 из 3"]);
    await expect(ui.summary).toHaveText("Стратегия работает");
    await expect(addButton(ui)).toHaveCount(0);
    expect(ui.asked("POST", "/strategy-check")[0].body).toEqual({
      sites: ["youtube.com", "rutracker.org"],
      text,
      pick: [1],
    });
    expect(ui.asked("POST", "/strategies/parse")).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(check).toBeFocused();
  });

  test("the built-in strategies of a kind are checked by their ids and shown by their numbers", async ({
    page,
  }) => {
    const ui = await setup(page, { locale: "ru" });
    const check = ui.section.getByRole("button", { name: "Проверить встроенные для сайтов" });
    await check.click();
    await expect(ui.dialog).toContainText("Проверка встроенных стратегий для сайтов");
    await expect(ui.main).toBeFocused();
    await expect(ui.field).toHaveCount(0);
    await expect(ui.dialog.locator("input[type=checkbox], input.name")).toHaveCount(0);
    await expect(addButton(ui)).toHaveCount(0);
    await ui.main.press("Enter");
    await expect(ui.summary).toHaveText("Работают 39 из 65");
    await expect(ui.dialog.locator("[data-candidate]").first()).toContainText("Golden №1");
    const [{ body }] = ui.asked("POST", "/strategy-check");
    expect(Object.keys(body).sort()).toEqual(["builtin", "sites"]);
    expect(body.builtin).toHaveLength(65);
    expect(body.builtin.filter((id: string) => !/^(golden|silver):\d+$/.test(id))).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(check).toBeFocused();

    await ui.section.getByRole("button", { name: "Проверить встроенные для QUIC" }).click();
    await expect(ui.dialog).toContainText("Проверка встроенных стратегий для QUIC");
    await ui.main.press("Enter");
    await expect
      .poll(() => ui.asked("POST", "/strategy-check").at(-1)?.body.builtin)
      .toEqual(Array.from({ length: 25 }, (_, i) => `quic:${i + 1}`));
  });

  test("the table has column headers and the progress is spoken", async ({ page }) => {
    const ui = await setup(page, { steps: 3 });
    await paste(ui);
    const status = ui.dialog.locator("[data-said]");
    await expect(status).toHaveAttribute("role", "status");
    await expect(status).toHaveText("Found 7 strategies, 3 fit");
    await status.evaluate((el) => {
      (window as any).spoken = [];
      new MutationObserver(() => (window as any).spoken.push(el.textContent)).observe(el, {
        subtree: true,
        childList: true,
        characterData: true,
      });
    });
    await ui.main.click();
    await expect(ui.dialog.getByRole("columnheader")).toHaveText([
      "Take it",
      "Strategy",
      "youtube.com",
      "rutracker.org",
    ]);
    await expect(status).toHaveText("2 of 3 work", { timeout: 15000 });
    const spoken: string[] = await page.evaluate(() => (window as any).spoken);
    expect(spoken[0]).toBe("Checked: 0%");
    expect(spoken.filter((line) => /^Checked: \d+0%$/.test(line)).length).toBeGreaterThan(1);
    expect(new Set(spoken).size).toBe(spoken.length);
  });

  test("from the paste to the added row by keyboard alone", async ({ page }) => {
    const ui = await setup(page);
    await ui.add.focus();
    await page.keyboard.press("Enter");
    await expect(ui.field).toBeFocused();
    await page.keyboard.insertText(cuts(3));
    await expect(ui.candidate(3)).toBeVisible();
    const reach = async (target: ReturnType<Page["locator"]>) => {
      for (let i = 0; i < 40; i++) {
        if (await target.evaluate((el) => el === document.activeElement)) return;
        await page.keyboard.press("Tab");
      }
      throw new Error("not reached with Tab");
    };
    await reach(ui.tick(2));
    await page.keyboard.press("Space");
    await expect(ui.tick(2)).not.toBeChecked();
    await reach(ui.main);
    await page.keyboard.press("Enter");
    await expect(ui.main).toHaveText("Check again");
    await expect(ui.main).toBeFocused();
    await calm(page);
    await reach(ui.dialog.getByRole("button", { name: "Add 1" }));
    await page.keyboard.press("Enter");
    await expect(ui.dialog).toHaveCount(0);
    await expect(ui.section.getByRole("button", { name: "strategy-1", exact: true })).toBeFocused();
  });

  test("a name that is being typed keeps the focus and the cursor when the rows are sorted", async ({
    page,
  }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui, cuts(4));
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    const name = ui.candidate(4).locator("input.name");
    await name.fill("abcd");
    await name.evaluate((el: HTMLInputElement) => el.setSelectionRange(2, 2));
    ui.daemon.steps = 1000;
    await expect.poll(ui.order).toEqual([1, 4, 2, 3]);
    await expect(name).toBeFocused();
    await page.keyboard.type("X");
    await expect(name).toHaveValue("abXcd");
  });

  for (const [what, setupSites] of [
    ["two sites", []],
    [
      "five sites with long names",
      ["a".repeat(60) + ".example", "silent.example", "nowhere.example"],
    ],
  ] as const) {
    test(`320 px hold every state without a sideways scroll, ${what}`, async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 640 });
      const ui = await setup(page, { locale: "ru", phone: true, steps: 3 });
      await paste(ui);
      for (const host of setupSites) {
        await ui.dialog.getByLabel("Ещё сайт").fill(host);
        await ui.dialog.getByLabel("Ещё сайт").press("Enter");
      }
      await ui.candidate(1).locator("summary").click();
      expect(await spill(page)).toEqual([]);
      await ui.main.click();
      await expect(ui.dialog.locator("td .ring.spin").first()).toBeVisible();
      await page.addStyleTag({
        content: ".ring.spin { animation: none !important; transform: rotate(45deg); }",
      });
      ui.daemon.steps = 0;
      await expect(ui.dialog.locator("td .ring.spin").first()).toBeVisible();
      expect(await spill(page)).toEqual([]);
      ui.daemon.steps = 1000;
      await expect(ui.main).toHaveText("Проверить снова");
      expect(await spill(page)).toEqual([]);
      const box = (await ui.dialog.boundingBox())!;
      expect([box.x, box.y, box.width, box.height]).toEqual([0, 0, 320, 640]);
      await expect(ui.main).toBeInViewport({ ratio: 1 });
    });
  }

  test("on a phone the start of a check does not shift the names sideways", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await page.setViewportSize({ width: 390, height: 844 });
    const left = async () => (await ui.candidate(1).locator("input.name").boundingBox())!.x;
    await expect(ui.dialog.locator("thead")).toBeHidden();
    const before = await left();
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    expect(await left()).toBe(before);
  });

  test("the arrow of a text never stands alone on a line", async ({ page }) => {
    const ui = await setup(page, { locale: "ru" });
    await paste(ui);
    const alone: number[] = [];
    for (let width = 320; width <= 460; width += 4) {
      await page.setViewportSize({ width, height: 900 });
      const off = await ui.dialog.locator("summary").evaluateAll((all) =>
        all.some((el) => {
          const lines = el.querySelector("span")!.getClientRects();
          const last = lines[lines.length - 1];
          const arrow = el.querySelector(".chev")!.getBoundingClientRect();
          return arrow.top >= last.bottom || arrow.right > el.getBoundingClientRect().right + 0.5;
        }),
      );
      if (off) alone.push(width);
    }
    expect(alone).toEqual([]);
  });

  test("the rows do not move while the cells fill", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    const tops = () =>
      ui.dialog
        .locator("tbody tr")
        .evaluateAll((all) => all.map((r) => (r as HTMLElement).offsetTop));
    const before = await tops();
    ui.daemon.steps = 1;
    const seen: number[][] = [];
    for (let i = 0; i < 4; i++) {
      await page.waitForTimeout(1000);
      seen.push(await tops());
    }
    for (const now of seen) expect(now).toEqual(before);
    await expect(ui.base).toContainText("closed");
  });

  test("the browser's Back closes the dialog and stops its check", async ({ page }) => {
    const ui = await setup(page, { steps: 0 });
    await paste(ui);
    await ui.main.click();
    await expect(ui.base).toBeVisible();
    await page.goBack();
    await expect(ui.dialog).toHaveCount(0);
    await expect.poll(() => ui.asked("DELETE", "/strategy-check").length).toBe(1);
  });
});
