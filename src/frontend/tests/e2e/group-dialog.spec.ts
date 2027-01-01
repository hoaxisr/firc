import { expect, test, type Locator, type Page } from "@playwright/test";

import { signedIn } from "./pages/session";

async function openDialog(page: Page) {
  await signedIn(page);
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
  await page.route("**/groups?with_rules=true", (route) => route.fulfill({ json: { groups: [] } }));

  await page.goto("/");
  await page.locator('[data-value="Add Group"] button').click();
  const dialog = page.getByRole("dialog");
  await dialog.locator("#gd-name").fill("YouTube");
  await dialog.locator("#gd-url").fill("https://example.com/list.txt");
  await dialog.getByRole("button", { name: "Add list", exact: true }).click();
  return dialog;
}

async function preview(page: Page, body: Record<string, unknown>) {
  await page.route("**/groups/list/preview*", (route) => route.fulfill({ json: body }));
  const dialog = await openDialog(page);
  await dialog.getByRole("button", { name: "Preview", exact: true }).click();
  return dialog;
}

test.describe("Group dialog: list preview", () => {
  test("ignores an earlier preview after reopening the same group", async ({ page }) => {
    const create = await openDialog(page);
    await create.getByRole("button", { name: "Create", exact: true }).click();
    await expect(create).toBeHidden();

    let releaseFirst = () => {};
    const first = new Promise<void>((resolve) => (releaseFirst = resolve));
    let requests = 0;
    await page.route("**/groups/list/preview?*", async (route) => {
      const request = ++requests;
      if (request === 1) await first;
      await route.fulfill({ json: { rules: [], total: request === 1 ? 123 : 456 } });
    });

    const settings = page.getByRole("button", { name: "Group Settings" }).first();
    const dialog = page.getByRole("dialog");
    const previewButton = dialog.getByRole("button", { name: "Preview", exact: true });
    const isPreview = (url: string) => url.includes("/groups/list/preview?");
    await settings.click();
    await Promise.all([page.waitForRequest((req) => isPreview(req.url())), previewButton.click()]);
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();

    await settings.click();
    await previewButton.click();
    const counts = dialog.locator(".preview-counts");
    await expect(counts).toContainText("456");

    const response = page.waitForResponse((res) => isPreview(res.url()));
    releaseFirst();
    await (await response).finished();
    await page.evaluate(
      () => new Promise<void>((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0))),
    );
    await expect(counts).toContainText("456");
  });

  test("a list that yields nothing says why", async ({ page }) => {
    const dialog = await preview(page, { rules: [], total: 0, byType: {}, dropped: 5000 });
    await expect(dialog).toContainText("5000");
    await expect(dialog).toContainText("format firc does not route");
  });

  // A list of only comments and blank lines must still say why it is empty.
  test("a list of nothing at all still says why", async ({ page }) => {
    const dialog = await preview(page, { rules: [], total: 0, byType: {}, dropped: 0 });
    await expect(dialog).toContainText("nothing firc can route");
  });

  test("an ordinary list reports its counts and does not complain", async ({ page }) => {
    const dialog = await preview(page, {
      rules: [{ enable: true, id: "11111111", rule: "a.example.com", type: "namespace" }],
      total: 4000,
      byType: { namespace: 3990, subnet: 10 },
      dropped: 3,
    });
    await expect(dialog.locator(".preview-counts")).toContainText("4000");
    await expect(dialog.locator(".breakdown")).toContainText("3990 Namespace");
    await expect(dialog.locator(".preview-note")).toHaveText("Lines that are not rules: 3");
    await expect(dialog.locator(".preview-shown")).toHaveText("Showing the first 1");
    await expect(dialog).not.toContainText("format firc does not route");
  });

  test("the eye closes the list preview and can open it again", async ({ page }) => {
    let calls = 0;
    await page.route("**/groups/list/preview*", (route) =>
      route.fulfill({
        json: {
          rules: [
            {
              enable: true,
              id: "11111111",
              rule: `rule-${++calls}.example.com`,
              type: "namespace",
            },
          ],
        },
      }),
    );
    const dialog = await openDialog(page);
    const show = dialog.getByRole("button", { name: "Preview", exact: true });
    const hide = dialog.getByRole("button", { name: "Hide preview", exact: true });
    const result = dialog.locator(".preview-result");

    await expect(show).toHaveAttribute("aria-expanded", "false");
    await expect(show).toHaveAttribute("title", "Preview");
    await expect(show.locator(".lucide-eye")).toBeVisible();
    await show.click();
    await expect(result).toContainText("rule-1.example.com");
    await expect(hide).toHaveAttribute("aria-expanded", "true");
    await expect(hide).toHaveAttribute("title", "Hide preview");
    await expect(hide.locator(".lucide-eye-off")).toBeVisible();

    await hide.click();
    await expect(result).toHaveCount(0);
    await expect(show).toHaveAttribute("aria-expanded", "false");
    expect(calls).toBe(1);

    await show.click();
    await expect(result).toContainText("rule-2.example.com");
    await expect(hide).toHaveAttribute("aria-expanded", "true");
  });

  // Catches the preview not counting names that came without their protocol limit.
  test("the preview says how many names came without their protocol limit", async ({ page }) => {
    const dialog = await preview(page, {
      rules: [],
      total: 1,
      byType: { domain: 1 },
      dropped: 0,
      unconstrained: 1,
    });
    await expect(
      dialog.locator(".preview-note", { hasText: "Names without a protocol limit" }),
    ).toHaveText("Names without a protocol limit: 1");
  });

  // Catches the 400 and 502 answers being folded into one generic "failed" message.
  test("the daemon's 400 is shown verbatim", async ({ page }) => {
    await page.route("**/groups/list/preview*", (route) =>
      route.fulfill({ status: 400, json: { error: "list url is required" } }),
    );
    const dialog = await openDialog(page);
    await dialog.getByRole("button", { name: "Preview", exact: true }).click();
    await expect(dialog).toContainText("list url is required");
  });

  test("the daemon's 502 is shown verbatim and can be collapsed", async ({ page }) => {
    await page.route("**/groups/list/preview*", (route) =>
      route.fulfill({ status: 502, json: { error: "the server answered 404" } }),
    );
    const dialog = await openDialog(page);
    await dialog.getByRole("button", { name: "Preview", exact: true }).click();
    await expect(dialog).toContainText("the server answered 404");
    await dialog.getByRole("button", { name: "Hide preview", exact: true }).click();
    await expect(dialog.locator(".preview-error")).toHaveCount(0);
    await expect(dialog.getByRole("button", { name: "Preview", exact: true })).toBeEnabled();
  });

  test("the preview's group DNS failure is said in Russian with the host", async ({ page }) => {
    await page.addInitScript(() => {
      localStorage.setItem("locale", JSON.stringify({ value: "ru" }));
    });
    await page.route("**/groups/list/preview*", (route) =>
      route.fulfill({
        status: 502,
        json: { error: "the group's DNS did not resolve lists.example.org" },
      }),
    );
    await signedIn(page);
    await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: [] } }),
    );
    await page.goto("/");
    await page.locator('[data-value="Добавить группу"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-url").fill("https://example.com/list.txt");
    await dialog.getByRole("button", { name: "Добавить список", exact: true }).click();
    await dialog.getByRole("button", { name: "Предпросмотр", exact: true }).click();
    await expect(dialog.locator(".preview-error")).toHaveText(
      "DNS группы не разрешил lists.example.org",
    );
  });
});

test.describe("Group dialog: adding a group", () => {
  test("a group created with the list toggle off has no list at all", async ({ page }) => {
    await signedIn(page);
    await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: [] } }),
    );
    await page.goto("/");

    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("Plain Group");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });

    await expect(page.locator(".group-wrapper")).toHaveCount(1);
    await expect(page.locator("input.group-name")).toHaveValue("Plain Group");
    await expect(page.locator(".rule")).toHaveCount(0);
    await expect(page.locator(".list-badge")).toHaveCount(0);
  });

  // Catches the dialog's list block not giving the new group a `lists` entry of {id, url, interval}.
  test("the_dialog_adds_a_group_with_a_list", async ({ page }) => {
    await signedIn(page);
    await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: [] } }),
    );
    let savedBody: any = null;
    await page.route(/\/groups(\?.*)?$/, async (route) => {
      if (route.request().method() !== "PUT") {
        await route.fallback();
        return;
      }
      savedBody = route.request().postDataJSON();
      await route.fulfill({ json: { status: "ok" } });
    });
    await page.goto("/");

    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("YouTube");
    await dialog.locator("#gd-url").fill("https://lists.example.net/youtube.lst");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });

    await expect(page.locator(".group-wrapper")).toHaveCount(1);
    await expect(page.locator(".list-badge")).toHaveCount(1);
    await expect(page.locator(".list-url-input")).toHaveValue(
      "https://lists.example.net/youtube.lst",
    );

    await page.locator("#save-changes").click();
    await expect(page.getByText("Saved")).toBeVisible();

    expect(savedBody?.groups[0].lists).toEqual([
      {
        id: expect.stringMatching(/^[0-9a-f]{8}$/),
        url: "https://lists.example.net/youtube.lst",
        interval: 86400,
        fetchVia: "wan",
      },
    ]);
  });
});

test.describe("Group dialog: Cloudflare switch", () => {
  test("the cloudflare switch saves and reloads", async ({ page }) => {
    await signedIn(page);
    await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: [] } }),
    );
    let savedBody: any = null;
    await page.route(/\/groups(\?.*)?$/, async (route) => {
      if (route.request().method() !== "PUT") {
        await route.fallback();
        return;
      }
      savedBody = route.request().postDataJSON();
      await route.fulfill({ json: { status: "ok" } });
    });
    await page.goto("/");

    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("CF");
    const toggle = dialog.locator('[aria-label="One Cloudflare address"]');
    await expect(toggle).toHaveAttribute("aria-checked", "false");
    await toggle.click();
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });

    await page.locator("#save-changes").click();
    await expect(page.getByText("Saved")).toBeVisible();
    expect(savedBody?.groups[0].cloudflare).toBe(true);

    await page.getByRole("button", { name: "Group Settings" }).first().click();
    await expect(
      page.getByRole("dialog").locator('[aria-label="One Cloudflare address"]'),
    ).toHaveAttribute("aria-checked", "true");
  });
});

test.describe("Group dialog on a phone", () => {
  async function tallDialog(page: Page, width = 400) {
    await page.setViewportSize({ width, height: 700 });
    await signedIn(page);
    await page.addInitScript(() => {
      localStorage.setItem("locale", JSON.stringify({ value: "ru" }));
    });
    await page.route("**/interfaces", (route) =>
      route.fulfill({ json: { interfaces: [{ id: "nwg0", name: "WireGuard Interface" }] } }),
    );
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: [] } }),
    );
    await page.goto("/");
    await page.locator('[data-value="Добавить группу"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("YouTube");
    await dialog.locator("#gd-dns [data-select-trigger]").click();
    await page.getByRole("option", { name: "Через туннель — свой сервер" }).click();
    await dialog.locator("#gd-dns-server").fill("9.9.9.9");
    await dialog.locator("#gd-url").fill("https://example.com/list.txt");
    await dialog.getByRole("button", { name: "Добавить список", exact: true }).click();
    return dialog;
  }

  // Catches the dialog no longer scrolling within a 400x700 screen.
  test("Create can be reached and pressed at 400x700", async ({ page }) => {
    const dialog = await tallDialog(page);
    const create = dialog.getByRole("button", { name: "Создать", exact: true });
    await create.scrollIntoViewIfNeeded();
    const box = await create.boundingBox();
    expect(box!.y).toBeGreaterThanOrEqual(0);
    expect(box!.y + box!.height).toBeLessThanOrEqual(700);
    await create.click();
    await dialog.waitFor({ state: "hidden" });
    await expect(page.locator("input.group-name")).toHaveValue("YouTube");
  });

  // Catches a field, hint or button wider than the dialog, or the preview hint squeezed beside its button.
  for (const width of [360, 400]) {
    test(`nothing in it is wider than the screen at ${width} px`, async ({ page }) => {
      const dialog = await tallDialog(page, width);
      const hintLines = await dialog.locator(".preview-hint").evaluate((el) => {
        const range = document.createRange();
        range.selectNodeContents(el);
        return new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size;
      });
      expect(hintLines).toBeLessThanOrEqual(2);
      const widest = await dialog.evaluate((el) => {
        let right = 0;
        for (const node of el.querySelectorAll("*")) {
          const r = node.getBoundingClientRect();
          if (r.width > 0) right = Math.max(right, r.right);
        }
        return { right, scroll: el.scrollWidth, client: el.clientWidth };
      });
      expect(widest.right).toBeLessThanOrEqual(width);
      expect(widest.scroll).toBeLessThanOrEqual(widest.client);
    });
  }
});

const SAGERNET = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{}.srs";
const HOAXISR = "https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/{}.srs";
const CATALOG = {
  generated: "2026-10-22T00:00:00Z",
  fetchedAt: 1761091200,
  stale: false,
  sources: [
    { id: "sagernet", url: SAGERNET, names: ["google", "youtube", "youtube@cn", "telegram"] },
    { id: "hoaxisr", url: HOAXISR, names: ["youtube", "discord"] },
  ],
  providers: [
    { id: "sagernet", name: "SagerNet" },
    { id: "hoaxisr", name: "hoaxisr" },
  ],
};

type CatalogAnswer = { status: number; json: unknown };

async function catalogDialog(
  page: Page,
  answers: CatalogAnswer[] = [{ status: 200, json: CATALOG }],
  opts: { locale?: string; gate?: Promise<void> } = {},
) {
  const calls = { count: 0 };
  await signedIn(page);
  if (opts.locale) {
    const locale = opts.locale;
    await page.addInitScript((value) => {
      localStorage.setItem("locale", JSON.stringify({ value }));
    }, locale);
  }
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
  await page.route("**/groups?with_rules=true", (route) => route.fulfill({ json: { groups: [] } }));
  await page.route("**/groups/list/catalog", async (route) => {
    const answer = answers[Math.min(calls.count, answers.length - 1)];
    calls.count++;
    if (opts.gate) await opts.gate;
    await route.fulfill(answer);
  });
  await page.goto("/");
  const add = opts.locale === "ru" ? "Добавить группу" : "Add Group";
  const open = async () => {
    await page.locator(`[data-value="${add}"] button`).click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("YouTube");
    return dialog;
  };
  const dialog = await open();
  return { dialog, calls, open };
}

test.describe("Group dialog: finding a list by name", () => {
  // Catches the arrow keys or Enter not picking the highlighted row, or the list staying open after a pick.
  test("typing a word lists matches, arrow down and Enter add the list", async ({ page }) => {
    const { dialog } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    const options = dialog.getByRole("option");
    await expect(options).toHaveCount(3);
    await expect(options.first()).toContainText("youtube");
    await expect(options.first()).toContainText("sagernet");
    await expect(field).toHaveAttribute("aria-expanded", "true");
    await field.press("ArrowDown");
    await field.press("Enter");
    await expect(dialog.locator(".gd-list-url")).toHaveValue(
      "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-youtube.srs",
    );
    await expect(field).toHaveValue("");
    await expect(dialog.getByRole("listbox")).toHaveCount(0);
    await expect(field).toHaveAttribute("aria-expanded", "false");
    await expect(dialog.getByRole("button", { name: "Preview", exact: true })).toBeEnabled();
  });

  // Catches one source's name hiding the other's, or a pick taking the wrong source's URL.
  test("the same name in both sources is two rows, each with its own URL", async ({ page }) => {
    const { dialog } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("youtube");
    const named = dialog
      .getByRole("option")
      .filter({ hasText: /^\s*youtube\s*(sagernet|hoaxisr)\s*$/ });
    await expect(named).toHaveCount(2);
    await dialog.getByRole("option").filter({ hasText: "hoaxisr" }).click();
    await expect(dialog.locator(".gd-list-url")).toHaveValue(
      "https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/youtube.srs",
    );
    await expect(dialog.getByRole("listbox")).toHaveCount(0);
  });

  // Catches Escape closing the whole dialog, or clearing what was typed.
  test("Escape closes the list and keeps the text", async ({ page }) => {
    const { dialog } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    await expect(dialog.getByRole("option")).toHaveCount(3);
    await field.press("Escape");
    await expect(dialog.getByRole("listbox")).toHaveCount(0);
    await expect(field).toHaveValue("you");
    await page.waitForTimeout(300);
    await expect(dialog).toBeVisible();
    await field.press("Escape");
    await expect(dialog).toBeHidden();
  });

  // Catches a URL being searched as a word, or the catalog being fetched for it.
  test("a full URL opens no list and asks for no catalog", async ({ page }) => {
    const { dialog, calls } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("https://example.com/list.txt");
    await expect(dialog.getByRole("button", { name: "Add list", exact: true })).toBeEnabled();
    await expect(dialog.getByRole("listbox")).toHaveCount(0);
    await expect(field).toHaveAttribute("aria-expanded", "false");
    expect(calls.count).toBe(0);
    await field.fill("you");
    await expect(dialog.getByRole("option")).toHaveCount(3);
    expect(calls.count).toBe(1);
  });

  // Catches text without a scheme being treated as a URL, or an empty search showing nothing at all.
  test("an address without a scheme finds nothing and cannot be added", async ({ page }) => {
    const { dialog } = await catalogDialog(page);
    await dialog.locator("#gd-url").fill("raw.githubusercontent.com/x");
    await expect(dialog.locator(".catalog-panel")).toContainText("nothing found");
    await expect(dialog.locator("#gd-url")).toHaveAttribute("aria-controls", "gd-url-catalog");
    await expect(dialog.locator('[role="status"]')).toHaveText("nothing found");
    await expect(dialog.getByRole("option")).toHaveCount(0);
    await expect(dialog.getByRole("button", { name: "Add list", exact: true })).toBeDisabled();
  });

  // Catches the router's reason being replaced by a generic message, or a failed catalog blocking a hand-typed URL.
  test("a catalog the router could not fetch says why and a URL still works", async ({ page }) => {
    const { dialog } = await catalogDialog(page, [
      { status: 502, json: { error: "the server answered 404" } },
    ]);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    await expect(dialog.locator(".catalog-panel")).toContainText("the server answered 404");
    await field.fill("https://example.com/list.txt");
    await expect(dialog.locator(".catalog-panel")).toHaveCount(0);
    await expect(dialog.getByRole("button", { name: "Add list", exact: true })).toBeEnabled();
  });

  // Catches the unreadable-answer fallback bypassing translation.
  test("an unreadable catalog failure is shown in the chosen language", async ({ page }) => {
    const { dialog } = await catalogDialog(page, [{ status: 502, json: "x" }], { locale: "ru" });
    await dialog.locator("#gd-url").fill("you");
    await expect(dialog.locator(".catalog-panel")).toContainText("Каталог недоступен");
  });

  // Catches a failed catalog being remembered, so the next word never asks again.
  test("after a failed catalog the next word asks again and shows rows", async ({ page }) => {
    const { dialog, calls } = await catalogDialog(page, [
      { status: 502, json: { error: "the server answered 404" } },
      { status: 200, json: CATALOG },
    ]);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    await expect(dialog.locator(".catalog-panel")).toContainText("the server answered 404");
    await field.fill("goo");
    await expect(dialog.getByRole("option")).toHaveCount(1);
    await expect(dialog.getByRole("option")).toContainText("google");
    expect(calls.count).toBe(2);
  });

  // Catches the catalog being fetched again for every word or every opening of the dialog.
  test("the catalog is asked for once across words and a reopened dialog", async ({ page }) => {
    const { dialog, calls, open } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    await expect(dialog.getByRole("option")).toHaveCount(3);
    await field.fill("goo");
    await expect(dialog.getByRole("option")).toHaveCount(1);
    await dialog.locator(".close").click();
    await expect(dialog).toBeHidden();
    const again = await open();
    await again.locator("#gd-url").fill("disc");
    await expect(again.getByRole("option")).toHaveCount(1);
    await expect(again.getByRole("option")).toContainText("discord");
    expect(calls.count).toBe(1);
  });

  // Catches a word being called an invalid URL, or a word letting the group be created.
  test("a word is not an invalid URL and Create waits for a pick", async ({ page }) => {
    const { dialog } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    await expect(dialog.getByRole("option")).toHaveCount(3);
    await expect(dialog).not.toContainText("Invalid URL");
    await expect(field).not.toHaveClass(/invalid/);
    const create = dialog.getByRole("button", { name: "Create", exact: true });
    await expect(create).toBeDisabled();
    await dialog.getByRole("option").first().click();
    await expect(create).toBeEnabled();
  });

  // Catches an empty panel while the catalog is still on its way, or a status region born with its text.
  test("the list says it is loading until the catalog arrives", async ({ page }) => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const { dialog } = await catalogDialog(page, undefined, { gate });
    const status = dialog.locator('[role="status"]');
    await expect(status).toHaveText("");
    await dialog.locator("#gd-url").fill("you");
    await expect(dialog.locator(".catalog-panel")).toContainText("loading the catalog…");
    await expect(status).toHaveText("loading the catalog…");
    release();
    await expect(dialog.getByRole("option")).toHaveCount(3);
    await expect(dialog.locator(".catalog-panel")).not.toContainText("loading the catalog…");
  });

  // Catches the field still being labelled as taking only an address.
  test("the field is called Address or name", async ({ page }) => {
    const { dialog } = await catalogDialog(page);
    await expect(dialog.locator('label[for="gd-url"]')).toHaveText("Address or name");
  });

  // Catches the cap of 50 rows missing, or the rest going uncounted, or the Russian strings missing.
  test("in Russian past 50 rows the list counts the rest", async ({ page }) => {
    const names = Array.from({ length: 55 }, (_, i) => `site${String(i).padStart(2, "0")}`);
    const big = { ...CATALOG, sources: [{ id: "hoaxisr", url: HOAXISR, names }] };
    const { dialog } = await catalogDialog(page, [{ status: 200, json: big }], { locale: "ru" });
    await expect(dialog.locator('label[for="gd-url"]')).toHaveText("Адрес или название");
    await dialog.locator("#gd-url").fill("site");
    await expect(dialog.getByRole("option")).toHaveCount(50);
    await expect(dialog.locator(".catalog-panel")).toContainText("ещё 5");
    await dialog.locator("#gd-url").fill("zzz");
    await expect(dialog.locator(".catalog-panel")).toContainText("ничего не найдено");
  });

  test("desktop click selects a suggestion and clicking outside closes the list", async ({
    page,
  }) => {
    const { dialog } = await catalogDialog(page);
    const field = dialog.locator("#gd-url");
    await field.fill("you");
    await expect(dialog.getByRole("option")).toHaveCount(3);
    await dialog.locator("#gd-name").click();
    await expect(dialog.getByRole("listbox")).toHaveCount(0);

    await field.fill("you");
    await expect(dialog.getByRole("option")).toHaveCount(3);
    await dialog.getByRole("option").filter({ hasText: "hoaxisr" }).click();
    await expect(dialog.locator(".gd-list-url")).toHaveValue(
      "https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/youtube.srs",
    );
    await expect(field).toHaveValue("");
    await expect(dialog.getByRole("listbox")).toHaveCount(0);
  });

  test.describe("on a phone", () => {
    test.use({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });

    test("tapping a suggestion adds the list and tapping outside closes the list", async ({
      page,
    }) => {
      const { dialog } = await catalogDialog(page);
      const field = dialog.locator("#gd-url");
      await field.tap();
      await field.fill("you");
      await expect(dialog.getByRole("option")).toHaveCount(3);
      await dialog.locator("#gd-name").tap();
      await expect(dialog.getByRole("listbox")).toHaveCount(0);

      await field.tap();
      await field.fill("you");
      await expect(dialog.getByRole("option")).toHaveCount(3);
      await dialog.getByRole("option").filter({ hasText: "hoaxisr" }).tap();
      await expect(dialog.locator(".gd-list-url")).toHaveValue(
        "https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/youtube.srs",
      );
      await expect(field).toHaveValue("");
      await expect(dialog.getByRole("listbox")).toHaveCount(0);
    });

    test("tapping a suggestion still adds the list when the input blurs before click", async ({
      page,
    }) => {
      const { dialog } = await catalogDialog(page);
      const field = dialog.locator("#gd-url");
      await field.tap();
      await field.fill("you");
      const option = dialog.getByRole("option").filter({ hasText: "hoaxisr" });
      await expect(option).toBeVisible();

      await option.dispatchEvent("pointerdown", {
        bubbles: true,
        cancelable: true,
        pointerType: "touch",
        isPrimary: true,
      });
      await field.evaluate((el) => (el as HTMLInputElement).blur());
      await expect(option).toBeVisible();
      await option.dispatchEvent("click", { bubbles: true, cancelable: true });

      await expect(dialog.locator(".gd-list-url")).toHaveValue(
        "https://raw.githubusercontent.com/hoaxisr/rulesets/master/srs/youtube.srs",
      );
      await expect(field).toHaveValue("");
      await expect(dialog.getByRole("listbox")).toHaveCount(0);
    });
  });
});

test.describe("Group dialog: DNS only", () => {
  const IFACES = [
    { id: "blackhole" },
    { id: "block" },
    { id: "dns" },
    { id: "hosts" },
    { id: "nwg0", role: "tunnel" },
  ];
  const URL_ONE = "https://dns.comss.one/dns-query";

  async function setup(page: Page, groups: unknown[] = []) {
    await signedIn(page);
    await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: IFACES } }));
    await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
    let live = groups;
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: live } }),
    );
    const saved: any[] = [];
    await page.route(/\/groups(\?.*)?$/, async (route) => {
      if (route.request().method() !== "PUT") {
        await route.fallback();
        return;
      }
      const body = route.request().postDataJSON();
      saved.push(body);
      live = body.groups;
      await route.fulfill({ json: { groups: body.groups } });
    });
    await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
    await page.goto("/");
    return saved;
  }

  async function pickDns(page: Page) {
    const dialog = page.getByRole("dialog");
    await dialog.locator(".interface-select [data-select-trigger]").click();
    await page.locator('[data-select-item][data-value="dns"]').click();
    return dialog;
  }

  test("a dns group without a server shows the error and is not created", async ({ page }) => {
    const saved = await setup(page);
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = await pickDns(page);
    await dialog.locator("#gd-name").fill("Comss");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await expect(dialog.locator(".dns-server-error")).toHaveText("A DNS only group needs a server");
    await expect(dialog).toBeVisible();
    expect(saved).toHaveLength(0);
    await dialog.locator("#gd-dns-server").fill(URL_ONE);
    await expect(dialog.locator(".dns-server-error")).toHaveCount(0);
  });

  test("a DoH link and the fallback switch go to the PUT and come back on reopen", async ({
    page,
  }) => {
    const saved = await setup(page);
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = await pickDns(page);
    await dialog.locator("#gd-name").fill("Comss");
    await expect(dialog.locator("#gd-dns [data-select-trigger]")).toHaveCount(0);
    await dialog.locator("#gd-dns-server").fill(URL_ONE);
    const fallback = dialog.getByRole("switch", { name: "Fall back to the common DNS" });
    await expect(fallback).toHaveAttribute("aria-checked", "true");
    await fallback.click();
    await expect(fallback).toHaveAttribute("aria-checked", "false");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(1);
    const sent = saved[0].groups[0];
    expect(sent.interface).toBe("dns");
    expect(sent.resolve.server).toBe(URL_ONE);
    expect(sent.resolve.fallback).toBe(false);

    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const again = page.getByRole("dialog");
    await expect(again.locator("#gd-dns-server")).toHaveValue(URL_ONE);
    await expect(
      again.getByRole("switch", { name: "Fall back to the common DNS" }),
    ).toHaveAttribute("aria-checked", "false");
  });

  test("a group moved off dns keeps its fallback off while it has a group resolver", async ({
    page,
  }) => {
    const saved = await setup(page, [
      {
        id: "0a000001",
        name: "Comss",
        interface: "dns",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { tunnel: true, server: URL_ONE, fallback: false },
        rules: [],
        live: true,
      },
    ]);
    await page.locator(".group .iface-select [data-select-trigger]").first().click();
    await page.locator('[data-select-item][data-value="nwg0"]').click();
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(1);
    expect(saved[0].groups[0].interface).toBe("nwg0");
    expect(saved[0].groups[0].resolve.fallback).toBe(false);
  });

  test("a group moved to hosts sends no fallback key", async ({ page }) => {
    const saved = await setup(page, [
      {
        id: "0a000001",
        name: "Comss",
        interface: "dns",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { tunnel: true, server: URL_ONE, fallback: false },
        rules: [],
        live: true,
      },
    ]);
    await page.locator(".group .iface-select [data-select-trigger]").first().click();
    await page.locator('[data-select-item][data-value="hosts"]').click();
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(1);
    expect(saved[0].groups[0].interface).toBe("hosts");
    expect("fallback" in saved[0].groups[0].resolve).toBe(false);
  });

  test("the fallback switch shows on a WireGuard group, hides on hosts and tunnel-off", async ({
    page,
  }) => {
    const saved = await setup(page, [
      {
        id: "0a000002",
        name: "WG",
        interface: "nwg0",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { tunnel: true, server: "" },
        rules: [],
        live: true,
      },
    ]);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    const fallback = dialog.getByRole("switch", { name: "Fall back to the common DNS" });
    await expect(fallback).toHaveAttribute("aria-checked", "true");
    await fallback.click();
    await expect(fallback).toHaveAttribute("aria-checked", "false");
    await dialog.locator("#gd-dns [data-select-trigger]").click();
    await page.getByRole("option", { name: "Not through the tunnel" }).click();
    await expect(fallback).toHaveCount(0);
    await dialog.locator("#gd-dns [data-select-trigger]").click();
    await page.getByRole("option", { name: "Through the tunnel — automatic" }).click();
    await expect(fallback).toHaveAttribute("aria-checked", "false");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(1);
    expect(saved[0].groups[0].resolve).toEqual({ tunnel: true, server: "", fallback: false });

    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const again = page.getByRole("dialog");
    await again.locator(".interface-select [data-select-trigger]").first().click();
    await page.locator('[data-select-item][data-value="hosts"]').click();
    await expect(again.getByRole("switch", { name: "Fall back to the common DNS" })).toHaveCount(0);
    await again.locator(".interface-select [data-select-trigger]").first().click();
    await page.locator('[data-select-item][data-value="block"]').click();
    await expect(again.getByRole("switch", { name: "Fall back to the common DNS" })).toHaveCount(0);
    await again.locator(".interface-select [data-select-trigger]").first().click();
    await page.locator('[data-select-item][data-value="nwg0"]').click();
    await expect(again.getByRole("switch", { name: "Fall back to the common DNS" })).toBeVisible();
  });

  test("toggling only the fallback of an existing dns group reaches the PUT both ways", async ({
    page,
  }) => {
    const saved = await setup(page, [
      {
        id: "0a000001",
        name: "Comss",
        interface: "dns",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { server: URL_ONE, fallback: true },
        rules: [],
        live: true,
      },
    ]);
    const toggle = async () => {
      await page.getByRole("button", { name: "Group Settings" }).first().click();
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("switch", { name: "Fall back to the common DNS" }).click();
      await dialog.getByRole("button", { name: "Save", exact: true }).click();
      await dialog.waitFor({ state: "hidden" });
      await page.locator("#save-changes").click();
    };
    await toggle();
    await expect.poll(() => saved.length).toBe(1);
    expect(saved[0].groups[0].resolve.fallback).toBe(false);
    await toggle();
    await expect.poll(() => saved.length).toBe(2);
    expect(saved[1].groups[0].resolve.fallback).toBe(true);
  });

  test("turning the fallback of a routing group back on sends it on", async ({ page }) => {
    const saved = await setup(page, [
      {
        id: "0a000003",
        name: "WG",
        interface: "nwg0",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { tunnel: true, server: "", fallback: false },
        rules: [],
        live: true,
      },
    ]);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    const fallback = dialog.getByRole("switch", { name: "Fall back to the common DNS" });
    await expect(fallback).toHaveAttribute("aria-checked", "false");
    await fallback.click();
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(1);
    expect(saved[0].groups[0].resolve).toEqual({ tunnel: true, server: "", fallback: true });
  });
});

test.describe("Group dialog: where a new group goes", () => {
  const existing = (id: string, name: string) => ({
    id,
    name,
    interface: "eth0",
    enable: true,
    devices: { allow: [], deny: [] },
    resolve: { fallback: true },
    rules: [],
    lists: [],
    live: true,
  });

  async function setup(page: Page, opts: { init?: () => void } = {}) {
    await signedIn(page);
    if (opts.init) await page.addInitScript(opts.init);
    await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: ["eth0"] } }));
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({
        json: { groups: [existing("0a000001", "Old A"), existing("0a000002", "Old B")] },
      }),
    );
    await page.goto("/");
  }

  async function addNamed(page: Page, name: string) {
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill(name);
    return dialog;
  }

  const names = (page: Page) => page.locator("input.group-name");

  // Catches: the choice being ignored on create, not remembered over a reload, or the end choice not restoring.
  test("the create dialog adds a group where the user chose", async ({ page }) => {
    await setup(page);
    let dialog = await addNamed(page, "First");
    await dialog.getByRole("button", { name: "at the start", exact: true }).click();
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await expect(names(page)).toHaveCount(3);
    await expect(names(page).first()).toHaveValue("First");

    await page.reload();
    await page.locator('[data-value="Add Group"] button').click();
    dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("button", { name: "at the start", exact: true })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await expect(dialog.getByRole("button", { name: "at the end", exact: true })).toHaveAttribute(
      "aria-pressed",
      "false",
    );
    await dialog.getByRole("button", { name: "at the end", exact: true }).click();
    await dialog.locator("#gd-name").fill("Last");
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await expect(names(page)).toHaveCount(3);
    await expect(names(page).last()).toHaveValue("Last");
  });

  // Catches: the control leaking into the edit dialog, where it would imply a move.
  test("the edit dialog has no position control", async ({ page }) => {
    await setup(page);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.locator("#gd-name")).toBeVisible();
    await expect(dialog.getByRole("button", { name: "at the start" })).toHaveCount(0);
    await expect(dialog.getByRole("button", { name: "at the end" })).toHaveCount(0);
  });

  // Catches: a throwing localStorage breaking the dialog or defaulting to the start.
  test("storage that throws opens with at the end", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await setup(page, {
      init: () => {
        const boom = () => {
          throw new Error("blocked");
        };
        const original = Storage.prototype.getItem;
        Storage.prototype.getItem = function (key: string) {
          if (key === "firc.groupAddPosition") boom();
          return original.call(this, key);
        };
        const set = Storage.prototype.setItem;
        Storage.prototype.setItem = function (key: string, value: string) {
          if (key === "firc.groupAddPosition") boom();
          return set.call(this, key, value);
        };
      },
    });
    const dialog = await addNamed(page, "Safe");
    await expect(dialog.getByRole("button", { name: "at the end", exact: true })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await dialog.getByRole("button", { name: "at the start", exact: true }).click();
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await expect(names(page).first()).toHaveValue("Safe");
    expect(errors).toEqual([]);
  });

  // Catches: a stored value other than start being read as start.
  test("a garbage stored value means at the end", async ({ page }) => {
    await setup(page, {
      init: () => localStorage.setItem("firc.groupAddPosition", "sideways"),
    });
    const dialog = await addNamed(page, "Tail");
    await expect(dialog.getByRole("button", { name: "at the end", exact: true })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await expect(names(page).last()).toHaveValue("Tail");
  });
});

test.describe("Group dialog: a list's fetch route", () => {
  const OLD_SWITCH = "Download through the group's interface";
  const LIST_URL = "https://example.com/list.txt";
  const saved = (id: string, fetchVia = "wan") => ({
    id,
    name: "Social",
    interface: "eth0",
    enable: true,
    devices: { allow: [], deny: [] },
    resolve: { tunnel: true, server: "" },
    rules: [],
    lists: [
      {
        id: "0b000001",
        url: LIST_URL,
        interval: 86400,
        fetchVia,
        lastUpdate: 0,
        rulesTotal: 0,
        sync: { state: "idle", error: "", lastCheck: 0 },
      },
    ],
    live: true,
  });

  async function setup(page: Page, groups: unknown[] = [], refusal?: unknown) {
    await signedIn(page);
    await page.route("**/interfaces", (route) =>
      route.fulfill({
        json: { interfaces: [{ id: "eth0" }, { id: "eth1" }, { id: "block" }, { id: "dns" }] },
      }),
    );
    await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
    await page.route(/\/tunnels$/, (route) =>
      route.fulfill({
        json: { tunnels: [{ id: "tunnel1", device: "tunvless0", description: "Home" }] },
      }),
    );
    let live = groups;
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: live } }),
    );
    const puts: any[] = [];
    await page.route(/\/groups(\?.*)?$/, async (route) => {
      if (route.request().method() !== "PUT") {
        await route.fallback();
        return;
      }
      const body = route.request().postDataJSON();
      puts.push(body);
      if (refusal && puts.length === 1) {
        await route.fulfill({ status: 400, json: refusal });
        return;
      }
      live = body.groups;
      await route.fulfill({ json: { groups: body.groups } });
    });
    await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
    await page.goto("/");
    return puts;
  }

  const routeSelect = (dialog: Locator) => dialog.locator(".via-select [data-select-trigger]");

  async function previews(page: Page, answer?: (via: string) => { status: number; json: any }) {
    const asked: [string | null, string | null][] = [];
    await page.route("**/groups/list/preview?*", async (route) => {
      const q = new URL(route.request().url()).searchParams;
      asked.push([q.get("via"), q.get("group")]);
      const reply = answer?.(q.get("via") ?? "") ?? { status: 200, json: { rules: [], total: 7 } };
      await route.fulfill(reply);
    });
    return asked;
  }

  test("a tunnel picked for a list is sent as fetchVia and comes back on reopen", async ({
    page,
  }) => {
    const puts = await setup(page);
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("Social");
    await dialog.locator("#gd-url").fill(LIST_URL);
    await dialog.getByRole("button", { name: "Add list", exact: true }).click();
    await expect(dialog.getByRole("switch", { name: OLD_SWITCH })).toHaveCount(0);
    await expect(routeSelect(dialog)).toContainText("Router routes");
    await routeSelect(dialog).click();
    await expect(page.locator("[data-select-item]")).toHaveText([
      "Router routes",
      "Its group",
      /tunvless0/,
      /eth0/,
      /eth1/,
    ]);
    await page.locator('[data-select-item][data-value="tunnel1"]').click();
    await dialog.getByRole("button", { name: "Create", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => puts.length).toBe(1);
    expect(puts[0].groups[0].lists[0].fetchVia).toBe("tunnel1");

    await page.getByRole("button", { name: "Group Settings" }).first().click();
    await expect(routeSelect(page.getByRole("dialog"))).toContainText("tunvless0");
  });

  test("a block or dns group offers no group route and sends the WAN", async ({ page }) => {
    const puts = await setup(page, [saved("0a000001", "group")]);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    await expect(routeSelect(dialog)).toContainText("Its group");
    await dialog.locator(".interface-select [data-select-trigger]").click();
    await page.locator('[data-select-item][data-value="dns"]').click();
    await expect(routeSelect(dialog)).toContainText("Router routes");
    await routeSelect(dialog).click();
    await expect(page.locator('[data-select-item][data-value="group"]')).toHaveCount(0);
    await page.keyboard.press("Escape");
    await dialog.locator(".interface-select [data-select-trigger]").click();
    await page.locator('[data-select-item][data-value="block"]').click();
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => puts.length).toBe(1);
    expect(puts[0].groups[0].interface).toBe("block");
    expect(puts[0].groups[0].lists[0].fetchVia).toBe("wan");
  });

  test("the preview goes through the group only while the group route is chosen", async ({
    page,
  }) => {
    await setup(page, [saved("0a000001")]);
    const asked = await previews(page);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    const previewButton = dialog.getByRole("button", { name: "Preview", exact: true });
    await previewButton.click();
    await expect(dialog.locator(".preview-counts")).toContainText("7");
    await routeSelect(dialog).click();
    await page.locator('[data-select-item][data-value="group"]').click();
    await expect(dialog.locator(".preview-counts")).toHaveCount(0);
    await previewButton.click();
    await expect(dialog.locator(".preview-counts")).toContainText("7");
    expect(asked).toEqual([
      ["wan", null],
      ["group", "0a000001"],
    ]);
  });

  test("an unsaved group previews its group route by the WAN and says so", async ({ page }) => {
    await setup(page);
    const asked = await previews(page);
    await page.locator('[data-value="Add Group"] button').click();
    const dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("Social");
    await dialog.locator("#gd-url").fill(LIST_URL);
    await dialog.getByRole("button", { name: "Add list", exact: true }).click();
    await routeSelect(dialog).click();
    await page.locator('[data-select-item][data-value="group"]').click();
    await dialog.getByRole("button", { name: "Preview", exact: true }).click();
    await expect(dialog.locator(".preview-counts")).toContainText("7");
    await expect(dialog.locator(".gd-preview-wan")).toHaveText(
      "Fetched by the router's routes: the group's interface is used once the group is saved",
    );
    expect(asked).toEqual([["wan", null]]);
  });

  test("a draft interface change previews by the WAN until saved", async ({ page }) => {
    await setup(page, [saved("0a000001", "group")]);
    const asked = await previews(page);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    const previewButton = dialog.getByRole("button", { name: "Preview", exact: true });
    await previewButton.click();
    await expect(dialog.locator(".preview-counts")).toContainText("7");
    await expect(dialog.locator(".gd-preview-wan")).toHaveCount(0);
    await dialog.locator(".interface-select [data-select-trigger]").click();
    await page.locator('[data-select-item][data-value="eth1"]').click();
    await dialog.getByRole("button", { name: "Hide preview", exact: true }).click();
    await previewButton.click();
    await expect(dialog.locator(".gd-preview-wan")).toHaveCount(1);
    expect(asked).toEqual([
      ["group", "0a000001"],
      ["wan", null],
    ]);
  });

  test("a route nothing saved uses yet asks to save first", async ({ page }) => {
    await setup(page, [saved("0a000001")]);
    const asked = await previews(page, (via) =>
      via === "tunnel1"
        ? { status: 409, json: { error: "save to check through this route" } }
        : { status: 200, json: { rules: [], total: 7 } },
    );
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    await routeSelect(dialog).click();
    await page.locator('[data-select-item][data-value="tunnel1"]').click();
    await dialog.getByRole("button", { name: "Preview", exact: true }).click();
    await expect(dialog.locator(".preview-error")).toHaveText("save to check through this route");
    expect(asked).toEqual([["tunnel1", null]]);
  });

  test("a refusal is shown on the row of the tunnel it names until that row's route changes", async ({
    page,
  }) => {
    const group = saved("0a000001", "gone");
    group.lists.push({
      ...group.lists[0],
      id: "0b000002",
      url: "https://example.com/b.txt",
      fetchVia: "wan",
    });
    const puts = await setup(page, [group], {
      error: 'group "Social" fetches a list through tunnel gone, which is not there',
      field: "lists.fetchVia",
      group: "0a000001",
    });
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    let dialog = page.getByRole("dialog");
    await expect(routeSelect(dialog).first()).toContainText("gone");
    await expect(routeSelect(dialog).first()).toContainText("not on the router");
    await dialog.locator("#gd-name").fill("Social 2");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => puts.length).toBe(1);
    dialog = page.getByRole("dialog");
    const rows = dialog.locator(".gd-list-row");
    await expect(rows.nth(0).locator(".gd-list-refusal")).toHaveText(
      "group «Social» fetches a list through tunnel gone, which is not there",
    );
    await expect(dialog.locator(".gd-list-refusal")).toHaveCount(1);
    await routeSelect(dialog).nth(1).click();
    await page.locator('[data-select-item][data-value="tunnel1"]').click();
    await expect(rows.nth(0).locator(".gd-list-refusal")).toHaveCount(1);
    await routeSelect(dialog).nth(0).click();
    await page.locator('[data-select-item][data-value="wan"]').click();
    await expect(dialog.locator(".gd-list-refusal")).toHaveCount(0);
    await expect(routeSelect(dialog).first()).not.toContainText("not on the router");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => puts.length).toBe(2);
    expect(puts[1].groups[0].lists.map((l: any) => l.fetchVia)).toEqual(["wan", "tunnel1"]);
  });

  test("removing the only refused list takes the refusal away", async ({ page }) => {
    const group = saved("0a000001", "gone");
    group.lists.push({
      ...group.lists[0],
      id: "0b000002",
      url: "https://example.com/b.txt",
      fetchVia: "wan",
    });
    await setup(page, [group], {
      error: 'group "Social" fetches a list through tunnel gone, which is not there',
      field: "lists.fetchVia",
      group: "0a000001",
    });
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    let dialog = page.getByRole("dialog");
    await dialog.locator("#gd-name").fill("Social 2");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    dialog = page.getByRole("dialog");
    const rows = dialog.locator(".gd-list-row");
    await expect(rows.nth(0).locator(".gd-list-refusal")).toHaveCount(1);
    await rows.nth(0).getByRole("button", { name: "Remove list" }).click();
    await expect(rows).toHaveCount(1);
    await expect(dialog.locator(".gd-list-refusal")).toHaveCount(0);
  });

  test("a saved tunnel route is not called gone while the tunnels are unknown", async ({
    page,
  }) => {
    await setup(page, [saved("0a000001", "t9")]);
    await page.route(/\/tunnels$/, (route) => route.fulfill({ status: 500, json: {} }));
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    await expect(routeSelect(dialog)).toContainText("t9");
    await expect(routeSelect(dialog)).not.toContainText("not on the router");
    await routeSelect(dialog).click();
    await expect(page.locator('[data-select-item][data-value="t9"]')).not.toContainText(
      "not on the router",
    );
  });

  test("the router routes label fits the select on a phone in Russian", async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 800 });
    await page.addInitScript(() => {
      localStorage.setItem("locale", JSON.stringify({ value: "ru" }));
    });
    await setup(page, [saved("0a000001", "wan")]);
    await page.locator(".m-bottom [data-dropdown-menu-trigger]").first().click();
    await page.getByText("Настройки группы", { exact: true }).click();
    const text = routeSelect(page.getByRole("dialog")).getByText("Маршруты роутера");
    await expect(text).toBeVisible();
    const cut = await text.evaluate((el) => {
      let node: Element | null = el;
      while (node && !node.matches("[data-select-trigger]")) {
        if (node.scrollWidth > node.clientWidth && node.clientWidth > 0) return true;
        node = node.parentElement;
      }
      return false;
    });
    expect(cut).toBe(false);
  });

  test("a list whose group is down says so in Russian", async ({ page }) => {
    await page.addInitScript(() => {
      localStorage.setItem("locale", JSON.stringify({ value: "ru" }));
    });
    const group = saved("0a000001", "group");
    group.lists[0].sync = {
      state: "error",
      error: "the group's interface is not up",
      lastCheck: 0,
    };
    await setup(page, [group]);
    await expect(page.locator(".sync-error")).toHaveText("интерфейс группы не поднят");
  });

  test("a list whose host the group's DNS did not resolve names the host in Russian", async ({
    page,
  }) => {
    await page.addInitScript(() => {
      localStorage.setItem("locale", JSON.stringify({ value: "ru" }));
    });
    const group = saved("0a000001", "group");
    group.lists[0].sync = {
      state: "error",
      error: "the group's DNS did not resolve lists.example.org",
      lastCheck: 0,
    };
    await setup(page, [group]);
    await expect(page.locator(".sync-error")).toHaveText(
      "DNS группы не разрешил lists.example.org",
    );
  });
});

test.describe("Group dialog: check URL", () => {
  const GROUP = {
    id: "0a000031",
    name: "AI",
    interface: "nwg0",
    enable: true,
    devices: { allow: [], deny: [] },
    resolve: { tunnel: true, server: "" },
    rules: [
      { id: "r1", name: "", type: "domain", rule: "chatgpt.com", enable: true },
      { id: "r2", name: "", type: "namespace", rule: "openai.com", enable: true },
      { id: "r3", name: "", type: "wildcard", rule: "*.x.com", enable: true },
    ],
    live: true,
  };

  async function setup(page: Page, refuse = false) {
    await signedIn(page);
    await page.route("**/interfaces", (route) =>
      route.fulfill({ json: { interfaces: [{ id: "nwg0", role: "tunnel" }] } }),
    );
    await page.route("**/system/resolvers", (route) => route.fulfill({ json: { resolvers: [] } }));
    let live: any[] = [GROUP];
    await page.route("**/groups?with_rules=true", (route) =>
      route.fulfill({ json: { groups: live } }),
    );
    const saved: any[] = [];
    await page.route(/\/groups(\?.*)?$/, async (route) => {
      if (route.request().method() !== "PUT") {
        await route.fallback();
        return;
      }
      const body = route.request().postDataJSON();
      saved.push(body);
      if (refuse) {
        await route.fulfill({
          status: 400,
          json: { error: "check is not an http(s) URL", field: "check", group: GROUP.id },
        });
        return;
      }
      live = body.groups.map((g: any) => (g.check === null ? { ...g, check: undefined } : g));
      await route.fulfill({ json: { groups: live } });
    });
    await page.route("**/system/config/save", (route) => route.fulfill({ json: {} }));
    await page.goto("/");
    return saved;
  }

  test("the field suggests a page per domain and namespace rule and shows the hint", async ({
    page,
  }) => {
    await setup(page);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    const dialog = page.getByRole("dialog");
    const options = dialog.locator("#gd-check-urls option");
    await expect(options).toHaveCount(2);
    await expect(dialog.locator('#gd-check-urls option[value="https://chatgpt.com/"]')).toHaveCount(
      1,
    );
    await expect(dialog.locator('#gd-check-urls option[value="https://openai.com/"]')).toHaveCount(
      1,
    );
    await expect(dialog.locator("#gd-check-hint")).toHaveText(
      "Pick a page that opens without a browser check, for example https://chatgpt.com/",
    );
  });

  test("a typed URL is sent, shows on reopen, and clearing it sends null", async ({ page }) => {
    const saved = await setup(page);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    let dialog = page.getByRole("dialog");
    await dialog.locator("#gd-check").fill("https://chatgpt.com/");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(1);
    expect(saved[0].groups[0].check).toBe("https://chatgpt.com/");

    await page.getByRole("button", { name: "Group Settings" }).first().click();
    dialog = page.getByRole("dialog");
    await expect(dialog.locator("#gd-check")).toHaveValue("https://chatgpt.com/");
    await dialog.locator("#gd-check").fill("");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    await expect.poll(() => saved.length).toBe(2);
    expect(saved[1].groups[0].check).toBeNull();
  });

  test("the daemon's refusal shows under the field in the reopened dialog", async ({ page }) => {
    await setup(page, true);
    await page.getByRole("button", { name: "Group Settings" }).first().click();
    let dialog = page.getByRole("dialog");
    await dialog.locator("#gd-check").fill("ftp://x");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    await page.locator("#save-changes").click();
    dialog = page.getByRole("dialog");
    await expect(dialog.locator("#gd-check-error")).toHaveText("check is not an http(s) URL");
    await expect(dialog.locator("#gd-check")).toHaveAttribute("aria-invalid", "true");
    await dialog.locator("#gd-check").fill("https://ok.example/");
    await expect(dialog.locator("#gd-check-error")).toHaveCount(0);
  });
});
