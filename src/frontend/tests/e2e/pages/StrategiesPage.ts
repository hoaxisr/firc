import { expect, type Page, type Route } from "@playwright/test";

import { MockStrategies, type MockOwn } from "../../../dev/strategies";
import { state, stubDaemon, tunnel, TunnelsPage, unfoldStrategies } from "./TunnelsPage";

export type Json = Record<string, any>;

type Daemon = {
  mock: MockStrategies;
  shown: Json;
  steps: number;
  requests: { method: string; path: string; body: any }[];
  answer: ((method: string, path: string, body: any) => Json | null | Promise<Json>) | null;
};

type Options = {
  own?: MockOwn[];
  files?: { name: string; size: number; at: number }[];
  unreadable?: string[];
  locale?: string;
  phone?: boolean;
  folded?: boolean;
  steps?: number;
  running?: boolean;
  daemon?: Daemon;
  tunnels?: Json[];
};

export async function setup(page: Page, options: Options = {}) {
  const tunnels = options.tunnels ?? [tunnel("dsy", "tunvless1", { desync: true })];
  const mock =
    options.daemon?.mock ??
    new MockStrategies({
      own: options.own ?? [],
      files: options.files ?? [],
      unreadable: options.unreadable,
      now: () => 1790000000,
      tunnels: () => tunnels as any,
    });
  const daemon: Daemon = options.daemon ?? {
    mock,
    shown: mock.pollCheck(),
    steps: options.steps ?? 1000,
    requests: [],
    answer: null,
  };
  const advance = (polls: number) => {
    for (let i = 0; i < polls; i++) daemon.shown = mock.pollCheck();
  };
  const begin = (body: Json) => {
    const started = mock.startCheck(body);
    if (started.status === 202) advance(1);
    return started;
  };
  const reply = (method: string, path: string, body: any): Json => {
    const name = decodeURIComponent(path.split("/").at(-1) ?? "");
    if (path === "/strategies" && method === "GET") {
      return { status: 200, body: mock.rows([], options.running ?? true) };
    }
    if (path === "/strategies") return mock.add(body.strategies);
    if (path === "/strategies/parse") return mock.parse(body.text);
    if (path.startsWith("/strategies/")) return mock.remove(name, []);
    if (path === "/strategy-finds") return { status: 200, body: mock.finds() };
    if (path === "/strategy-files") return { status: 200, body: mock.listFiles() };
    if (path.startsWith("/strategy-files/")) {
      return method === "GET" ? mock.readFile(name) : mock.putFile(name, body.data);
    }
    if (method === "POST") return begin(body);
    if (method === "DELETE") {
      mock.stopCheck(Number(new URLSearchParams(path.split("?")[1]).get("id")));
      advance(1);
      return { status: 204 };
    }
    advance(daemon.steps);
    return { status: 200, body: daemon.shown };
  };
  await page.route(
    /\/(strategies|strategy-files|strategy-check|strategy-finds)([/?].*)?$/,
    async (route: Route) => {
      const request = route.request();
      const path = request.url().replace(/^.*\/api\/v1/, "");
      const body = request.postDataJSON();
      const method = request.method();
      daemon.requests.push({ method, path, body });
      const { status, body: json } =
        (await daemon.answer?.(method, path, body)) ?? reply(method, path, body);
      return status === 204
        ? route.fulfill({ status, body: "" })
        : route.fulfill({ status, json: json ?? {} });
    },
  );
  if (options.locale) {
    await page.addInitScript((value) => {
      localStorage.setItem("locale", JSON.stringify({ value }));
    }, options.locale);
  }
  if (!options.folded) await unfoldStrategies(page);
  const states = tunnels.map(({ id, device }) => state(id, device));
  await stubDaemon(page, {
    tunnels: tunnels as any,
    states,
    groups: [
      {
        id: "0a000001",
        name: "Streaming",
        interface: "tunvless1",
        enable: true,
        devices: { allow: [], deny: [] },
        resolve: { tunnel: true, server: "" },
        rules: [{ id: "0b000001", enable: true, rule: "a.example", type: "domain" }],
        resolver: { source: "none", servers: [], health: {} },
        live: true,
      },
    ],
  });
  const tab = new TunnelsPage(page);
  const enter = async () => {
    await page.goto("/");
    if (options.phone) await page.getByRole("button", { name: "Open menu" }).click();
    await tab.tab(options.locale === "ru" ? "Туннели" : "Tunnels").click();
  };
  await enter();
  const section = page.locator("[data-strategies]");
  await expect(
    options.folded
      ? section.locator("[data-strategies-about]").filter({ hasText: /\d/ })
      : section.getByRole("button", { name: /^(Built-in for sites|Встроенные для сайтов)/ }),
  ).toBeVisible();
  const dialog = page.getByRole("dialog");
  const asked = (method: string, path: string) =>
    daemon.requests.filter((r) => r.method === method && r.path.split("?")[0] === path);
  return {
    daemon,
    states,
    begin,
    advance,
    enter,
    section,
    dialog,
    asked,
    add: section.locator("[data-strategies-add]"),
    field: dialog.locator("textarea"),
    main: dialog.locator("[data-check-button]"),
    summary: dialog.locator("[data-check-summary]"),
    base: dialog.locator("[data-check-baseline]"),
    candidate: (n: number) => dialog.locator(`[data-candidate="${n}"]`),
    tick: (n: number) => dialog.locator(`[data-candidate="${n}"] input[type="checkbox"]`),
    order: () =>
      dialog
        .locator("[data-candidate]")
        .evaluateAll((all) => all.map((r) => Number(r.getAttribute("data-candidate")))),
  };
}

export type Ui = Awaited<ReturnType<typeof setup>>;

export const calm = (page: Page) => page.waitForTimeout(700);

export const addButton = (ui: Ui) => ui.dialog.locator("[data-add-button]");

export async function spill(page: Page) {
  return page.getByRole("dialog").evaluate((el) => {
    const right = el.getBoundingClientRect().right + 0.5;
    return [...el.querySelectorAll<HTMLElement>("*")]
      .filter((x) => !x.closest(".unseen, .checkbox"))
      .filter(
        (x) =>
          x.getBoundingClientRect().right > right ||
          (x.tagName !== "INPUT" && x.scrollWidth > x.clientWidth + 1),
      )
      .filter((x) => !["inline", "none"].includes(getComputedStyle(x).display))
      .map((x) => `${x.tagName}.${x.className}`);
  });
}
