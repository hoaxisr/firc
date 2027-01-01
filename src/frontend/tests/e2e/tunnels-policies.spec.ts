import { expect, test, type Page } from "@playwright/test";

import { state, stubDaemon, tunnel, TunnelsPage } from "./pages/TunnelsPage";

const LINK = { id: "l1", kind: "link", link: "vless://u@h.example:443#Solo" };
const ROUTER = {
  name: "OpkgTun2",
  state: "ready",
  saved: true,
  error: "",
  policies: { state: "off", error: "" },
};

async function cards(page: Page, on = false, policies = ROUTER.policies, expand = "Expand") {
  const daemon = await stubDaemon(page, {
    tunnels: [
      tunnel("a", "opkgtun2", { sources: [LINK], routerPolicies: on }),
      tunnel("b", "tunvless1", { sources: [LINK] }),
    ],
    states: [state("a", "opkgtun2", { router: { ...ROUTER, policies } }), state("b", "tunvless1")],
  });
  const tunnels = new TunnelsPage(page);
  const ru = expand !== "Expand";
  await page.goto("/");
  if ((page.viewportSize()?.width ?? 1280) < 700) {
    await page.getByRole("button", { name: "Open menu" }).click();
  }
  await page.getByRole("tab", { name: ru ? "Туннели" : "Tunnels" }).click();
  for (const id of ["a", "b"]) {
    await tunnels.card(id).getByRole("button", { name: expand, exact: true }).click();
  }
  await expect(tunnels.card("a").locator("[data-router-policies]")).toBeVisible();
  return { daemon, tunnels };
}

const sizes = [
  { name: "desk", width: 1280, height: 900 },
  { name: "phone", width: 390, height: 844 },
];

test.describe("Router policies", () => {
  for (const size of sizes) {
    // Catches the switch shown for a tunvless tunnel, missing for an opkg one, its permit warning missing, or the flag not saved.
    test(`the switch is only on an opkg tunnel and writes routerPolicies (${size.name})`, async ({
      page,
    }) => {
      await page.setViewportSize({ width: size.width, height: size.height });
      const { daemon, tunnels } = await cards(page);
      const a = tunnels.card("a");
      const b = tunnels.card("b");
      await expect(a.locator("[data-router-policies]")).toBeVisible();
      await expect(b.locator("[data-router-policies]")).toHaveCount(0);
      await expect(a.locator("[data-policies-permits]")).toHaveCount(0);
      await a.getByRole("switch", { name: "Router policies" }).click();
      await expect(a.locator("[data-policies-permits]")).toContainText(
        "takes OpkgTun2 out of them, and the router does not put it back",
      );
      await expect(a.locator("[data-policies-leaving]")).toHaveCount(0);
      await tunnels.save.click();
      await expect(page.getByText("Saved", { exact: true })).toBeVisible();
      expect(daemon.puts[0].tunnels[0].routerPolicies).toBe(true);
      expect(daemon.puts[0].tunnels[1].routerPolicies).toBe(false);
    });
  }

  test("a new OpkgTun keeps its draft across prefix changes when settings are unavailable", async ({
    page,
  }) => {
    const daemon = await stubDaemon(page, { tunnels: [], states: [] });
    await page.route("**/system/settings", (route) => route.fulfill({ status: 503 }));
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await tunnels.addTunnel();
    const card = tunnels.card("tunnel1");
    const prefix = async (value: string) => {
      await card.getByRole("button", { name: "Device prefix" }).click();
      await page.locator(`[data-select-item][data-value="${value}"]`).click();
    };
    await prefix("opkgtun");
    const health = card.getByRole("switch", { name: "Consider OpkgTun node health" });
    const policies = card.getByRole("switch", { name: "Router policies" });
    const delay = card.getByRole("spinbutton", { name: "Allowed downtime for OpkgTun nodes" });
    await expect(health).toBeDisabled();
    await expect(health).not.toBeChecked();
    await expect(delay).toHaveValue("30");
    await policies.click();
    await health.click();
    await delay.fill("75");
    await prefix("tunvless");
    await expect(health).toHaveCount(0);
    await expect(delay).toHaveCount(0);
    await prefix("opkgtun");
    await expect(health).toBeChecked();
    await expect(delay).toHaveValue("75");
    await policies.click();
    await health.click();
    await expect(delay).toBeDisabled();
    await tunnels.addLink("tunnel1", LINK.link);
    await tunnels.save.click();
    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    expect(daemon.puts[0].tunnels[0]).toMatchObject({ opkgHealth: false, opkgHealthDelay: 75 });
  });

  test("turning policies off keeps the OpkgTun health choice and zero delay", async ({ page }) => {
    const { daemon, tunnels } = await cards(page);
    const a = tunnels.card("a");
    const b = tunnels.card("b");
    const health = a.getByRole("switch", { name: "Consider OpkgTun node health" });
    const policies = a.getByRole("switch", { name: "Router policies" });
    const delay = a.getByRole("spinbutton", { name: "Allowed downtime for OpkgTun nodes" });
    await expect(a.locator("[data-router-policies] + [data-opkg-health]")).toBeVisible();
    await expect(b.locator("[data-opkg-health], [data-opkg-health-delay]")).toHaveCount(0);
    await expect(tunnels.save).toHaveClass(/inactive/);
    await expect(health).not.toBeChecked();
    await expect(health).toBeDisabled();
    await expect(delay).toHaveValue("30");
    await policies.click();
    await expect(health).toBeEnabled();
    await expect(delay).toBeDisabled();
    await health.click();
    await delay.fill("0");
    await expect(delay).toHaveAttribute("aria-invalid", "false");
    await policies.click();
    await expect(health).toBeDisabled();
    await expect(health).toBeChecked();
    await expect(delay).toBeDisabled();
    await expect(delay).toHaveValue("0");
    await tunnels.save.click();
    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    expect(daemon.puts[0].tunnels[0]).toMatchObject({
      routerPolicies: false,
      opkgHealth: true,
      opkgHealthDelay: 0,
    });
    expect(daemon.puts[0].tunnels[1]).not.toHaveProperty("opkgHealth");
    expect(daemon.puts[0].tunnels[1]).not.toHaveProperty("opkgHealthDelay");
    await expect(tunnels.save).toHaveClass(/inactive/);
    await policies.click();
    await expect(health).toBeChecked();
    await expect(delay).toBeEnabled();
    await expect(delay).toHaveValue("0");
  });

  test("disabling node health restores the last valid delay after a rejected save", async ({
    page,
  }) => {
    const { daemon, tunnels } = await cards(page, true);
    const a = tunnels.card("a");
    const delay = a.getByRole("spinbutton", { name: "Allowed downtime for OpkgTun nodes" });
    await a.getByRole("switch", { name: "Consider OpkgTun node health" }).click();
    await delay.fill("0");
    await delay.fill("");
    await tunnels.save.click();
    await expect(a.getByRole("alert")).toBeVisible();
    expect(daemon.puts).toHaveLength(0);
    await a.getByRole("switch", { name: "Consider OpkgTun node health" }).click();
    await expect(delay).toBeDisabled();
    await expect(delay).toHaveValue("0");
    await expect(a.getByRole("alert")).toHaveCount(0);
    await tunnels.save.click();
    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    expect(daemon.puts[0].tunnels[0]).toMatchObject({ opkgHealth: false, opkgHealthDelay: 0 });
  });

  test("turning policies off discards only an invalid delay", async ({ page }) => {
    const { daemon, tunnels } = await cards(page, true);
    const a = tunnels.card("a");
    const delay = a.getByRole("spinbutton", { name: "Allowed downtime for OpkgTun nodes" });
    await a.getByRole("switch", { name: "Consider OpkgTun node health" }).click();
    await delay.fill("12");
    await delay.fill("3601");
    await a.getByRole("switch", { name: "Router policies" }).click();
    await expect(delay).toBeDisabled();
    await expect(delay).toHaveValue("12");
    await tunnels.save.click();
    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    expect(daemon.puts[0].tunnels[0]).toMatchObject({
      routerPolicies: false,
      opkgHealth: true,
      opkgHealthDelay: 12,
    });
  });

  test("a blank delay is invalid, not an immediate switch", async ({ page }) => {
    const { daemon, tunnels } = await cards(page, true);
    const a = tunnels.card("a");
    const delay = a.getByRole("spinbutton", { name: "Allowed downtime for OpkgTun nodes" });
    await a.getByRole("switch", { name: "Consider OpkgTun node health" }).click();
    await expect(delay).toBeEnabled();
    for (const value of ["-1", "1.5", "3601", ""]) {
      await delay.fill(value);
      await expect(delay).toHaveAttribute("aria-invalid", "true");
    }
    await tunnels.save.click();
    await expect(a.getByRole("alert")).toContainText(
      "Enter a whole number of seconds from 0 to 3600",
    );
    expect(daemon.puts).toHaveLength(0);
    await delay.fill("3600");
    await expect(delay).toHaveAttribute("aria-invalid", "false");
    await expect(a.getByRole("alert")).toHaveCount(0);
    await tunnels.save.click();
    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    expect(daemon.puts[0].tunnels[0]).toMatchObject({ opkgHealth: true, opkgHealthDelay: 3600 });
  });

  test("a desync tunnel on an opkg device has the switch and writes it", async ({ page }) => {
    const daemon = await stubDaemon(page, {
      tunnels: [
        tunnel("d", "opkgtun2", {
          sources: [],
          desync: true,
          opkgHealth: true,
          opkgHealthDelay: 45,
        }),
      ],
      states: [state("d", "opkgtun2", { router: ROUTER })],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    const d = tunnels.card("d");
    await d.getByRole("button", { name: "Expand", exact: true }).click();
    await expect(d.locator("[data-desync-connection] [data-router-policies]")).toBeVisible();
    await expect(d.locator("[data-router-policies] + [data-opkg-health]")).toBeVisible();
    await d.getByRole("switch", { name: "Router policies" }).click();
    const health = d.getByRole("switch", { name: "Consider OpkgTun node health" });
    const delay = d.getByRole("spinbutton", { name: "Allowed downtime for OpkgTun nodes" });
    await expect(health).toBeDisabled();
    await expect(health).toBeChecked();
    await expect(delay).toBeDisabled();
    await expect(delay).toHaveValue("45");
    await tunnels.save.click();
    await expect(page.getByText("Saved", { exact: true })).toBeVisible();
    expect(daemon.puts[0].tunnels[0].routerPolicies).toBe(true);
    expect(daemon.puts[0].tunnels[0].desync).toBe(true);
    expect(daemon.puts[0].tunnels[0]).toMatchObject({ opkgHealth: true, opkgHealthDelay: 45 });
  });

  // Catches turning the switch off without saying the tunnel leaves the router's policies.
  test("turning it off says the record leaves every policy", async ({ page }) => {
    const { tunnels } = await cards(page, true, { state: "on", error: "" });
    const a = tunnels.card("a");
    await expect(a.locator("[data-policies-leaving]")).toHaveCount(0);
    await a.getByRole("switch", { name: "Router policies" }).click();
    await expect(a.locator("[data-policies-leaving]")).toHaveText(
      "On save, OpkgTun2 leaves every router policy that uses it",
    );
  });

  // Catches a failed policies state hidden from the card, as it is when the switch is already off.
  test("a failed policies state shows the daemon's reason with the switch off", async ({
    page,
  }) => {
    const { tunnels } = await cards(page, false, {
      state: "failed",
      error:
        "OpkgTun2 is still in a router policy; remove it there to finish turning router policies off",
    });
    await expect(tunnels.card("a").locator("[data-policies-error]")).toContainText(
      "OpkgTun2 is still in a router policy",
    );
  });

  // Catches the delete prompt not saying the router's policies lose the tunnel, or saying it with the switch off.
  test("the delete prompt says policies lose the record", async ({ page }) => {
    await stubDaemon(page, {
      tunnels: [
        tunnel("a", "opkgtun2", { sources: [LINK], routerPolicies: true }),
        tunnel("c", "opkgtun3", { sources: [LINK] }),
      ],
      states: [
        state("a", "opkgtun2", { router: ROUTER }),
        state("c", "opkgtun3", { router: { ...ROUTER, name: "OpkgTun3" } }),
      ],
    });
    const tunnels = new TunnelsPage(page);
    await tunnels.open();
    await expect(tunnels.card("a").locator("[data-router-name]")).toBeVisible();
    const prompt = async (id: string) => {
      await tunnels.card(id).getByRole("button", { name: "Delete", exact: true }).click();
      const dialog = page.getByRole("alertdialog").or(page.getByRole("dialog")).first();
      await expect(dialog).toBeVisible();
      const text = (await dialog.textContent()) ?? "";
      await dialog.getByRole("button", { name: "Cancel" }).click();
      await expect(dialog).toBeHidden();
      return text;
    };
    expect(await prompt("a")).toContain("Router policies that use OpkgTun2 lose it");
    expect(await prompt("c")).not.toContain("Router policies");
  });

  for (const size of sizes) {
    // Catches the switch and its warnings left untranslated.
    test(`the switch reads in Russian (${size.name})`, async ({ page }) => {
      await page.setViewportSize({ width: size.width, height: size.height });
      await page.addInitScript(() =>
        localStorage.setItem("locale", JSON.stringify({ value: "ru" })),
      );
      const { tunnels } = await cards(page, true, { state: "on", error: "" }, "Развернуть");
      const a = tunnels.card("a");
      await expect(a.locator("[data-router-policies]")).toContainText("Политики роутера");
      await expect(
        a.getByRole("switch", { name: "Учитывать состояние узлов в OpkgTun" }),
      ).toBeVisible();
      await expect(a.locator("[data-opkg-health] .hint")).toHaveText(
        "Если все узлы недоступны, Keenetic перестанет использовать этот туннель в политиках роутера. После 5 секунд стабильной работы хотя бы одного узла туннель снова станет доступен.",
      );
      await expect(
        a.getByRole("spinbutton", { name: "Допустимое время недоступности узлов OpkgTun" }),
      ).toHaveValue("30");
      await expect(a.locator("[data-opkg-health-delay] .hint")).toHaveText(
        "Сколько секунд ждать восстановления хотя бы одного узла, прежде чем считать туннель недоступным для политик роутера. При значении 0 — сразу.",
      );
      await expect(a.locator("[data-opkg-health-delay] .unit")).toHaveText("с");
      await expect(a.locator("[data-policies-permits]")).toContainText(
        "пропадёт из этих политик, и роутер не вернёт его сам",
      );
    });
  }
});
