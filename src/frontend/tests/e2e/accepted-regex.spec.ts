import { expect, test } from "@playwright/test";

import { GroupsPage } from "./pages/GroupsPage";
import { signedIn } from "./pages/session";

test("a regex the daemon accepted stays valid until it is edited", async ({ page }) => {
  const puts: any[] = [];
  await signedIn(page);
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: [] } }));
  await page.route("**/system/config/save*", (route) => route.fulfill({ json: { status: "ok" } }));
  const groups = [
    {
      id: "a1b2c3d4",
      name: "Named",
      interface: "",
      enable: true,
      rules: [{ id: "00000001", rule: "(?P<n>a)\\.example$", type: "regex", enable: true }],
    },
  ];
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    if (route.request().method() === "PUT") puts.push(route.request().postDataJSON());
    await route.fulfill({ json: { groups } });
  });
  await page.goto("/");
  await page.locator(".group-wrapper").first().waitFor();
  await page.locator("[data-collapsible-trigger]").first().click();
  const pattern = page.locator('[data-uuid="00000001"] input.pattern-input');
  await expect(pattern).toHaveValue("(?P<n>a)\\.example$");
  await expect(pattern).not.toHaveClass(/invalid/);

  const name = page.locator(".group-header input.group-name").first();
  await name.fill("Renamed");
  await name.blur();
  const save = page.locator("#save-changes");
  await expect(save).not.toHaveClass(/fail/);
  await save.click();
  await expect(page.getByText("Saved")).toBeVisible();
  expect(puts[0].groups[0].rules[0].rule).toBe("(?P<n>a)\\.example$");

  await pattern.fill("(?P<n>b)\\.example$");
  await expect(pattern).toHaveClass(/invalid/);
  await expect(save).toHaveClass(/fail/);
});

test("a blank rule row is dropped on save, not refused", async ({ page }) => {
  const puts: any[] = [];
  await signedIn(page);
  await page.route("**/interfaces", (route) => route.fulfill({ json: { interfaces: [] } }));
  await page.route("**/system/config/save*", (route) => route.fulfill({ json: { status: "ok" } }));
  const groups = [
    {
      id: "a1b2c3d4",
      name: "Named",
      interface: "",
      enable: true,
      rules: [{ id: "00000001", rule: "kept.example", type: "domain", enable: true }],
    },
  ];
  await page.route(/\/groups(\?.*)?$/, async (route) => {
    if (route.request().method() === "PUT") puts.push(route.request().postDataJSON());
    await route.fulfill({ json: { groups } });
  });
  await page.goto("/");
  await page.locator(".group-wrapper").first().waitFor();
  await new GroupsPage(page).addRuleToGroup(0);
  await expect(page.locator(".group-wrapper").first().locator(".rule")).toHaveCount(2);
  const name = page.locator(".group-header input.group-name").first();
  await name.fill("Renamed");
  await name.blur();
  const save = page.locator("#save-changes");
  await expect(save).not.toHaveClass(/fail/);
  await save.click();
  await expect(page.getByText("Empty rules removed: 1")).toBeVisible();
  await expect(page.getByText("Saved")).toBeVisible();
  expect(puts[0].groups[0].name).toBe("Renamed");
  expect(puts[0].groups[0].rules.map((r: any) => r.rule)).toEqual(["kept.example"]);
});
