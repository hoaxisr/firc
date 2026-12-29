import { expect, test } from "@playwright/test";

import { fixtureGroup, openGroups } from "./pages/groups-fixture";
import { GroupsPage } from "./pages/GroupsPage";

const POLICY =
  'New-NetQosPolicy -Name "firc-46" -AppPathNameMatchCondition "app.exe" -DSCPAction 46 -NetworkProfile All';
const marked = { id: "0b000046", enable: true, rule: "46", type: "dscp" };

test.describe("A DSCP rule", () => {
  test("is added by its number and opens a help with that number in the command", async ({
    page,
  }) => {
    const daemon = await openGroups(page, [fixtureGroup("0a000001", "Games")]);
    const groups = new GroupsPage(page);
    await groups.expandGroup(0);
    await groups.setRuleType(0, 0, "DSCP mark");
    const rule = await groups.getRule(0, 0);
    const link = rule.getByRole("button", { name: "How to mark a program" });
    const wrong = rule.getByRole("alert");

    await expect(wrong).toHaveText("a number from 1 to 63");
    await expect(rule.getByLabel("Answer")).toHaveCount(0);
    await expect(rule.locator(".rule-ports")).toHaveCount(0);
    await groups.setRulePattern(0, 0, "64");
    await expect(wrong).toBeVisible();
    await expect(link).toHaveCount(0);

    await groups.setRulePattern(0, 0, "46");
    await expect(wrong).toHaveCount(0);
    await link.click();
    const help = page.getByRole("dialog", { name: "How to mark a program" });
    await expect(help.locator("pre").first()).toHaveText(POLICY);
    await expect(help).toContainText("enter 184 in its settings");
    await page.keyboard.press("Escape");
    await expect(help).toBeHidden();

    await groups.save();
    await expect.poll(() => daemon.puts.length).toBe(1);
    expect(daemon.puts[0].groups[0].rules).toEqual([
      { id: "r0a000001", enable: true, rule: "46", type: "dscp" },
    ]);
  });

  test("copies the command on a page opened over plain http", async ({ page, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    await page.addInitScript(() =>
      Object.defineProperty(window, "isSecureContext", { value: false }),
    );
    await openGroups(page, [fixtureGroup("0a000001", "Games", { rules: [marked] })]);
    await new GroupsPage(page).expandGroup(0);
    await page.getByRole("button", { name: "How to mark a program" }).click();
    await page.getByRole("button", { name: "Copy the command" }).first().click();
    await expect(page.getByText("Copied", { exact: true })).toBeVisible();
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(POLICY);
  });

  test("is not offered in a block group and blocks the save of one that holds it", async ({
    page,
  }) => {
    const daemon = await openGroups(page, [
      fixtureGroup("0a000001", "Ads", {
        interface: "block",
        rules: [{ id: "0b000001", enable: true, rule: "ads.example.com", type: "domain" }, marked],
      }),
    ]);
    const groups = new GroupsPage(page);
    await groups.expandGroup(0);
    const first = await groups.getRule(0, 0);
    await first.locator(".type [data-select-trigger]").click();
    await expect(page.getByRole("option", { name: "IPv4 subnet" })).toBeVisible();
    await expect(page.getByRole("option", { name: "DSCP mark" })).toHaveCount(0);
    await page.keyboard.press("Escape");

    const refused = await groups.getRule(0, 1);
    await expect(refused.getByRole("alert")).toHaveText("not for a group with this interface");
    await groups.setRulePattern(0, 0, "ads.example.org");
    await expect(groups.saveButton).toHaveClass(/fail/);
    await groups.save();
    expect(daemon.puts).toHaveLength(0);
  });
});
