import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const { SECTIONS } = await import("../../src/modules/settings/catalogue");

describe("the service check interval row", () => {
  const rows = SECTIONS.flatMap((s) => s.rows);
  const row = rows.find((r) => r.fields.some((f) => f.key === "app.check.serviceInterval"))!;
  it("is a number in seconds and names its bounds", () => {
    assert.ok(row);
    const control = row.fields[0].control as { kind: string; unit: () => string };
    assert.strictEqual(control.kind, "number");
    assert.strictEqual(control.unit(), "s");
    assert.match(row.hint(), /300 to 86400 seconds/);
  });
  it("sits in the interface check section", () => {
    const section = SECTIONS.find((s) => s.id === "check")!;
    assert.ok(section.rows.includes(row));
  });
});
