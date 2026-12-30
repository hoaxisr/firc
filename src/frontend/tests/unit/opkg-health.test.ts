import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();

const { SECTIONS } = await import("../../src/modules/settings/catalogue");

describe("opkgHealth setting", () => {
  it("is not a switch row in Interface check", () => {
    const section = SECTIONS.find((s) => s.id === "check");
    assert(section);
    assert(
      !section.rows.some((row) => row.fields.some((field) => field.key === "app.check.opkgHealth")),
    );
  });
});
