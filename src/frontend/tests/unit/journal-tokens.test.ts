import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { logTokens } from "../../src/modules/logs/journal.ts";

const picks = (text: string) =>
  logTokens(text)
    .filter((p) => p.kind)
    .map((p) => [p.kind, p.text]);

describe("log line tokens", () => {
  it("log_tokens_pick_addresses_and_names_and_keep_the_text_whole", () => {
    const text = "group Video: ytimg.com via 10.0.0.2:443, fd00::1 and 198.18.0.0/15 down";
    assert.deepStrictEqual(picks(text), [
      ["name", "ytimg.com"],
      ["ip", "10.0.0.2:443"],
      ["ip", "fd00::1"],
      ["ip", "198.18.0.0/15"],
    ]);
    assert.strictEqual(
      logTokens(text)
        .map((p) => p.text)
        .join(""),
      text,
    );
  });

  it("log_tokens_keep_a_mapped_v6_address_whole", () => {
    assert.deepStrictEqual(picks("sink ::ffff:1.2.3.4 refused"), [["ip", "::ffff:1.2.3.4"]]);
  });

  it("log_tokens_leave_times_versions_and_files_plain", () => {
    assert.deepStrictEqual(
      picks("at 15:02:03 fircd 0.9.1 read /opt/etc/firc/groups.yaml and firc.conf"),
      [],
    );
  });

  it("log_tokens_of_a_line_without_any_is_one_plain_piece", () => {
    assert.deepStrictEqual(logTokens("nothing here"), [{ text: "nothing here" }]);
    assert.deepStrictEqual(logTokens(""), []);
  });
});
