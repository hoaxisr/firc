import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { checkBadge, checkSuggestions } from "../../src/modules/groups/check-url.ts";

const t = (key: string) => key;
const rule = (type: string, text: string, enable = true) => ({
  id: text,
  type,
  rule: text,
  enable,
  name: "",
});

describe("check URL suggestions", () => {
  it("offers an https address for each enabled domain and namespace rule only", () => {
    const rules = [
      rule("domain", "chatgpt.com"),
      rule("namespace", "openai.com"),
      rule("wildcard", "*.x.com"),
      rule("regex", "^a"),
      rule("subnet", "10.0.0.0/8"),
      rule("domain", "off.example", false),
    ];
    assert.deepStrictEqual(checkSuggestions(rules as any), [
      "https://chatgpt.com/",
      "https://openai.com/",
    ]);
  });
  it("drops a repeat and stops at twenty", () => {
    assert.deepStrictEqual(
      checkSuggestions([rule("domain", "a.com"), rule("namespace", "a.com")] as any),
      ["https://a.com/"],
    );
    const many = Array.from({ length: 30 }, (_, i) => rule("domain", `h${i}.com`));
    const got = checkSuggestions(many as any);
    assert.strictEqual(got.length, 20);
    assert.strictEqual(got[19], "https://h19.com/");
  });
  it("offers no address for a name the daemon would refuse as a check URL", () => {
    assert.deepStrictEqual(
      checkSuggestions([
        rule("domain", "пример.рф"),
        rule("namespace", "bücher.de"),
        rule("domain", "xn--e1afmkfd.xn--p1ai"),
      ] as any),
      ["https://xn--e1afmkfd.xn--p1ai/"],
    );
  });
  it("offers nothing for no rules", () => {
    assert.deepStrictEqual(checkSuggestions(undefined), []);
  });
});

describe("the check badge of an entry", () => {
  it("maps each answer to its tag, tone and tooltip", () => {
    assert.strictEqual(checkBadge(undefined, t), null);
    assert.strictEqual(checkBadge("opens", t), null);
    assert.deepStrictEqual(checkBadge("blocked", t), {
      text: "Closed",
      tone: "red",
      title: "Blocked through this interface",
    });
    assert.deepStrictEqual(checkBadge("unknown", t), { text: "?", tone: "grey", title: "" });
    assert.deepStrictEqual(checkBadge("unchecked", t), {
      text: "—",
      tone: "grey",
      title: "Not checked",
    });
  });
});
