import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import type { Group, StrategyRow } from "../../src/types";

const {
  strategyOptions,
  searchOptions,
  pinWith,
  pinText,
  strategyGroups,
  refusalText,
  strategyReason,
} = await import("../../src/modules/tunnels/strategies.ts");
const { toConfigPayload } = await import("../../src/modules/groups/groups-data.ts");

const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
const en = (key: string) => key;

const row = (id: string, kind: StrategyRow["kind"], extra: Partial<StrategyRow> = {}) =>
  ({ id, kind, name: kind === "user" ? id.slice(5) : "", text: "", ...extra }) as StrategyRow;

const ROWS: StrategyRow[] = [
  row("none", "none"),
  row("golden:10", "golden"),
  row("golden:2", "golden"),
  row("golden:1", "golden"),
  row("silver:10", "silver"),
  row("silver:3", "silver"),
  row("quic:12", "quic"),
  row("quic:2", "quic"),
  row("user:zeta", "user"),
  row("user:alpha", "user"),
];

describe("strategy options", () => {
  it("label each kind by name, Auto first, never a raw id", () => {
    const tcp = strategyOptions(ROWS, "tcp", "auto", tr);
    assert.deepStrictEqual(
      tcp.map((o) => [o.value, o.label]),
      [
        ["auto", "Авто"],
        ["none", "нет"],
        ["golden:1", "Golden №1"],
        ["golden:2", "Golden №2"],
        ["golden:10", "Golden №10"],
        ["silver:3", "Silver №3"],
        ["silver:10", "Silver №10"],
        ["user:alpha", "alpha"],
        ["user:zeta", "zeta"],
      ],
    );
  });

  it("offer QUIC only none and its numbered rows", () => {
    const quic = strategyOptions(ROWS, "quic", "auto", en);
    assert.deepStrictEqual(
      quic.map((o) => [o.value, o.label]),
      [
        ["auto", "Auto"],
        ["none", "none"],
        ["quic:2", "QUIC #2"],
        ["quic:12", "QUIC #12"],
      ],
    );
  });

  it("put every golden before any silver whatever the answer order", () => {
    const rows = [row("silver:1", "silver"), row("golden:45", "golden"), row("golden:9", "golden")];
    assert.deepStrictEqual(
      strategyOptions(rows, "tcp", "auto", en).map((o) => o.value),
      ["auto", "golden:9", "golden:45", "silver:1"],
    );
  });

  it("disable an unusable own file and a nameless one, each with its reason", () => {
    const rows = [
      row("user:bad", "user", { error: "a stage has no cut" }),
      row("", "user", { name: "Bad Name", error: "not a strategy name" }),
    ];
    const opts = strategyOptions(rows, "tcp", "auto", en);
    assert.deepStrictEqual(
      opts.map((o) => [o.value, o.disabled ?? false, o.hint ?? ""]),
      [
        ["auto", false, ""],
        ["user:bad", true, "a stage has no cut"],
        ["file:Bad Name", true, "not a strategy name"],
      ],
    );
    assert.strictEqual(opts.at(-1)?.label, "Bad Name");
  });

  it("keep a pinned id the list lacks, marked missing", () => {
    const opts = strategyOptions([row("none", "none")], "tcp", "user:gone", en);
    const gone = opts.find((o) => o.value === "user:gone");
    assert.deepStrictEqual([gone?.label, gone?.missing], ["gone", true]);
  });
});

describe("strategy search", () => {
  const opts = strategyOptions(ROWS, "tcp", "auto", tr);

  it("match the shown label, any case", () => {
    assert.deepStrictEqual(
      searchOptions(opts, "SILVER").map((o) => o.value),
      ["auto", "none", "silver:3", "silver:10"],
    );
  });

  it("match every word of the query", () => {
    assert.deepStrictEqual(
      searchOptions(opts, "golden 1").map((o) => o.value),
      ["auto", "none", "golden:1", "golden:10"],
    );
  });

  it("match the number sign the label shows", () => {
    assert.deepStrictEqual(
      searchOptions(opts, "№1").map((o) => o.value),
      ["auto", "none", "golden:1", "golden:10", "silver:10"],
    );
  });

  it("an empty query keeps every option", () => {
    assert.strictEqual(searchOptions(opts, "  ").length, opts.length);
  });
});

describe("a rule's pin", () => {
  it("Auto removes the protocol's key", () => {
    const pin = pinWith({ tcp: "golden:3", quic: "quic:1" }, "quic", "auto");
    assert.deepStrictEqual(pin, { tcp: "golden:3" });
    assert.strictEqual("quic" in (pin ?? {}), false);
  });

  it("Auto on the last protocol removes the pin", () => {
    assert.strictEqual(pinWith({ tcp: "golden:3" }, "tcp", "auto"), undefined);
  });

  it("a pick sets only its protocol", () => {
    assert.deepStrictEqual(pinWith(undefined, "tcp", "none"), { tcp: "none" });
    assert.deepStrictEqual(pinWith({ tcp: "none" }, "quic", "quic:4"), {
      tcp: "none",
      quic: "quic:4",
    });
  });

  it("the closed picker names what is pinned", () => {
    assert.strictEqual(pinText(undefined, tr), "Стратегия: авто");
    assert.strictEqual(pinText({ tcp: "golden:3" }, tr), "TCP: Golden №3");
    assert.strictEqual(pinText({ tcp: "user:mine", quic: "none" }, en), "TCP: mine · QUIC: none");
  });
});

describe("the save shape", () => {
  const group = (iface: string, rules: unknown[]) =>
    ({
      id: "0a000001",
      name: "g",
      interface: iface,
      enable: true,
      devices: { allow: [], deny: [] },
      rules,
    }) as unknown as Group;

  it("drops strategyError and keeps the pin", () => {
    const [g] = toConfigPayload([
      group("tunvless1", [
        {
          id: "0b000001",
          enable: true,
          rule: "a.example",
          type: "domain",
          strategy: { tcp: "user:gone" },
          strategyError: "strategy user:gone does not exist",
        },
      ]),
    ]).groups;
    assert.deepStrictEqual(g.rules[0], {
      id: "0b000001",
      enable: true,
      rule: "a.example",
      type: "domain",
      strategy: { tcp: "user:gone" },
    });
  });

  it("drops the pin of a rule that became a subnet", () => {
    const [g] = toConfigPayload([
      group("tunvless1", [
        {
          id: "0b000002",
          enable: true,
          rule: "10.0.0.0/8",
          type: "subnet",
          strategy: { tcp: "none" },
        },
        {
          id: "0b000004",
          enable: true,
          rule: "fd00::/8",
          type: "subnet6",
          strategy: { quic: "quic:1" },
        },
      ]),
    ]).groups;
    assert.deepStrictEqual(
      g.rules.map((r: object) => "strategy" in r),
      [false, false],
    );
  });

  it("drops the pin in a group that answers or asks by itself", () => {
    const sent = toConfigPayload(
      ["block", "dns", "hosts", "blackhole"].map((iface) =>
        group(iface, [
          {
            id: "0b000003",
            enable: true,
            rule: "a.example",
            type: "domain",
            strategy: { tcp: "none" },
          },
        ]),
      ),
    ).groups;
    assert.deepStrictEqual(
      sent.map((g) => "strategy" in g.rules[0]),
      [false, false, false, false],
    );
  });
});

describe("strategy groups", () => {
  it("split the rows into golden, silver, quic and own, built-ins in numeric order, none left out", () => {
    const groups = strategyGroups([
      ...ROWS,
      row("", "user", { name: "Bad Name", error: "not a strategy name" }),
    ]);
    assert.deepStrictEqual(
      groups.golden.map((r) => r.id),
      ["golden:1", "golden:2", "golden:10"],
    );
    assert.deepStrictEqual(
      groups.silver.map((r) => r.id),
      ["silver:3", "silver:10"],
    );
    assert.deepStrictEqual(
      groups.quic.map((r) => r.id),
      ["quic:2", "quic:12"],
    );
    assert.deepStrictEqual(
      groups.own.map((r) => r.name),
      ["zeta", "alpha", "Bad Name"],
    );
  });

  it("give empty groups for no rows", () => {
    assert.deepStrictEqual(strategyGroups([]), { golden: [], silver: [], quic: [], own: [] });
  });
});

describe("refusal text", () => {
  it("take the daemon's error from a JSON body", () => {
    assert.strictEqual(
      refusalText('{"error":"strategy a is pinned by groups X, Y"}'),
      "strategy a is pinned by groups X, Y",
    );
  });

  it("fall back to the raw message when it is not JSON or has no error", () => {
    assert.strictEqual(refusalText("Bad Gateway"), "Bad Gateway");
    assert.strictEqual(refusalText('{"x":1}'), '{"x":1}');
    assert.strictEqual(refusalText('{"error":""}'), '{"error":""}');
  });
});

describe("strategy reason", () => {
  const pinned = '{"error":"strategy mine is pinned by groups Streaming, Games"}';

  it("translate the pinned refusal with its name and groups", () => {
    assert.strictEqual(
      strategyReason(pinned, tr),
      "Стратегия mine закреплена за группами Streaming, Games",
    );
    assert.strictEqual(
      strategyReason(pinned, en),
      "strategy mine is pinned by groups Streaming, Games",
    );
  });

  it("translate the already-exists refusal", () => {
    assert.strictEqual(
      strategyReason('{"error":"a strategy already exists: mine"}', tr),
      "Стратегия уже есть: mine",
    );
  });

  it("leave an open-ended parser reason as sent", () => {
    assert.strictEqual(
      strategyReason('{"error":"stage 1: fake without blob="}', tr),
      "stage 1: fake without blob=",
    );
  });
});
