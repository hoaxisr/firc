import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import type { TunnelNodeState } from "../../src/types.ts";
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes.ts";

installSvelteRunesMocks();
const {
  isFineField,
  lacksTestFile,
  minimumOf,
  nextUtcDay,
  periodText,
  roundText,
  speedMode,
  speedPlan,
  speedSpend,
  withStrategy,
} = await import("../../src/modules/tunnels/speed-choice.ts");
const { normalizeBandwidth, normalizeTunnel } =
  await import("../../src/modules/tunnels/tunnels-data.ts");

const t = (key: string) => key;
const inRussian = (key: string) => (ru as Record<string, string>)[key] ?? key;
const URL_A = "http://cdn.test/a";

describe("speed mode", () => {
  it("is off without bandwidth settings, else follows the strategy", () => {
    assert.strictEqual(speedMode(normalizeTunnel({})), "off");
    const on = (strategy: "throughput" | "qualify") =>
      speedMode(
        normalizeTunnel({ bandwidth: { ...normalizeBandwidth({ url: URL_A })!, strategy } }),
      );
    assert.strictEqual(on("throughput"), "throughput");
    assert.strictEqual(on("qualify"), "qualify");
  });

  it("lacks a test file only while on with a blank address", () => {
    const tunnel = normalizeTunnel({ bandwidth: normalizeBandwidth({ url: URL_A }) });
    assert.strictEqual(lacksTestFile(normalizeTunnel({})), false);
    assert.strictEqual(lacksTestFile(tunnel), false);
    tunnel.bandwidth!.url = "  ";
    assert.strictEqual(lacksTestFile(tunnel), true);
  });

  it("switches on from nothing with the daemon's defaults and a blank address", () => {
    assert.deepStrictEqual(withStrategy(undefined, "throughput", undefined), {
      url: "",
      strategy: "throughput",
      speedTolerance: 20,
      interval: 21600,
      timeout: 10,
      sampleMiB: 8,
      confirmations: 2,
      budgetMiB: 256,
      adaptive: false,
    });
  });

  it("keeps the settings and sets the minimum the mode needs", () => {
    const bw = { ...normalizeBandwidth({ url: URL_A })!, budgetMiB: 512, minMbps: 30 };
    assert.deepStrictEqual(withStrategy(bw, "qualify", 0), {
      ...bw,
      strategy: "qualify",
      minMbps: 50,
    });
    assert.strictEqual(withStrategy(bw, "qualify", 70).minMbps, 70);
    assert.strictEqual("minMbps" in withStrategy(bw, "throughput", undefined), false);
    assert.strictEqual(withStrategy(bw, "throughput", 0).minMbps, 0);
  });
});

describe("the minimum a node is held to", () => {
  it("is the one set, 50 when the mode needs one, else none", () => {
    const bw = normalizeBandwidth({ url: URL_A })!;
    assert.strictEqual(minimumOf(undefined), 0);
    assert.strictEqual(minimumOf(bw), 0);
    assert.strictEqual(minimumOf({ ...bw, minMbps: 30 }), 30);
    assert.strictEqual(minimumOf({ ...bw, strategy: "qualify" }), 50);
    assert.strictEqual(minimumOf({ ...bw, strategy: "qualify", minMbps: 70 }), 70);
  });
});

describe("periodText", () => {
  const inRussian = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const rows: [number, string, string][] = [
    [60, "60 s", "60 с"],
    [120, "120 s", "120 с"],
    [121, "2 min", "2 мин"],
    [2400, "40 min", "40 мин"],
    [3600, "1 h", "1 ч"],
    [7201, "2 h", "2 ч"],
    [9000, "2 h 30 min", "2 ч 30 мин"],
    [18000, "5 h", "5 ч"],
    [86400, "24 h", "24 ч"],
    [172799, "2 days", "2 дня"],
    [259200, "3 days", "3 дня"],
    [270000, "3 days 3 h", "3 дня 3 ч"],
    [432000, "5 days", "5 дней"],
    [950400, "11 days", "11 дней"],
    [1814400, "21 days", "21 день"],
  ];

  it("says what is over two minutes in words, with the forms Russian needs", () => {
    for (const [seconds, en, inRu] of rows) {
      assert.strictEqual(
        periodText(seconds, "en", (key) => key),
        en,
      );
      assert.strictEqual(periodText(seconds, "ru", inRussian), inRu);
    }
  });
});

describe("speedPlan", () => {
  const bw = (extra = {}) => ({ ...normalizeBandwidth({ url: URL_A })!, ...extra });

  it("rechecks one node in use every 3 hours when the limit covers 32 measurements", () => {
    const plan = speedPlan(bw({ adaptive: true }), 12, 1)!;
    assert.strictEqual(plan.watchS, 10800);
    assert.strictEqual(plan.canWatch, true);
    assert.strictEqual(speedPlan(bw(), 12, 2)!.watchS, 21600);
  });

  it("keeps the wanted period when the limit is large enough", () => {
    const plan = speedPlan(bw({ budgetMiB: 16384 }), 12, 1)!;
    assert.strictEqual(plan.watchS, 600);
    assert.strictEqual(plan.everyS, 21600);
    assert.strictEqual(
      speedPlan(bw({ budgetMiB: 16384, selectedInterval: 60 }), 1, 1)!.watchS,
      169,
    );
    assert.strictEqual(speedPlan(bw({ budgetMiB: 16384, interval: 300 }), 1, 1)!.watchS, 300);
  });

  it("spreads the full round over three quarters of the limit", () => {
    assert.strictEqual(speedPlan(bw(), 12, 1)!.everyS, 43200);
    assert.strictEqual(speedPlan(bw(), 6, 1)!.everyS, 21600);
  });

  it("cannot watch the node in use below four measurements a day", () => {
    assert.strictEqual(speedPlan(bw({ budgetMiB: 31 }), 3, 1)!.canWatch, false);
    assert.strictEqual(speedPlan(bw({ budgetMiB: 32 }), 3, 1)!.canWatch, true);
  });

  it("has no answer while the limit does not cover one measurement", () => {
    assert.strictEqual(speedPlan(bw({ budgetMiB: 7 }), 3, 1), null);
    assert.strictEqual(speedPlan(bw({ sampleMiB: 0 }), 3, 1), null);
  });
});

describe("roundText", () => {
  const text = (extra: object, nodes: number, tr = t) => {
    const bw = { ...normalizeBandwidth({ url: URL_A })!, ...extra };
    return roundText(bw, speedPlan(bw, nodes, 1), nodes, tr);
  };

  it("tells what a round of every node takes and that the first starts at once", () => {
    assert.strictEqual(
      text({}, 12),
      "Nodes: 12. Measuring them all spends about 96 MiB, the first round starts at once",
    );
    assert.strictEqual(
      text({}, 12, inRussian),
      "Узлов: 12. Замер всех потратит около 96 МиБ, первый начнётся сразу",
    );
  });

  it("tells when a round does not fit one day", () => {
    assert.strictEqual(
      text({}, 40),
      "Nodes: 40, measurements a day within the limit: 32. Measuring them all takes more than a day",
    );
    assert.ok(text({}, 32).includes("about 256 MiB"));
    assert.ok(text({ adaptive: true }, 25).includes("within the limit: 24."));
    assert.ok(text({ adaptive: true }, 24).includes("about 192 MiB"));
  });

  it("is silent without nodes or without a plan", () => {
    assert.strictEqual(text({}, 0), "");
    assert.strictEqual(text({ budgetMiB: 7 }, 3), "");
  });
});

describe("the fields of the fine tuning fold", () => {
  it("are all but the address, the mode and the limit", () => {
    for (const name of [
      "speedTolerance",
      "interval",
      "timeout",
      "sampleMiB",
      "confirmations",
      "adaptive",
      "selectedInterval",
    ])
      assert.strictEqual(isFineField(`bandwidth.${name}`, "qualify"), true, name);
    for (const field of [
      "bandwidth",
      "bandwidth.url",
      "bandwidth.strategy",
      "bandwidth.budgetMiB",
      "interval",
      "advanced.timeout",
    ])
      assert.strictEqual(isFineField(field, "throughput"), false, field);
  });

  it("hold the minimum only when the mode does not need it", () => {
    assert.strictEqual(isFineField("bandwidth.minMbps", "throughput"), true);
    assert.strictEqual(isFineField("bandwidth.minMbps", "qualify"), false);
  });
});

describe("speedSpend", () => {
  const now = (spentMiB: number, running = false) => ({
    running,
    mode: running ? "full" : "",
    spentMiB,
    budgetMiB: 256,
  });
  const node = (ageS?: number) =>
    ({
      key: "k",
      ...(ageS === undefined ? {} : { speed: { mbps: 1, admitted: true, measuredAt: 1, ageS } }),
    }) as TunnelNodeState;
  const view = (state: ReturnType<typeof now>, nodes: TunnelNodeState[], tr = t) =>
    speedSpend(state, 8, nodes, 4, "03:00", tr);

  it("tells the spend of the day and its share", () => {
    const got = view(now(38), []);
    assert.strictEqual(got.today, "Today: 38 of 256 MiB");
    assert.strictEqual(got.percent, 15);
    assert.strictEqual(view(now(38), [], inRussian).today, "Сегодня 38 из 256 МиБ");
    assert.strictEqual(view(now(300), []).percent, 100);
  });

  it("says nothing is measured until a node has a result, then how long ago the newest is", () => {
    assert.deepStrictEqual(
      [view(now(0), [node()]).kind, view(now(0), [node()]).state],
      ["none", "Nothing measured yet"],
    );
    const got = view(now(38), [node(7300), node(56), node()]);
    assert.strictEqual(got.kind, "idle");
    assert.strictEqual(got.state, "Last measured 1 min ago");
  });

  it("calls the limit used up as soon as one more measurement does not fit", () => {
    assert.strictEqual(view(now(247), [node(1)]).kind, "idle");
    const got = view(now(248), [node(1)]);
    assert.strictEqual(got.kind, "limit");
    assert.strictEqual(got.state, "The limit is used up, measuring goes on at 03:00");
  });

  it("does not call an unspent limit of one measurement used up", () => {
    const state = { ...now(0), budgetMiB: 8 };
    assert.strictEqual(view(state, []).kind, "none");
  });

  it("puts a running measurement over everything else", () => {
    assert.strictEqual(view(now(255, true), []).kind, "running");
  });

  it("takes the day from UTC, as the daemon does", () => {
    assert.strictEqual(
      nextUtcDay(new Date("2026-12-31T23:30:00-03:00")).toISOString(),
      "2027-01-02T00:00:00.000Z",
    );
  });
});
