import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import {
  appliedMatchesSavedOf,
  appliedWhyOf,
  applyChipText,
  draftChangedOf,
  draftModeOf,
  draftStateOf,
  findStrategy,
  manualProtocolLines,
  protocolsText,
  savedModeOf,
  SELECTABLE_ENGINES,
  showMemoryOf,
  STRATEGY_ID_RE,
  strategyApplyStateOf,
  strategyDisabledReason,
  strategyNameOf,
  strategyOptions,
  strategyProblem,
  strategySelectable,
} from "../../src/modules/tunnels/strategies.ts";
import type { StrategyEntry, Tunnel } from "../../src/types.ts";

const t = (key: string) => key;
const ruT = (key: string) => (ru as Record<string, string>)[key] ?? key;

const sid = (prefix: "d1" | "d2", n: number) => `${prefix}:${String(n).padStart(64, "0")}`;

const entry = (extra: Partial<StrategyEntry> = {}): StrategyEntry => ({
  id: sid("d1", 1),
  engine: "desync1",
  name: "Golden #1",
  description: "",
  tags: [],
  protocols: ["tcp"],
  source: "builtin-d1",
  valid: true,
  compatible: true,
  unavailableReason: "",
  ...extra,
});

const D1_TCP = entry({ id: sid("d1", 1), name: "Golden #1", protocols: ["tcp"] });
const D1_QUIC = entry({ id: sid("d1", 2), name: "QUIC #1", protocols: ["quic"] });
const NOOP_TCP = entry({
  id: sid("d1", 3),
  name: "None (TCP)",
  protocols: ["tcp"],
  tags: ["noop"],
});
const NOOP_QUIC = entry({
  id: sid("d1", 4),
  name: "None (QUIC)",
  protocols: ["quic"],
  tags: ["noop"],
});
const D2_SPLIT = entry({
  id: sid("d2", 5),
  engine: "desync2",
  name: "Split TLS record",
  description: "Splits the first TLS record",
  tags: ["tls", "split"],
  protocols: ["tcp"],
  source: "external-d2",
  compatible: false,
  unavailableReason: "desync2 engine is not available in this build",
});
const D2_ARTIFICIAL = entry({
  id: sid("d2", 6),
  engine: "desync2",
  name: "Artificial D2",
  protocols: ["tcp"],
  source: "external-d2",
  compatible: true,
  unavailableReason: "",
});

const tunnel = (extra: Partial<Tunnel> = {}): Tunnel => ({
  id: "d",
  device: "tunvless0",
  description: "",
  enable: true,
  routerPolicies: false,
  active: 1,
  by: "connection",
  interval: 60,
  silence: 20,
  failback: true,
  desync: true,
  filter: "",
  filterNot: "",
  order: [],
  exclude: [],
  sources: [],
  uplink: { kind: "auto", ref: "" },
  advanced: { ca: "", insecure: false, timeout: 8, kernelTcp: false, fingerprint: "" },
  inbounds: [],
  ...extra,
});

describe("strategy ids and the PR-3 engine guard", () => {
  it("accepts only lowercase 67-character d1/d2 ids", () => {
    assert.strictEqual(STRATEGY_ID_RE.test(sid("d1", 0)), true);
    assert.strictEqual(STRATEGY_ID_RE.test(sid("d2", 1)), true);
    assert.strictEqual(STRATEGY_ID_RE.test(`d1:${"A".repeat(64)}`), false);
    assert.strictEqual(STRATEGY_ID_RE.test(`d1:${"a".repeat(63)}`), false);
    assert.strictEqual(STRATEGY_ID_RE.test(`d1:${"a".repeat(65)}`), false);
    assert.strictEqual(STRATEGY_ID_RE.test(`d3:${"a".repeat(64)}`), false);
    assert.strictEqual(STRATEGY_ID_RE.test("d1:short"), false);
  });

  it("keeps D2 disabled until PR-4 even when the catalog claims it is compatible", () => {
    assert.strictEqual(SELECTABLE_ENGINES.has("desync1"), true);
    assert.strictEqual(SELECTABLE_ENGINES.has("desync2"), false);
    assert.strictEqual(SELECTABLE_ENGINES.size, 1);
    assert.strictEqual(strategySelectable(D1_TCP), true);
    assert.strictEqual(strategySelectable(NOOP_TCP), true);
    assert.strictEqual(strategySelectable(D2_SPLIT), false);
    assert.strictEqual(strategySelectable(D2_ARTIFICIAL), false);
    assert.strictEqual(strategySelectable(entry({ valid: false })), false);
    assert.strictEqual(strategySelectable(entry({ compatible: false })), false);
  });

  it("finds entries by id and resolves names with the raw id as fallback", () => {
    assert.strictEqual(findStrategy([D1_TCP, D2_SPLIT], D1_TCP.id), D1_TCP);
    assert.strictEqual(findStrategy([D1_TCP], sid("d1", 99)), undefined);
    assert.strictEqual(findStrategy([D1_TCP], undefined), undefined);
    assert.strictEqual(findStrategy([D1_TCP], ""), undefined);
    assert.strictEqual(strategyNameOf([D1_TCP], D1_TCP.id), "Golden #1");
    assert.strictEqual(strategyNameOf([D1_TCP], sid("d1", 99)), sid("d1", 99));
    assert.strictEqual(strategyNameOf([D1_TCP], ""), "");
  });

  it("explains static unavailability without runtime probing", () => {
    const custom = entry({
      compatible: false,
      unavailableReason: "built for another OS",
    });
    assert.strictEqual(strategyDisabledReason(custom, t), "built for another OS");
    assert.strictEqual(
      strategyDisabledReason(entry({ compatible: false }), t),
      "The strategy is unavailable",
    );
    assert.strictEqual(
      strategyDisabledReason(entry({ valid: false }), t),
      "The strategy is unavailable",
    );
    assert.strictEqual(
      strategyDisabledReason(D2_ARTIFICIAL, t),
      "This engine is not available in this version",
    );
    const d2Reason = entry({ ...D2_ARTIFICIAL, unavailableReason: "engine is off" });
    assert.strictEqual(strategyDisabledReason(d2Reason, t), "engine is off");
  });
});

describe("protocols text", () => {
  it("uses the fixed order TCP, QUIC, UDP and keeps QUIC separate from UDP", () => {
    assert.strictEqual(protocolsText(["udp", "quic", "tcp"]), "TCP · QUIC · UDP");
    assert.strictEqual(protocolsText(["quic", "tcp"]), "TCP · QUIC");
    assert.strictEqual(protocolsText(["quic"]), "QUIC");
    assert.strictEqual(protocolsText(["quic"]).includes("UDP"), false);
    assert.strictEqual(protocolsText(["udp"]), "UDP");
    assert.strictEqual(protocolsText(["udp", "udp", "tcp"]), "TCP · UDP");
    assert.strictEqual(protocolsText([]), "");
  });
});

describe("strategy options", () => {
  const all = [D1_TCP, D1_QUIC, NOOP_TCP, NOOP_QUIC, D2_SPLIT, D2_ARTIFICIAL];

  it("shows the API order, metadata, tags, protocols and static disabled reasons", () => {
    const options = strategyOptions(all, undefined, false, t);
    assert.deepStrictEqual(
      options.map((option) => option.value),
      all.map((item) => item.id),
    );
    assert.strictEqual(
      options.some((option) => option.value === ""),
      false,
    );
    assert.strictEqual(
      options.some((option) => option.missing),
      false,
    );
    assert.strictEqual(options[0].label, "Golden #1");
    assert.strictEqual(options[0].tag, "Desync1");
    assert.strictEqual(options[0].disabled, false);
    assert.strictEqual(options[0].hint, undefined);
    assert.strictEqual(options[0].subline, "TCP");
    assert.strictEqual(options[1].subline, "QUIC");
    assert.strictEqual(options[2].disabled, false);
    assert.strictEqual(options[2].subline, "TCP · #noop");
    assert.strictEqual(options[2].tag, "Desync1");
    assert.strictEqual(options[3].disabled, false);
    assert.strictEqual(options[3].subline, "QUIC · #noop");
    const d2 = options[4];
    assert.strictEqual(d2.label, "Split TLS record");
    assert.strictEqual(d2.description, "Splits the first TLS record");
    assert.strictEqual(d2.tag, "Desync2");
    assert.strictEqual(d2.disabled, true);
    assert.strictEqual(d2.hint, "desync2 engine is not available in this build");
    assert.strictEqual(
      d2.subline,
      "TCP · #tls · #split · Unavailable: desync2 engine is not available in this build",
    );
    const artificial = options[5];
    assert.strictEqual(artificial.disabled, true);
    assert.strictEqual(artificial.hint, "This engine is not available in this version");
    assert.strictEqual(
      artificial.subline,
      "TCP · Unavailable: This engine is not available in this version",
    );
  });

  it("adds a missing option only after a loaded catalog, never while loading", () => {
    const missingId = sid("d1", 99);
    const loading = strategyOptions(all, missingId, false, t);
    assert.strictEqual(
      loading.some((option) => option.missing),
      false,
    );
    assert.strictEqual(
      loading.some((option) => option.value === missingId),
      false,
    );
    const loaded = strategyOptions(all, missingId, true, t);
    const missing = loaded.find((option) => option.missing);
    assert.ok(missing);
    assert.strictEqual(missing?.value, missingId);
    assert.strictEqual(missing?.label, missingId);
    assert.strictEqual(missing?.description, "This strategy is not in the catalog");
    assert.strictEqual(missing?.disabled, true);
    assert.strictEqual(loaded.length, all.length + 1);
    assert.strictEqual(
      strategyOptions(all, D1_TCP.id, true, t).some((o) => o.missing),
      false,
    );
  });

  it("shows a D1-only catalog exactly as received without adding D2 entries", () => {
    const d1Only = [D1_TCP, D1_QUIC, NOOP_TCP, NOOP_QUIC];
    const options = strategyOptions(d1Only, D2_SPLIT.id, true, t);
    assert.deepStrictEqual(
      options.filter((o) => !o.missing).map((o) => o.value),
      d1Only.map((item) => item.id),
    );
    assert.strictEqual(
      options.some((o) => o.tag === "Desync2" && !o.missing),
      false,
    );
    const missing = options.find((o) => o.missing);
    assert.strictEqual(missing?.value, D2_SPLIT.id);
    assert.strictEqual(missing?.disabled, true);
  });
});

describe("strategyProblem", () => {
  const entries = [D1_TCP, D2_SPLIT, D2_ARTIFICIAL, NOOP_TCP];

  it("allows auto and non-desync tunnels", () => {
    assert.strictEqual(
      strategyProblem(tunnel({ strategyMode: "auto", strategy: D1_TCP.id }), entries, true, t),
      null,
    );
    assert.strictEqual(
      strategyProblem(tunnel({ strategyMode: undefined, strategy: D1_TCP.id }), entries, true, t),
      null,
    );
    assert.strictEqual(
      strategyProblem(
        tunnel({ desync: false, strategyMode: "manual", strategy: D1_TCP.id }),
        entries,
        true,
        t,
      ),
      null,
    );
  });

  it("blocks a manual tunnel without a chosen strategy even before the catalog loads", () => {
    assert.deepStrictEqual(strategyProblem(tunnel({ strategyMode: "manual" }), entries, false, t), {
      field: "strategy",
      error: "Choose a strategy",
    });
    assert.deepStrictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: "" }), entries, true, t),
      { field: "strategy", error: "Choose a strategy" },
    );
  });

  it("leaves the server to check a chosen strategy until the catalog has loaded", () => {
    assert.strictEqual(
      strategyProblem(
        tunnel({ strategyMode: "manual", strategy: sid("d1", 99) }),
        entries,
        false,
        t,
      ),
      null,
    );
    assert.strictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: D2_SPLIT.id }), entries, false, t),
      null,
    );
  });

  it("blocks missing, malformed, incompatible and engine-guarded entries once loaded", () => {
    assert.deepStrictEqual(
      strategyProblem(
        tunnel({ strategyMode: "manual", strategy: sid("d1", 99) }),
        entries,
        true,
        t,
      ),
      { field: "strategy", error: "This strategy is not in the catalog" },
    );
    assert.deepStrictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: "bad-id" }), entries, true, t),
      { field: "strategy", error: "This strategy is not in the catalog" },
    );
    assert.deepStrictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: D2_SPLIT.id }), entries, true, t),
      { field: "strategy", error: "desync2 engine is not available in this build" },
    );
    assert.deepStrictEqual(
      strategyProblem(
        tunnel({ strategyMode: "manual", strategy: D2_ARTIFICIAL.id }),
        entries,
        true,
        t,
      ),
      { field: "strategy", error: "This engine is not available in this version" },
    );
    const incompatible = entry({ id: sid("d1", 7), compatible: false });
    assert.deepStrictEqual(
      strategyProblem(
        tunnel({ strategyMode: "manual", strategy: incompatible.id }),
        [incompatible],
        true,
        t,
      ),
      { field: "strategy", error: "The strategy is unavailable" },
    );
  });

  it("allows selectable D1 entries including both no-op slots", () => {
    assert.strictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: D1_TCP.id }), entries, true, t),
      null,
    );
    assert.strictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: NOOP_TCP.id }), entries, true, t),
      null,
    );
  });
});

describe("manual protocol lines", () => {
  it("states TCP strategy and UDP refusal or fallback for a TCP strategy", () => {
    assert.deepStrictEqual(manualProtocolLines(D1_TCP, { configured: false, label: "" }, t), {
      tcp: "TCP: Golden #1",
      udp: "UDP: refused",
    });
    assert.deepStrictEqual(manualProtocolLines(D1_TCP, { configured: true, label: "v" }, t), {
      tcp: "TCP: Golden #1",
      udp: "UDP: fallback v",
    });
    assert.deepStrictEqual(manualProtocolLines(D1_TCP, { configured: true, label: "eth $&" }, t), {
      tcp: "TCP: Golden #1",
      udp: "UDP: fallback eth $&",
    });
  });

  it("never calls a QUIC-only strategy a general UDP strategy", () => {
    assert.deepStrictEqual(manualProtocolLines(D1_QUIC, { configured: false, label: "" }, t), {
      tcp: "TCP: refused",
      udp: "UDP: QUIC only — QUIC #1; other UDP: refused",
    });
    assert.deepStrictEqual(manualProtocolLines(D1_QUIC, { configured: true, label: "v" }, t), {
      tcp: "TCP: fallback v",
      udp: "UDP: QUIC only — QUIC #1; other UDP: fallback v",
    });
    const lines = manualProtocolLines(NOOP_QUIC, { configured: true, label: "v" }, t);
    assert.strictEqual(lines?.udp, "UDP: QUIC only — None (QUIC); other UDP: fallback v");
    assert.notStrictEqual(lines?.udp, "UDP: None (QUIC)");
    assert.deepStrictEqual(manualProtocolLines(NOOP_TCP, { configured: false, label: "" }, t), {
      tcp: "TCP: None (TCP)",
      udp: "UDP: refused",
    });
  });

  it("writes a general UDP strategy as a strategy on both protocols", () => {
    const general = entry({
      id: sid("d1", 8),
      name: "UDP strategy",
      protocols: ["tcp", "udp"],
    });
    assert.deepStrictEqual(manualProtocolLines(general, { configured: false, label: "" }, t), {
      tcp: "TCP: UDP strategy",
      udp: "UDP: UDP strategy",
    });
    const udpOnly = entry({ id: sid("d1", 9), name: "Only UDP", protocols: ["udp"] });
    assert.deepStrictEqual(manualProtocolLines(udpOnly, { configured: true, label: "v" }, t), {
      tcp: "TCP: fallback v",
      udp: "UDP: Only UDP",
    });
  });

  it("returns null for unavailable, invalid or missing entries", () => {
    assert.strictEqual(manualProtocolLines(D2_SPLIT, { configured: true, label: "v" }, t), null);
    assert.strictEqual(
      manualProtocolLines(D2_ARTIFICIAL, { configured: true, label: "v" }, t),
      null,
    );
    assert.strictEqual(manualProtocolLines(undefined, { configured: true, label: "v" }, t), null);
    assert.strictEqual(manualProtocolLines(null, { configured: true, label: "v" }, t), null);
    assert.strictEqual(
      manualProtocolLines(entry({ valid: false }), { configured: true, label: "v" }, t),
      null,
    );
  });

  it("localizes the QUIC-only UDP line through the Russian catalog", () => {
    const lines = manualProtocolLines(D1_QUIC, { configured: false, label: "" }, ruT);
    assert.strictEqual(lines?.tcp, "TCP: будет отклонён");
    assert.strictEqual(lines?.udp, "UDP: только QUIC — QUIC #1; остальной UDP: будет отклонён");
  });
});

describe("draft, saved and applied states", () => {
  const savedAuto = tunnel({ id: "d" });
  const savedManual = tunnel({ id: "d", strategyMode: "manual", strategy: D1_TCP.id });
  const draftManual = tunnel({ id: "d", strategyMode: "manual" });
  const draftManualB = tunnel({
    id: "d",
    strategyMode: "manual",
    strategy: D1_QUIC.id,
  });

  it("separates draft mode, saved mode and the applied mode", () => {
    assert.strictEqual(draftModeOf(savedAuto), "auto");
    assert.strictEqual(draftModeOf(draftManual), "manual");
    assert.strictEqual(savedModeOf(undefined), null);
    assert.strictEqual(savedModeOf(savedAuto), "auto");
    assert.strictEqual(savedModeOf(savedManual), "manual");
    assert.strictEqual(draftChangedOf(draftManual, undefined), true);
    assert.strictEqual(draftStateOf(draftManual, undefined), "not_saved_yet");
    assert.strictEqual(draftChangedOf(draftManual, savedAuto), true);
    assert.strictEqual(draftStateOf(draftManual, savedAuto), "not_saved");
    assert.strictEqual(draftStateOf(savedAuto, savedAuto), "saved");
    assert.strictEqual(draftStateOf(savedManual, savedManual), "saved");
    assert.strictEqual(draftChangedOf(draftManualB, savedManual), true);
    assert.strictEqual(draftStateOf(draftManualB, savedManual), "not_saved");
  });

  it("treats saved as saved, never as applied", () => {
    assert.strictEqual(
      appliedMatchesSavedOf(savedManual, {
        appliedStrategyMode: "manual",
        appliedStrategy: D1_TCP.id,
      }),
      true,
    );
    assert.strictEqual(
      appliedMatchesSavedOf(savedManual, {
        appliedStrategyMode: "auto",
        appliedStrategy: undefined,
      }),
      false,
    );
    assert.strictEqual(
      appliedMatchesSavedOf(savedManual, {
        appliedStrategyMode: "manual",
        appliedStrategy: D1_QUIC.id,
      }),
      false,
    );
    assert.strictEqual(appliedMatchesSavedOf(savedManual, undefined), false);
    assert.strictEqual(appliedMatchesSavedOf(savedAuto, { appliedStrategyMode: "auto" }), true);
    assert.strictEqual(
      appliedMatchesSavedOf(savedAuto, {
        appliedStrategyMode: "manual",
        appliedStrategy: D1_TCP.id,
      }),
      false,
    );
    assert.strictEqual(strategyApplyStateOf({ status: "up", appliedStrategyMode: "auto" }), null);
  });

  it("shows memory only when draft and saved are auto and the applied mode is not manual", () => {
    assert.strictEqual(showMemoryOf(savedAuto, savedAuto, { appliedStrategyMode: "auto" }), true);
    assert.strictEqual(showMemoryOf(savedAuto, undefined, undefined), true);
    assert.strictEqual(
      showMemoryOf(draftManual, savedAuto, { appliedStrategyMode: "auto" }),
      false,
    );
    assert.strictEqual(
      showMemoryOf(savedAuto, savedManual, { appliedStrategyMode: "manual" }),
      false,
    );
    assert.strictEqual(
      showMemoryOf(savedAuto, savedAuto, { appliedStrategyMode: "manual" }),
      false,
    );
    assert.strictEqual(showMemoryOf(savedAuto, savedAuto, undefined), true);
  });

  it("maps all five strategyApplyState values and never calls a non-up process applied", () => {
    for (const state of ["applied", "pending", "not_applied", "error", "off"] as const) {
      const live = {
        status: "up",
        appliedStrategyMode: "auto" as const,
        strategyApplyState: state,
      };
      assert.strictEqual(strategyApplyStateOf(live), state);
      if (state !== "applied") {
        assert.strictEqual(
          strategyApplyStateOf({ status: "starting", strategyApplyState: state }),
          state,
        );
      }
    }
    assert.strictEqual(
      strategyApplyStateOf({
        status: "starting",
        appliedStrategyMode: "auto",
        strategyApplyState: "applied",
      }),
      "pending",
    );
    assert.strictEqual(
      strategyApplyStateOf({ status: "up", strategyApplyState: "applied" }),
      "not_applied",
    );
    assert.strictEqual(
      strategyApplyStateOf({
        status: "off",
        appliedStrategyMode: "auto",
        strategyApplyState: "applied",
      }),
      "off",
    );
    assert.strictEqual(strategyApplyStateOf(undefined), null);
    assert.strictEqual(strategyApplyStateOf({ status: "up" }), null);
    assert.strictEqual(strategyApplyStateOf({ status: "off" }), "off");
    assert.strictEqual(strategyApplyStateOf({ status: "bad_config" }), "error");
    assert.strictEqual(strategyApplyStateOf({ status: "starting" }), "pending");
    assert.strictEqual(strategyApplyStateOf({ status: "backoff" }), "pending");
  });

  it("names every chip state with the existing vocabulary", () => {
    assert.strictEqual(applyChipText("applied", t), "Applied");
    assert.strictEqual(applyChipText("pending", t), "Pending");
    assert.strictEqual(applyChipText("not_applied", t), "Saved but not applied");
    assert.strictEqual(applyChipText("error", t), "Not applied");
    assert.strictEqual(applyChipText("off", t), "Off");
    assert.strictEqual(applyChipText("applied", ruT), "Применено");
    assert.strictEqual(applyChipText("pending", ruT), "Ожидает применения");
    assert.strictEqual(applyChipText("not_applied", ruT), "Сохранено, но не применено");
    assert.strictEqual(applyChipText("error", ruT), "Не применено");
    assert.strictEqual(applyChipText("off", ruT), "выключен");
  });

  it("shows the server why verbatim for error and not_applied, and never for applied", () => {
    const serverWhy =
      "SET_LIMIT: admission refused before spawn: others=... old=... new=... ledger ...";
    assert.strictEqual(
      appliedWhyOf({
        status: "bad_config",
        strategyApplyState: "error",
        why: serverWhy,
      }),
      serverWhy,
    );
    assert.strictEqual(
      appliedWhyOf({
        status: "up",
        appliedStrategyMode: "auto",
        strategyApplyState: "not_applied",
        why: serverWhy,
      }),
      serverWhy,
    );
    assert.strictEqual(
      appliedWhyOf({
        status: "up",
        appliedStrategyMode: "auto",
        strategyApplyState: "applied",
        why: serverWhy,
      }),
      "",
    );
    assert.strictEqual(
      appliedWhyOf({ status: "off", strategyApplyState: "off", why: "ignored" }),
      "",
    );
    assert.strictEqual(
      appliedWhyOf({ status: "bad_config", strategyApplyState: "error", why: "" }),
      "",
    );
    assert.strictEqual(appliedWhyOf(undefined), "");
  });
});

describe("ru_has_every_new_string", () => {
  const expected: Record<string, string> = {
    Mode: "Режим",
    "The tunnel tries strategies of both engines and remembers what works for each name":
      "Туннель перебирает стратегии обоих движков и запоминает, что сработало для каждого имени",
    "The tunnel uses only the chosen strategy and keeps no strategy memory":
      "Туннель использует только выбранную стратегию и не ведёт память стратегий",
    "Choose a strategy": "Выберите стратегию",
    "Could not load strategies": "Не удалось загрузить стратегии",
    Retry: "Повторить",
    "This strategy is not in the catalog": "Этой стратегии нет в каталоге",
    "The strategy is unavailable": "Стратегия недоступна",
    "This engine is not available in this version": "Этот движок недоступен в этой версии",
    "Unavailable: {reason}": "Недоступно: {reason}",
    "{proto}: {strategy}": "{proto}: {strategy}",
    "{proto}: fallback {target}": "{proto}: запасной путь {target}",
    "{proto}: refused": "{proto}: будет отклонён",
    "UDP: QUIC only — {strategy}": "UDP: только QUIC — {strategy}",
    "other UDP: fallback {target}": "остальной UDP: запасной путь {target}",
    "other UDP: refused": "остальной UDP: будет отклонён",
    "Not saved": "Не сохранено",
    "Not applied": "Не применено",
    Applied: "Применено",
    Pending: "Ожидает применения",
    "Saved but not applied": "Сохранено, но не применено",
    "No applied configuration": "Нет применённой конфигурации",
    "Saved mode: {mode}": "Сохранённый режим: {mode}",
    "Saved strategy: {name}": "Сохранённая стратегия: {name}",
    "Applied mode: {mode}": "Применённый режим: {mode}",
    "Applied strategy: {name}": "Применённая стратегия: {name}",
    "The saved tunnel is still Auto until you save; its strategy memory is kept":
      "Сохранённый туннель остаётся в режиме «Авто» до сохранения; его память стратегий сохраняется",
    "The saved tunnel still uses {name} until you save":
      "Сохранённый туннель использует {name} до сохранения",
    "Choose a valid strategy for every manual tunnel":
      "Выберите доступную стратегию для каждого ручного туннеля",
  };

  it("has every new key with the agreed Russian text and no technical-literal keys", () => {
    const dictionary = ru as Record<string, string>;
    for (const [key, value] of Object.entries(expected)) {
      assert.strictEqual(dictionary[key], value, key);
    }
    for (const literal of ["Desync1", "Desync2"]) {
      assert.strictEqual(literal in dictionary, false, literal);
    }
  });
});

describe("no client-side budget arithmetic or ledger in the UI", () => {
  it("keeps choices and protocol lines independent of hypothetical memory numbers", () => {
    const heavy = {
      ...D1_TCP,
      memoryBytes: 4 * 1024 * 1024,
      wireBytes: 2 * 1024 * 1024,
      ledger: { reserved: 512 * 1024, limit: 64 * 1024 },
    } as StrategyEntry;
    assert.strictEqual(strategySelectable(heavy), true);
    assert.strictEqual(strategySelectable({ ...heavy, compatible: false }), false);
    const options = strategyOptions([heavy, D2_SPLIT], heavy.id, true, t);
    assert.deepStrictEqual(Object.keys(options[0]).sort(), [
      "description",
      "disabled",
      "hint",
      "label",
      "subline",
      "tag",
      "value",
    ]);
    assert.strictEqual(options[0].disabled, false);
    assert.deepStrictEqual(manualProtocolLines(heavy, { configured: false, label: "" }, t), {
      tcp: "TCP: Golden #1",
      udp: "UDP: refused",
    });
    assert.strictEqual(
      strategyProblem(tunnel({ strategyMode: "manual", strategy: heavy.id }), [heavy], true, t),
      null,
    );
  });

  it("uses only static catalog fields regardless of extra runtime-shaped properties", () => {
    const runtimeBlocked = {
      ...D1_TCP,
      runtimeCompatible: false,
      runtimeAvailable: false,
      capabilities: [],
    } as StrategyEntry;
    assert.strictEqual(strategySelectable(runtimeBlocked), true);
    const d2RuntimeOk = {
      ...D2_SPLIT,
      compatible: true,
      runtimeCompatible: true,
      runtimeAvailable: true,
    } as StrategyEntry;
    assert.strictEqual(strategySelectable(d2RuntimeOk), false);
    assert.strictEqual(
      strategyDisabledReason(d2RuntimeOk, t),
      "desync2 engine is not available in this build",
    );
    const options = strategyOptions([runtimeBlocked, d2RuntimeOk], undefined, false, t);
    assert.strictEqual(options[0].disabled, false);
    assert.strictEqual(options[1].disabled, true);
    assert.strictEqual("runtimeCompatible" in options[0], false);
    assert.strictEqual("capabilities" in options[0], false);
  });
});
