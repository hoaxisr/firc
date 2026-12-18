import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";
import { parse } from "valibot";

import ru from "../../src/locales/ru.json" with { type: "json" };
import { withoutStaleFallback } from "../../src/modules/groups/groups-data.ts";
import {
  autoEffectiveLine,
  autoEffectiveServers,
  desyncHintText,
  firmwareServersFor,
  healthTag,
  isSavedAutoUnchanged,
  modeOf,
  noFallback,
  resolveOf,
  resolverTag,
  serverProblemText,
  serverSuggestions,
  sharedResolve,
  submittedResolve,
} from "../../src/modules/groups/resolve-choice.ts";
import { GroupResolverSchema } from "../../src/types.ts";

const BENCH = [
  { interface: "nwg0", servers: ["9.9.9.9", "1.0.0.1"] },
  { interface: "nwg1", servers: ["1.1.1.1", "1.0.0.1"] },
];

describe("the dialog's DNS choice", () => {
  // Catches a group with a server reading as "auto", or "off" keeping a server.
  it("reads the three modes from resolve and writes them back", () => {
    assert.strictEqual(modeOf({ tunnel: true, server: "" }), "auto");
    assert.strictEqual(modeOf(undefined), "auto");
    assert.strictEqual(modeOf({ tunnel: true, server: "8.8.8.8" }), "own");
    assert.strictEqual(modeOf({ tunnel: false, server: "" }), "off");
    assert.strictEqual(modeOf({ tunnel: false, server: "8.8.8.8" }), "off");
    assert.deepStrictEqual(resolveOf("auto", "8.8.8.8"), { tunnel: true, server: "" });
    assert.deepStrictEqual(resolveOf("own", " 8.8.8.8 "), { tunnel: true, server: "8.8.8.8" });
    assert.deepStrictEqual(resolveOf("off", "8.8.8.8"), { tunnel: false, server: "" });
  });

  // Catches the effective list taken from another interface.
  it("shows the firmware's resolvers for the chosen interface only", () => {
    assert.deepStrictEqual(firmwareServersFor(BENCH, "nwg0"), ["9.9.9.9", "1.0.0.1"]);
    assert.deepStrictEqual(firmwareServersFor(BENCH, "nwg1"), ["1.1.1.1", "1.0.0.1"]);
    assert.deepStrictEqual(firmwareServersFor(BENCH, "ppp0"), []);
  });

  // Catches a missing or duplicated suggestion (1.0.0.1, 1.1.1.1, 9.9.9.9 overlap).
  it("suggests every firmware resolver and the well-known three, once each", () => {
    assert.deepStrictEqual(serverSuggestions(BENCH), ["9.9.9.9", "1.0.0.1", "1.1.1.1", "8.8.8.8"]);
    assert.deepStrictEqual(serverSuggestions([]), ["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
  });

  // Catches a new group, changed interface or changed mode still trusted as the saved auto state.
  it("trusts group.resolver only while nothing has moved the dialog off the group's saved auto state", () => {
    const group = { interface: "nwg0", resolve: { tunnel: true, server: "" } };
    assert.strictEqual(isSavedAutoUnchanged(group, "edit", "nwg0", "auto"), true);
    assert.strictEqual(isSavedAutoUnchanged(null, "create", "nwg0", "auto"), false);
    assert.strictEqual(isSavedAutoUnchanged(group, "edit", "nwg1", "auto"), false);
    assert.strictEqual(isSavedAutoUnchanged(group, "edit", "nwg0", "own"), false);
    const ownGroup = { interface: "nwg0", resolve: { tunnel: true, server: "9.9.9.9" } };
    assert.strictEqual(isSavedAutoUnchanged(ownGroup, "edit", "nwg0", "auto"), false);
  });

  it("reads a list group's saved auto state by the dialog's pick against its first entry", () => {
    const listed = { interface: ["nwg0", "nwg1"], resolve: { tunnel: true, server: "" } };
    assert.strictEqual(isSavedAutoUnchanged(listed, "edit", "nwg0", "auto"), true);
    assert.strictEqual(isSavedAutoUnchanged(listed, "edit", "nwg1", "auto"), false);
  });

  // Catches the raw firmware list shown instead of what the daemon resolved through.
  it("shows what the daemon actually resolved through, not the raw firmware list, while editing a group's untouched auto state", () => {
    const firmwareServers = ["2606:4700::1111"];
    assert.deepStrictEqual(
      autoEffectiveServers({
        isEditingSavedAuto: true,
        resolver: { source: "firmware", servers: [], health: CALM },
        firmwareServers,
      }),
      [],
    );
    assert.deepStrictEqual(
      autoEffectiveServers({
        isEditingSavedAuto: true,
        resolver: { source: "firmware", servers: ["9.9.9.9"], health: CALM },
        firmwareServers,
      }),
      ["9.9.9.9"],
    );
    assert.deepStrictEqual(
      autoEffectiveServers({
        isEditingSavedAuto: true,
        resolver: { source: "none", servers: [], health: CALM },
        firmwareServers,
      }),
      firmwareServers,
    );
    assert.deepStrictEqual(
      autoEffectiveServers({ isEditingSavedAuto: false, resolver: undefined, firmwareServers }),
      firmwareServers,
    );
    assert.deepStrictEqual(
      autoEffectiveServers({
        isEditingSavedAuto: false,
        resolver: { source: "firmware", servers: ["9.9.9.9"], health: CALM },
        firmwareServers,
      }),
      firmwareServers,
    );
  });

  // Catches a blackhole or block group's stale dnsMode and server reaching the payload instead of its own resolve.
  it("a blackhole or block group submits its own resolve untouched, never the dialog's DNS control", () => {
    const stored = { tunnel: false, server: "" };
    assert.deepStrictEqual(submittedResolve("block", undefined, "own", "9.9.9.9"), {
      tunnel: true,
      server: "",
    });
    assert.deepStrictEqual(submittedResolve("block", stored, "own", "127.0.0.1"), stored);
    assert.deepStrictEqual(submittedResolve("blackhole", stored, "own", "127.0.0.1"), stored);
    assert.deepStrictEqual(submittedResolve("nwg0", stored, "own", " 9.9.9.9 "), {
      tunnel: true,
      server: "9.9.9.9",
      fallback: true,
    });
  });
});

const id = (s: string) => s;
const toRu = (s: string) => (ru as Record<string, string>)[s] ?? s;
const on = (resolver: any) => ({ interface: "nwg0", resolver });
const CALM = { window: 600, total: 0, fallbacks: 0, last: 0, reason: "", resting: false, since: 0 };
const at = (h: number, m: number) => new Date(2026, 9, 20, h, m).getTime() / 1000;
const firmware = (health: Partial<typeof CALM>, source = "firmware") =>
  ({ source, servers: ["9.9.9.9"], health: { ...CALM, ...health } }) as any;

describe("the panel's resolver tag", () => {
  // Catches hidden servers, "none"/"off" read as a tunnel, a tag with no report, or a zero count shown.
  it("says where the group's names are resolved", () => {
    assert.strictEqual(
      resolverTag(on({ source: "firmware", servers: ["9.9.9.9", "1.0.0.1"], health: CALM }), id),
      "DNS 9.9.9.9, 1.0.0.1",
    );
    assert.strictEqual(
      resolverTag(on({ source: "group", servers: ["[2620:fe::fe]:853"], health: CALM }), id),
      "DNS [2620:fe::fe]:853",
    );
    assert.strictEqual(
      resolverTag(on({ source: "none", servers: [], health: CALM }), id),
      "DNS: common upstream",
    );
    assert.strictEqual(
      resolverTag(on({ source: "off", servers: [], health: CALM }), id),
      "DNS: not through the tunnel",
    );
    assert.strictEqual(
      resolverTag(on({ source: "group", servers: [], health: CALM }), id),
      "DNS: common upstream",
    );
    assert.strictEqual(resolverTag(undefined, id), null);
    assert.strictEqual(resolverTag({ interface: "nwg0" }, id), null);
  });

  it("previews pending own, auto and off settings without replacing the daemon's report", () => {
    const group = {
      interface: "nwg0",
      resolve: { tunnel: true, server: "1.1.1.1,9.9.9.9" },
      resolver: { source: "firmware" as const, servers: ["8.8.8.8"], health: CALM },
    };
    assert.strictEqual(resolverTag(group, id, true), "DNS 1.1.1.1, 9.9.9.9");
    assert.strictEqual(resolverTag(group, id), "DNS 8.8.8.8");
    assert.strictEqual(
      resolverTag({ ...group, resolve: resolveOf("auto", "") }, id, true),
      "DNS: Through the tunnel — automatic",
    );
    assert.strictEqual(
      resolverTag({ ...group, resolve: resolveOf("off", "") }, id, true),
      "DNS: not through the tunnel",
    );
    assert.strictEqual(
      resolverTag({ ...group, interface: "dns" }, id, true),
      "DNS 1.1.1.1, 9.9.9.9",
    );
    assert.strictEqual(
      resolverTag({ ...group, interface: "block" }, id, true),
      "DNS: blocking · 0.0.0.0",
    );
    assert.strictEqual(resolverTag({ ...group, interface: "blackhole" }, id, true), "DNS 8.8.8.8");
  });

  // Catches a block group tagged with its resolver, the code not named, an unset code not read as 0.0.0.0, or a blackhole group tagged as blocking.
  it("a_block_group_has_the_blocking_badge", () => {
    const none = { source: "none" as const, servers: [], health: CALM };
    assert.strictEqual(
      resolverTag({ interface: "block", block: "nxdomain", resolver: none }, id),
      "DNS: blocking · NXDOMAIN",
    );
    assert.strictEqual(
      resolverTag({ interface: "block", block: "refused", resolver: none }, id),
      "DNS: blocking · REFUSED",
    );
    assert.strictEqual(
      resolverTag({ interface: "block", block: "null", resolver: none }, id),
      "DNS: blocking · 0.0.0.0",
    );
    assert.strictEqual(resolverTag({ interface: "block" }, id), "DNS: blocking · 0.0.0.0");
    assert.strictEqual(
      resolverTag({ interface: "block", block: "nxdomain" }, toRu),
      "DNS: блокировка · NXDOMAIN",
    );
    assert.strictEqual(
      resolverTag({ interface: "blackhole", block: "nxdomain", resolver: none }, id),
      "DNS: common upstream",
    );
  });
});

describe("the panel's resolver tag without fallback", () => {
  const none = { source: "firmware" as const, servers: [], health: CALM };
  const off = { tunnel: true, server: "", fallback: false };
  it("says SERVFAIL, not the common upstream, when no resolver is usable", () => {
    assert.strictEqual(
      resolverTag({ interface: "wg0", resolve: off, resolver: none }, id),
      "DNS: no resolver — SERVFAIL",
    );
    assert.strictEqual(
      resolverTag({ interface: "wg0", resolve: off, resolver: none }, toRu),
      "DNS: нет резолвера — SERVFAIL",
    );
    assert.strictEqual(
      resolverTag({ interface: "wg0", resolve: { ...off, fallback: true }, resolver: none }, id),
      "DNS: common upstream",
    );
  });
});

describe("a dns group's badge", () => {
  const none = { source: "group" as const, servers: [], health: CALM };
  it("names its servers, DoH links included", () => {
    assert.strictEqual(
      resolverTag(
        {
          interface: "dns",
          resolver: {
            source: "group",
            servers: ["https://dns.comss.one/dns-query", "9.9.9.9"],
            health: CALM,
          },
        },
        id,
      ),
      "DNS https://dns.comss.one/dns-query, 9.9.9.9",
    );
  });
  it("falls back to the saved server text and never says common upstream", () => {
    assert.strictEqual(
      resolverTag(
        { interface: "dns", resolve: { tunnel: true, server: "9.9.9.9" }, resolver: none },
        id,
      ),
      "DNS 9.9.9.9",
    );
    assert.strictEqual(resolverTag({ interface: "dns", resolver: none }, id), null);
  });
  it("submits the typed server, the fallback and tunnel on", () => {
    assert.deepStrictEqual(
      submittedResolve("dns", { tunnel: true, server: "" }, "auto", " https://a.example/q ", false),
      { tunnel: true, server: "https://a.example/q", fallback: false },
    );
    assert.deepStrictEqual(submittedResolve("dns", undefined, "off", "9.9.9.9", true), {
      tunnel: true,
      server: "9.9.9.9",
      fallback: true,
    });
    assert.deepStrictEqual(submittedResolve("nwg0", undefined, "own", "9.9.9.9", true), {
      tunnel: true,
      server: "9.9.9.9",
      fallback: true,
    });
  });
  it("a routing group sends fallback on so a saved off can be turned back on", () => {
    assert.deepStrictEqual(submittedResolve("wg0", undefined, "auto", "8.8.8.8", true), {
      tunnel: true,
      server: "",
      fallback: true,
    });
  });
  it("a routing group keeps fallback off on save", () => {
    assert.deepStrictEqual(submittedResolve("nwg0", undefined, "own", "9.9.9.9", false), {
      tunnel: true,
      server: "9.9.9.9",
      fallback: false,
    });
    assert.deepStrictEqual(submittedResolve("wg0", undefined, "auto", "", false), {
      tunnel: true,
      server: "",
      fallback: false,
    });
  });
  it("a tunnel-off group sends no fallback", () => {
    assert.deepStrictEqual(submittedResolve("wg0", undefined, "off", "9.9.9.9", false), {
      tunnel: false,
      server: "",
    });
  });
  it("a group that answers itself submits its own resolve whatever the switch says", () => {
    const own = { tunnel: true, server: "" };
    assert.strictEqual(submittedResolve("block", own, "auto", "", false), own);
    assert.strictEqual(submittedResolve("hosts", own, "auto", "", false), own);
  });
});

describe("the fallback of a routing group in the payload", () => {
  const g = (iface: string, resolve: object) => ({ interface: iface, resolve });
  it("keeps fallback off on a group with a group resolver and strips it elsewhere", () => {
    assert.deepStrictEqual(
      withoutStaleFallback(g("wg0", { tunnel: true, server: "", fallback: false })).resolve,
      { tunnel: true, server: "", fallback: false },
    );
    assert.deepStrictEqual(
      withoutStaleFallback(g("wg0", { tunnel: false, server: "", fallback: false })).resolve,
      { tunnel: false, server: "" },
    );
    assert.deepStrictEqual(
      withoutStaleFallback(g("hosts", { tunnel: true, server: "", fallback: false })).resolve,
      { tunnel: true, server: "" },
    );
    assert.deepStrictEqual(
      withoutStaleFallback(g("block", { tunnel: true, server: "", fallback: false })).resolve,
      { tunnel: true, server: "" },
    );
    assert.deepStrictEqual(
      withoutStaleFallback(g("blackhole", { tunnel: true, server: "", fallback: false })).resolve,
      { tunnel: true, server: "" },
    );
    assert.deepStrictEqual(
      withoutStaleFallback(g("dns", { tunnel: true, server: "1.1.1.1", fallback: false })).resolve,
      { tunnel: true, server: "1.1.1.1", fallback: false },
    );
  });
});

describe("the health tag of a routing group without fallback", () => {
  it("decides without fallback from the group's resolver, not its interface", () => {
    const off = { tunnel: true, server: "", fallback: false };
    assert.strictEqual(noFallback({ interface: "wg0", resolve: off }), true);
    assert.strictEqual(noFallback({ interface: ["wg0", "nwg0"], resolve: off }), true);
    assert.strictEqual(noFallback({ interface: "dns", resolve: off }), true);
    assert.strictEqual(noFallback({ interface: "wg0", resolve: { ...off, tunnel: false } }), false);
    assert.strictEqual(noFallback({ interface: "hosts", resolve: off }), false);
    assert.strictEqual(noFallback({ interface: "block", resolve: off }), false);
    assert.strictEqual(
      noFallback({ interface: "wg0", resolve: { tunnel: true, server: "" } }),
      false,
    );
    assert.strictEqual(noFallback(undefined), false);
  });
});

describe("the health tag of a dns group without fallback", () => {
  it("names the failure without saying the common upstream answered", () => {
    const tag = healthTag(
      firmware({ total: 10, fallbacks: 3, last: at(14, 32), reason: "fallback_timeout" }),
      toRu,
      true,
    );
    assert.strictEqual(tag?.kind, "amber");
    assert.strictEqual(tag?.text, "DNS группы сбоит: 3 из 10 за 10 мин");
    assert.strictEqual(
      tag?.tip,
      "Последний сбой в 14:32: DNS группы не ответил вовремя. Нажмите, чтобы открыть журнал группы.",
    );
    assert.strictEqual(tag?.tip.includes("upstream"), false);
  });
});

describe("the card's DNS health tag", () => {
  // Catches a tag shown for no resolver, a calm window, or a group not asked through the tunnel.
  it("shows nothing without a resolver, without failures, or with the resolver off", () => {
    assert.strictEqual(healthTag(undefined, id), null);
    assert.strictEqual(healthTag(firmware({ total: 40 }), id), null);
    assert.strictEqual(
      healthTag(firmware({ total: 9, fallbacks: 4, last: at(14, 32) }, "off"), id),
      null,
    );
  });

  // Catches the count, the total or the window minutes swapped or left unfilled.
  it("reads the amber tag from the counts and the window", () => {
    const tag = healthTag(
      firmware({ total: 37, fallbacks: 4, last: at(14, 32), reason: "fallback_timeout" }),
      toRu,
    );
    assert.strictEqual(tag?.kind, "amber");
    assert.strictEqual(tag?.text, "DNS группы сбоит: 4 из 37 за 10 мин");
    assert.strictEqual(
      tag?.tip,
      "Последний сбой в 14:32: DNS группы не ответил вовремя, ответил общий upstream. Нажмите, чтобы открыть журнал группы.",
    );
    const wide = healthTag(firmware({ window: 1200, total: 5, fallbacks: 1, last: 1 }), id);
    assert.ok(wide?.text.includes("in 20 min"));
  });

  // Catches a resting group staying amber, or the red tag waiting for a count.
  it("goes red when the group rests, whatever the counts say", () => {
    const tag = healthTag(firmware({ resting: true, since: at(9, 5) }), toRu);
    assert.strictEqual(tag?.kind, "red");
    assert.strictEqual(tag?.text, "DNS группы не отвечает");
    assert.strictEqual(
      tag?.tip,
      "С 09:05 DNS группы не отвечает, на запросы отвечает общий upstream. firc проверяет его раз в 30 с. Нажмите, чтобы открыть журнал группы.",
    );
    assert.strictEqual(
      healthTag(firmware({ resting: true, fallbacks: 3, total: 3 }), id)?.kind,
      "red",
    );
  });
});

describe("the bulk DNS choice", () => {
  const auto = { tunnel: true, server: "" };
  const g = (iface: string | string[], resolve: { tunnel: boolean; server: string }) => ({
    interface: iface,
    resolve,
  });

  // Catches groups with different servers reading as shared, or a blocking group's resolve counted.
  it("shares the resolve of the groups that do not block", () => {
    assert.deepStrictEqual(sharedResolve([g("wg0", auto), g("nwg0", auto)]), auto);
    assert.strictEqual(
      sharedResolve([g("wg0", auto), g("nwg0", { tunnel: true, server: "1.1.1.1" })]),
      null,
    );
    assert.deepStrictEqual(
      sharedResolve([g("wg0", auto), g("block", { tunnel: false, server: "" })]),
      auto,
    );
    assert.strictEqual(
      sharedResolve([g("block", auto), g(["blackhole"], { tunnel: false, server: "" })]),
      null,
    );
    assert.strictEqual(sharedResolve([]), null);
  });

  // Catches an error text changed from the dialog's, a lone server prefixed, or a list's entry not named.
  it("words a server problem as the dialog does", () => {
    const en = (k: string) => k;
    assert.strictEqual(
      serverProblemText({ problem: "port", entry: "1.1.1.1:0" }, "1.1.1.1:0", en),
      "The port must be between 1 and 65535",
    );
    assert.strictEqual(
      serverProblemText({ problem: "port", entry: "1.1.1.1:0" }, "8.8.8.8, 1.1.1.1:0", en),
      "1.1.1.1:0: The port must be between 1 and 65535",
    );
    assert.strictEqual(
      serverProblemText({ problem: "duplicate", entry: "8.8.8.8" }, "8.8.8.8, 8.8.8.8", en),
      "8.8.8.8 is written twice",
    );
    assert.match(serverProblemText({ problem: "url", entry: "tls://" }, "tls://", en), /tls:\/\//);
    assert.match(serverProblemText({ problem: "syntax", entry: "bad" }, "bad", en), /tls:\/\//);
    assert.strictEqual(serverProblemText(null, "1.1.1.1", en), "");
  });
});

describe("the DoH default of a desync group", () => {
  const firmwareServers = ["9.9.9.9"];
  const DEFAULT = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
  const t = (s: string) => s;

  it("shows the default DoH for a desync interface with no server of its own", () => {
    assert.deepStrictEqual(
      autoEffectiveServers({
        isEditingSavedAuto: false,
        resolver: undefined,
        firmwareServers,
        desync: true,
      }),
      DEFAULT,
    );
  });

  it("keeps the firmware's servers for an interface that is not desync", () => {
    assert.deepStrictEqual(
      autoEffectiveServers({
        isEditingSavedAuto: false,
        resolver: undefined,
        firmwareServers,
        desync: false,
      }),
      firmwareServers,
    );
  });

  const IDLE = "the DoH default is not in use right now — common upstream";
  const NO_FIRMWARE = "the firmware has no DNS for this interface — common upstream";

  it("says the DoH default is idle when the daemon reports it with no servers", () => {
    const params = {
      isEditingSavedAuto: true,
      resolver: { source: "desync-default" as const, servers: [], health: CALM },
      firmwareServers,
      desync: true,
    };
    assert.deepStrictEqual(autoEffectiveServers(params), []);
    assert.strictEqual(autoEffectiveLine(params, t), IDLE);
  });

  it("says the DoH default is idle for a list group whose first entry is not desync", () => {
    assert.strictEqual(
      autoEffectiveLine(
        {
          isEditingSavedAuto: true,
          resolver: { source: "desync-default", servers: [], health: CALM },
          firmwareServers,
          desync: false,
        },
        t,
      ),
      IDLE,
    );
  });

  it("lists the default servers on the line for a desync first entry", () => {
    assert.strictEqual(
      autoEffectiveLine(
        { isEditingSavedAuto: false, resolver: undefined, firmwareServers: [], desync: true },
        t,
      ),
      DEFAULT.join(", "),
    );
  });

  it("keeps the firmware line for an interface that is not desync", () => {
    assert.strictEqual(
      autoEffectiveLine(
        {
          isEditingSavedAuto: true,
          resolver: { source: "firmware", servers: [], health: CALM },
          firmwareServers,
          desync: false,
        },
        t,
      ),
      NO_FIRMWARE,
    );
    assert.strictEqual(
      autoEffectiveLine(
        { isEditingSavedAuto: false, resolver: undefined, firmwareServers: [], desync: false },
        t,
      ),
      NO_FIRMWARE,
    );
  });

  it("says SERVFAIL, not the common upstream, when the switch is off", () => {
    const idle = {
      isEditingSavedAuto: true,
      resolver: { source: "desync-default" as const, servers: [], health: CALM },
      firmwareServers,
      desync: true,
    };
    const bare = {
      isEditingSavedAuto: false,
      resolver: undefined,
      firmwareServers: [],
      desync: false,
    };
    assert.strictEqual(
      autoEffectiveLine(idle, t, false),
      "the DoH default is not in use right now — SERVFAIL",
    );
    assert.strictEqual(
      autoEffectiveLine(bare, t, false),
      "the firmware has no DNS for this interface — SERVFAIL",
    );
    assert.strictEqual(
      autoEffectiveLine(idle, toRu, false),
      "DoH по умолчанию сейчас не используется — SERVFAIL",
    );
    assert.strictEqual(
      autoEffectiveLine(bare, toRu, false),
      "в прошивке нет DNS для этого интерфейса — SERVFAIL",
    );
    assert.strictEqual(autoEffectiveLine(bare, t, true), NO_FIRMWARE);
  });

  it("has the idle line in Russian", () => {
    assert.ok(typeof (ru as Record<string, string>)[IDLE] === "string");
  });

  it("reads the desync-default source from the daemon instead of falling back to none", () => {
    assert.strictEqual(
      parse(GroupResolverSchema, { source: "desync-default", servers: [] }).source,
      "desync-default",
    );
  });

  it("says the default DoH is used unless a server is set, and that a plain resolver may return a block page", () => {
    const text = desyncHintText("auto", t);
    assert.ok(text.includes("1.1.1.1"));
    assert.ok(text.includes("8.8.8.8"));
    assert.ok(text.includes("unless"));
    assert.ok(text.includes("block page"));
    assert.strictEqual(desyncHintText("own", t), text);
  });

  it("says the default DoH is skipped while the group's DNS does not go through the tunnel", () => {
    const text = desyncHintText("off", t);
    assert.ok(text.includes("block page"));
    assert.ok(!text.includes("unless"));
  });

  it("has both hints in Russian", () => {
    const ruT = (s: string) => (ru as Record<string, string>)[s] ?? "";
    assert.notStrictEqual(desyncHintText("auto", ruT), "");
    assert.notStrictEqual(desyncHintText("off", ruT), "");
  });
});
