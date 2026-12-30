import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { BypassEvent, DnsEvent, LogEvent } from "../../src/data/events.svelte";

import ru from "../../src/locales/ru.json" with { type: "json" };
import {
  blockedPart,
  compactCount,
  DEFAULT_LEVELS,
  describeBypassTail,
  describeDns,
  describeDnsTail,
  describeLog,
  deviceNames,
  filtersHiding,
  groupFilterOptions,
  matches,
  matchesQuery,
  namedHosts,
  sourceCounts,
  sourceOf,
  SOURCES,
  type JournalFilter,
} from "../../src/modules/logs/journal";

const id = (s: string) => s;
const stamp = (_at: number) => "12:00:03";
const bypass = (o: Partial<BypassEvent>): BypassEvent => ({
  seq: 1,
  at: 0,
  kind: "bypass",
  client: "192.168.1.42",
  dst: "142.250.1.1",
  port: 443,
  proto: "udp",
  how: "addr",
  name: "cdn.example.net",
  group: { id: "g1", name: "media" },
  last: { decision: "issued", at: 1789647203, fake: "198.18.0.5" },
  repeats: 0,
  ...o,
});
const dns = (o: Partial<DnsEvent>): DnsEvent => ({
  seq: 1,
  at: 0,
  kind: "dns",
  client: "192.168.1.42",
  name: "youtube.com",
  qtype: "A",
  rcode: "NOERROR",
  decision: "issued",
  group: { id: "g1", name: "media" },
  fakes: ["198.18.0.5"],
  reals: ["142.250.1.1"],
  ...o,
});
const log = (o: Partial<LogEvent>): LogEvent => ({
  seq: 2,
  at: 0,
  kind: "log",
  level: "info",
  source: "fircd",
  message: "netfilter rebuilt",
  ...o,
});
const all = (o: Partial<JournalFilter> = {}): JournalFilter => ({
  sources: new Set(["fircd", "tunnels", "dns"]),
  levels: new Set(["debug", "info", "warn", "error"]),
  group: "",
  ...o,
});

describe("journal filter", () => {
  // Catches a tunnel's line counted as fircd's, or fircd's as a tunnel's.
  it("files a log line under fircd or the tunnels by its source", () => {
    assert.strictEqual(sourceOf(log({ source: "fircd" })), "fircd");
    assert.strictEqual(sourceOf(log({ source: "tunvless0" })), "tunnels");
    assert.strictEqual(sourceOf(log({ source: "tunvless12" })), "tunnels");
    assert.strictEqual(sourceOf(dns({})), "dns");
    assert.strictEqual(sourceOf(bypass({})), null);
  });
  // Catches «Утечки» left among the Events sources.
  it("has the sources fircd, tunnels and DNS, and no leaks", () => {
    assert.deepStrictEqual(SOURCES, ["fircd", "tunnels", "dns"]);
  });
  // Catches a source button that hides another source's rows, or none.
  it("keeps only the sources asked for", () => {
    const only = (s: "fircd" | "tunnels" | "dns") => all({ sources: new Set([s]) });
    assert.strictEqual(matches(log({}), only("fircd")), true);
    assert.strictEqual(matches(log({ source: "tunvless0" }), only("fircd")), false);
    assert.strictEqual(matches(log({ source: "tunvless0" }), only("tunnels")), true);
    assert.strictEqual(matches(log({}), only("tunnels")), false);
    assert.strictEqual(matches(dns({}), only("tunnels")), false);
    assert.strictEqual(matches(dns({}), only("dns")), true);
  });
  // Catches the level buttons read as a minimum instead of four independent switches.
  it("keeps a log line exactly when its own level is on", () => {
    const order = ["debug", "info", "warn", "error"] as const;
    for (const on of order) {
      for (const lv of order) {
        assert.strictEqual(
          matches(log({ level: lv }), all({ levels: new Set([on]) })),
          lv === on,
          `${lv} with only ${on} on`,
        );
      }
    }
    assert.strictEqual(matches(log({ level: "warn" }), all({ levels: new Set() })), false);
  });
  // Catches DNS rows hidden by the level buttons, which they have no level for.
  it("applies the levels to log lines only", () => {
    const none = all({ levels: new Set() });
    assert.strictEqual(matches(dns({}), none), true);
    assert.strictEqual(
      matches(log({ source: "tunvless0", level: "debug" }), all({ levels: new Set(["info"]) })),
      false,
    );
  });
  // Catches a default that shows debug or hides one of the other three.
  it("starts with info, warn and error on and debug off", () => {
    assert.deepStrictEqual([...DEFAULT_LEVELS].sort(), ["error", "info", "warn"]);
  });
  it("matches a group by id, and hides log lines while it is set", () => {
    assert.strictEqual(matches(dns({}), all({ group: "g1" })), true);
    assert.strictEqual(matches(dns({ group: undefined }), all({ group: "g1" })), false);
    assert.strictEqual(matches(log({}), all({ group: "g1" })), false);
  });
  // Catches a leak shown among the Events, which belong to the Capture tab.
  it("never keeps a bypass event, whatever the filter", () => {
    assert.strictEqual(matches(bypass({}), all()), false);
    assert.strictEqual(matches(bypass({}), all({ group: "g1" })), false);
    assert.strictEqual(matches(bypass({}), all({ levels: new Set() })), false);
  });
});

describe("filtersHiding", () => {
  // Catches a badge that counts filters showing everything, or misses the default hidden debug.
  it("counts the sources, the levels and the group, each when it hides something", () => {
    assert.strictEqual(filtersHiding(all()), 0);
    assert.strictEqual(filtersHiding(all({ levels: new Set(DEFAULT_LEVELS) })), 1);
    assert.strictEqual(filtersHiding(all({ sources: new Set(["dns"]) })), 1);
    assert.strictEqual(filtersHiding(all({ sources: new Set() })), 1);
    assert.strictEqual(filtersHiding(all({ group: "g1" })), 1);
    assert.strictEqual(
      filtersHiding({ sources: new Set(["fircd"]), levels: new Set(["warn"]), group: "g1" }),
      3,
    );
  });
});

describe("compactCount", () => {
  // Catches a 4-digit count shown in full, a short one shortened, or the decimal sign of the wrong locale.
  it("shortens a count of a thousand or more to thousands, in the locale's own decimal sign", () => {
    assert.strictEqual(compactCount(0, "en"), "0");
    assert.strictEqual(compactCount(999, "ru"), "999");
    assert.strictEqual(compactCount(1000, "en"), "1k");
    assert.strictEqual(compactCount(1234, "en"), "1.2k");
    assert.strictEqual(compactCount(1234, "ru"), "1,2k");
    assert.strictEqual(compactCount(1960, "ru"), "2k");
    assert.strictEqual(compactCount(4001, "en"), "4k");
    assert.strictEqual(compactCount(12345, "ru"), "12k");
  });
});

describe("sourceCounts", () => {
  // Catches a count taken over the shown rows instead of everything held, or a tunnel counted as fircd.
  it("counts every event held under its source", () => {
    const held = [
      log({}),
      log({ level: "debug" }),
      log({ source: "tunvless0", level: "warn" }),
      log({ source: "tunvless1", level: "error" }),
      log({ source: "tunvless1" }),
      dns({}),
      bypass({}),
      bypass({ name: "x.example" }),
    ];
    assert.deepStrictEqual(sourceCounts(held), { fircd: 2, tunnels: 3, dns: 1 });
    assert.deepStrictEqual(sourceCounts([]), { fircd: 0, tunnels: 0, dns: 0 });
  });
});

describe("matchesQuery", () => {
  // Catches a tunnel's device left out of the search, so its badge click finds nothing.
  it("matches a log line by its source device as well as its message", () => {
    assert.strictEqual(
      matchesQuery(log({ source: "tunvless0", message: "active A" }), "tunvless0"),
      true,
    );
    assert.strictEqual(
      matchesQuery(log({ source: "tunvless1", message: "active A" }), "tunvless0"),
      false,
    );
    assert.strictEqual(
      matchesQuery(log({ source: "tunvless1", message: "active A" }), "ACTIVE"),
      true,
    );
  });
  it("matches a client by substring, case-insensitively", () => {
    assert.strictEqual(matchesQuery(dns({ client: "192.168.1.42" }), "168.1.4"), true);
    assert.strictEqual(matchesQuery(dns({ client: "192.168.1.42" }), "10.0.0"), false);
    assert.strictEqual(matchesQuery(dns({ client: "2001:DB8::1" }), "db8"), true);
  });
  it("matches a name by substring, case-insensitively", () => {
    assert.strictEqual(matchesQuery(dns({ name: "youtube.com" }), "TUBE"), true);
    assert.strictEqual(matchesQuery(dns({ name: "youtube.com" }), "ya.ru"), false);
  });
  it("matches a bypass event's client or name the same way", () => {
    assert.strictEqual(matchesQuery(bypass({ client: "192.168.1.42" }), "192.168.1.42"), true);
    assert.strictEqual(matchesQuery(bypass({ name: "cdn.example.net" }), "EXAMPLE"), true);
    assert.strictEqual(matchesQuery(bypass({}), "10.0.0.1"), false);
  });
  it("matches a log event's message, not its client or name -- it has none", () => {
    assert.strictEqual(matchesQuery(log({ message: "netfilter rebuilt" }), "rebuilt"), true);
    assert.strictEqual(matchesQuery(log({ message: "netfilter rebuilt" }), "REBUILT"), true);
    assert.strictEqual(matchesQuery(log({ message: "netfilter rebuilt" }), "youtube"), false);
  });
  // Catches a search by group name that finds the log lines but not the group's answers.
  it("matches a DNS or bypass event by its group's name", () => {
    assert.strictEqual(matchesQuery(dns({ group: { id: "g1", name: "Реклама" } }), "рекла"), true);
    assert.strictEqual(matchesQuery(bypass({}), "MEDIA"), true);
    assert.strictEqual(matchesQuery(dns({ group: undefined }), "media"), false);
  });
  // Catches the old name still searched after a rename, while the row shows the new one.
  it("matches a group by the name the row shows", () => {
    const groups = new Map([["g1", "video"]]);
    assert.strictEqual(matchesQuery(dns({}), "video", new Map(), undefined, groups), true);
    assert.strictEqual(matchesQuery(dns({}), "media", new Map(), undefined, groups), false);
  });
  it("matches everything when the query is empty or blank", () => {
    assert.strictEqual(matchesQuery(dns({}), ""), true);
    assert.strictEqual(matchesQuery(log({}), "   "), true);
    assert.strictEqual(matchesQuery(bypass({}), ""), true);
  });
});

describe("describeBypassTail", () => {
  it("says what firc last issued and that the client did not use it", () => {
    assert.strictEqual(
      describeBypassTail(bypass({}), id, stamp),
      "→ 142.250.1.1:443/udp · media · by address · firc issued 198.18.0.5 at 12:00:03, the client did not use it",
    );
  });
  it("says firc remembers no question from this address, without promising a full 30 minutes", () => {
    assert.strictEqual(
      describeBypassTail(bypass({ last: undefined }), id, stamp),
      "→ 142.250.1.1:443/udp · media · by address · firc remembers no question from this address (it keeps 30 minutes at most)",
    );
  });
  it("names the address family firc's answer was without", () => {
    const last = { decision: "issued" as const, at: 1789647203 };
    assert.strictEqual(
      describeBypassTail(bypass({ last }), id, stamp),
      "→ 142.250.1.1:443/udp · media · by address · firc answered without an IPv4 address at 12:00:03",
    );
    assert.match(
      describeBypassTail(bypass({ last, dst: "2001:db8::1" }), id, stamp),
      /firc answered without an IPv6 address at 12:00:03$/,
    );
  });
  it("says what firc answered when the last answer was not issued", () => {
    assert.strictEqual(
      describeBypassTail(bypass({ last: { decision: "not-covered", at: 1789647203 } }), id, stamp),
      "→ 142.250.1.1:443/udp · media · by address · firc answered not-covered at 12:00:03",
    );
  });
  it("counts the flows folded into this one since the last event", () => {
    assert.strictEqual(
      describeBypassTail(bypass({ repeats: 3 }), id, stamp),
      "→ 142.250.1.1:443/udp · media · by address · firc issued 198.18.0.5 at 12:00:03, the client did not use it (×3)",
    );
  });
  it("says a ClientHello was judged by SNI, not by address", () => {
    const line = describeBypassTail(bypass({ how: "sni", name: "news.example.com" }), id, stamp);
    assert.match(line, /by SNI/);
    assert.doesNotMatch(line, /by address/);
  });
  it("omits the group when the name belongs to none", () => {
    assert.strictEqual(
      describeBypassTail(bypass({ group: undefined }), id, stamp),
      "→ 142.250.1.1:443/udp · by address · firc issued 198.18.0.5 at 12:00:03, the client did not use it",
    );
  });
  it("omits the port for a protocol that has none", () => {
    assert.strictEqual(
      describeBypassTail(bypass({ port: undefined, proto: "icmp" }), id, stamp),
      "→ 142.250.1.1/icmp · media · by address · firc issued 198.18.0.5 at 12:00:03, the client did not use it",
    );
  });
});

describe("describeDns", () => {
  it("says what was issued, and for what", () => {
    assert.strictEqual(
      describeDns(dns({}), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
  });
  it("shows every fake with the address behind it, and how many are left out", () => {
    const two = { fakes: ["198.18.0.5", "198.18.0.6"], reals: ["1.1.1.1", "1.0.0.1"] };
    assert.strictEqual(
      describeDns(dns(two), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a01.1.1.1, 198.18.0.6\u00a0→\u00a01.0.0.1",
    );
    assert.strictEqual(
      describeDns(dns({ ...two, more: 4 }), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a01.1.1.1, 198.18.0.6\u00a0→\u00a01.0.0.1 and 4 more",
    );
  });
  it("shows a fake alone when no address of the answer is behind it", () => {
    assert.strictEqual(
      describeDns(dns({ reals: [], more: 1 }), id),
      "youtube.com A → media · issued 198.18.0.5 and 1 more",
    );
  });
  it("names the address family the answer has none of", () => {
    assert.strictEqual(
      describeDns(dns({ qtype: "AAAA", fakes: [], reals: [] }), id),
      "youtube.com AAAA → media · no IPv6 address in the answer",
    );
    assert.strictEqual(
      describeDns(dns({ fakes: [], reals: [] }), id),
      "youtube.com A → media · no IPv4 address in the answer",
    );
  });
  it("says firc removed the IPv6 address of a group that routes IPv4 only", () => {
    assert.strictEqual(
      describeDns(dns({ qtype: "AAAA", fakes: [], reals: ["2001:db8::1"] }), id),
      "youtube.com AAAA → media · IPv6 address removed: the group routes IPv4 only",
    );
  });
  it("says a name matched no group", () => {
    assert.strictEqual(
      describeDns(dns({ decision: "no-match", group: undefined, fakes: [], reals: [] }), id),
      "youtube.com A → no group, answered as is",
    );
  });
  it("says the client is outside the group's devices", () => {
    assert.strictEqual(
      describeDns(dns({ decision: "not-covered", fakes: [] }), id),
      "youtube.com A → media · this client is not in the group's devices",
    );
  });
  // pool-refused covers both exhaustion and failed allocation; the wording must be true of both.
  it("says the pool refused", () => {
    assert.strictEqual(
      describeDns(dns({ decision: "pool-refused", fakes: ["198.18.255.255"] }), id),
      "youtube.com A → media · pool refused, answered 198.18.255.255",
    );
  });
  it("says a failed answer was passed with its rcode", () => {
    assert.strictEqual(
      describeDns(
        dns({
          decision: "passed",
          rcode: "NXDOMAIN",
          group: undefined,
          fakes: [],
          reals: [],
        }),
        id,
      ),
      "youtube.com A → passed, NXDOMAIN",
    );
    assert.strictEqual(
      describeDns(dns({ decision: "passed", qtype: "HTTPS", fakes: [], reals: [] }), id),
      "youtube.com HTTPS → media · address hints removed",
    );
    assert.strictEqual(
      describeDns(dns({ decision: "passed", qtype: "MX", fakes: [], reals: [] }), id),
      "youtube.com MX → media · passed, no address in the answer",
    );
  });
});

describe("describeDnsTail", () => {
  it("is everything after the name", () => {
    const e = dns({ name: "a.very.long.name.example" });
    assert.strictEqual(
      describeDnsTail(e, id),
      "A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
    assert.strictEqual(describeDns(e, id), `a.very.long.name.example ${describeDnsTail(e, id)}`);
  });
});

describe("describeDns, where the answer came from", () => {
  // Catches the common upstream's ordinary answer growing a note, a group answer unsaid, or a fallback without a reason.
  it("says nothing for the common upstream and names the rest", () => {
    assert.strictEqual(
      describeDns(dns({}), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
    assert.strictEqual(
      describeDns(dns({ resolver: "upstream" }), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
    assert.strictEqual(
      describeDns(dns({ resolver: "group" }), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1 · via the group's DNS",
    );
    assert.strictEqual(
      describeDns(dns({ resolver: "fallback_timeout" }), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1 · the group's DNS did not answer in time; the common upstream answered",
    );
    for (const r of [
      "fallback_unreachable",
      "fallback_servfail",
      "fallback_refused",
      "fallback_sink",
      "health_skip",
    ] as const) {
      assert.match(describeDns(dns({ resolver: r }), id), /the common upstream answered$/, r);
    }
  });
  // Catches a cache hit unsaid, or said as a fallback.
  it("names an answer from the group's DNS cache", () => {
    assert.strictEqual(
      describeDns(dns({ resolver: "cache" }), id),
      "youtube.com A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1 · from the group's DNS cache",
    );
  });
});

describe("a blocked name", () => {
  const ruT = (k: string) =>
    ({
      "blocked: {code}": "заблокирован: {code}",
      "no records": "нет записей",
      "answered by firc": "ответил firc",
    })[k] ?? k;
  const blocked = (o: Partial<DnsEvent>) =>
    dns({
      decision: "blocked",
      resolver: "local",
      group: { id: "g9", name: "Ads" },
      fakes: [],
      reals: [],
      ...o,
    });

  // Catches a code taken from the wrong field, AAAA or another type answered with 0.0.0.0, an rcode unnamed, a non-blocked event given a red part, or a blocked row not ending at it.
  it("a_blocked_event_says_blocked_with_its_code", () => {
    assert.strictEqual(blockedPart(blocked({ qtype: "A" }), id), "blocked: 0.0.0.0");
    assert.strictEqual(blockedPart(blocked({ qtype: "AAAA" }), id), "blocked: ::");
    assert.strictEqual(blockedPart(blocked({ qtype: "MX" }), id), "blocked: no records");
    assert.strictEqual(blockedPart(blocked({ qtype: "MX" }), ruT), "заблокирован: нет записей");
    assert.strictEqual(
      blockedPart(blocked({ qtype: "AAAA", rcode: "NXDOMAIN" }), id),
      "blocked: NXDOMAIN",
    );
    assert.strictEqual(blockedPart(blocked({ rcode: "REFUSED" }), id), "blocked: REFUSED");
    assert.strictEqual(blockedPart(dns({}), id), null);
    assert.strictEqual(describeDnsTail(blocked({ qtype: "A" }), id), "A → Ads · blocked: 0.0.0.0");
    assert.strictEqual(
      describeDnsTail(blocked({ rcode: "NXDOMAIN" }), ruT),
      "A → Ads · заблокирован: NXDOMAIN",
    );
    assert.strictEqual(
      describeDnsTail(dns({ resolver: "local" }), ruT),
      "A → media · issued 198.18.0.5\u00a0→\u00a0142.250.1.1 · ответил firc",
    );
  });
});

describe("the group filter's options", () => {
  const ru = (k: string) => ({ "any group": "любая группа", "(deleted)": "(удалена)" })[k] ?? k;
  const known = [
    { id: "a", name: "media" },
    { id: "b", name: "work" },
  ];

  // Catches the daemon's groups not offered with an empty buffer, or "any group" not first.
  it("offers every group the daemon holds, with nothing seen", () => {
    assert.deepStrictEqual(groupFilterOptions(known, [], ru), [
      { value: "", label: "любая группа" },
      { value: "a", label: "media" },
      { value: "b", label: "work" },
    ]);
  });

  // Catches a seen group listed twice or under its old name, or a vanished one dropped or unmarked.
  it("adds the groups only the journal has seen, marked deleted", () => {
    const seen = [
      { id: "b", name: "work (old name)" },
      { id: "c", name: "gone" },
    ];
    assert.deepStrictEqual(groupFilterOptions(known, seen, ru), [
      { value: "", label: "любая группа" },
      { value: "a", label: "media" },
      { value: "b", label: "work" },
      { value: "c", label: "gone (удалена)" },
    ]);
  });

  // Catches every seen group called deleted just because the daemon's list has not arrived.
  it("marks nothing deleted while the daemon's groups are unknown", () => {
    assert.deepStrictEqual(groupFilterOptions(null, [{ id: "c", name: "gone" }], ru), [
      { value: "", label: "любая группа" },
      { value: "c", label: "gone" },
    ]);
  });
});

const host = (ip: string, name: string, ip6: string[] = []) => ({
  mac: "aa:00:00:00:00:01",
  name,
  ip,
  ip6,
  active: true,
  registered: true,
  policy: "",
});

describe("deviceNames", () => {
  // Catches a device known only by an IPv6 address, or one compared case-sensitively, shown without its name.
  it("names every address a device holds, both families", () => {
    const names = deviceNames([host("192.168.1.7", "Phone", ["FD00::7"]), host("192.168.1.8", "")]);
    assert.strictEqual(names.get("192.168.1.7"), "Phone");
    assert.strictEqual(names.get("fd00::7"), "Phone");
    assert.strictEqual(names.has("192.168.1.8"), false);
  });
});

describe("matchesQuery by device", () => {
  // Catches the search ignoring the name the row shows, so typing "phone" finds nothing.
  it("matches an event by the name of the device that asked", () => {
    const names = deviceNames([host("192.168.1.42", "Phone")]);
    assert.strictEqual(matchesQuery(dns({ client: "192.168.1.42" }), "PHONE", names), true);
    assert.strictEqual(matchesQuery(bypass({ client: "192.168.1.42" }), "phone", names), true);
    assert.strictEqual(matchesQuery(dns({ client: "192.168.1.43" }), "phone", names), false);
  });
});

describe("the group's current name", () => {
  const names = new Map([["g1", "Instagram & FB [Сейчас работает]"]]);
  it("replaces the stored name in a DNS tail when the id is known", () => {
    // catches: the stored, cut name shown though the group is known by id
    const e = dns({ group: { id: "g1", name: "Instagram & FB [Сейчас рабо\ufffd" } });
    assert.strictEqual(
      describeDnsTail(e, id, names),
      "A → Instagram & FB [Сейчас работает] · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
  });
  it("keeps the stored name of a DNS event whose group is deleted", () => {
    // catches: a deleted group's events losing their name, or showing another group's
    const e = dns({ group: { id: "gone", name: "old" } });
    assert.strictEqual(
      describeDnsTail(e, id, names),
      "A → old · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
    assert.strictEqual(
      describeDnsTail(e, id),
      "A → old · issued 198.18.0.5\u00a0→\u00a0142.250.1.1",
    );
  });
  it("replaces the stored name in a bypass tail when the id is known", () => {
    // catches: the bypass row still showing the stored name
    const e = bypass({ group: { id: "g1", name: "Instagram & FB [Сейчас рабо\ufffd" } });
    assert.ok(
      describeBypassTail(e, id, stamp, names).includes(
        " · Instagram & FB [Сейчас работает] · by address",
      ),
    );
  });
  it("keeps the stored name of a bypass event whose group is deleted", () => {
    // catches: a deleted group's bypass row losing its name
    const e = bypass({ group: { id: "gone", name: "old" } });
    assert.ok(describeBypassTail(e, id, stamp, names).includes(" · old · by address"));
  });
});

describe("the group resolver's lines", () => {
  const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const names = new Map([["e61a8095", "Instagram & FB [Сейчас работает]"]]);
  const line = (message: string) => log({ level: "warn", message });
  const closed = line(
    'group resolver: group "Instagram & FB" (e61a8095): 3 consecutive failures, the group\'s names go to the common upstream until one query every 30 s finds it answering',
  );
  const probe = line(
    'group resolver: group "Instagram & FB" (e61a8095): the probe failed; resting another 30 s',
  );
  const opened = line(
    'group resolver: group "Instagram & FB" (e61a8095): answering again; the group\'s names go through its tunnel',
  );
  it("puts the closing line in Russian under the group's current name", () => {
    // catches: the closing line left in English, by id, or with its two numbers swapped
    assert.strictEqual(
      describeLog(closed, tr, names),
      "Instagram & FB [Сейчас работает] · DNS группы не отвечает (сбоев подряд: 3), на запросы отвечает общий upstream. firc проверяет его раз в 30 с.",
    );
  });
  it("puts the probe and the opening lines in Russian under the group's current name", () => {
    // catches: a twin line left as the daemon wrote it
    assert.strictEqual(
      describeLog(probe, tr, names),
      "Instagram & FB [Сейчас работает] · DNS группы не прошёл проверку, отдыхает ещё 30 с",
    );
    assert.strictEqual(
      describeLog(opened, tr, names),
      "Instagram & FB [Сейчас работает] · DNS группы снова отвечает, домены группы снова идут через него",
    );
  });
  it("names the group by its current name in English too", () => {
    // catches: English shown raw, so a renamed group keeps its old name
    assert.strictEqual(
      describeLog(closed, id, names),
      "Instagram & FB [Сейчас работает] · the group's DNS is not answering (failures in a row: 3), the common upstream answers. firc checks it every 30 s.",
    );
    assert.strictEqual(
      describeLog(probe, id, names),
      "Instagram & FB [Сейчас работает] · the group's DNS failed the check, it rests another 30 s",
    );
    assert.strictEqual(
      describeLog(opened, id, names),
      "Instagram & FB [Сейчас работает] · the group's DNS answers again, the group's names go through it",
    );
  });
  it("keeps the name the line carries for a deleted group, else its id", () => {
    // catches: a deleted group shown by id though the line names it, or an unnamed one shown blank
    assert.ok(describeLog(closed, tr, new Map()).startsWith("Instagram & FB · DNS группы"));
    const unnamed = line(
      'group resolver: group "" (e61a8095): the probe failed; resting another 30 s',
    );
    assert.strictEqual(
      describeLog(unnamed, tr),
      "e61a8095 · DNS группы не прошёл проверку, отдыхает ещё 30 с",
    );
  });
  it("keeps any other line as the daemon wrote it", () => {
    // catches: a pattern loose enough to rewrite a line it was not written for
    const other = line(
      "group resolver: SO_MARK refused (Operation not permitted); the group's names go to the common upstream",
    );
    assert.strictEqual(describeLog(other, tr, names), other.message);
    const reworded = line(
      'group resolver: group "x" (e61a8095): 3 consecutive failures, the group\'s names go elsewhere',
    );
    assert.strictEqual(describeLog(reworded, tr, names), reworded.message);
  });
});

describe("a dns only group's journal", () => {
  const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const only = (o: Partial<DnsEvent> = {}) =>
    dns({
      decision: "dns-only",
      resolver: "group",
      group: { id: "g9", name: "Comss" },
      fakes: [],
      reals: [],
      ...o,
    });
  it("says dns only, in Russian too, and the resolver that answered", () => {
    assert.strictEqual(describeDnsTail(only(), id), "A → Comss · dns only · via the group's DNS");
    assert.strictEqual(describeDnsTail(only(), tr), "A → Comss · только DNS · через DNS группы");
  });
  it("names a refused answer's rcode", () => {
    assert.strictEqual(
      describeDnsTail(only({ rcode: "SERVFAIL", resolver: "local" }), id),
      "A → Comss · dns only, SERVFAIL · answered by firc",
    );
  });
  it("puts the resolver opening line in Russian", () => {
    const names = new Map([["e61a8095", "Comss"]]);
    const opened = log({
      level: "info",
      message:
        'group resolver: group "Comss" (e61a8095): answering again; the group\'s names go to its resolver',
    });
    assert.strictEqual(
      describeLog(opened, tr, names),
      "Comss · DNS группы снова отвечает, домены группы снова идут через него",
    );
  });
});

describe("the group resolver's lines with a quoted name", () => {
  const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const probeOf = (name: string) =>
    log({
      level: "debug",
      message: `group resolver: group "${name}" (0badc0de): the probe failed; resting another 30 s`,
    });
  const tail = " · DNS группы не прошёл проверку, отдыхает ещё 30 с";
  const cut = 'Instagram & FB [Сейчас работает через "nfqws2';
  const parens = 'a" (b) "c';
  const fakeId = 'x" (12345678): y';
  it("shows a deleted group's quoted name as the line carries it", () => {
    // catches: a name pattern that stops at a quote or a parenthesis, leaving the line raw or the name cut
    assert.strictEqual(describeLog(probeOf(cut), tr, new Map()), `${cut}${tail}`);
    assert.strictEqual(describeLog(probeOf(parens), tr, new Map()), `${parens}${tail}`);
    assert.strictEqual(describeLog(probeOf(fakeId), tr, new Map()), `${fakeId}${tail}`);
  });
  it("shows a live group's current name whatever quotes the line's name holds", () => {
    // catches: the id read from inside the name instead of the one the daemon put after it
    const names = new Map([["0badc0de", "Now"]]);
    for (const n of [cut, parens, fakeId]) {
      assert.strictEqual(describeLog(probeOf(n), tr, names), `Now${tail}`);
    }
  });
});

describe("the search over the group resolver's lines", () => {
  const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const groupNames = new Map([["e61a8095", "Instagram & FB [Сейчас работает]"]]);
  const shown = (e: LogEvent) => describeLog(e, tr, groupNames);
  const e = log({
    level: "warn",
    message:
      'group resolver: group "Instagram & FB" (e61a8095): 3 consecutive failures, the group\'s names go to the common upstream until one query every 30 s finds it answering',
  });
  it("finds the row by what it shows and by what the daemon wrote", () => {
    // catches: a search over the raw English only, so the Russian text or the current name finds nothing
    for (const q of ["сбоев подряд", "Сейчас работает", "consecutive failures", "e61a8095"]) {
      assert.strictEqual(matchesQuery(e, q, new Map(), shown), true, q);
    }
  });
  it("finds no row for a word in neither", () => {
    // catches: a search that matches every resolver row
    assert.strictEqual(matchesQuery(e, "tunvless", new Map(), shown), false);
  });
});

describe("the interface check's lines", () => {
  const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;
  const line = (message: string) => log({ level: "warn", message });
  const unresolved = line(
    "the interface check cannot run: the check's host api.browser.yandex.ru does not resolve through 127.0.0.1: timeout",
  );
  it("puts the unresolved host line in Russian with its host, upstream and reason", () => {
    // catches: the line left in English, a placeholder left unfilled, or the reason not translated
    assert.strictEqual(
      describeLog(unresolved, tr),
      "проверка интерфейсов не может выполниться: домен api.browser.yandex.ru из адреса проверки не резолвится через 127.0.0.1: таймаут",
    );
  });
  it("keeps the daemon's English as it is", () => {
    // catches: the English text reworded or a field lost on the way through the pattern
    assert.strictEqual(describeLog(unresolved, id), unresolved.message);
  });
  it("translates a repeated line with its count and duration", () => {
    // catches: a repeat suffix that hides the line from its pattern, or a duration unit left in English
    assert.strictEqual(
      describeLog(line(`${unresolved.message} (still failing, 4 times for 2 min)`), tr),
      "проверка интерфейсов не может выполниться: домен api.browser.yandex.ru из адреса проверки не резолвится через 127.0.0.1: таймаут (всё ещё сбой: 4 раз за 2 мин)",
    );
  });
  it("translates the interface and group lines", () => {
    // catches: a twin line of the check left as the daemon wrote it, or its fields swapped
    assert.strictEqual(
      describeLog(line("interface Wireguard0 is dead: HTTP 503"), tr),
      "интерфейс Wireguard0 не работает: HTTP 503",
    );
    assert.strictEqual(
      describeLog(line("interface Wireguard0 is alive"), tr),
      "интерфейс Wireguard0 снова работает",
    );
    assert.strictEqual(
      describeLog(line("group Youtube moved from nwg0 to tunvless0: nwg0 is dead"), tr),
      "группа Youtube переехала с nwg0 на tunvless0: nwg0 is dead",
    );
    assert.strictEqual(
      describeLog(line("group Youtube moved back from tunvless0 to nwg0"), tr),
      "группа Youtube вернулась с tunvless0 на nwg0",
    );
    assert.strictEqual(
      describeLog(line("the interface check: recovered after 3 failures over 45 s"), tr),
      "проверка интерфейсов: снова работает (сбоев было: 3, за 45 с)",
    );
  });
  it("leaves a line it does not know alone", () => {
    // catches: a pattern loose enough to rewrite another module's line
    const other = line("list Ads: fetch failed: timeout");
    assert.strictEqual(describeLog(other, tr), other.message);
  });
});

describe("namedHosts", () => {
  // Catches a peer left nameless, or taking the name of a device the router lists at that address.
  it("adds the peers whose address no listed device holds", () => {
    const tv = { mac: "aa:00:00:00:00:01", name: "TV", ip: "192.168.1.5", ip6: ["FD00::5"] };
    const nameless = { mac: "aa:00:00:00:00:02", name: "", ip: "10.9.0.3", ip6: [] };
    const names = deviceNames(
      namedHosts(
        [tv, nameless],
        [
          { ip: "10.9.0.2", name: "Phone" },
          { ip: "192.168.1.5", name: "Old peer" },
          { ip: "10.9.0.3", name: "Laptop" },
        ],
      ),
    );
    assert.deepStrictEqual(
      [...names],
      [
        ["192.168.1.5", "TV"],
        ["fd00::5", "TV"],
        ["10.9.0.2", "Phone"],
        ["10.9.0.3", "Laptop"],
      ],
    );
  });
});
